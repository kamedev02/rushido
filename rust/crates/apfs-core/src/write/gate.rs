//! The write gate: the check made before writing to a container starts. If even one rule fails the disk stays read-only.
//!
//! Rules:
//! * EVERY volume in the container has no snapshot, no seal and no role or the User role (the space manager is shared, so
//!   sibling volumes matter too). Exception: an "Update" volume (macOS puts one, for its software updates, even on external
//!   data disks) next to a writable volume does not cause a refusal: it stays untouched, like a locked volume — the session
//!   does not open its writer and a commit only rewrites the volumes that were written. Every other rule holds for it too;
//! * an encrypted volume (1.2.0) only with: software encryption with a single key (fs flags exactly ONEKEY), NX_CRYPTO_SW on
//!   the container, no/finished encryption change (er_state 0, no ENC_ROLLED, no encryption/key-rolling flag in the omap), no
//!   per-file keys (crypto_state) and a clean full check with the key;
//! * such a volume whose key was not given (locked) does not cause a refusal when the container has at least one writable
//!   volume (unencrypted or with its key given): it goes into [`GateResult::locked_volumes`] and stays untouched (1.7.0); when
//!   all are locked → refused;
//! * no quota on any volume, no reserve on any volume of a multi-volume container (the writer ignores quotas and honours the
//!   reserve only for its own volume);
//! * no Fusion, contiguous checkpoint rings, 4096-byte blocks, no unknown feature bit, no chunk-info address block (CAB);
//! * the newest checkpoint is in use (it did not fall back to an older one), the reaper is idle;
//! * the full check's memory estimate is within the budget ([`full_check::memory_estimate`]) and the full checker
//!   ([`full_check::run`]) gives 0 errors.

use std::collections::HashSet;
use std::sync::Arc;

use crate::container::ApfsContainer;
use crate::container::checkpoint::Checkpoint;
use crate::container::constants::*;
use crate::container::spaceman::Spaceman;
use crate::crypto::keys::VolumeKey;
use crate::diagnostics::full_check::{self, CheckReport};
use crate::error::{ErrorCode, Result};
use crate::io::WriteGrant;
use crate::util::bin;
use crate::{t, u};

/// An encrypted volume that stays locked while writing is on: its `nx_fs_oid` index and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedVolume {
    pub index: usize,
    pub name: String,
}

/// The write gate's decision. When not allowed, `reasons` are the plain reasons to show the user.
#[derive(Debug, Clone)]
pub struct GateResult {
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// In the SAME order and length as `reasons`, each reason's text resource key (e.g. "Gate.Snapshots"). Reporting uses
    /// this instead of the text: the key does not depend on the language and carries no placeholder values such as a volume
    /// name.
    pub reason_keys: Vec<String>,
    pub grant: Option<WriteGrant>,
    pub report: Option<CheckReport>,
    /// When allowed, the encrypted volumes that STAY locked because their key was not given (index in the container + name).
    /// They are not written and their writers are not opened; the container's other volumes can be written (1.7.0).
    pub locked_volumes: Vec<LockedVolume>,
}

// Feature bits that are known and supported by the writer
const NX_FEATURE_DEFRAG: u64 = 0x1;
const NX_INCOMPAT_ALLOWED: u64 = NX_INCOMPAT_VERSION2;
const APFS_FEATURES_ALLOWED: u64 = 0x2 /* HARDLINK_MAP_RECORDS */ | 0x4 /* DEFRAG */ | 0x8 /* STRICTATIME */;
const APFS_INCOMPAT_ALLOWED: u64 = APFS_INCOMPAT_CASE_INSENSITIVE | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE;
const APFS_FS_FLAGS_ALLOWED: u64 = APFS_FS_UNENCRYPTED;
const OMAP_CRYPTO_BUSY: u32 = OMAP_ENCRYPTING | OMAP_DECRYPTING | OMAP_KEYROLLING | OMAP_CRYPTO_GENERATION;

/// `keys`: unlocked volume keys; an encrypted volume opens for writing only with its own key. Only I/O errors are returned.
pub fn evaluate(c: &Arc<ApfsContainer>, keys: &[VolumeKey]) -> Result<GateResult> {
    evaluate_with_progress(c, keys, &|_| {})
}

/// [`evaluate`] that tells the share of the full check done (0–1).
pub fn evaluate_with_progress(c: &Arc<ApfsContainer>, keys: &[VolumeKey], progress: &dyn Fn(f32)) -> Result<GateResult> {
    let mut reasons: Vec<(&'static str, String)> = Vec::new();
    let sb = c.superblock();

    if sb.incompatible_features & NX_INCOMPAT_FUSION != 0 {
        reasons.push(("Gate.Fusion", u!("Gate.Fusion")));
    }
    if sb.incompatible_features & !NX_INCOMPAT_ALLOWED & !NX_INCOMPAT_FUSION != 0
        || sb.features & !NX_FEATURE_DEFRAG != 0
        || sb.read_only_compatible_features != 0
    {
        reasons.push(("Gate.UnknownContainerFeature", u!("Gate.UnknownContainerFeature")));
    }
    if sb.block_size != 4096 {
        reasons.push(("Gate.BlockSize", u!("Gate.BlockSize", sb.block_size)));
    }
    if sb.xp_desc_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS != 0 || sb.xp_data_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS != 0 {
        reasons.push(("Gate.CheckpointArea", u!("Gate.CheckpointArea")));
    }
    if !c.warnings.is_empty() {
        reasons.push(("Gate.OpenWarnings", u!("Gate.OpenWarnings")));
    }
    // A partition overlapping a non-APFS partition in the GPT (1.9.1): the writer could write into the other partition's
    // data; refused before the full check
    if c.partition_overlaps_other {
        reasons.push(("Gate.Inconsistent", u!("Gate.Inconsistent")));
    }
    // The writer does not open a container with chunk-info address blocks (above ~7 TB): refused BEFORE a full check that
    // could take hours on a big disk (1.9.1). When the space manager cannot be read the full check reports it.
    let cab = (|| -> Result<bool> {
        let cp = Arc::new(Checkpoint::of(c)?);
        Ok(cp.is_valid() && Spaceman::read(&cp)?.main.cab_count != 0)
    })();
    match cab {
        Ok(true) => reasons.push(("Gate.WriteBlocker", u!("Gate.WriteBlocker", t!("Check.LabelCab")))),
        Err(e) if e.code == ErrorCode::IoError => return Err(e),
        _ => {}
    }

    let mut locked = Vec::new();
    let mut update = Vec::new();
    let mut writable = 0;
    let many = sb.fs_oids.len() > 1;
    for (index, &oid) in sb.fs_oids.iter().enumerate() {
        let read = c.omap().resolve(oid, c.xid()).and_then(|loc| c.reader().read_object(loc.paddr, TYPE_FS, oid, None));
        let v = match read {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::IoError => return Err(e),
            Err(e) => {
                reasons.push(("Gate.VolumeUnreadable", u!("Gate.VolumeUnreadable", e.detail.unwrap_or_default())));
                continue;
            }
        };
        let name = bin::utf8z(bin::slice(&v, 704, 256)?);
        let fs_flags = bin::u64(&v, 264)?;
        let role = bin::u16(&v, 964)?;
        let incompat = bin::u64(&v, 56)?;
        if fs_flags & 3 != APFS_FS_UNENCRYPTED {
            if fs_flags != APFS_FS_ONEKEY || sb.flags & NX_CRYPTO_SW == 0 {
                reasons.push(("Gate.UnsupportedEncryption", u!("Gate.UnsupportedEncryption", &name)));
            } else {
                let uuid = bin::uuid(&v, 240)?;
                if keys.iter().any(|k| k.volume_uuid() == uuid) {
                    writable += 1;
                } else {
                    locked.push(LockedVolume { index, name: name.clone() });
                }
            }
            if incompat & APFS_INCOMPAT_ENC_ROLLED != 0 {
                reasons.push(("Gate.EncRolled", u!("Gate.EncRolled", &name)));
            }
            let om = bin::u64(&v, 128).and_then(|p| c.reader().read_object(p, TYPE_OMAP, 0, None)).and_then(|o| bin::u32(&o, 32));
            match om {
                Ok(flags) => {
                    if flags & OMAP_CRYPTO_BUSY != 0 {
                        reasons.push(("Gate.EncryptionInProgress", u!("Gate.EncryptionInProgress", &name)));
                    }
                }
                Err(e) if e.code == ErrorCode::IoError => return Err(e),
                Err(_) => reasons.push(("Gate.OmapUnreadable", u!("Gate.OmapUnreadable", &name))),
            }
        } else {
            if fs_flags & !APFS_FS_FLAGS_ALLOWED != 0 {
                reasons.push(("Gate.UnsupportedVolumeSetting", u!("Gate.UnsupportedVolumeSetting", &name)));
            }
            if role != ROLE_UPDATE {
                writable += 1;
            }
        }
        // The writer ignores quotas; the reserve is honoured only for the volume written (a sibling's reserve could be used up)
        if bin::u64(&v, 80)? != 0 || (many && bin::u64(&v, 72)? != 0) {
            reasons.push(("Gate.ReserveQuota", u!("Gate.ReserveQuota", &name)));
        }
        if bin::u64(&v, 216)? != 0 {
            reasons.push(("Gate.Snapshots", u!("Gate.Snapshots", &name)));
        }
        if role == ROLE_UPDATE {
            update.push(name.clone());
        } else if role != ROLE_NONE && role != ROLE_USER {
            reasons.push(("Gate.SystemVolume", u!("Gate.SystemVolume", &name)));
        }
        if bin::u64(&v, 976)? != 0 {
            reasons.push(("Gate.EncryptionInProgress", u!("Gate.EncryptionInProgress", &name)));
        }
        if incompat & APFS_INCOMPAT_SEALED_VOLUME != 0 {
            reasons.push(("Gate.Sealed", u!("Gate.Sealed", &name)));
        } else if incompat & !APFS_INCOMPAT_ALLOWED != 0 || bin::u64(&v, 40)? & !APFS_FEATURES_ALLOWED != 0 || bin::u64(&v, 48)? != 0 {
            reasons.push(("Gate.UnknownVolumeFeature", u!("Gate.UnknownVolumeFeature", &name)));
        }
    }

    // A locked volume is left untouched only when a writable volume is next to it; when all are locked → refused as before
    if writable == 0 {
        for l in &locked {
            reasons.push(("Gate.Locked", u!("Gate.Locked", &l.name)));
        }
        for name in &update {
            reasons.push(("Gate.SystemVolume", u!("Gate.SystemVolume", name)));
        }
    }

    if !reasons.is_empty() {
        return Ok(refused(reasons, None));
    }

    // The full check's memory grows with the number of objects on the disk: do not start it at all when it would exceed the
    // budget (1.9.1)
    let (needed, budget) = full_check::memory_estimate(c)?;
    if needed > budget {
        return Ok(refused(vec![("Gate.TooManyFiles", u!("Gate.TooManyFiles"))], None));
    }

    // The structural check comes last: it is expensive and pointless before the rules above pass
    let report = full_check::run_with_progress(c, None, keys, progress)?;
    if !report.is_clean() {
        return Ok(refused(vec![("Gate.Inconsistent", u!("Gate.Inconsistent"))], Some(report)));
    }
    if !report.write_blockers.is_empty() {
        let list = report.write_blockers.iter().map(|b| ("Gate.WriteBlocker", u!("Gate.WriteBlocker", b))).collect();
        return Ok(refused(list, Some(report)));
    }
    if report.ownership_incomplete {
        return Ok(refused(vec![("Gate.Unresolvable", u!("Gate.Unresolvable"))], Some(report)));
    }
    Ok(GateResult {
        allowed: true,
        reasons: Vec::new(),
        reason_keys: Vec::new(),
        grant: Some(WriteGrant::new(sb.uuid, sb.xid)),
        report: Some(report),
        locked_volumes: locked,
    })
}

/// The same text once (e.g. the same reason on two volumes); the key list keeps the same order as the texts.
fn refused(reasons: Vec<(&'static str, String)>, report: Option<CheckReport>) -> GateResult {
    let mut seen = HashSet::new();
    let (mut texts, mut keys) = (Vec::new(), Vec::new());
    for (key, text) in reasons {
        if seen.insert(text.clone()) {
            keys.push(key.to_owned());
            texts.push(text);
        }
    }
    GateResult { allowed: false, reasons: texts, reason_keys: keys, grant: None, report, locked_volumes: Vec::new() }
}
