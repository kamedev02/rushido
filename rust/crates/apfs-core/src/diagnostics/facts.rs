//! Structural facts of a volume that identify neither a person nor a disk (reporting). No name, UUID or exact size;
//! numbers are kept raw and go into a report only as ranges. Read-only: only the volume superblock is read.

use crate::container::ApfsContainer;
use crate::container::constants::*;
use crate::util::bin;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeFacts {
    /// Volume role (fixed English token: "none", "user", "system"…; unknown "other").
    pub role: &'static str,
    /// "none" (unencrypted), "onekey" (software, single key), "perfile" (per-file keys), "other".
    pub encryption: &'static str,
    pub case_sensitive: bool,
    pub has_snapshots: bool,
    pub file_count: u64,
    /// The id of the software that last wrote the volume, only when it matches a known pattern (macOS
    /// "apfs_kext (2313.41.1)" or this program's own id); anything else is dropped.
    pub last_writer: Option<String>,
    pub features: u64,
    pub incompatible: u64,
    pub read_only_compatible: u64,
}

/// A container's reportable structural facts. An unreadable volume is left out of the list (`unreadable_volumes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerFacts {
    pub block_size: u32,
    pub byte_size: u64,
    pub features: u64,
    pub incompatible: u64,
    pub read_only_compatible: u64,
    pub software_crypto: bool,
    pub volumes: Vec<VolumeFacts>,
    pub unreadable_volumes: usize,
}

impl ContainerFacts {
    pub fn of(c: &ApfsContainer) -> Self {
        let sb = c.superblock();
        let mut volumes = Vec::new();
        let mut unreadable = 0;
        for &oid in &sb.fs_oids {
            let v = match c
                .omap()
                .resolve(oid, c.xid())
                .and_then(|loc| c.reader().read_object(loc.paddr, TYPE_FS, oid, None))
            {
                Ok(v) => v,
                Err(_) => {
                    unreadable += 1;
                    continue;
                }
            };
            let u64_at = |o| bin::u64(&v, o).unwrap_or(0);
            let fs_flags = u64_at(264);
            let incompat = u64_at(56);
            let encryption = if fs_flags & 3 == APFS_FS_UNENCRYPTED {
                "none"
            } else if fs_flags == APFS_FS_ONEKEY {
                "onekey"
            } else if fs_flags & 3 == 0 {
                "perfile"
            } else {
                "other"
            };
            volumes.push(VolumeFacts {
                role: role_token(bin::u16(&v, 964).unwrap_or(0)),
                encryption,
                case_sensitive: incompat & APFS_INCOMPAT_CASE_INSENSITIVE == 0,
                has_snapshots: u64_at(216) != 0,
                file_count: u64_at(184),
                last_writer: last_writer_of(&v),
                features: u64_at(40),
                incompatible: incompat,
                read_only_compatible: u64_at(48),
            });
        }
        Self {
            block_size: sb.block_size,
            byte_size: sb.block_count * u64::from(sb.block_size),
            features: sb.features,
            incompatible: sb.incompatible_features,
            read_only_compatible: sb.read_only_compatible_features,
            software_crypto: sb.flags & NX_CRYPTO_SW != 0,
            volumes,
            unreadable_volumes: unreadable,
        }
    }
}

/// The apfs_modified_by[0] id (apfs_formatted_by when empty); only when it matches [`is_known_writer`].
fn last_writer_of(apsb: &[u8]) -> Option<String> {
    const FORMATTED_BY: usize = 272;
    const MODIFIED_BY: usize = 320;
    let mut id = bin::utf8z(apsb.get(MODIFIED_BY..MODIFIED_BY + 32)?);
    if id.is_empty() {
        id = bin::utf8z(apsb.get(FORMATTED_BY..FORMATTED_BY + 32)?);
    }
    is_known_writer(&id).then_some(id)
}

/// Digits only, `min..=max` long.
fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// A dotted version: `parts` within `first..=last` parts, each 1..=`len` digits.
fn version(s: &str, len: usize, min_parts: usize, max_parts: usize) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    (min_parts..=max_parts).contains(&parts.len()) && parts.iter().all(|p| digits(p, 1, len))
}

/// macOS: "apfs_kext (2313.41.1)", "newfs_apfs (…)", "hfs_convert (…)"; this program: "apfs-for-windows 1.2.0". Any
/// other form (e.g. third-party ids that may carry free text) stays out of the report. The worker schema applies the
/// same pattern: `^([a-z_]{1,24} \([0-9]{1,5}(\.[0-9]{1,5}){0,4}\)|apfs-for-windows [0-9]{1,3}(\.[0-9]{1,3}){1,3})$`.
pub fn is_known_writer(id: &str) -> bool {
    if let Some(v) = id.strip_prefix("apfs-for-windows ") {
        return version(v, 3, 2, 4);
    }
    let Some((name, rest)) = id.split_once(" (") else { return false };
    let Some(ver) = rest.strip_suffix(')') else { return false };
    (1..=24).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        && version(ver, 5, 1, 5)
}

fn role_token(role: u16) -> &'static str {
    match role {
        ROLE_NONE => "none",
        ROLE_SYSTEM => "system",
        ROLE_USER => "user",
        ROLE_RECOVERY => "recovery",
        ROLE_VM => "vm",
        ROLE_PREBOOT => "preboot",
        ROLE_INSTALLER => "installer",
        ROLE_DATA => "data",
        ROLE_BASEBAND => "baseband",
        ROLE_UPDATE => "update",
        ROLE_XART => "xart",
        ROLE_HARDWARE => "hardware",
        ROLE_BACKUP => "backup",
        0x01C0 => "sidecar",
        0x0240 => "enterprise",
        0x02C0 => "prelogin",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::is_known_writer;

    #[test]
    fn writer_pattern() {
        assert!(is_known_writer("apfs_kext (2313.41.1)"));
        assert!(is_known_writer("newfs_apfs (1677)"));
        assert!(is_known_writer("apfs-for-windows 1.2.0"));
        assert!(!is_known_writer("apfs-for-windows 1"));
        assert!(!is_known_writer("Apfs_kext (1.2)"));
        assert!(!is_known_writer("my tool (1.2)"));
        assert!(!is_known_writer("apfs_kext (1.2.3.4.5.6)"));
        assert!(!is_known_writer(""));
    }
}
