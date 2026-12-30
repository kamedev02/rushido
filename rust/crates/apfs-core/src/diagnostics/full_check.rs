//! `apfs check --full`: structural consistency of a container; the write gate uses it as well. Read-only.
//!
//! Scope (a subset of apfsck; apfsck is the real referee during development):
//! * checkpoint completeness (see [`Checkpoint`]) and the block 0 copy;
//! * space manager counters, free queues;
//! * **block ownership**: every block is used exactly once or free; the result is compared bit by bit with the bitmaps on
//!   disk (main device and internal pool);
//! * every object map record is used; the volume block counter;
//! * file system: directory entry → inode, type, name hash, folder child count, link count, volume counters, data stream
//!   extents (start at 0, no gaps, equal to the allocated size), dstream and physical extent reference counts.
//!
//! The file system tree of a locked encrypted volume cannot be read; its blocks' ownership is still checked from the object
//! map and the extentref tree (both unencrypted).
//!
//! Encrypted volume rules (apfsck btree.c: the omap record's ENCRYPTED flag both ways; the content rules are not in apfsck,
//! they were taken from real macOS volumes — fixtures/crypto-survey.txt): every fs tree node's omap record carries ENCRYPTED,
//! on an unencrypted volume none does; OBJ_ENCRYPTED in the node's own o_type appears only on the fs tree nodes of an
//! encrypted volume (apfsck object.c; both ways; never on the volume's omap, extentref and snap_meta nodes; the fs tree is
//! checked only with the key); on a volume opened with its key (unless its encryption was changed later — on an ENC_ROLLED
//! volume old data left unencrypted carries crypto_id 0) every non-hole file/xattr extent has a crypto_id other than 0 or 4
//! and carries FEXT_CRYPTO_ID_IS_TWEAK; on a single-key (ONEKEY) volume only CRYPTO_SW_ID (4) may have an empty crypto_state
//! record (macOS puts it there; anything else means per-file keys).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use super::fs_tables::{Chunks, Extent, FsTables};
use crate::btree::{BTree, Flow, KeyComparison, KeyOrderCheck, KeyOrderProblem};
use crate::container::checkpoint::Checkpoint;
use crate::container::constants::*;
use crate::container::omap::{ObjectMap, OmapRecord};
use crate::container::reaper::ReaperState;
use crate::container::spaceman::{ChunkInfo, SFQ_IP, SFQ_MAIN, SFQ_TIER2, Spaceman};
use crate::container::superblock::NxSuperblock;
use crate::container::ApfsContainer;
use crate::crypto::keys::{self, VolumeKey};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::util::{bin, fletcher64, names};
use crate::volume::records::{inode_xfield, jkey, DirEntryType, Inode, JType};
use crate::volume::{ApfsVolume, PasswordProvider, XATTR_DATA_STREAM};
use crate::t;
use crate::write::key_order;

/// The result of a full check. Errors mean the disk is inconsistent, warnings show unusual but harmless states.
#[derive(Debug, Default, Clone)]
pub struct CheckReport {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub info: Vec<String>,
    pub suppressed_errors: usize,
    /// Features the writer cannot keep up to date in this version (e.g. folder size statistics); the write gate closes on these.
    pub write_blockers: Vec<String>,
    /// A volume has structures that are not resolved (unfinished encryption change, snapshot, seal…); block ownership could
    /// not be checked fully.
    pub ownership_incomplete: bool,
}

impl CheckReport {
    const MAX_ERRORS: usize = 5000;

    pub fn is_clean(&self) -> bool {
        self.errors.is_empty()
    }

    /// Replaces quoted names (file/folder names) with "…" so personal names do not reach logs and reports.
    pub fn hide_names(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(start) = rest.find('"') {
            match rest[start + 1..].find('"') {
                Some(len) => {
                    out.push_str(&rest[..start]);
                    out.push_str("\"…\"");
                    rest = &rest[start + 1 + len + 1..];
                }
                None => break,
            }
        }
        out.push_str(rest);
        out
    }

    pub(crate) fn error(&mut self, s: String) {
        if self.errors.len() < Self::MAX_ERRORS {
            self.errors.push(s);
        } else {
            self.suppressed_errors += 1;
        }
    }
}

/// Memory the full check holds per file system object (file, folder, link, other) with one data extent, bytes: about 260
/// with names of 30 characters, the rest is room for longer ones.
pub const BYTES_PER_OBJECT: u64 = 384;

/// What each record of the file system tree beyond four per object (inode, directory entry, dstream, one extent) adds: the
/// further extents of a fragmented file with their physical records.
const BYTES_PER_EXTRA_RECORD: u64 = 128;

/// Budget of the full check, bytes. The host sets it from the machine's physical memory ([`set_physical_memory`]).
static MEMORY_BUDGET: AtomicU64 = AtomicU64::new(2 << 30);

/// The most the blocks read ahead may take (beside half the budget). They go as the records come in, so the two do not add
/// up.
const MAX_AHEAD: u64 = 1 << 30;

/// Sets the full check's memory budget: a quarter of the machine's physical memory, between 1 and 8 GiB.
pub fn set_physical_memory(bytes: u64) {
    MEMORY_BUDGET.store((bytes / 4).clamp(1 << 30, 8 << 30), AtomicOrdering::Relaxed);
}

/// Memory estimate and budget of a full check: the objects (files + folders + symlinks + others) and records of the largest
/// volume, and the block set. When the estimate is above the budget the gate does not start the full check at all (so a
/// disk with many millions of files does not exhaust the service's memory); the command line tries anyway.
pub fn memory_estimate(c: &ApfsContainer) -> Result<(u64, u64)> {
    let mut largest = 0u64;
    for &oid in &c.superblock().fs_oids {
        let read = (|| -> Result<u64> {
            let loc = c.omap().resolve(oid, c.xid())?;
            let v = c.reader().read_object(loc.paddr, TYPE_FS, oid, None)?;
            // Volumes are checked one by one; a volume's records are dropped before the next → the peak is the largest volume
            let mut objects = 0u64;
            for off in (184..=208).step_by(8) {
                objects = objects.saturating_add(bin::u64(&v, off)?);
            }
            let extra = soft(fs_record_count(c, &v))?.flatten().unwrap_or(0).saturating_sub(objects.saturating_mul(4));
            Ok(objects.saturating_mul(BYTES_PER_OBJECT).saturating_add(extra.saturating_mul(BYTES_PER_EXTRA_RECORD)))
        })();
        if let Some(volume) = soft(read)? {
            largest = largest.max(volume);
        }
    }
    let needed = largest.saturating_add(c.superblock().block_count / 8);
    Ok((needed, MEMORY_BUDGET.load(AtomicOrdering::Relaxed)))
}

/// Records in the volume's file system tree (the summary on its root); `None` when the root is encrypted.
fn fs_record_count(c: &ApfsContainer, apsb: &[u8]) -> Result<Option<u64>> {
    let root = ObjectMap::open(c.reader().clone(), bin::u64(apsb, 128)?)?.resolve(bin::u64(apsb, 136)?, c.xid())?;
    if root.is_encrypted() {
        return Ok(None);
    }
    let node = c.reader().read_object(root.paddr, TYPE_BTREE, 0, None)?;
    bin::u64(&node, node.len() - BTREE_INFO_SIZE + 24).map(Some) // btree_info_t.bt_key_count
}

/// Blocks the check may read ahead and hold.
fn prefetch_limit(block_size: u32) -> usize {
    let budget = MEMORY_BUDGET.load(AtomicOrdering::Relaxed);
    ((budget / 2).min(MAX_AHEAD) / u64::from(block_size.max(1))) as usize
}

/// A non-I/O error becomes `None`; I/O errors propagate.
fn soft<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code == ErrorCode::IoError => Err(e),
        Err(_) => Ok(None),
    }
}

/// Runs the full check. `keys`: unlocked volume keys (no password is asked again); an encrypted volume's file system is
/// checked only with its key. Structural errors end up in the report; only I/O errors are returned.
pub fn run(c: &Arc<ApfsContainer>, passwords: Option<PasswordProvider<'_>>, keys: &[VolumeKey]) -> Result<CheckReport> {
    run_with_progress(c, passwords, keys, &|_| {})
}

/// [`run`] that tells the share done (0–1; approximate) now and then.
pub fn run_with_progress(
    c: &Arc<ApfsContainer>,
    passwords: Option<PasswordProvider<'_>>,
    keys: &[VolumeKey],
    progress: &dyn Fn(f32),
) -> Result<CheckReport> {
    let mut r = CheckReport::default();
    let result = run_core(c, passwords, keys, progress, &mut r);
    c.reader().end_prefetch();
    match result {
        Ok(()) => {}
        Err(e) if e.code == ErrorCode::IoError => return Err(e),
        Err(e) => r.error(t!("Check.Incomplete", e.detail_or_code())),
    }
    Ok(r)
}

// ---- block ownership ----

/// In-memory block set (1 bit = 1 block).
struct BlockSet {
    count: u64,
    bits: Vec<u64>,
    charged: u64,
}

impl BlockSet {
    fn new(count: u64) -> Self {
        Self { count, bits: vec![0; count.div_ceil(64) as usize], charged: 0 }
    }

    fn get(&self, b: u64) -> bool {
        b < self.count && self.bits[(b >> 6) as usize] & (1u64 << (b & 63)) != 0
    }

    /// Mark budget: counts `len` and returns true when, with what was marked so far, it stays within the set's size.
    fn try_charge(&mut self, len: u64) -> bool {
        if len > self.count - self.charged {
            return false;
        }
        self.charged += len;
        true
    }

    /// Marks the range; returns the first block that was already marked (marks all of it anyway).
    fn mark(&mut self, start: u64, len: u64) -> Option<u64> {
        let mut dup = None;
        for b in start..start + len {
            let w = &mut self.bits[(b >> 6) as usize];
            let bit = 1u64 << (b & 63);
            if *w & bit != 0 && dup.is_none() {
                dup = Some(b);
            }
            *w |= bit;
        }
        dup
    }
}

/// Something that marks blocks as used (the container's marker, or a volume's that also counts them).
trait Mark {
    fn mark(&mut self, r: &mut CheckReport, start: u64, count: u64, what: &str);
}

struct Marker {
    block_count: u64,
    used: BlockSet,
    ip_used: BlockSet,
    ip_base: u64,
    ip_block_count: u64,
    /// On a sound disk every block is marked once: when the total marked exceeds the set's size an overlap is certain; from
    /// then on nothing is marked (huge overlapping ranges would keep the check busy for hours) — one error is written.
    used_full: bool,
    ip_full: bool,
}

impl Mark for Marker {
    fn mark(&mut self, r: &mut CheckReport, start: u64, count: u64, what: &str) {
        if count == 0 {
            return;
        }
        if start >= self.block_count || count > self.block_count - start {
            r.error(t!("Check.RangeOutside", what, start, count));
            return;
        }
        if !self.used.try_charge(count) {
            if !self.used_full {
                r.error(t!("Check.MarkedTooMuch", what));
            }
            self.used_full = true;
            return;
        }
        if let Some(dup) = self.used.mark(start, count) {
            r.error(t!("Check.BlockUsedTwice", what, dup));
        }
    }
}

impl Marker {
    fn mark_ip(&mut self, r: &mut CheckReport, paddr: u64, count: u64, what: &str) {
        if paddr < self.ip_base || count > self.ip_block_count || paddr - self.ip_base > self.ip_block_count - count {
            r.error(t!("Check.BlockOutsideIp", what, paddr));
            return;
        }
        if !self.ip_used.try_charge(count) {
            if !self.ip_full {
                r.error(t!("Check.MarkedTooMuch", what));
            }
            self.ip_full = true;
            return;
        }
        if let Some(dup) = self.ip_used.mark(paddr - self.ip_base, count) {
            r.error(t!("Check.IpBlockUsedTwice", what, self.ip_base + dup));
        }
    }
}

/// A volume's marks: prefixed with the volume's label and counted (compared with the volume's block counter).
struct VolMarker<'a> {
    m: &'a mut Marker,
    label: &'a str,
    counted: u64,
}

impl Mark for VolMarker<'_> {
    fn mark(&mut self, r: &mut CheckReport, start: u64, count: u64, what: &str) {
        self.m.mark(r, start, count, &format!("{}: {what}", self.label));
        self.counted += count;
    }
}

// ---- constants ----

/// OMAP_MANUALLY_MANAGED | ENCRYPTING | DECRYPTING | KEYROLLING | CRYPTO_GENERATION; the encryption-in-progress bits.
const OMAP_FLAGS_VALID_MASK: u32 = 0x1F;
const OMAP_CRYPTO_BUSY_FLAGS: u32 = 0x1E;
/// OMAP_VAL_DELETED | SAVED | ENCRYPTED | NOHEADER | CRYPTO_GENERATION.
const OMAP_VAL_VALID_MASK: u32 = 0x1F;
/// DREC_EXT_TYPE_SIBLING_ID.
const DREC_EXT_SIBLING_ID: u8 = 1;
/// The smallest id of user objects (APFS_MIN_USER_INO_NUM).
const MIN_USER_ID: u64 = 16;
/// Parent of purgeable files; an entry here does not count as the inode's name/parent (apfsck dir.c).
const PURGEABLE_DIR_ID: u64 = 7;
/// CRYPTO_SW_ID: the id reserved for a software-encrypted volume's VEK; never a data extent's tweak.
const CRYPTO_SW_ID: u64 = 4;
/// j_file_extent_val_t flag: the crypto_id field is a tweak.
const FEXT_CRYPTO_ID_IS_TWEAK: u64 = 0x1;
/// The private directory (private-dir): hard links and files waiting to be deleted.
const PRIVATE_DIR_ID: u64 = 3;

fn run_core(
    c: &Arc<ApfsContainer>,
    passwords: Option<PasswordProvider<'_>>,
    keys: &[VolumeKey],
    progress: &dyn Fn(f32),
    r: &mut CheckReport,
) -> Result<()> {
    let sb = c.superblock();
    let reader = c.reader();
    for w in &c.warnings {
        r.error(t!("Check.ContainerWarning", w));
    }
    if c.partition_overlaps_other {
        r.error(t!("Check.PartitionOverlapsOther"));
    }

    // ---- checkpoint ----
    let cp = Arc::new(Checkpoint::of(c)?);
    for p in &cp.problems {
        r.error(format!("checkpoint: {p}"));
    }
    if !cp.is_valid() {
        return Ok(());
    }

    // Next transaction and object ids (1.9.1; apfsck super.c, object.c): the writer writes the new checkpoint with next_xid
    // and new virtual/ephemeral objects from next_oid. next_xid ≤ xid writes a checkpoint with an old xid (the older one may
    // be chosen on open); a next_oid equal to/below a used oid writes an object that collides with an existing one (data
    // loss). apfsck wants next_xid = xid + 1; only the safety condition (>) is checked so a gap macOS may leave is not refused.
    if sb.next_xid <= sb.xid {
        r.error(t!("Check.NextXid", sb.next_xid, sb.xid));
    }
    oids_below_next(r, &t!("Check.LabelCheckpointMap"), cp.mappings.iter().map(|m| m.oid), sb.next_oid);

    let block0 = reader.read_block(0)?;
    if !fletcher64::verify(&block0) {
        r.warnings.push(t!("Check.Block0Corrupt"));
    } else {
        let x = bin::u64(&block0, 16)?;
        if x != sb.xid {
            r.warnings.push(t!("Check.Block0Stale", x));
        }
    }

    // ---- space manager ----
    let sm = Spaceman::read(&cp)?;
    let chunks = sm.main_chunks()?;
    if sm.main.block_count != sb.block_count {
        r.error(t!("Check.SpacemanBlockCount"));
    }
    if chunks.len() as u64 != sm.main.chunk_count {
        r.error(t!("Check.SpacemanChunkCount"));
    }
    if sm.tier2.block_count != 0 {
        r.error(t!("Check.SpacemanTier2"));
    }
    check_chunk_geometry(&sm, chunks, r);
    check_spaceman_layout(&sm, r)?;

    let mut m = Marker {
        block_count: sb.block_count,
        used: BlockSet::new(sb.block_count),
        ip_used: BlockSet::new(sm.ip_block_count),
        ip_base: sm.ip_base,
        ip_block_count: sm.ip_block_count,
        used_full: false,
        ip_full: false,
    };

    m.mark(r, 0, 1, &t!("Check.LabelBlock0"));
    m.mark(r, sb.xp_desc_base, u64::from(sb.xp_desc_blocks), &t!("Check.LabelXpDesc"));
    m.mark(r, sb.xp_data_base, u64::from(sb.xp_data_blocks), &t!("Check.LabelXpData"));
    m.mark(r, sm.ip_bm_base, u64::from(sm.ip_bm_block_count), &t!("Check.LabelIpBitmapRing"));
    m.mark(r, sm.ip_base, sm.ip_block_count, &t!("Check.LabelInternalPool"));
    m.mark(r, sb.keylocker_start, sb.keylocker_block_count, &t!("Check.LabelContainerKeybag"));
    m.mark(r, sb.mkb_locker_start, sb.mkb_locker_block_count, &t!("Check.LabelMediaKeybag"));
    if sb.keylocker_start != 0 {
        // Volume keybags ('recs') are container blocks too; their places are in the tag-3 entries of the container keybag
        for e in keys::load_container_keybag(c)? {
            if e.tag == keys::TAG_VOLUME_UNLOCK_RECORDS {
                if e.data.len() < 16 {
                    r.error(t!("Check.VolumeKeybagRecordShort"));
                    continue;
                }
                m.mark(r, bin::u64(&e.data, 0)?, bin::u64(&e.data, 8)?, &t!("Check.LabelVolumeKeybag"));
            }
        }
    }
    if sb.efi_jumpstart != 0 {
        mark_efi(c, sb.efi_jumpstart, &mut m, r)?;
    }
    if sb.blocked_out_count != 0 {
        r.error(t!("Check.BlockedOut"));
    }
    if sb.evict_mapping_tree_oid != 0 {
        r.error(t!("Check.EvictMapping"));
    }

    let chunk_bitmap = t!("Check.LabelChunkBitmap");
    for ch in chunks {
        if ch.bitmap_addr != 0 {
            m.mark_ip(r, ch.bitmap_addr, 1, &chunk_bitmap);
        }
    }
    for cib in sm.main_cib_addresses()? {
        m.mark_ip(r, cib, 1, "CIB");
    }
    for i in 0..sm.main.cab_count {
        m.mark_ip(r, sm.array_u64(sm.main.addr_offset, i)?, 1, "CAB");
    }

    // Ephemeral object ids are unique (1.9.1; apfsck object.c "an ephemeral object id was reused"): if two free queues
    // pointed at the same tree the writer would write two mappings with the same oid into the checkpoint
    let mut ephemeral = HashSet::new();
    for oid in [sb.spaceman_oid, sb.reaper_oid, sm.free_queues[SFQ_IP].tree_oid, sm.free_queues[SFQ_MAIN].tree_oid] {
        if oid != 0 && !ephemeral.insert(oid) {
            r.error(t!("Check.EphemeralOidReused", oid));
        }
    }
    check_free_queues(sb, &sm, &mut m, r)?;

    if cp.find(sb.reaper_oid).is_none() {
        r.error(t!("Check.ReaperMissing"));
    } else {
        let reaper = ReaperState::read(&cp, sb)?;
        if let Some(p) = &reaper.problem {
            r.error(p.clone());
        }
        for mp in reaper.not_rewritten_by_writer(&cp, sb) {
            r.write_blockers.push(t!("Check.UnknownEphemeral", mp.oid, mp.ty, mp.subtype));
        }
    }

    // ---- container object map ----
    let container_omap = t!("Check.LabelContainerOmap");
    let omap_records = mark_object_map(c.omap(), sb.omap_oid, &mut m, &container_omap, r, None)?;
    let mut fs_latest: BTreeMap<u64, OmapRecord> = BTreeMap::new();
    for rec in &omap_records {
        if rec.xid > sb.xid {
            r.error(t!("Check.OmapFutureXid", rec.oid, rec.xid));
            continue;
        }
        if rec.size != sb.block_size {
            r.error(t!("Check.OmapRecordSize", rec.oid, rec.size));
        }
        // Flags are known ones; the container's records cannot be encrypted (1.9.1; apfsck btree.c parse_omap_record)
        if rec.flags & !OMAP_VAL_VALID_MASK != 0 || rec.flags & OMAP_VAL_ENCRYPTED != 0 {
            r.error(t!("Check.OmapRecordFlags", &container_omap, rec.oid, rec.flags));
        }
        match fs_latest.entry(rec.oid) {
            std::collections::btree_map::Entry::Occupied(_) => r.error(t!("Check.OmapMultipleRecords", rec.oid)),
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(*rec);
            }
        }
        m.mark(r, rec.paddr, 1, &t!("Check.LabelVolumeSuperblock", rec.oid));
    }
    oids_below_next(r, &container_omap, omap_records.iter().map(|x| x.oid), sb.next_oid);
    for oid in &sb.fs_oids {
        if !fs_latest.contains_key(oid) {
            r.error(t!("Check.VolumeNotInOmap", *oid));
        }
    }
    if fs_latest.len() != sb.fs_oids.len() {
        r.error(t!("Check.OmapNonVolumeRecords"));
    }
    // Volume UUIDs are unique (1.9.1): keys and passwords are matched by UUID
    let mut by_uuid = HashMap::new();
    for (&oid, loc) in &fs_latest {
        // An unreadable volume superblock is reported below
        let read = reader.read_object(loc.paddr, TYPE_FS, oid, None).and_then(|b| bin::uuid(&b, 240));
        if let Some(u) = soft(read)? {
            if let Some(&first) = by_uuid.get(&u) {
                r.error(t!("Check.VolumeUuidRepeated", u, first, oid));
            } else {
                by_uuid.insert(u, oid);
            }
        }
    }

    // ---- volumes ----
    let opened = c.open_volumes(passwords, keys)?;
    let result = (|| -> Result<()> {
        // Volumes weigh by their number of files
        let weight = |oid: u64| -> f32 {
            let v = fs_latest.get(&oid).and_then(|l| reader.read_object(l.paddr, TYPE_FS, oid, None).ok());
            1.0 + v.map_or(0.0, |v| (184..=208).step_by(8).map(|o| bin::u64(&v, o).unwrap_or(0) as f32).sum())
        };
        let total: f32 = sb.fs_oids.iter().map(|&o| weight(o)).sum();
        let mut done = 0.0;
        for (i, &oid) in sb.fs_oids.iter().enumerate() {
            let own = weight(oid) / total;
            let part = |p: f32| progress(done + own * p);
            let Some(loc) = fs_latest.get(&oid) else { continue };
            let apsb = reader.read_object(loc.paddr, TYPE_FS, oid, None)?;
            let res = opened.iter().find(|x| x.index == i);
            let label = t!("Check.LabelVolume", bin::utf8z(bin::slice(&apsb, 704, 256)?));
            let (vol, err) = match res.map(|x| &x.volume) {
                Some(Ok(v)) => (Some(v), None),
                Some(Err(e)) => (None, Some(e)),
                None => (None, None),
            };
            check_volume(c, &apsb, vol, err, &label, &mut m, &part, r)?;
            reader.end_prefetch();
            done += own;
        }
        Ok(())
    })();
    // Decryptors do not stay in memory (1.9.1)
    for o in &opened {
        if let Ok(v) = &o.volume {
            v.release_key();
        }
    }
    result?;

    // ---- bitmap comparison ----
    compare_main(&sm, chunks, &m.used, r)?;
    compare_ip(&sm, &m.ip_used, r)?;
    Ok(())
}

/// Chunk geometry (1.9.1; apfsck spaceman.c parse_spaceman_chunk_counts, parse_spaceman_device, parse_chunk_info,
/// parse_chunk_info_block): chunks per CIB and CIBs per CAB from the block size; chunk, CIB and CAB counts from the block
/// count; chunks consecutive from 0, full size except the last, their xids not 0; every CIB but the last full. The writer
/// finds a chunk by dividing the address: ChunksPerCib = 0 brought the commit down with a division by zero, an unaligned chunk
/// would have marked the wrong bit.
fn check_chunk_geometry(sm: &Spaceman, chunks: &[ChunkInfo], r: &mut CheckReport) {
    let bs = sm.block_size;
    let bpc = u64::from(sm.blocks_per_chunk);
    let per_cib = bs.saturating_sub(40) / 32;
    let per_cab = bs.saturating_sub(40) / 8;
    if sm.chunks_per_cib != per_cib {
        r.error(t!("Check.SmChunksPerCib", sm.chunks_per_cib, per_cib));
    }
    if sm.cibs_per_cab != per_cab {
        r.error(t!("Check.SmCibsPerCab", sm.cibs_per_cab, per_cab));
    }
    let dev = &sm.main;
    if bpc != 0 && dev.chunk_count != dev.block_count.div_ceil(bpc) {
        r.error(t!("Check.SmDeviceCount", "chunk", dev.chunk_count));
    }
    if sm.chunks_per_cib != 0 && u64::from(dev.cib_count) != dev.chunk_count.div_ceil(u64::from(sm.chunks_per_cib)) {
        r.error(t!("Check.SmDeviceCount", "CIB", dev.cib_count));
    }
    if sm.cibs_per_cab != 0 {
        let mut cabs = dev.cib_count.div_ceil(sm.cibs_per_cab);
        if cabs == 1 {
            cabs = 0; // CABs are used only when one would fill up
        }
        if dev.cab_count != cabs {
            r.error(t!("Check.SmDeviceCount", "CAB", dev.cab_count));
        }
    }
    let counts = sm.cib_chunk_counts();
    for (i, &n) in counts.iter().enumerate() {
        if n == 0 || n > sm.chunks_per_cib || (i < counts.len() - 1 && n != sm.chunks_per_cib) {
            r.error(t!("Check.SmCibChunks", i, n));
            break;
        }
    }
    let (mut start, mut blocks) = (0u64, 0u64);
    let mut bad = false;
    for (i, ch) in chunks.iter().enumerate() {
        let last = i == chunks.len() - 1;
        if ch.addr != start || ch.block_count == 0 || (!last && u64::from(ch.block_count) != bpc) || ch.xid == 0 {
            r.error(t!("Check.SmChunkGeometry", i, ch.addr, ch.block_count));
            bad = true;
            break;
        }
        start += u64::from(ch.block_count);
        blocks += u64::from(ch.block_count);
    }
    if !bad && blocks != dev.block_count {
        r.error(t!("Check.SmChunkBlocks", blocks, dev.block_count));
    }
}

/// The space manager object's arrays and the free list of the internal pool's bitmap ring (1.9.1; apfsck spaceman.c
/// spaceman_val_from_off, spaceman_16_array_from_off, check_ip_free_next). The writer writes to these arrays directly
/// (bitmap slot rotation): an offset over the structure's header or past the object, a head/tail outside the bounds and a
/// looping list would have damaged the header or another array. Array offsets lie after the structure (versioned structure
/// 2 520, old 336 bytes), aligned, inside the object and not overlapping; the free list goes from the tail to the head and from
/// there back to the tail within bounds and without a loop, the tail's "next" is 0xFFFF.
fn check_spaceman_layout(sm: &Spaceman, r: &mut CheckReport) -> Result<()> {
    const VERSIONED: u32 = 0x1;
    const FULL_SIZE: u32 = 2520;
    const OLD_SIZE: u32 = 336;
    let struct_size = if sm.flags & VERSIONED != 0 { FULL_SIZE } else { OLD_SIZE };
    if sm.flags & VERSIONED != 0 && sm.struct_size != FULL_SIZE {
        r.error(t!("Check.SmStructSize", sm.struct_size));
    }
    let dev = &sm.main;
    let arrays: [(&str, u32, u64, u32); 4] = [
        ("sm_addr_offset", dev.addr_offset, 8 * u64::from(if dev.cab_count != 0 { dev.cab_count } else { dev.cib_count }), 8),
        ("sm_ip_bm_xid_offset", sm.ip_bm_xid_offset, 8 * u64::from(sm.ip_bm_size_in_blocks), 8),
        ("sm_ip_bitmap_offset", sm.ip_bitmap_offset, 2 * u64::from(sm.ip_bm_size_in_blocks), 2),
        ("sm_ip_bm_free_next_offset", sm.ip_bm_free_next_offset, 2 * u64::from(sm.ip_bm_block_count), 2),
    ];
    let mut ok = true;
    for &(name, off, len, align) in &arrays {
        if len != 0 && (off < struct_size || off % align != 0 || u64::from(off) + len > sm.raw.len() as u64) {
            r.error(t!("Check.SmArrayOffset", name, off));
            ok = false;
        }
    }
    for i in 0..arrays.len() {
        for j in i + 1..arrays.len() {
            let (a, b) = (arrays[i], arrays[j]);
            let (ao, bo) = (u64::from(a.1), u64::from(b.1));
            if a.2 != 0 && b.2 != 0 && ao < bo + b.2 && bo < ao + a.2 {
                r.error(t!("Check.SmArraysOverlap", a.0, b.0));
                ok = false;
            }
        }
    }
    if !ok || sm.ip_bm_block_count == 0 {
        return Ok(());
    }
    let n = sm.ip_bm_block_count;
    let mut free = 0u32;
    let mut curr = sm.ip_bm_free_tail;
    let mut next = sm.ip_bm_free_head;
    loop {
        if u32::from(curr) >= n || u32::from(next) >= n {
            r.error(t!("Check.IpFreeListOutside", curr, next));
            return Ok(());
        }
        free += 1;
        if free >= n {
            r.error(t!("Check.IpFreeListLoops"));
            return Ok(());
        }
        curr = next;
        next = sm.array_u16(sm.ip_bm_free_next_offset, u32::from(curr))?;
        if curr == sm.ip_bm_free_tail {
            break;
        }
    }
    if sm.array_u16(sm.ip_bm_free_next_offset, u32::from(sm.ip_bm_free_tail))? != 0xFFFF {
        r.error(t!("Check.IpFreeListTail"));
    }
    // The ring holds 16 copies; used slots (sm_ip_bitmap_offset) are not in the free list, not the tail, not twice; their
    // count is ring − free (apfsck parse_ip_bitmap_list). The writer writes the new copy at the free list's head: had a live
    // slot been in the list the current bitmap would be overwritten in place (without a copy) and the list cut.
    if n != 16 * sm.ip_bm_size_in_blocks || n - free != sm.ip_bm_size_in_blocks {
        r.error(t!("Check.IpRingCounts", n, sm.ip_bm_size_in_blocks, n - free));
    }
    let mut used = HashSet::from([sm.ip_bm_free_tail]);
    for i in 0..sm.ip_bm_size_in_blocks {
        let slot = sm.array_u16(sm.ip_bitmap_offset, i)?;
        if u32::from(slot) >= n || sm.array_u16(sm.ip_bm_free_next_offset, u32::from(slot))? != 0xFFFF || !used.insert(slot) {
            r.error(t!("Check.IpUsedSlotFree", slot));
            return Ok(());
        }
    }
    Ok(())
}

fn mark_efi(c: &ApfsContainer, paddr: u64, m: &mut Marker, r: &mut CheckReport) -> Result<()> {
    m.mark(r, paddr, 1, &t!("Check.LabelEfiDriver"));
    let efi = c.reader().read_object(paddr, 0x14, 0, None)?;
    let n = bin::u32(&efi, 44)? as usize;
    if 176 + n * 16 > efi.len() {
        r.error(t!("Check.EfiExtentCount"));
        return Ok(());
    }
    let what = t!("Check.LabelEfiDriverData");
    for i in 0..n {
        m.mark(r, bin::u64(&efi, 176 + i * 16)?, bin::u64(&efi, 184 + i * 16)?, &what);
    }
    Ok(())
}

fn check_free_queues(sb: &NxSuperblock, sm: &Spaceman, m: &mut Marker, r: &mut CheckReport) -> Result<()> {
    let names = [t!("Check.LabelInternalPool"), t!("Check.LabelMainDevice"), t!("Check.LabelTier2")];
    let (label_ip, label_main) = (t!("Check.LabelFreeQueueIp"), t!("Check.LabelFreeQueueMain"));
    for q in 0..3 {
        let info = &sm.free_queues[q];
        if q == SFQ_TIER2 {
            if info.tree_oid != 0 || info.count != 0 {
                r.error(t!("Check.Tier2QueueNotEmpty"));
            }
            continue;
        }
        let (mut total, mut oldest) = (0u64, 0u64);
        for e in sm.read_free_queue(q)? {
            if e.xid > sb.xid {
                r.error(t!("Check.FreeQueueFutureXid", &names[q], e.xid));
            }
            if e.length == 0 {
                r.error(t!("Check.FreeQueueZeroLength", &names[q]));
            }
            if oldest == 0 || e.xid < oldest {
                oldest = e.xid;
            }
            total = total.wrapping_add(e.length);
            let in_ip = e.paddr >= sm.ip_base && e.paddr < sm.ip_base + sm.ip_block_count;
            if q == SFQ_IP {
                if !in_ip {
                    r.error(t!("Check.FreeQueueIpOutside", e.paddr));
                } else {
                    m.mark_ip(r, e.paddr, e.length, &label_ip);
                }
            } else if in_ip {
                r.error(t!("Check.FreeQueueMainInIp", e.paddr));
            } else {
                m.mark(r, e.paddr, e.length, &label_main);
            }
        }
        if total != info.count {
            r.error(t!("Check.FreeQueueCount", &names[q], info.count, total));
        }
        if oldest != info.oldest_xid {
            r.error(t!("Check.FreeQueueOldest", &names[q], info.oldest_xid, oldest));
        }
    }
    Ok(())
}

/// Marks the omap object and every node of its tree; returns the records. Nodes carrying OBJ_ENCRYPTED go into `flagged`.
fn mark_object_map(
    omap: &ObjectMap,
    omap_paddr: u64,
    mark: &mut dyn Mark,
    what: &str,
    r: &mut CheckReport,
    mut flagged: Option<&mut Vec<u64>>,
) -> Result<Vec<OmapRecord>> {
    mark.mark(r, omap_paddr, 1, what);
    let cmp: KeyComparison<'_> = &key_order::omap;
    let mut order = KeyOrderCheck::new(cmp);
    omap.tree().prefetch(prefetch_limit(omap.tree().reader().block_size()))?;
    let node_label = t!("Check.LabelNode", what);
    omap.tree().enumerate_nodes(Some(&mut order), &mut |n| {
        mark.mark(r, n.paddr, 1, &node_label);
        if n.obj_type & OBJ_ENCRYPTED != 0
            && let Some(f) = flagged.as_deref_mut()
        {
            f.push(n.paddr);
        }
        Ok(())
    })?;
    order_errors(r, what, &order);
    let raw = omap.raw();
    if bin::u32(raw, 36)? != 0 || bin::u64(raw, 56)? != 0 {
        return Err(ApfsError::new(ErrorCode::Unsupported, t!("Check.OmapHasSnapshots", what)));
    }
    // Flags are known ones (apfsck check_omap_flags); the encryption/key-rolling-in-progress bits block writing (the gate
    // refuses an encrypted volume anyway; on an unencrypted one macOS would try to carry the operation on) (1.9.1)
    let om_flags = bin::u32(raw, 32)?;
    if om_flags & !OMAP_FLAGS_VALID_MASK != 0 {
        r.error(t!("Check.OmapFlags", what, om_flags));
    } else if om_flags & OMAP_CRYPTO_BUSY_FLAGS != 0 {
        r.write_blockers.push(format!("{what}: {}", t!("Check.LabelEncryptionInProgress")));
    }
    // A pending revert (om_pending_revert_min/max): macOS goes back to the old state on the next mount, what was written is lost
    if bin::u64(raw, 72)? != 0 || bin::u64(raw, 80)? != 0 {
        r.write_blockers.push(format!("{what}: {}", t!("Check.LabelRevert")));
    }
    let mut records = Vec::new();
    omap.for_each_record(&mut |rec| {
        records.push(rec);
        Ok(Flow::Continue(()))
    })?;
    Ok(records)
}

#[allow(clippy::too_many_arguments)]
fn check_volume(
    c: &ApfsContainer,
    apsb: &[u8],
    vol: Option<&ApfsVolume>,
    open_error: Option<&ApfsError>,
    label: &str,
    marker: &mut Marker,
    progress: &dyn Fn(f32),
    r: &mut CheckReport,
) -> Result<()> {
    let reader = c.reader();
    let ahead = prefetch_limit(c.block_size());
    let block_size = u64::from(c.block_size());
    let vol_omap_paddr = bin::u64(apsb, 128)?;
    let extent_ref_oid = bin::u64(apsb, 144)?;
    let snap_meta_oid = bin::u64(apsb, 152)?;
    let alloc_count = bin::u64(apsb, 88)?;
    // The blocks of these structures are not resolved: the ownership check stays incomplete for that volume (the write gate
    // refuses these volumes anyway)
    let mut unsupported = false;
    if bin::u64(apsb, 216)? != 0 {
        unsupported = true;
        r.warnings.push(t!("Check.VolumeHasSnapshots", label));
    }
    // Revert to a snapshot / older superblock or root from a snapshot (apfs_revert_to_xid, revert_to_sblock_oid,
    // root_to_xid): macOS brings the volume back to that state, what was written is lost (1.9.1; apfsck "not supported")
    if bin::u64(apsb, 160)? != 0 || bin::u64(apsb, 168)? != 0 || bin::u64(apsb, 968)? != 0 {
        r.write_blockers.push(format!("{label}: {}", t!("Check.LabelRevert")));
    }
    for (off, name) in [
        (976, "Check.LabelEncryptionInProgress"),
        (1024, "Check.LabelIntegrityMeta"),
        (1032, "Check.LabelFextTree"),
        (1000, "Check.LabelSnapshotExtension"),
    ] {
        if bin::u64(apsb, off)? != 0 {
            unsupported = true;
            r.warnings.push(t!("Check.UnsupportedStructure", label, t!(name)));
        }
    }
    if unsupported {
        r.ownership_incomplete = true;
    }

    let mut m = VolMarker { m: marker, label, counted: 0 };

    // The volume object map and its records (fs tree nodes)
    let omap = match vol {
        Some(v) => v.omap().clone(),
        None => Arc::new(ObjectMap::open(reader.clone(), vol_omap_paddr)?),
    };
    let mut flagged_omap = Vec::new();
    let records = mark_object_map(&omap, vol_omap_paddr, &mut m, "omap", r, Some(&mut flagged_omap))?;
    flag_errors(r, label, &t!("Check.FlagOmapNode"), &flagged_omap);
    let mut record_oids = BTreeSet::new();
    let encrypted = bin::u64(apsb, 264)? & 3 != APFS_FS_UNENCRYPTED;
    let crypto_in_progress = bin::u64(apsb, 976)? != 0; // er_state: macOS may still be encrypting/decrypting nodes
    let mut unflagged = 0;
    let omap_label = format!("{label}: omap");
    for rec in &records {
        if rec.xid > c.xid() {
            r.error(t!("Check.VolOmapFutureXid", label, rec.oid));
            continue;
        }
        if !record_oids.insert(rec.oid) {
            r.error(t!("Check.VolOmapMultipleRecords", label, rec.oid));
        }
        if rec.flags & OMAP_VAL_DELETED != 0 {
            r.error(t!("Check.VolOmapDeleted", label, rec.oid));
        }
        if u64::from(rec.size) != block_size {
            r.error(t!("Check.VolOmapRecordSize", label, rec.oid, rec.size));
        }
        if rec.flags & !OMAP_VAL_VALID_MASK != 0 {
            r.error(t!("Check.OmapRecordFlags", &omap_label, rec.oid, rec.flags));
        }
        if !encrypted && rec.flags & OMAP_VAL_ENCRYPTED != 0 {
            r.error(t!("Check.EncryptedFlagOnPlain", label, rec.oid));
        }
        if encrypted && !crypto_in_progress && rec.flags & OMAP_VAL_ENCRYPTED == 0 {
            unflagged += 1;
            if unflagged <= 5 {
                r.error(t!("Check.MissingEncryptedFlag", label, rec.oid));
            }
        }
        m.mark(r, rec.paddr, 1, &t!("Check.LabelFsNode", rec.oid));
    }
    oids_below_next(r, &omap_label, records.iter().map(|x| x.oid), c.superblock().next_oid);

    // Physical trees
    let mut phys: Vec<(u64, u64, i32)> = Vec::new();
    if extent_ref_oid != 0 {
        let tree = BTree::new(reader.clone(), extent_ref_oid, TYPE_BLOCK_REF_TREE, None, false, None)?;
        tree.prefetch(ahead)?;
        let mut flagged = Vec::new();
        let cmp: KeyComparison<'_> = &key_order::extent_ref;
        let mut order = KeyOrderCheck::new(cmp);
        let node_label = t!("Check.LabelExtentrefNode");
        let mut nodes = Vec::new();
        tree.enumerate_nodes(Some(&mut order), &mut |n| {
            m.mark(r, n.paddr, 1, &node_label);
            nodes.push(n.paddr);
            if n.obj_type & OBJ_ENCRYPTED != 0 {
                flagged.push(n.paddr);
            }
            Ok(())
        })?;
        order_errors(r, &format!("{label}: {}", t!("Check.LabelExtentrefTree")), &order);
        flag_errors(r, label, &t!("Check.FlagExtentrefNode"), &flagged);
        reader.free_ahead_as_read(nodes.into_iter());
        tree.scan(&|_| Ok(Ordering::Equal), false, &mut |k, v| {
            if k.len() < 8 || v.len() < 20 {
                r.error(t!("Check.ExtentrefRecordShort", label));
                return Ok(Flow::Continue(()));
            }
            let paddr = bin::u64(k, 0)? & 0x0FFF_FFFF_FFFF_FFFF;
            let len = bin::u64(v, 0)? & 0x0FFF_FFFF_FFFF_FFFF;
            let refcnt = bin::i32(v, 16)?;
            if len == 0 {
                r.error(t!("Check.PhysExtentZeroLength", label, paddr));
            }
            if refcnt <= 0 {
                r.error(t!("Check.PhysExtentRefcnt", label, paddr, refcnt));
            }
            phys.push((paddr, len, refcnt));
            m.mark(r, paddr, len, &t!("Check.LabelFileData", paddr));
            Ok(Flow::Continue(()))
        })?;
    }
    if snap_meta_oid != 0 {
        let tree = BTree::new(reader.clone(), snap_meta_oid, TYPE_SNAP_META_TREE, None, false, None)?;
        let mut flagged = Vec::new();
        let cmp: KeyComparison<'_> = &key_order::fs;
        let mut order = KeyOrderCheck::new(cmp);
        let node_label = t!("Check.LabelSnapMetaNode");
        tree.enumerate_nodes(Some(&mut order), &mut |n| {
            m.mark(r, n.paddr, 1, &node_label);
            if n.obj_type & OBJ_ENCRYPTED != 0 {
                flagged.push(n.paddr);
            }
            Ok(())
        })?;
        flag_errors(r, label, &t!("Check.FlagSnapMetaNode"), &flagged);
        order_errors(r, &format!("{label}: {}", t!("Check.LabelSnapMetaTree")), &order);
    }

    if m.counted != alloc_count {
        let msg = t!("Check.AllocCount", label, alloc_count, m.counted);
        if unsupported {
            r.warnings.push(t!("Check.AllocCountMaybeUnchecked", msg));
        } else {
            r.error(msg);
        }
    }

    let Some(vol) = vol else {
        // Only a locked volume (no key given) is a warning. A damaged volume (e.g. no omap record for the fs tree's root:
        // 1.9.1, apfsck "Object map: record missing") first passed with a "may be encrypted" warning and the gate opened; the
        // block ownership of a volume with an unsupported structure cannot be resolved (the gate says "unresolved structure").
        let detail = open_error.map(|e| e.detail_or_code()).unwrap_or_default();
        match open_error.map(|e| e.code) {
            Some(ErrorCode::Encrypted | ErrorCode::WrongPassword) => {}
            Some(ErrorCode::Unsupported) => {
                r.ownership_incomplete = true;
                r.warnings.push(t!("Check.VolumeUnsupported", label, detail));
            }
            _ => r.error(t!("Check.VolumeOpenFailed", label, detail)),
        }
        r.warnings.push(t!("Check.VolumeNotOpened", label));
        r.info.push(t!("Check.FsFlagNotChecked", label));
        return Ok(());
    };

    // Every node of the file-system tree: the two walks below find them in memory, the second frees them
    reader.prefetch(records.iter().map(|x| x.paddr).collect(), ahead, &mut |p| progress(p * 0.9))?;

    // fs tree nodes and omap records one to one; OBJ_ENCRYPTED ⇔ the volume is encrypted (while er_state is set macOS may be
    // converting nodes)
    let mut node_oids = HashSet::new();
    let mut wrong_flag = Vec::new();
    let (mut fs_nodes, mut fs_flagged) = (0usize, 0usize);
    let cmp: KeyComparison<'_> = &key_order::fs;
    let mut fs_order = KeyOrderCheck::new(cmp);
    vol.fs_tree().enumerate_nodes(Some(&mut fs_order), &mut |n| {
        if !node_oids.insert(n.oid) {
            r.error(t!("Check.FsNodeUsedTwice", label, n.oid));
        }
        fs_nodes += 1;
        let flag = n.obj_type & OBJ_ENCRYPTED != 0;
        if flag {
            fs_flagged += 1;
        }
        if flag != encrypted {
            wrong_flag.push(n.oid);
        }
        Ok(())
    })?;
    r.info.push(t!("Check.FsNodeStats", label, fs_nodes, fs_flagged));
    order_errors(r, &format!("{label}: {}", t!("Check.LabelFsTree")), &fs_order);
    if !crypto_in_progress {
        let what = if encrypted { t!("Check.FsNodeMissingFlag") } else { t!("Check.FsNodeWrongFlag") };
        flag_errors(r, label, &what, &wrong_flag);
    }
    for oid in &record_oids {
        if !node_oids.contains(oid) {
            r.error(t!("Check.OmapRecordUnused", label, *oid));
        }
    }
    drop((node_oids, record_oids));
    reader.free_ahead_as_read(records.iter().map(|x| x.paddr));
    drop(records);

    check_fs_tree(c, vol, label, phys, r)
}

/// Virtual and ephemeral object ids must be below the container's next_oid; the first 5 ids by name, the rest as a total.
fn oids_below_next(r: &mut CheckReport, what: &str, oids: impl Iterator<Item = u64>, next: u64) {
    let bad: Vec<u64> = oids.filter(|&o| o >= next).collect();
    for &o in bad.iter().take(5) {
        r.error(t!("Check.OidNotBelowNext", what, o, next));
    }
    if bad.len() > 5 {
        r.error(t!("Check.OidNotBelowNextTotal", what, bad.len(), next));
    }
}

/// Key order errors: the first 5 with the node address, the rest as a total.
fn order_errors(r: &mut CheckReport, what: &str, order: &KeyOrderCheck<'_>) {
    for &(kind, paddr) in &order.problems {
        r.error(match kind {
            KeyOrderProblem::OutOfOrder => t!("Check.KeysOutOfOrder", what, paddr),
            KeyOrderProblem::IndexKeyNotFirst => t!("Check.IndexKeyNotFirst", what, paddr),
            KeyOrderProblem::Repeated => t!("Check.KeysRepeated", what, paddr),
        });
    }
    if order.problem_count > order.problems.len() {
        r.error(t!("Check.KeyOrderTotal", what, order.problem_count));
    }
}

/// Errors of the OBJ_ENCRYPTED rule: the first 5 by object, the rest as a total.
fn flag_errors(r: &mut CheckReport, label: &str, what: &str, ids: &[u64]) {
    for id in ids.iter().take(5) {
        r.error(format!("{label}: {what} {id}"));
    }
    if ids.len() > 5 {
        r.error(t!("Check.FlagTotal", label, what, ids.len()));
    }
}

/// One sibling of a hard link: the directory entry and the sibling record must show the same (parent, name); the sibling
/// map points at the inode.
#[derive(Default)]
struct SiblingFacts {
    parent: u64,
    name: Option<String>,
    from_entry: bool,
    from_link: bool,
    mapped: bool,
    mismatch: bool,
}

impl SiblingFacts {
    fn set_or_check(&mut self, parent: u64, name: &str, link: bool) {
        if !self.from_entry && !self.from_link {
            self.parent = parent;
            self.name = Some(name.to_owned());
        } else if self.parent != parent || self.name.as_deref() != Some(name) {
            self.mismatch = true;
        }
        if link {
            self.from_link = true;
        } else {
            self.from_entry = true;
        }
    }
}

type Siblings = BTreeMap<u64, BTreeMap<u64, SiblingFacts>>;

fn sibling(all: &mut Siblings, inode: u64, sibling: u64) -> &mut SiblingFacts {
    all.entry(inode).or_default().entry(sibling).or_default()
}

fn check_fs_tree(c: &ApfsContainer, v: &ApfsVolume, label: &str, mut phys: Vec<(u64, u64, i32)>, r: &mut CheckReport) -> Result<()> {
    let mut bad_crypto = 0;
    let mut crypto_states = 0;
    let tweak_rules = v.is_encrypted() && v.incompatible_features & APFS_INCOMPAT_ENC_ROLLED == 0;
    let block_size = u64::from(c.block_size());
    let mut fs = FsTables::default();
    let mut drec_siblings: BTreeMap<usize, u64> = BTreeMap::new(); // directory entries of hard links → sibling id
    let mut siblings: Siblings = BTreeMap::new(); // inode → sibling id → facts
    let mut xattr_streams: Vec<(u64, u64, u64, u64)> = Vec::new(); // owner, stream id, size, alloc
    let mut max_id = 0u64;
    let mut blockers: BTreeSet<String> = BTreeSet::new();
    let mut rules = RecordRules::new(label, v.is_encrypted());
    let case_insensitive = v.is_case_insensitive();

    v.for_each_record(&mut |k, val| {
        let id = jkey::obj_id(k)?;
        let ty = JType::from_raw(jkey::type_raw(k)?);
        if !matches!(ty, Some(JType::Extent | JType::SnapMetadata)) {
            max_id = max_id.max(id);
        }
        match ty {
            Some(JType::Inode) => {
                let ino = Inode::parse(id, val)?;
                if ino.internal_flags & 0x2 != 0 {
                    blockers.insert(t!("Check.LabelDirStats"));
                }
                rules.inode(r, id, &ino, val);
                max_id = max_id.max(ino.parent_id); // the parent is a used id too (apfsck check_inode_ids)
                fs.add_inode(&ino);
            }
            Some(JType::DirStats) => {
                blockers.insert(t!("Check.LabelDirStats"));
            }
            Some(JType::FileInfo) => {
                blockers.insert(t!("Check.LabelFileInfo"));
            }
            Some(JType::DirRec) => {
                let Some(de) = ApfsVolume::parse_dir_rec(k, val)? else {
                    r.error(t!("Check.UnnamedDirEntry", label, id));
                    return Ok(Flow::Continue(()));
                };
                if !valid_entry_name(k) {
                    r.error(t!("Check.DirEntryNameInvalid", label, id));
                } else if !valid_utf8_name(k) {
                    r.error(t!("Check.DirEntryNameNotUtf8", label, id));
                }
                max_id = max_id.max(de.file_id);
                let hashed = bin::u32(k, 8)?;
                let hashed_len = (hashed & 0x3FF) as usize;
                if 12 + hashed_len == k.len() && names::name_hash(&de.name, case_insensitive) != hashed >> 10 {
                    r.error(t!("Check.NameHashWrong", label, &de.name));
                }
                let at = fs.add_drec(id, &de.name, de.file_id, de.ty.0);
                match drec_sibling_id(val) {
                    0 => {}
                    s => drop(drec_siblings.insert(at, s)),
                }
            }
            Some(JType::SiblingLink) => {
                let ok = k.len() >= 16
                    && val.len() >= 10
                    && bin::u16(val, 8).is_ok_and(|n| n != 0 && val.len() == 10 + usize::from(n))
                    && val[val.len() - 1] == 0;
                if !ok {
                    r.error(t!("Check.SiblingRecordBad", label, id));
                    return Ok(Flow::Continue(()));
                }
                let name = bin::utf8_name_z(bin::slice(val, 10, usize::from(bin::u16(val, 8)?))?);
                sibling(&mut siblings, id, bin::u64(k, 8)?).set_or_check(bin::u64(val, 0)?, &name, true);
            }
            Some(JType::SiblingMap) => {
                if val.len() != 8 {
                    r.error(t!("Check.SiblingRecordBad", label, id));
                    return Ok(Flow::Continue(()));
                }
                sibling(&mut siblings, bin::u64(val, 0)?, id).mapped = true;
            }
            Some(JType::DstreamId) => {
                if val.len() < 4 {
                    r.error(t!("Check.DstreamRecordShort", label, id));
                    return Ok(Flow::Continue(()));
                }
                fs.dstream_refs.push((id, bin::u32(val, 0)?));
            }
            Some(JType::CryptoState) => {
                rules.crypto_state(r, id);
                // CRYPTO_SW_ID's placeholder: without a key (key_len 0); files' default_crypto_id points at it
                if id != CRYPTO_SW_ID || val.len() < 24 || bin::u16(val, 22)? != 0 {
                    crypto_states += 1;
                }
            }
            Some(JType::FileExtent) => {
                if k.len() < 16 || val.len() < 24 {
                    r.error(t!("Check.ExtentRecordShort", label, id));
                    return Ok(Flow::Continue(()));
                }
                let len_flags = bin::u64(val, 0)?;
                let len = len_flags & 0x00FF_FFFF_FFFF_FFFF;
                let phys_block = bin::u64(val, 8)?;
                if tweak_rules && phys_block != 0 {
                    let crypto_id = bin::u64(val, 16)?;
                    if matches!(crypto_id, 0 | CRYPTO_SW_ID) {
                        bad_crypto += 1;
                        if bad_crypto <= 5 {
                            r.error(t!("Check.ExtentCryptoId", label, id, crypto_id));
                        }
                    }
                    if (len_flags >> 56) & FEXT_CRYPTO_ID_IS_TWEAK == 0 {
                        bad_crypto += 1;
                        if bad_crypto <= 5 {
                            r.error(t!("Check.ExtentNoTweakFlag", label, id));
                        }
                    }
                }
                if len == 0 || len % block_size != 0 {
                    r.error(t!("Check.ExtentLength", label, id, len));
                }
                rules.extent(r, id, val);
                fs.add_extent(id, (bin::u64(k, 8)?, len, phys_block));
            }
            Some(JType::Xattr) => {
                rules.xattr(r, id, k, val);
                if val.len() >= 4 && bin::u16(val, 0)? & XATTR_DATA_STREAM != 0 {
                    if val.len() < 4 + 24 {
                        r.error(t!("Check.XattrStreamRecordShort", label, id));
                        return Ok(Flow::Continue(()));
                    }
                    xattr_streams.push((id, bin::u64(val, 4)?, bin::u64(val, 12)?, bin::u64(val, 20)?));
                }
            }
            _ => {}
        }
        Ok(Flow::Continue(()))
    })?;

    fs.sort();
    rules.finish(r);
    drop(rules);
    if crypto_states > 0 && v.fs_flags & APFS_FS_ONEKEY != 0 {
        r.error(t!("Check.PerFileKeysOnOneKey", label, crypto_states));
    }
    for b in blockers {
        r.write_blockers.push(format!("{label}: {b}"));
    }
    if fs.inode(Inode::ROOT_DIR_ID).is_none() {
        r.error(t!("Check.RootDirMissing", label));
    }

    // Directory entries → inode
    for i in 0..fs.drecs.len() {
        let de = fs.drecs[i];
        let parent = de.parent;
        // The entries of the root folder and the private folder sit under the virtual parent (1), which has no inode
        if parent != Inode::ROOT_DIR_PARENT {
            match fs.inode_mut(parent) {
                None => {
                    r.error(t!("Check.EntryParentMissing", label, fs.drec_name(&de), parent));
                    continue;
                }
                Some(p) => {
                    p.children += 1;
                    if !p.is_directory() {
                        r.error(t!("Check.EntryParentNotDir", label, fs.drec_name(&de)));
                    }
                }
            }
        } else if !matches!(de.file_id, Inode::ROOT_DIR_ID | PRIVATE_DIR_ID) {
            r.error(t!("Check.EntryVirtualParentNotRoot", label, fs.drec_name(&de)));
        }
        let Some(t) = fs.inode_mut(de.file_id) else {
            r.error(t!("Check.EntryInodeMissing", label, fs.drec_name(&de), de.file_id));
            continue;
        };
        t.drecs += 1;
        if parent != PURGEABLE_DIR_ID && t.first_drec().is_none() {
            t.set_first_drec(i);
        }
        if expected_type(t.mode).0 != de.ty {
            r.error(t!("Check.EntryTypeMismatch", label, fs.drec_name(&de)));
        }
        if let Some(&sibling_id) = drec_siblings.get(&i) {
            sibling(&mut siblings, de.file_id, sibling_id).set_or_check(parent, fs.drec_name(&de), false);
        }
    }

    check_parent_chains(&fs, label, r);
    check_names(&fs, &siblings, v.next_obj_id(), label, r);
    drop((drec_siblings, siblings));

    let (mut files, mut dirs, mut symlinks, mut others) = (0u64, 0u64, 0u64, 0u64);
    // The stream ids of the inodes that have one, sorted: an id comes once per owner
    let mut owners: Vec<u64> = Vec::new();
    for ino in fs.inodes.iter() {
        let id = ino.id;
        let special = id == Inode::ROOT_DIR_ID || id == PRIVATE_DIR_ID;
        if ino.is_directory() {
            if !special {
                dirs += 1;
            }
            if i64::from(ino.children_or_links) != i64::from(ino.children) {
                r.error(t!("Check.DirChildCount", label, id, ino.children_or_links, ino.children));
            }
            if !special && ino.drecs != 1 {
                r.error(t!("Check.DirMultiplyReferenced", label, id, ino.drecs));
            }
        } else {
            if ino.is_regular_file() {
                files += 1;
            } else if ino.is_symlink() {
                symlinks += 1;
            } else {
                others += 1;
            }
            if i64::from(ino.children_or_links) != i64::from(ino.drecs) {
                r.error(t!("Check.InodeLinkCount", label, id, ino.children_or_links, ino.drecs));
            }
        }
        if ino.has_data_stream {
            if !ino.is_regular_file() {
                r.error(t!("Check.InodeNotFileHasStream", label, id));
            }
            owners.push(ino.private_id);
            check_stream(label, &format!("inode {id}"), &fs.stream(ino.private_id), ino.data_size, ino.allocated_size, r);
        }
    }
    // Reference counts: file data streams have a dstream_id record whose count equals the owners (2+ for clones).
    owners.sort_unstable();
    let owned = |sid: u64| owners.binary_search(&sid).is_ok();
    for same in owners.chunk_by(|a, b| a == b) {
        let (sid, n) = (same[0], same.len() as u32);
        match fs.dstream_ref(sid) {
            Some(refcnt) => {
                if refcnt != n {
                    r.error(t!("Check.DstreamRefcnt", label, sid, refcnt, n));
                }
            }
            None => {
                if fs.has_extents(sid) {
                    r.error(t!("Check.DstreamNoRefRecord", label, sid));
                }
            }
        }
    }
    // Xattr data streams cannot be shared and carry no dstream_id record (apfsck: "xattrs can't be cloned")
    let mut xattr_owners: BTreeMap<u64, usize> = BTreeMap::new();
    for &(owner, sid, size, alloc) in &xattr_streams {
        *xattr_owners.entry(sid).or_default() += 1;
        if owned(sid) {
            r.error(t!("Check.StreamFileAndXattr", label, sid));
        }
        if fs.dstream_ref(sid).is_some() {
            r.error(t!("Check.XattrStreamHasRefRecord", label, sid));
        }
        check_stream(label, &t!("Check.LabelXattrStream", sid, owner), &fs.stream(sid), size, alloc, r);
    }
    for (&sid, &n) in &xattr_owners {
        if n != 1 {
            r.error(t!("Check.XattrStreamShared", label, sid, n));
        }
    }
    for &(sid, _) in fs.dstream_refs.iter() {
        if !owned(sid) {
            r.error(t!("Check.OrphanDstreamRecord", label, sid));
        }
    }
    for sid in fs.stream_ids() {
        if !owned(sid) && !xattr_owners.contains_key(&sid) {
            r.error(t!("Check.OrphanExtents", label, sid));
        }
    }

    drop(owners);
    let streams = fs.stream_count();
    check_physical_extents(label, fs.into_extents(), &mut phys, block_size, r);

    if files != v.num_files || dirs != v.num_directories || symlinks != v.num_symlinks || others != v.num_other_fs_objects() {
        r.error(t!(
            "Check.Counters",
            label,
            v.num_files,
            v.num_directories,
            v.num_symlinks,
            v.num_other_fs_objects(),
            files,
            dirs,
            symlinks,
            others
        ));
    }
    if v.next_obj_id() <= max_id {
        r.error(t!("Check.NextObjId", label, v.next_obj_id(), max_id));
    }
    r.info.push(t!("Check.FsSummary", label, files, dirs, symlinks, streams, phys.len()));
    Ok(())
}

/// Folder parent chain (1.8.1): following every folder's inode parent_id must reach the virtual parent (1) through the root
/// (2) or the private folder (3); the parent of the root and the private folder is 1, no other folder's is. A volume whose
/// root pointed at itself or that made two folders each other's parent passed clean before, and the writer's "move into
/// itself" walk looped forever (apfsck: "Root inode record: bad parent id"). Results are memoized (O(n)); the error is written
/// ONCE at the folder where the chain breaks, the ones below it are not written separately.
fn check_parent_chains(fs: &FsTables, label: &str, r: &mut CheckReport) {
    let mut ok: HashMap<u64, bool> = HashMap::new();
    let mut path = Vec::new();
    let mut on_path = HashSet::new();
    let parent_of = |id: u64| fs.inode(id).map_or(0, |i| i.parent_id);
    for ino in fs.inodes.iter() {
        let start = ino.id;
        if !ino.is_directory() || ok.contains_key(&start) {
            continue;
        }
        path.clear();
        on_path.clear();
        let mut id = start;
        let result;
        loop {
            if let Some(&known) = ok.get(&id) {
                result = known; // the rest of the chain is known already (written there when bad)
                break;
            }
            if !on_path.insert(id) {
                // a loop
                r.error(t!("Check.DirParentChain", label, id, parent_of(id)));
                result = false;
                break;
            }
            path.push(id);
            let parent = parent_of(id);
            let special = id == Inode::ROOT_DIR_ID || id == PRIVATE_DIR_ID;
            if special || parent == Inode::ROOT_DIR_PARENT {
                result = special && parent == Inode::ROOT_DIR_PARENT; // only the root and the private folder hang off the virtual parent
                if !result {
                    r.error(t!("Check.DirParentChain", label, id, parent));
                }
                break;
            }
            match fs.inode(parent) {
                Some(p) if p.is_directory() => id = parent,
                _ => {
                    r.error(t!("Check.DirParentChain", label, id, parent));
                    result = false;
                    break;
                }
            }
        }
        for &d in &path {
            ok.insert(d, result);
        }
    }
}

/// The name of a directory entry (1.9.1; apfsck key.c read_dir_rec_key): ends with NUL and has no other NUL (the name
/// length includes the NUL), at most 256 bytes; not "." or "..", no "/" (the POSIX path separator; Finder's "/" is stored as
/// ":"). Such an entry looks truncated or like a path component to the reader, and the writer could confuse it with another.
fn entry_name(key: &[u8]) -> Option<&[u8]> {
    let hashed_len = (bin::u32(key, 8).ok()? & 0x3FF) as usize;
    if 12 + hashed_len == key.len() { key.get(12..) } else { key.get(10..) }
}

fn valid_entry_name(key: &[u8]) -> bool {
    let Some(name) = entry_name(key) else { return false };
    if name.is_empty() || name.len() > 256 || name[name.len() - 1] != 0 || name.iter().position(|&b| b == 0) != Some(name.len() - 1) {
        return false;
    }
    let bare = &name[..name.len() - 1];
    bare != b"." && bare != b".." && !bare.contains(&b'/')
}

/// Whether a directory entry's name is valid UTF-8 (1.9.1; apfsck's name hash and normalization need UTF-8). The reader
/// shows an invalid byte escaped ([`bin::utf8_name_z`]); the writer cannot re-encode such a name → the gate closes.
fn valid_utf8_name(key: &[u8]) -> bool {
    match entry_name(key) {
        Some(name) if !name.is_empty() => std::str::from_utf8(&name[..name.len() - 1]).is_ok(),
        _ => false,
    }
}

/// The SIBLING_ID extended field of a directory entry value (0 when there is none).
fn drec_sibling_id(val: &[u8]) -> u64 {
    if val.len() <= 18 {
        return 0;
    }
    crate::write::records::parse_xfields(&val[18..])
        .unwrap_or_default()
        .iter()
        .find(|x| x.ty == DREC_EXT_SIBLING_ID && x.data.len() >= 8)
        .and_then(|x| bin::u64(&x.data, 0).ok())
        .unwrap_or(0)
}

/// An inode's name and parent (1.9.1, apfsck inode.c free_inode_names, set_or_check_sibling, parse_sibling_record): every
/// inode carries the NAME field. An inode without siblings has the name/parent of its first (only) directory entry — a file
/// moved to the private folder (3) keeps its old name and parent and is not checked. With a hard link each sibling's
/// directory entry (SIBLING_ID) and sibling record show the same (parent, name) and there is a sibling map; primary = the
/// smallest sibling id, the inode's name/parent is its; the sibling count equals the link count (with one link there may be
/// no sibling record); a sibling id is 16 ≤ id < next_obj_id. A folder's wrong parent got past the writer's "move into
/// itself" check; a missing sibling record wrote the wrong primary name.
fn check_names(fs: &FsTables, siblings: &Siblings, next_obj_id: u64, label: &str, r: &mut CheckReport) {
    for inode in siblings.keys() {
        if fs.inode(*inode).is_none() {
            r.error(t!("Check.SiblingInodeMissing", label, *inode));
        }
    }
    for ino in fs.inodes.iter() {
        let id = ino.id;
        let Some(ino_name) = fs.inode_name(ino) else {
            r.error(t!("Check.InodeNoName", label, id));
            continue;
        };
        let Some(first) = ino.first_drec().map(|i| fs.drecs[i]) else { continue }; // inode without entries: the link/child count checks report it
        match siblings.get(&id).filter(|s| !s.is_empty()) {
            Some(sibs) => {
                if first.parent == PRIVATE_DIR_ID {
                    r.error(t!("Check.OrphanHasSiblings", label, id));
                    continue;
                }
                for (&sid, s) in sibs {
                    if !(MIN_USER_ID..next_obj_id).contains(&sid) {
                        r.error(t!("Check.SiblingIdInvalid", label, id, sid));
                    }
                    if !s.from_entry || !s.from_link {
                        r.error(t!("Check.SiblingUnmatched", label, id, sid));
                    } else if s.mismatch {
                        r.error(t!("Check.SiblingMismatch", label, id, sid));
                    }
                    if !s.mapped {
                        r.error(t!("Check.SiblingNoMap", label, id, sid));
                    }
                }
                let (&primary_id, primary) = sibs.first_key_value().expect("not empty");
                let primary_name = primary.name.clone().unwrap_or_default();
                if primary.name.as_deref() != Some(ino_name) {
                    r.error(t!("Check.PrimaryLinkName", label, id, primary_id, primary_name));
                }
                if ino.parent_id != primary.parent {
                    r.error(t!("Check.PrimaryLinkParent", label, id, ino.parent_id, primary.parent));
                }
                if sibs.len() as i64 != i64::from(ino.children_or_links) && !ino.is_directory() {
                    r.error(t!("Check.SiblingCount", label, id, ino.children_or_links, sibs.len()));
                }
            }
            None => {
                if first.parent == PRIVATE_DIR_ID {
                    continue; // a file moved to the private folder keeps its old name and parent
                }
                if !ino.is_directory() && ino.children_or_links > 1 {
                    r.error(t!("Check.SiblingCount", label, id, ino.children_or_links, 0));
                }
                let first_name = fs.drec_name(&first);
                if ino_name != first_name {
                    r.error(t!("Check.OnlyLinkName", label, id, first_name));
                }
                if ino.parent_id != first.parent {
                    r.error(t!("Check.OnlyLinkParent", label, id, ino.parent_id, first.parent));
                }
            }
        }
    }
}

fn expected_type(mode: u16) -> DirEntryType {
    match mode & Inode::MODE_TYPE_MASK {
        Inode::MODE_DIR => DirEntryType::DIRECTORY,
        Inode::MODE_REGULAR => DirEntryType::REGULAR,
        Inode::MODE_SYMLINK => DirEntryType::SYMLINK,
        0x1000 => DirEntryType::FIFO,
        0x2000 => DirEntryType::CHAR_DEVICE,
        0x6000 => DirEntryType::BLOCK_DEVICE,
        0xC000 => DirEntryType::SOCKET,
        _ => DirEntryType::UNKNOWN,
    }
}

fn check_stream(label: &str, what: &str, list: &[Extent], size: u64, alloc: u64, r: &mut CheckReport) {
    let mut next = 0u64;
    for &(logical, len, _) in list {
        if logical != next {
            r.error(t!("Check.StreamGapOrOverlap", label, what, logical, next));
            break;
        }
        next = next.wrapping_add(len);
    }
    if next != alloc {
        r.error(t!("Check.StreamAllocSize", label, what, alloc, next));
    }
    if size > alloc {
        r.error(t!("Check.StreamSizeTooLarge", label, what, size, alloc));
    }
}

/// Every file extent must lie inside a physical extent record, and every block of every physical extent must be shown by
/// exactly as many file extents as its reference count (2+ for clones).
fn check_physical_extents(
    label: &str,
    extents: Chunks<Extent>,
    phys: &mut [(u64, u64, i32)],
    block_size: u64,
    r: &mut CheckReport,
) {
    // Coverage count of the file extents: a sweep line
    let data = || extents.iter().filter(|x| x.2 != 0);
    let mut starts: Vec<u64> = data().map(|x| x.2).collect();
    let mut ends: Vec<u64> = data().map(|x| x.2.wrapping_add(x.1 / block_size)).collect();
    drop(extents);
    starts.sort_unstable();
    ends.sort_unstable();
    let mut segments: Vec<(u64, u64, i32)> = Vec::new();
    let (mut cur, mut last) = (0i32, 0u64);
    let (mut s, mut e) = (0, 0);
    while s < starts.len() || e < ends.len() {
        // At the same block the end of one extent comes before the start of the next
        let (pos, delta) = if s < starts.len() && (e == ends.len() || starts[s] < ends[e]) {
            s += 1;
            (starts[s - 1], 1)
        } else {
            e += 1;
            (ends[e - 1], -1)
        };
        if cur > 0 && pos > last {
            segments.push((last, pos, cur));
        }
        cur += delta;
        last = pos;
    }

    drop((starts, ends));

    phys.sort_by_key(|p| p.0);
    for i in 1..phys.len() {
        if phys[i].0 < phys[i - 1].0.wrapping_add(phys[i - 1].1) {
            r.error(t!("Check.PhysExtentsOverlap", label, phys[i].0));
        }
    }

    // Every block of every physical record must be covered by as many file extents as the reference count. A file extent may
    // span several adjacent physical records (apfsck counts it this way too); so the coverage pieces are split at record bounds.
    let mut errors = 0;
    let mut s0 = 0usize;
    let mut matched = 0u64;
    let seg_total: u64 = segments.iter().map(|s| s.1 - s.0).sum();
    for &(paddr, len, refcnt) in phys.iter() {
        let p_end = paddr.wrapping_add(len);
        let mut covered = 0u64;
        while s0 < segments.len() && segments[s0].1 <= paddr {
            s0 += 1;
        }
        let mut k = s0;
        while k < segments.len() && segments[k].0 < p_end {
            let seg = segments[k];
            k += 1;
            let (a, b) = (seg.0.max(paddr), seg.1.min(p_end));
            if a >= b {
                continue;
            }
            if seg.2 != refcnt {
                errors += 1;
                if errors <= 5 {
                    r.error(t!("Check.PhysExtentCoverage", label, paddr, refcnt, seg.2));
                }
            }
            covered += b - a;
        }
        matched += covered;
        if covered != len {
            errors += 1;
            if errors <= 5 {
                r.error(t!("Check.PhysExtentUncovered", label, paddr, len));
            }
        }
    }
    if matched != seg_total {
        errors += 1;
        if errors <= 5 {
            r.error(t!("Check.FileDataNoPhysExtent", label, seg_total.wrapping_sub(matched)));
        }
    }
}

// ---- bitmap comparison ----

fn compare_main(sm: &Spaceman, chunks: &[ChunkInfo], used: &BlockSet, r: &mut CheckReport) -> Result<()> {
    let (mut leaked, mut free_but_used, mut sum_free) = (0u64, 0u64, 0u64);
    let mut examples = Vec::new();
    let bitmaps = chunks.iter().map(|c| c.bitmap_addr).filter(|&a| a != 0).collect();
    sm.reader().prefetch(bitmaps, prefetch_limit(sm.reader().block_size()), &mut |_| {})?;
    for ch in chunks {
        let bm = sm.read_chunk_bitmap(ch)?;
        let free = Spaceman::count_free(&bm, ch.block_count);
        sum_free += u64::from(free);
        if free != ch.free_count {
            r.error(t!("Check.ChunkFreeCount", ch.addr, ch.free_count, free));
        }
        // The bits past the chunk are clear (1.9.1; apfsck count_chunk_free counts the whole bitmap block)
        if tail_has_bits(&bm, u64::from(ch.block_count)) {
            r.error(t!("Check.ChunkBitmapTail", ch.addr));
        }
        for i in 0..u64::from(ch.block_count) {
            let on_disk = bm.get((i >> 3) as usize).is_some_and(|b| b & (1 << (i & 7)) != 0);
            let expected = used.get(ch.addr + i);
            if on_disk == expected {
                continue;
            }
            if on_disk {
                leaked += 1;
            } else {
                free_but_used += 1;
            }
            if examples.len() < 5 {
                let kind = if on_disk { t!("Check.MarkedUsedNotUsed") } else { t!("Check.UsedMarkedFree") };
                examples.push(t!("Check.BitmapExample", ch.addr + i, kind));
            }
        }
    }
    if sum_free != sm.main.free_count {
        r.error(t!("Check.DeviceFreeCount", sm.main.free_count, sum_free));
    }
    if free_but_used > 0 {
        r.error(t!("Check.UsedButFree", free_but_used));
    }
    if leaked > 0 {
        // When structures are left unchecked the blocks that look used but ownerless are theirs; cannot be called a leak
        if r.ownership_incomplete {
            r.warnings.push(t!("Check.LeakedUnchecked", leaked));
        } else {
            r.error(t!("Check.Leaked", leaked));
        }
    }
    if free_but_used > 0 || (leaked > 0 && !r.ownership_incomplete) {
        r.error(t!("Check.BitmapExamples", examples.join("; ")));
    }
    let matched = if free_but_used + leaked == 0 {
        t!("Check.OwnershipIdentical")
    } else if free_but_used == 0 && r.ownership_incomplete {
        t!("Check.OwnershipIdenticalChecked", leaked)
    } else {
        t!("Check.OwnershipDifferent")
    };
    r.info.push(t!("Check.SpacemanSummary", sm.main.block_count, sm.main.free_count, matched));
    Ok(())
}

/// Whether any bit after the first `bits` bits (up to the end of the byte array) is set.
fn tail_has_bits(bm: &[u8], bits: u64) -> bool {
    let total = bm.len() as u64 * 8;
    if bits >= total {
        return false;
    }
    let edge = (bits / 8) as usize;
    if (u32::from(bm[edge]) & (0xFFu32 << (bits % 8)) & 0xFF) != 0 {
        return true;
    }
    bm[edge + 1..].iter().any(|&b| b != 0)
}

fn compare_ip(sm: &Spaceman, ip_used: &BlockSet, r: &mut CheckReport) -> Result<()> {
    // The internal pool's size = (chunks + CIBs + CABs) × 3 (1.9.1; apfsck check_internal_pool); the bitmap is clear past the
    // internal pool (apfsck compares the bitmap block as a whole: "bad ip allocation bitmap")
    let expected = (sm.main.chunk_count + u64::from(sm.main.cib_count) + u64::from(sm.main.cab_count)) * 3;
    if expected != sm.ip_block_count {
        r.error(t!("Check.IpPoolSize", sm.ip_block_count));
    }
    let ip = sm.read_ip_bitmap()?;
    if tail_has_bits(&ip, sm.ip_block_count) {
        r.error(t!("Check.IpBitmapTail"));
    }
    let mut diff = 0u64;
    for i in 0..sm.ip_block_count {
        let on_disk = ip.get((i >> 3) as usize).is_some_and(|b| b & (1 << (i & 7)) != 0);
        if on_disk != ip_used.get(i) {
            diff += 1;
        }
    }
    if diff > 0 {
        r.error(t!("Check.IpBitmapDiff", diff));
    }
    Ok(())
}

// ---- record rules ----

/// Format rules of file system records taken from apfsck (1.9.1; apfsck inode.c parse_inode_xfields, check_xfield_flags,
/// parse_inode_record; xattr.c parse_decmpfs; compress.c; extents.c crypto_state references). The writer decodes and
/// rewrites these records or decides by them: a malformed xfield blob reads the wrong name/data stream, a compression flag
/// that disagrees with decmpfs makes a file look "compressed" or not, an extent with a crypto_id on an unencrypted volume is
/// data one would try to decrypt. Per rule the first 5 records are written by name, the rest as a total.
struct RecordRules<'a> {
    label: &'a str,
    encrypted: bool,
    counts: BTreeMap<&'static str, usize>,
    decmpfs: BTreeSet<u64>,
    compressed: BTreeSet<u64>,
    /// Inodes with harmless oddities in their extended fields.
    odd: usize,
}

const CRYPTO_UNASSIGNED: u64 = u64::MAX;
const INODE_WAS_CLONED: u64 = 0x10;
const INODE_IS_SPARSE: u64 = 0x200;
const INODE_HAS_PURGEABLE_FLAGS: u64 = 0x0200_0000;
const BSD_COMPRESSED: u32 = 0x20;
const XATTR_EMBEDDED: u16 = 0x2;
const XF_RESERVED: u8 = 0x04 | 0x40 | 0x80;
const XF_USER: u8 = 0x10;
const XF_SYSTEM: u8 = 0x20;
const XF_DO_NOT_COPY: u8 = 0x02;
const XF_CHILDREN_INHERIT: u8 = 0x08;

impl<'a> RecordRules<'a> {
    fn new(label: &'a str, encrypted: bool) -> Self {
        Self { label, encrypted, counts: BTreeMap::new(), decmpfs: BTreeSet::new(), compressed: BTreeSet::new(), odd: 0 }
    }

    fn report(&mut self, r: &mut CheckReport, key: &'static str, text: impl FnOnce() -> String) {
        let n = self.counts.entry(key).or_default();
        *n += 1;
        if *n <= 5 {
            r.error(text());
        }
    }

    /// Totals per rule (those above 5).
    fn finish(&mut self, r: &mut CheckReport) {
        let label = self.label;
        let missing: Vec<u64> = self.compressed.difference(&self.decmpfs).copied().collect();
        for id in missing {
            self.report(r, "Check.CompressedNoDecmpfs", || t!("Check.CompressedNoDecmpfs", label, id));
        }
        let extra: Vec<u64> = self.decmpfs.difference(&self.compressed).copied().collect();
        for id in extra {
            self.report(r, "Check.DecmpfsNotCompressed", || t!("Check.DecmpfsNotCompressed", label, id));
        }
        if self.odd > 5 {
            r.warnings.push(t!("Check.RuleTotal", label, "Check.InodeXFieldsOdd", self.odd));
        }
        for (&key, &n) in &self.counts {
            if n > 5 {
                r.error(t!("Check.RuleTotal", label, key, n));
            }
        }
    }

    /// An inode record: xfield layout, flag ↔ xfield, the uncompressed size field, the data stream's crypto_id.
    fn inode(&mut self, r: &mut CheckReport, id: u64, ino: &Inode, v: &[u8]) {
        let label = self.label;
        if ino.bsd_flags & BSD_COMPRESSED != 0 {
            self.compressed.insert(id);
        }
        if !ino.has_uncompressed_size() && ino.uncompressed_size != 0 {
            self.report(r, "Check.UncompressedSizeWithoutFlag", || t!("Check.UncompressedSizeWithoutFlag", label, id));
        }
        let XFieldFacts { types, crypto_id, odd } = match xfield_problem(v) {
            Err(why) => {
                self.report(r, "Check.InodeXFields", || t!("Check.InodeXFields", label, id, format!("{why}; {}", xfield_layout(v))));
                return;
            }
            Ok(x) => x,
        };
        if !odd.is_empty() {
            self.odd += 1;
            if self.odd <= 5 {
                r.warnings.push(t!("Check.InodeXFieldsOdd", label, id, format!("{}; {}", odd.join(", "), xfield_layout(v))));
            }
        }
        if types.contains(&inode_xfield::SPARSE_BYTES) != (ino.internal_flags & INODE_IS_SPARSE != 0)
            || types.contains(&15) != (ino.internal_flags & INODE_HAS_PURGEABLE_FLAGS != 0)
        {
            self.report(r, "Check.InodeXFieldFlags", || t!("Check.InodeXFieldFlags", label, id));
        }
        if !self.encrypted
            && !matches!(crypto_id, 0 | CRYPTO_SW_ID)
            && !(crypto_id == CRYPTO_UNASSIGNED && ino.internal_flags & INODE_WAS_CLONED != 0)
        {
            self.report(r, "Check.CryptoIdOnPlain", || t!("Check.CryptoIdOnPlain", label, id, crypto_id));
        }
    }

    /// An xattr record: decmpfs's owner; on an unencrypted volume the crypto_id of an xattr data stream.
    fn xattr(&mut self, r: &mut CheckReport, owner: u64, key: &[u8], val: &[u8]) {
        let label = self.label;
        if key.len() >= 10 && bin::utf8z(&key[10..]) == "com.apple.decmpfs" {
            self.decmpfs.insert(owner);
        }
        // Either embedded or a data stream (apfsck xattr.c): with both or neither the writer could take another object's
        // stream for this one's while deleting
        if val.len() >= 2 {
            let kind = u16::from_le_bytes([val[0], val[1]]) & (XATTR_DATA_STREAM | XATTR_EMBEDDED);
            if kind != XATTR_DATA_STREAM && kind != XATTR_EMBEDDED {
                self.report(r, "Check.XattrKind", || t!("Check.XattrKind", label, owner));
            }
        }
        if !self.encrypted && val.len() >= 4 + 32 && u16::from_le_bytes([val[0], val[1]]) & XATTR_DATA_STREAM != 0 {
            let c = bin::u64(val, 4 + 24).unwrap_or(0);
            if !matches!(c, 0 | CRYPTO_SW_ID) {
                self.report(r, "Check.CryptoIdOnPlain", || t!("Check.CryptoIdOnPlain", label, owner, c));
            }
        }
    }

    /// A file extent: on an unencrypted volume crypto_id must be 0 (or CRYPTO_SW_ID).
    fn extent(&mut self, r: &mut CheckReport, stream_id: u64, val: &[u8]) {
        let label = self.label;
        if !self.encrypted && val.len() >= 24 {
            let c = bin::u64(val, 16).unwrap_or(0);
            if !matches!(c, 0 | CRYPTO_SW_ID) {
                self.report(r, "Check.CryptoIdOnPlain", || t!("Check.CryptoIdOnPlain", label, stream_id, c));
            }
        }
    }

    /// A crypto_state record: cannot exist on an unencrypted volume.
    fn crypto_state(&mut self, r: &mut CheckReport, id: u64) {
        let label = self.label;
        if !self.encrypted {
            self.report(r, "Check.CryptoStateOnPlain", || t!("Check.CryptoStateOnPlain", label, id));
        }
    }
}

/// xf_blob layout (apfsck parse_inode_xfields): at least one field; the used data size equals the rest; no reserved flag,
/// not both the user and the system flag; the type is known (not the reserved 6, 9, 12), each type once; the size by type
/// (a name up to its NUL), fixed flags for known types; padding is zero and the fields fill the value exactly. On success the
/// types seen and the data stream's crypto_id.
///
/// Three deviations are only odd, not errors (unlike apfsck and the C# version): a used data size that disagrees with fields
/// that are otherwise all in order; under 8 stray bytes after the fields when the used size is exactly right (it says where
/// the data ends; a rewritten record loses them); and the flags byte of the data stream. A macOS-written disk had 3 such inodes among 1.4
/// million. Neither the reader nor the writer goes by them: fields are found by their own sizes, a rewritten record gets the
/// right used size, and the data stream's size and extents are checked on their own.
fn xfield_problem(v: &[u8]) -> std::result::Result<XFieldFacts, String> {
    use inode_xfield as x;
    const BASE: usize = 92;
    let mut types = HashSet::new();
    let mut crypto_id = 0u64;
    let mut odd = Vec::new();
    if v.len() <= BASE {
        return Ok(XFieldFacts { types, crypto_id, odd });
    }
    let u16_at = |o: usize| u16::from_le_bytes([v[o], v[o + 1]]) as i64;
    let mut len = v.len() as i64 - BASE as i64 - 4;
    if len < 0 {
        return Err("blob".into());
    }
    let count = u16_at(BASE);
    let used = u16_at(BASE + 2);
    if count == 0 {
        return Err("count 0".into());
    }
    len -= count * 4;
    if len < 0 {
        return Err("count".into());
    }
    let room = len;
    let count = count as usize;
    let mut val = BASE + 4 + count * 4;
    for i in 0..count {
        let h = BASE + 4 + i * 4;
        let (ty, flags) = (v[h], v[h + 1]);
        let size = u16_at(h + 2) as usize;
        if ty == x::DSTREAM && flags != XF_SYSTEM {
            odd.push(format!("data stream flags {flags:#04x}"));
        } else if flags & XF_RESERVED != 0 || (flags & XF_USER != 0 && flags & XF_SYSTEM != 0) {
            return Err(format!("flags {ty}"));
        }
        let expect: Option<usize> = match ty {
            x::SNAP_XID | x::DELTA_TREE_OID | x::PREV_FSIZE | x::DIR_STATS_KEY | x::SPARSE_BYTES | 15 | 16 => Some(8),
            x::DOCUMENT_ID | x::RDEV => Some(4),
            x::FINDER_INFO => Some(32),
            x::FS_UUID => Some(16),
            x::DSTREAM => Some(40),
            x::NAME => name_length(v, val),
            _ => None,
        };
        let Some(expect) = expect else {
            return Err(if ty == x::NAME { "name".into() } else { format!("type {ty}") });
        };
        if !types.insert(ty) {
            return Err(format!("duplicate {ty}"));
        }
        if size != expect {
            return Err(format!("size {ty}"));
        }
        let fixed_flags = match ty {
            x::NAME => Some(XF_DO_NOT_COPY),
            x::SPARSE_BYTES => Some(XF_SYSTEM | XF_CHILDREN_INHERIT),
            x::DIR_STATS_KEY => Some(XF_SYSTEM | XF_DO_NOT_COPY),
            _ => None,
        };
        if fixed_flags.is_some_and(|ff| flags != ff) {
            return Err(format!("flags {ty}"));
        }
        if ty == x::DSTREAM && val + 24 <= v.len() {
            crypto_id = bin::u64(v, val + 16).unwrap_or(0);
        }
        let pad = size.next_multiple_of(8) - size;
        len -= (size + pad) as i64;
        if len < 0 {
            return Err("overflow".into());
        }
        val += size;
        if v[val..val + pad].iter().any(|&b| b != 0) {
            return Err("padding".into());
        }
        val += pad;
    }
    let filled = room - len;
    if len != 0 && (len >= 8 || used != filled) {
        return Err("length".into());
    }
    if len != 0 {
        odd.push(format!("{len} stray bytes at the end"));
    }
    if used != filled {
        odd.push(format!("used {used} not {filled}"));
    }
    Ok(XFieldFacts { types, crypto_id, odd })
}

/// What [`xfield_problem`] learns from sound fields.
struct XFieldFacts {
    types: HashSet<u8>,
    crypto_id: u64,
    odd: Vec<String>,
}

/// The raw field headers for a message (type:flags:size), without any content.
fn xfield_layout(v: &[u8]) -> String {
    let u16_at = |o: usize| v.get(o..o + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    let count = usize::from(u16_at(92));
    let fields: Vec<String> = (0..count.min(16))
        .map(|i| 96 + i * 4)
        .filter(|&h| h + 4 <= v.len())
        .map(|h| format!("{}:{:#04x}:{}", v[h], v[h + 1], u16_at(h + 2)))
        .collect();
    format!("record {} bytes, {count} fields, used {} [{}]", v.len(), u16_at(94), fields.join(" "))
}

/// The name field's size with its NUL (apfsck read_name_xfield: up to the NUL within the rest of the value); `None` without a NUL.
fn name_length(v: &[u8], at: usize) -> Option<usize> {
    v.get(at..)?.iter().position(|&b| b == 0).map(|n| n + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hide_names_replaces_quoted() {
        assert_eq!(CheckReport::hide_names(r#"volume "Data": entry "a b" bad"#), r#"volume "…": entry "…" bad"#);
        assert_eq!(CheckReport::hide_names(r#"no quotes"#), "no quotes");
        assert_eq!(CheckReport::hide_names(r#"open "x"#), r#"open "x"#);
    }

    #[test]
    fn block_set_marks_and_reports_duplicates() {
        let mut s = BlockSet::new(130);
        assert_eq!(s.mark(10, 5), None);
        assert!(s.get(14) && !s.get(15));
        assert_eq!(s.mark(12, 4), Some(12));
        assert!(s.try_charge(130) && !s.try_charge(1));
    }

    /// An inode value with a name and a data stream, as macOS writes it.
    fn inode_value() -> Vec<u8> {
        use crate::write::records::{XF_DO_NOT_COPY as COPY, XF_SYSTEM_FIELD, XField, dstream, encode_xfields, name_xfield};
        let mut v = vec![0u8; 92];
        v.extend(encode_xfields(&[
            XField { ty: inode_xfield::NAME, flags: COPY, data: name_xfield("abc") },
            XField { ty: inode_xfield::DSTREAM, flags: XF_SYSTEM_FIELD, data: dstream(5, 4096, 0, 0, 0) },
        ]));
        v
    }

    #[test]
    fn harmless_xfield_oddities_are_not_errors() {
        use crate::write::records::InodeRecord;
        let good = inode_value();
        assert!(xfield_problem(&good).is_ok_and(|x| x.odd.is_empty()));
        for used in [0u16, 40, 56, 9999] {
            let mut v = good.clone();
            v[94..96].copy_from_slice(&used.to_le_bytes());
            assert_eq!(xfield_problem(&v).unwrap().odd.len(), 1);
            // The writer reads the same fields and puts the size right
            assert_eq!(InodeRecord::parse(&v).unwrap().encode(), good);
        }
        for flags in [0u8, 0x02, 0x24, 0x28, 0x30] {
            let mut v = good.clone();
            v[101] = flags;
            assert_eq!(xfield_problem(&v).unwrap().odd.len(), 1);
            assert_eq!(InodeRecord::parse(&v).unwrap().encode(), v);
        }
    }

    /// Seen on a real disk: a 119-byte record, one name of 10 bytes, used 16, 3 bytes too many.
    #[test]
    fn a_few_stray_bytes_are_odd_only_when_the_used_size_is_right() {
        use crate::write::records::{InodeRecord, XF_DO_NOT_COPY as COPY, XField, encode_xfields, name_xfield};
        let mut good = vec![0u8; 92];
        good.extend(encode_xfields(&[XField { ty: inode_xfield::NAME, flags: COPY, data: name_xfield("123456789") }]));
        for stray in [[0u8; 3], [7, 0, 9]] {
            let mut v = good.clone();
            v.extend(stray);
            assert_eq!(v.len(), 119);
            assert_eq!(xfield_problem(&v).unwrap().odd.len(), 1);
            assert_eq!(InodeRecord::parse(&v).unwrap().encode(), good);
            for used in [8, 19] {
                v[94] = used;
                assert!(xfield_problem(&v).is_err());
            }
        }
    }

    /// Everything that could make a field be read wrong still closes the gate, whatever the used size says.
    #[test]
    fn broken_xfields_stay_errors() {
        let good = inode_value();
        let broken = |at: usize, value: u8| {
            let mut v = good.clone();
            v[at] = value;
            for used in [v[94], 1] {
                v[94] = used;
                assert!(xfield_problem(&v).is_err(), "byte {at} = {value}");
            }
        };
        broken(92, 1); // a field missing: data left over
        broken(92, 3);
        broken(96, 8); // the same type twice
        broken(97, 0); // the name's flags
        broken(98, 5); // sizes
        broken(102, 48);
        broken(108, 1); // padding
        for extra in [0u8, 1] {
            let mut v = good.clone();
            v.extend([extra; 8]);
            assert!(xfield_problem(&v).is_err());
        }
        assert!(xfield_problem(&good[..good.len() - 8]).is_err());
    }

    #[test]
    fn tail_bits() {
        assert!(!tail_has_bits(&[0xFF, 0x00], 8));
        assert!(tail_has_bits(&[0xFF, 0x01], 8));
        assert!(tail_has_bits(&[0x10], 4));
        assert!(!tail_has_bits(&[0x0F], 4));
    }

    #[test]
    fn entry_names() {
        let mut key = vec![0u8; 8];
        let name = b"a/b\0";
        key.extend_from_slice(&(name.len() as u32).to_le_bytes());
        key.extend_from_slice(name);
        assert!(!valid_entry_name(&key));
        key.truncate(12);
        key.extend_from_slice(b"ok\0");
        key[8] = 3;
        assert!(valid_entry_name(&key) && valid_utf8_name(&key));
    }
}
