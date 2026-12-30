//! The APFS container. On open, the newest VALID superblock in the checkpoint area is chosen; when that checkpoint's object
//! map cannot be read, the previous one is used.

pub mod checkpoint;
pub mod constants;
pub mod object_reader;
pub mod omap;
pub mod reaper;
pub mod spaceman;
pub mod superblock;

use std::sync::{Arc, OnceLock};

use uuid::Uuid;

use self::checkpoint::MAX_DESC_LEN;
use self::constants::*;
use self::object_reader::ObjectReader;
use self::omap::ObjectMap;
use self::superblock::NxSuperblock;
use crate::error::{ApfsError, ErrorCode, Result};
use crate::io::BlockDevice;
use crate::t;
use crate::util::{bin, fletcher64};

/// The largest descriptor ring (blocks) the candidate scan and the free-space read trust. Real rings are small (Mac
/// measurement: 8 blocks at 512 MB, 280–292 blocks at 64 GB–16 TB): ×28 headroom. Beyond it, opening uses block 0 only
/// (with a warning) and free space comes from the volume counters. Up to 1.8.1 it was 1 000 000 (very long reads on a
/// corrupt disk).
const MAX_DESC_RING_BLOCKS: u32 = 8192;

/// The most bytes the candidate scan may read (with a large block size the ring bound shrinks below this too).
const MAX_CANDIDATE_SCAN_BYTES: u64 = 64 << 20;

/// Size of one read of the candidate scan.
const CANDIDATE_CHUNK_BYTES: u32 = 1 << 20;

pub struct ApfsContainer {
    device: Arc<dyn BlockDevice>,
    reader: Arc<ObjectReader>,
    superblock: NxSuperblock,
    omap: Arc<ObjectMap>,
    /// Problems met while opening that do not prevent it.
    pub warnings: Vec<String>,
    /// The container's GPT partition overlaps a non-APFS partition (`ApfsPartition::overlaps_other`): the full check
    /// counts it as an error and the write gate refuses.
    pub partition_overlaps_other: bool,
    free: OnceLock<(u64, String)>,
}

impl ApfsContainer {
    /// `partition_overlaps_other`: reported from the partition table by whoever opened the partition.
    pub fn open(device: Arc<dyn BlockDevice>, partition_overlaps_other: bool) -> Result<Self> {
        if device.len() < u64::from(MIN_BLOCK_SIZE) {
            return Err(ApfsError::new(ErrorCode::NotApfs, t!("Container.DeviceTooSmall")));
        }
        let mut head = vec![0u8; MIN_BLOCK_SIZE as usize];
        device.read(0, &mut head)?;
        if bin::u32(&head, 32)? != NX_MAGIC {
            return Err(ApfsError::code_only(ErrorCode::NotApfs));
        }
        let block_size = bin::u32(&head, 36)?;
        let reader = Arc::new(ObjectReader::new(device.clone(), block_size)?);
        let block0 = reader.read_block(0)?;
        let sb0 = NxSuperblock::parse(&block0, 0)?;
        let block0_valid = fletcher64::verify(&block0);

        let mut warnings = Vec::new();
        if !block0_valid {
            warnings.push(t!("Container.Block0SuperblockCorrupt"));
        }

        // Collect candidate superblocks.
        let mut candidates = Vec::new();
        if sb0.xp_desc_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS == 0 {
            let count = u64::from(sb0.xp_desc_blocks);
            if count > 0
                && count <= u64::from(MAX_DESC_RING_BLOCKS)
                && count * u64::from(block_size) <= MAX_CANDIDATE_SCAN_BYTES
                && sb0.xp_desc_base < reader.block_count()
                && sb0.xp_desc_base + count <= reader.block_count()
            {
                scan_candidates(&*device, &reader, sb0.xp_desc_base, count, block_size, &mut candidates, &mut warnings)?;
            } else {
                warnings.push(t!("Container.CheckpointAreaInvalid"));
            }
        } else {
            warnings.push(t!("Container.NonContiguousCheckpointArea"));
        }
        let own_uuid = block0_valid.then_some(sb0.uuid);
        if block0_valid {
            candidates.push(sb0);
        }
        keep_own_container(&mut candidates, own_uuid, &mut warnings);

        // Newest xid first; on equal xid the ring copy before block 0 (stable sort keeps scan order otherwise).
        candidates.sort_by(|a, b| b.xid.cmp(&a.xid).then_with(|| (a.paddr == 0).cmp(&(b.paddr == 0))));
        let mut errors = Vec::new();
        for (i, sb) in candidates.iter().enumerate() {
            let attempt = validate(sb, &reader).and_then(|()| ObjectMap::open(reader.clone(), sb.omap_oid));
            match attempt {
                Ok(omap) => {
                    if i != 0 {
                        warnings.push(t!("Container.OlderCheckpointUsed", sb.xid));
                    }
                    return Ok(Self {
                        device,
                        reader,
                        superblock: sb.clone(),
                        omap: Arc::new(omap),
                        warnings,
                        partition_overlaps_other,
                        free: OnceLock::new(),
                    });
                }
                Err(e) if !matches!(e.code, ErrorCode::IoError | ErrorCode::AccessDenied) => {
                    errors.push(format!("xid {}: {}", sb.xid, e.detail_or_code()));
                }
                Err(e) => return Err(e),
            }
        }
        let detail = (!errors.is_empty()).then(|| errors.iter().take(3).cloned().collect::<Vec<_>>().join("; "));
        Err(ApfsError::new(ErrorCode::NoValidCheckpoint, detail))
    }

    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.device
    }

    pub fn reader(&self) -> &Arc<ObjectReader> {
        &self.reader
    }

    pub fn superblock(&self) -> &NxSuperblock {
        &self.superblock
    }

    pub fn omap(&self) -> &Arc<ObjectMap> {
        &self.omap
    }

    pub fn xid(&self) -> u64 {
        self.superblock.xid
    }

    pub fn block_size(&self) -> u32 {
        self.superblock.block_size
    }

    /// A volume's UUID (its superblock is not encrypted; no unlock needed).
    pub fn volume_uuid(&self, oid: u64) -> Result<Uuid> {
        let loc = self.omap.resolve(oid, self.xid())?;
        bin::uuid(&self.reader.read_object(loc.paddr, TYPE_FS, oid, None)?, 240)
    }

    /// Free space in the container (bytes). The space manager's counter is read first: it is the value macOS shows and it
    /// is not encrypted. When it cannot be read, it is computed from the sum of the usage counters of every volume
    /// superblock (fs_alloc_count; also unencrypted). Correct even while an encrypted volume is locked.
    pub fn free_bytes(&self) -> Result<u64> {
        Ok(self.free_info()?.0)
    }

    /// Where the free space was read from (diagnostics): "space manager" or "volume counters".
    pub fn free_space_source(&self) -> Result<&str> {
        Ok(&self.free_info()?.1)
    }

    /// Computed once; an I/O error is returned and not cached (the next call tries again).
    fn free_info(&self) -> Result<&(u64, String)> {
        if let Some(v) = self.free.get() {
            return Ok(v);
        }
        let v = self.compute_free_bytes()?;
        Ok(self.free.get_or_init(|| v))
    }

    fn compute_free_bytes(&self) -> Result<(u64, String)> {
        let sb = &self.superblock;
        let bs = u64::from(self.block_size());
        let total = sb.block_count.saturating_mul(bs);
        if let Some(free) = self.try_read_spaceman_free_blocks()?.filter(|&f| f <= sb.block_count) {
            return Ok((free * bs, t!("Container.FreeSourceSpaceman")));
        }
        let mut used: u64 = 0;
        for &oid in &sb.fs_oids {
            let r = (|| -> Result<Option<u64>> {
                let Some(loc) = self.omap.lookup(oid, self.xid())? else { return Ok(None) };
                Ok(Some(bin::u64(&self.reader.read_object(loc.paddr, TYPE_FS, oid, None)?, 88)?)) // apfs_fs_alloc_count
            })();
            match r {
                Ok(Some(n)) => used = used.saturating_add(n),
                Err(e) if e.code == ErrorCode::IoError => return Err(e),
                _ => {}
            }
        }
        let free = total.saturating_sub(used.min(sb.block_count) * bs);
        Ok((free, t!("Container.FreeSourceVolumeCounters")))
    }

    /// The space manager is an ephemeral object; its place is in the chosen checkpoint's mapping blocks
    /// (checkpoint_map_phys_t → cpm_oid == nx_spaceman_oid → cpm_paddr). sm_dev[SD_MAIN].sm_free_count = offset 72.
    /// The ring's size and length come from disk: the ring must be ≤ MAX_DESC_RING_BLOCKS blocks and inside the container,
    /// the length ≤ MAX_DESC_LEN; otherwise `None` (volume counters). Without this a large disk with a corrupt block 0 made
    /// the whole device be scanned in 4 KiB reads (1.8.1; a real Mac disk: 280 blocks, length 2).
    fn try_read_spaceman_free_blocks(&self) -> Result<Option<u64>> {
        let sb = &self.superblock;
        let ring = sb.xp_desc_blocks & !XP_DESC_BLOCKS_NON_CONTIGUOUS;
        if sb.spaceman_oid == 0 || ring == 0 || sb.xp_desc_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS != 0 || sb.xp_desc_len > ring {
            return Ok(None);
        }
        if ring > MAX_DESC_RING_BLOCKS
            || sb.xp_desc_base > sb.block_count
            || u64::from(ring) > sb.block_count - sb.xp_desc_base
            || sb.xp_desc_len > MAX_DESC_LEN
        {
            return Ok(None);
        }
        let bs = self.block_size();
        let r = (|| -> Result<Option<u64>> {
            let mut i = 0u32;
            while i + 1 < sb.xp_desc_len {
                let paddr = sb.xp_desc_base + u64::from((sb.xp_desc_index + i) % ring);
                i += 1;
                let Some(map) = self.reader.try_read_valid_object(paddr, TYPE_CHECKPOINT_MAP)? else { continue };
                let count = bin::u32(&map, 36)? as usize;
                let mut m = 0;
                while m < count && 40 + (m + 1) * 40 <= map.len() {
                    let e = 40 + m * 40;
                    m += 1;
                    if bin::u64(&map, e + 24)? != sb.spaceman_oid {
                        continue;
                    }
                    // The object may span several blocks; the checksum covers all cpm_size bytes
                    let size = bin::u32(&map, e + 8)?;
                    let start = bin::u64(&map, e + 32)?;
                    if size < 128 || u64::from(size) > 64 * u64::from(bs) || size % bs != 0 {
                        return Ok(None);
                    }
                    let mut sm = vec![0u8; size as usize];
                    for k in 0..size / bs {
                        let blk = self.reader.read_block(start + u64::from(k))?;
                        sm[(k * bs) as usize..((k + 1) * bs) as usize].copy_from_slice(&blk);
                    }
                    if !fletcher64::verify(&sm) || bin::u32(&sm, 24)? & OBJECT_TYPE_MASK != TYPE_SPACEMAN {
                        return Ok(None);
                    }
                    return Ok(Some(bin::u64(&sm, 72)?));
                }
            }
            Ok(None)
        })();
        match r {
            Err(e) if e.code == ErrorCode::IoError => Err(e),
            Err(_) => Ok(None),
            Ok(v) => Ok(v),
        }
    }
}

/// Only this container's candidates remain (1.9.1): block 0's nx_uuid when block 0 is valid, otherwise the UUID shared by
/// most candidates (ties: the highest xid). The ring may hold superblocks of another UUID (a reformatted disk, a copied
/// area); with a higher xid they used to be chosen and another container's checkpoint opened. Skipping one newer than ours
/// is warned about (the gate refuses); older ones silently (formatting leftovers are common).
fn keep_own_container(candidates: &mut Vec<NxSuperblock>, block0_uuid: Option<Uuid>, warnings: &mut Vec<String>) {
    if candidates.is_empty() {
        return;
    }
    let own = block0_uuid.unwrap_or_else(|| {
        let mut groups: Vec<(Uuid, usize, u64)> = Vec::new(); // uuid, count, max xid — in first-seen order
        for c in candidates.iter() {
            match groups.iter_mut().find(|g| g.0 == c.uuid) {
                Some(g) => {
                    g.1 += 1;
                    g.2 = g.2.max(c.xid);
                }
                None => groups.push((c.uuid, 1, c.xid)),
            }
        }
        // OrderByDescending(count).ThenByDescending(maxXid).First(): stable, so the first-seen group wins full ties
        let mut best = groups[0];
        for g in &groups[1..] {
            if (g.1, g.2) > (best.1, best.2) {
                best = *g;
            }
        }
        best.0
    });
    let foreign: Vec<(u64, Uuid)> = candidates.iter().filter(|c| c.uuid != own).map(|c| (c.xid, c.uuid)).collect();
    if foreign.is_empty() {
        return;
    }
    candidates.retain(|c| c.uuid == own);
    let newest_own = candidates.iter().map(|c| c.xid).max().unwrap_or(0);
    let newest_foreign = foreign.iter().map(|f| f.0).max().unwrap_or(0);
    if newest_foreign > newest_own {
        warnings.push(t!("Container.ForeignCheckpointSkipped", newest_foreign, foreign[0].1));
    }
}

/// Superblock candidates in the descriptor ring. The ring is read in large consecutive chunks (one I/O per chunk); when a
/// chunk cannot be read its blocks are tried one by one. Reading one by one retries an I/O error once; if it still fails
/// the block is skipped and a WARNING is added (1.9.1: a transient USB error used to skip the newest superblock silently
/// and mount the disk with a stale checkpoint; the warning makes opening for writing refuse, the service logs it). Corrupt
/// blocks or blocks of another type are skipped silently.
fn scan_candidates(
    device: &dyn BlockDevice,
    reader: &ObjectReader,
    start: u64,
    count: u64,
    block_size: u32,
    candidates: &mut Vec<NxSuperblock>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    let bs = block_size as usize;
    let (mut unreadable, mut first_unreadable) = (0u64, 0u64);
    let chunk_blocks = u64::from((CANDIDATE_CHUNK_BYTES / block_size).max(1));
    let mut chunk = vec![0u8; (chunk_blocks.min(count) as usize) * bs];
    let mut first = 0u64;
    while first < count {
        let n = chunk_blocks.min(count - first) as usize;
        let span = &mut chunk[..n * bs];
        let whole = device.read((start + first) * u64::from(block_size), span).is_ok();
        for k in 0..n {
            let paddr = start + first + k as u64;
            let owned;
            let b: &[u8] = if whole {
                &span[k * bs..(k + 1) * bs]
            } else {
                match read_with_retry(reader, paddr) {
                    Ok(Some(v)) => {
                        owned = v;
                        &owned
                    }
                    Ok(None) => {
                        if unreadable == 0 {
                            first_unreadable = paddr;
                        }
                        unreadable += 1;
                        continue;
                    }
                    Err(_) => continue, // this block cannot be used; look at the others
                }
            };
            let ok = fletcher64::verify(b)
                && bin::u32(b, 24).is_ok_and(|t| t & OBJECT_TYPE_MASK == TYPE_NX_SUPERBLOCK)
                && bin::u32(b, 32).is_ok_and(|m| m == NX_MAGIC)
                && bin::u32(b, 36).is_ok_and(|s| s == block_size);
            if ok && let Ok(sb) = NxSuperblock::parse(b, paddr) {
                candidates.push(sb);
            }
        }
        first += chunk_blocks;
    }
    if unreadable > 0 {
        warnings.push(t!("Container.CandidateUnreadable", unreadable, first_unreadable));
    }
    Ok(())
}

/// Reads a block; on an I/O error tries once more, then `None`. Other errors (bounds…) go up.
fn read_with_retry(reader: &ObjectReader, paddr: u64) -> Result<Option<Vec<u8>>> {
    for attempt in 0..2 {
        match reader.read_block(paddr) {
            Ok(b) => return Ok(Some(b)),
            Err(e) if e.code == ErrorCode::IoError => {
                if attempt == 1 {
                    return Ok(None);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

fn validate(sb: &NxSuperblock, reader: &ObjectReader) -> Result<()> {
    if sb.incompatible_features & NX_INCOMPAT_VERSION2 == 0 {
        return Err(ApfsError::new(ErrorCode::Unsupported, t!("Container.OldApfsVersion")));
    }
    if sb.incompatible_features & NX_INCOMPAT_FUSION != 0 {
        return Err(ApfsError::new(ErrorCode::Unsupported, t!("Container.FusionDrive")));
    }
    if sb.block_count > reader.block_count() {
        return Err(ApfsError::corrupt(t!("Container.LargerThanDevice", sb.block_count, reader.block_count())));
    }
    Ok(())
}
