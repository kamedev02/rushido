//! The checkpoint of the chosen container superblock: the mapping blocks in the descriptor ring and the ephemeral objects
//! in the data ring. While reading, macOS's (and apfsck's) validity rules are checked; whatever breaks a rule is written to
//! [`Checkpoint::problems`]. Rules: mapping blocks come right before the superblock, all carry the checkpoint's xid, only
//! the last one is marked LAST; ephemeral objects lie in the data ring from data_index on, without gaps, in mapping order,
//! and end exactly at data_next (they may wrap from the end of the ring to its start); every ephemeral object carries the
//! checkpoint's xid.

use std::collections::HashMap;
use std::sync::Arc;

use super::constants::*;
use super::object_reader::ObjectReader;
use super::superblock::NxSuperblock;
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::{bin, fletcher64};

/// The longest checkpoint (descriptor blocks) the free-space read and the checkpoint check trust (a few blocks on macOS).
pub const MAX_DESC_LEN: u32 = 4096;

/// checkpoint_mapping_t: where an ephemeral object lies in the checkpoint data area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMapping {
    pub ty: u32,
    pub subtype: u32,
    pub size: u32,
    pub fs_oid: u64,
    pub oid: u64,
    pub paddr: u64,
}

impl CheckpointMapping {
    pub fn object_type(&self) -> u32 {
        self.ty & OBJECT_TYPE_MASK
    }
}

/// Owns what it needs (shared reader, copy of the superblock) so writers can keep it for a whole session.
pub struct Checkpoint {
    reader: Arc<ObjectReader>,
    sb: NxSuperblock,
    by_oid: HashMap<u64, CheckpointMapping>,
    pub map_blocks: Vec<u64>,
    pub mappings: Vec<CheckpointMapping>,
    pub problems: Vec<String>,
}

pub const MAP_LAST: u32 = 0x1;
const MAP_HEADER: usize = 40;
const MAP_ENTRY: usize = 40;

/// Physical address of block `i` of the descriptor ring.
pub fn desc_block(sb: &NxSuperblock, i: u32) -> u64 {
    sb.xp_desc_base + u64::from(i % (sb.xp_desc_blocks & !XP_DESC_BLOCKS_NON_CONTIGUOUS))
}

/// Physical address of block `i` of the data ring.
pub fn data_block(sb: &NxSuperblock, i: u32) -> u64 {
    sb.xp_data_base + u64::from(i % sb.xp_data_blocks)
}

impl Checkpoint {
    pub fn read(reader: &Arc<ObjectReader>, sb: &NxSuperblock) -> Result<Self> {
        let mut cp = Self { reader: reader.clone(), sb: sb.clone(), by_oid: HashMap::new(), map_blocks: vec![], mappings: vec![], problems: vec![] };
        cp.parse()?;
        Ok(cp)
    }

    pub fn is_valid(&self) -> bool {
        self.problems.is_empty()
    }

    pub fn find(&self, oid: u64) -> Option<CheckpointMapping> {
        self.by_oid.get(&oid).copied()
    }

    /// I/O errors propagate (the disk may be gone); everything else is recorded as a problem.
    /// Reads the checkpoint of an open container.
    pub fn of(c: &super::ApfsContainer) -> Result<Self> {
        Self::read(c.reader(), c.superblock())
    }

    pub fn superblock(&self) -> &NxSuperblock {
        &self.sb
    }

    pub fn reader(&self) -> &Arc<ObjectReader> {
        &self.reader
    }

    fn parse(&mut self) -> Result<()> {
        let sb = self.sb.clone();
        let sb = &sb;
        let reader = self.reader.clone();
        let reader = &*reader;
        let bs = reader.block_size();
        let desc_blocks = sb.xp_desc_blocks;
        if desc_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS != 0 || sb.xp_data_blocks & XP_DESC_BLOCKS_NON_CONTIGUOUS != 0 {
            self.problems = vec![t!("Cp.NonContiguous")];
            return Ok(());
        }
        if desc_blocks == 0
            || sb.xp_data_blocks == 0
            || sb.xp_desc_index >= desc_blocks
            || sb.xp_data_index >= sb.xp_data_blocks
            || sb.xp_desc_len < 1
            || sb.xp_desc_len > desc_blocks
            || sb.xp_desc_len > MAX_DESC_LEN
            || sb.xp_data_len > sb.xp_data_blocks
            || ((u64::from(sb.xp_desc_index) + u64::from(sb.xp_desc_len)) % u64::from(desc_blocks)) as u32 != sb.xp_desc_next
            || ((u64::from(sb.xp_data_index) + u64::from(sb.xp_data_len)) % u64::from(sb.xp_data_blocks)) as u32
                != sb.xp_data_next
        {
            self.problems = vec![t!("Cp.RingInconsistent")];
            return Ok(());
        }
        // The rings lie inside the device; descriptor length ≤ MAX_DESC_LEN and mapped ephemeral objects ≤ data ring: a
        // corrupt superblock keeps the check bounded by the device size (real length 2–5)
        let bc = reader.block_count();
        if sb.xp_desc_base > bc
            || u64::from(desc_blocks) > bc - sb.xp_desc_base
            || sb.xp_data_base > bc
            || u64::from(sb.xp_data_blocks) > bc - sb.xp_data_base
        {
            self.problems = vec![t!("Cp.RingInconsistent")];
            return Ok(());
        }

        let mut problems = Vec::new();
        let mut maps = Vec::new();
        let mut mappings = Vec::new();

        // The superblock must be the last block of the descriptor range
        let sb_at = desc_block(sb, sb.xp_desc_index + sb.xp_desc_len - 1);
        if sb.paddr != 0 && sb.paddr != sb_at {
            problems.push(t!("Cp.SuperblockNotAtEnd", sb.paddr, sb_at));
        }

        let mut data_idx = sb.xp_data_index;
        let (mut saw_last, mut overflow) = (false, false);
        let mut mapped: u64 = 0;
        let mut i = 0u32;
        while i + 1 < sb.xp_desc_len && !overflow {
            let paddr = desc_block(sb, sb.xp_desc_index + i);
            i += 1;
            maps.push(paddr);
            let b = match reader.read_block(paddr) {
                Ok(b) => b,
                Err(e) if e.code != ErrorCode::IoError => {
                    problems.push(t!("Cp.MapBlockUnreadable", paddr));
                    continue;
                }
                Err(e) => return Err(e),
            };
            if !fletcher64::verify(&b) {
                problems.push(t!("Cp.MapBlockChecksum", paddr));
                continue;
            }
            if bin::u64(&b, 8)? != paddr {
                problems.push(t!("Cp.MapBlockWrongOid", paddr));
            }
            let xid = bin::u64(&b, 16)?;
            if xid != sb.xid {
                problems.push(t!("Cp.MapBlockXid", paddr, xid, sb.xid));
            }
            if bin::u32(&b, 24)? != (OBJ_PHYSICAL | TYPE_CHECKPOINT_MAP) || bin::u32(&b, 28)? != 0 {
                problems.push(t!("Cp.MapBlockWrongType", paddr));
            }
            let (flags, count) = (bin::u32(&b, 32)?, bin::u32(&b, 36)?);
            if flags & !MAP_LAST != 0 {
                problems.push(t!("Cp.MapBlockUnknownFlag", paddr));
            }
            let last = flags & MAP_LAST != 0;
            if last != (i + 1 == sb.xp_desc_len) {
                problems.push(t!("Cp.MapBlockLastMisplaced", paddr));
            }
            saw_last |= last;
            if MAP_HEADER as u64 + u64::from(count) * MAP_ENTRY as u64 > b.len() as u64 {
                problems.push(t!("Cp.MapBlockCountTooBig", paddr));
                continue;
            }
            for k in 0..count as usize {
                let e = MAP_HEADER + k * MAP_ENTRY;
                let m = CheckpointMapping {
                    ty: bin::u32(&b, e)?,
                    subtype: bin::u32(&b, e + 4)?,
                    size: bin::u32(&b, e + 8)?,
                    fs_oid: bin::u64(&b, e + 16)?,
                    oid: bin::u64(&b, e + 24)?,
                    paddr: bin::u64(&b, e + 32)?,
                };
                if bin::u32(&b, e + 12)? != 0 {
                    problems.push(t!("Cp.MappingPadding", m.oid));
                }
                if m.size == 0 || m.size % bs != 0 {
                    problems.push(t!("Cp.MappingSize", m.oid));
                    continue;
                }
                mapped += u64::from(m.size / bs);
                // This checkpoint's ephemeral objects take exactly xp_data_len blocks: a mapping beyond that is corrupt
                // before anything is read (1.9.1; an inflated ~400k mappings × 64 blocks used to read for minutes on USB)
                if mapped > u64::from(sb.xp_data_len) {
                    overflow = true;
                    break;
                }
                if m.paddr != data_block(sb, data_idx) {
                    problems.push(t!("Cp.MappingOrder", m.oid));
                }
                if let std::collections::hash_map::Entry::Vacant(v) = self.by_oid.entry(m.oid) {
                    v.insert(m);
                } else {
                    problems.push(t!("Cp.MappingDuplicate", m.oid));
                }
                mappings.push(m);
                data_idx = ((u64::from(data_idx) + u64::from(m.size / bs)) % u64::from(sb.xp_data_blocks)) as u32;
            }
        }
        if sb.xp_desc_len > 1 && !saw_last {
            problems.push(t!("Cp.NoLastMapBlock"));
        }
        if overflow || data_idx != sb.xp_data_next {
            problems.push(t!("Cp.EphemeralOverlap"));
        }

        // Every ephemeral object must be readable, of the right type and at the checkpoint's xid
        for m in &mappings {
            match self.read_ephemeral_mapping(m) {
                Ok(o) => {
                    if bin::u32(&o, 24)? != m.ty || bin::u32(&o, 28)? != m.subtype {
                        problems.push(t!("Cp.EphemeralTypeMismatch", m.oid));
                    }
                    if bin::u64(&o, 8)? != m.oid {
                        problems.push(t!("Cp.EphemeralWrongOid", m.oid));
                    }
                    let x = bin::u64(&o, 16)?;
                    if x != sb.xid {
                        problems.push(t!("Cp.EphemeralNotLatest", m.oid, x));
                    }
                }
                Err(e) if e.code != ErrorCode::IoError => {
                    problems.push(t!("Cp.EphemeralError", m.oid, e.detail_or_code()));
                }
                Err(e) => return Err(e),
            }
        }

        self.map_blocks = maps;
        self.mappings = mappings;
        self.problems = problems;
        Ok(())
    }

    /// Reads an ephemeral object (it may span several blocks and wrap from the end of the ring to its start) and verifies
    /// its checksum.
    pub fn read_ephemeral_mapping(&self, m: &CheckpointMapping) -> Result<Vec<u8>> {
        let (reader, sb) = (&*self.reader, &self.sb);
        let bs = reader.block_size();
        if m.size == 0 || m.size % bs != 0 || u64::from(m.size) > 64 * u64::from(bs) {
            return Err(ApfsError::corrupt(t!("Cp.EphemeralInvalidSize", m.oid, m.size)));
        }
        if m.paddr < sb.xp_data_base || m.paddr >= sb.xp_data_base + u64::from(sb.xp_data_blocks) {
            return Err(ApfsError::corrupt(t!("Cp.EphemeralOutsideRing", m.oid)));
        }
        let mut buf = vec![0u8; m.size as usize];
        let start = (m.paddr - sb.xp_data_base) as u32;
        for k in 0..m.size / bs {
            let blk = reader.read_block(data_block(sb, start + k))?;
            let at = (k * bs) as usize;
            buf[at..at + bs as usize].copy_from_slice(&blk);
        }
        if !fletcher64::verify(&buf) {
            return Err(ApfsError::new(ErrorCode::ChecksumMismatch, t!("Cp.EphemeralChecksum", m.oid, m.paddr)));
        }
        Ok(buf)
    }

    /// Reads an ephemeral object by oid; corrupt-data error when there is no mapping.
    pub fn read_ephemeral(&self, oid: u64) -> Result<Vec<u8>> {
        let m = self.find(oid).ok_or_else(|| ApfsError::corrupt(t!("Cp.EphemeralNotMapped", oid)))?;
        self.read_ephemeral_mapping(&m)
    }
}
