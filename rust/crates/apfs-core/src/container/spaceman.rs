//! The space manager (spaceman_phys_t), read-only. It is an ephemeral object: it lives in the checkpoint map and may span
//! several blocks. The main device's blocks are split into chunks; each chunk's bitmap block lives in the internal pool.
//! Chunk infos live in chunk-info blocks (CIB); on very large disks the CIB addresses live in CIB address blocks (CAB).
//! Freed blocks first go into the free queues (separate B-trees for the main device and the internal pool); macOS later
//! returns them to the bitmaps.

use std::cmp::Ordering;
use std::sync::{Arc, Mutex, OnceLock};

use super::checkpoint::{Checkpoint, CheckpointMapping};
use super::constants::*;
use super::object_reader::ObjectReader;
use crate::btree::{BTree, ResolveVirtual};
use crate::error::{ApfsError, Result};
use crate::t;
use crate::util::bin;

/// chunk_info_t: a chunk of the main device and where its bitmap is. `bitmap_addr` 0 means the whole chunk is free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkInfo {
    pub xid: u64,
    pub addr: u64,
    pub block_count: u32,
    pub free_count: u32,
    pub bitmap_addr: u64,
}

/// spaceman_device_t (the main device or Fusion's second tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacemanDevice {
    pub block_count: u64,
    pub chunk_count: u64,
    pub cib_count: u32,
    pub cab_count: u32,
    pub free_count: u64,
    pub addr_offset: u32,
}

/// spaceman_free_queue_t: blocks freed but not yet returned to the bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeQueueInfo {
    pub count: u64,
    pub tree_oid: u64,
    pub oldest_xid: u64,
    pub node_limit: u16,
}

/// A free-queue record: `length` blocks freed in transaction `xid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeQueueEntry {
    pub xid: u64,
    pub paddr: u64,
    pub length: u64,
}

pub const SFQ_IP: usize = 0;
pub const SFQ_MAIN: usize = 1;
pub const SFQ_TIER2: usize = 2;

pub struct Spaceman {
    reader: Arc<ObjectReader>,
    checkpoint: Arc<Checkpoint>,
    pub mapping: CheckpointMapping,
    /// The object's raw bytes (checksum verified).
    pub raw: Vec<u8>,
    pub xid: u64,
    pub block_size: u32,
    pub blocks_per_chunk: u32,
    pub chunks_per_cib: u32,
    pub cibs_per_cab: u32,
    pub main: SpacemanDevice,
    pub tier2: SpacemanDevice,
    pub flags: u32,
    pub ip_bm_tx_multiplier: u32,
    pub ip_block_count: u64,
    pub ip_bm_size_in_blocks: u32,
    pub ip_bm_block_count: u32,
    pub ip_bm_base: u64,
    pub ip_base: u64,
    pub fs_reserve_block_count: u64,
    pub fs_reserve_alloc_count: u64,
    pub free_queues: [FreeQueueInfo; 3],
    pub ip_bm_free_head: u16,
    pub ip_bm_free_tail: u16,
    pub ip_bm_xid_offset: u32,
    pub ip_bitmap_offset: u32,
    pub ip_bm_free_next_offset: u32,
    pub version: u32,
    pub struct_size: u32,
    /// The most chunks the container's block count allows (every CIB/CAB carries at least one chunk).
    max_chunks: u64,
    container_blocks: u64,
    chunks: OnceLock<Vec<ChunkInfo>>,
    cib_chunk_counts: Mutex<Vec<u32>>,
}

fn inside(start: u64, count: u64, blocks: u64) -> bool {
    start <= blocks && count <= blocks - start
}

fn read_device(r: &[u8], o: usize) -> Result<SpacemanDevice> {
    Ok(SpacemanDevice {
        block_count: bin::u64(r, o)?,
        chunk_count: bin::u64(r, o + 8)?,
        cib_count: bin::u32(r, o + 16)?,
        cab_count: bin::u32(r, o + 20)?,
        free_count: bin::u64(r, o + 24)?,
        addr_offset: bin::u32(r, o + 32)?,
    })
}

fn read_free_queue(r: &[u8], o: usize) -> Result<FreeQueueInfo> {
    Ok(FreeQueueInfo {
        count: bin::u64(r, o)?,
        tree_oid: bin::u64(r, o + 8)?,
        oldest_xid: bin::u64(r, o + 16)?,
        node_limit: bin::u16(r, o + 24)?,
    })
}

impl Spaceman {
    pub fn read(checkpoint: &Arc<Checkpoint>) -> Result<Self> {
        let reader = checkpoint.reader().clone();
        let sb = checkpoint.superblock();
        let m = checkpoint.find(sb.spaceman_oid).ok_or_else(|| ApfsError::corrupt(t!("Sm.NotInCheckpoint")))?;
        let raw = checkpoint.read_ephemeral_mapping(&m)?;
        if raw.len() < 344 || bin::u32(&raw, 24)? & OBJECT_TYPE_MASK != TYPE_SPACEMAN {
            return Err(ApfsError::corrupt(t!("Sm.WrongType")));
        }
        let r = &raw;
        let mut sm = Spaceman {
            reader: reader.clone(),
            checkpoint: checkpoint.clone(),
            mapping: m,
            xid: bin::u64(r, 16)?,
            block_size: bin::u32(r, 32)?,
            blocks_per_chunk: bin::u32(r, 36)?,
            chunks_per_cib: bin::u32(r, 40)?,
            cibs_per_cab: bin::u32(r, 44)?,
            main: read_device(r, 48)?,
            tier2: read_device(r, 96)?,
            flags: bin::u32(r, 144)?,
            ip_bm_tx_multiplier: bin::u32(r, 148)?,
            ip_block_count: bin::u64(r, 152)?,
            ip_bm_size_in_blocks: bin::u32(r, 160)?,
            ip_bm_block_count: bin::u32(r, 164)?,
            ip_bm_base: bin::u64(r, 168)?,
            ip_base: bin::u64(r, 176)?,
            fs_reserve_block_count: bin::u64(r, 184)?,
            fs_reserve_alloc_count: bin::u64(r, 192)?,
            free_queues: [read_free_queue(r, 200)?, read_free_queue(r, 240)?, read_free_queue(r, 280)?],
            ip_bm_free_head: bin::u16(r, 320)?,
            ip_bm_free_tail: bin::u16(r, 322)?,
            ip_bm_xid_offset: bin::u32(r, 324)?,
            ip_bitmap_offset: bin::u32(r, 328)?,
            ip_bm_free_next_offset: bin::u32(r, 332)?,
            version: bin::u32(r, 336)?,
            struct_size: bin::u32(r, 340)?,
            max_chunks: u64::MAX,
            container_blocks: u64::MAX,
            chunks: OnceLock::new(),
            cib_chunk_counts: Mutex::new(Vec::new()),
            raw: Vec::new(),
        };
        sm.raw = raw;
        let bs = reader.block_size();
        if sm.block_size != bs || u64::from(sm.blocks_per_chunk) != u64::from(bs) * 8 {
            return Err(ApfsError::corrupt(t!("Sm.SizeInconsistent")));
        }
        // Keep the readers' (full check, writer, dump) allocations and loops bounded by the container's block count: the
        // internal pool and the bitmap ring lie inside the container, the bitmap covers the whole pool and is not much
        // larger than it.
        let blocks = sb.block_count;
        let bits = u64::from(bs) * 8;
        if !inside(sm.ip_base, sm.ip_block_count, blocks)
            || !inside(sm.ip_bm_base, u64::from(sm.ip_bm_block_count), blocks)
            || sm.ip_bm_size_in_blocks > sm.ip_bm_block_count
            || u64::from(sm.ip_bm_size_in_blocks) * bits < sm.ip_block_count
            || u64::from(sm.ip_bm_size_in_blocks) > 2 * sm.ip_block_count.div_ceil(bits) + 1
        {
            return Err(ApfsError::corrupt(t!("Sm.InternalPoolInvalid")));
        }
        sm.max_chunks = blocks.div_ceil(u64::from(sm.blocks_per_chunk));
        sm.container_blocks = blocks;
        Ok(sm)
    }

    pub fn reader(&self) -> &Arc<ObjectReader> {
        &self.reader
    }

    /// An element of a u64 array inside the space manager object (offset from the object's start).
    pub fn array_u64(&self, offset: u32, index: u32) -> Result<u64> {
        bin::u64(&self.raw, self.array_pos(offset, index, 8)?)
    }

    /// An element of a u16 array inside the space manager object.
    pub fn array_u16(&self, offset: u32, index: u32) -> Result<u16> {
        bin::u16(&self.raw, self.array_pos(offset, index, 2)?)
    }

    /// Position of an array element; outside the object means a corrupt disk (apfsck "offset overlaps with structure").
    fn array_pos(&self, offset: u32, index: u32, size: u64) -> Result<usize> {
        let pos = u64::from(offset) + u64::from(index) * size;
        if pos + size > self.raw.len() as u64 {
            return Err(ApfsError::corrupt(t!("Sm.ArrayOutside", offset)));
        }
        Ok(pos as usize)
    }

    /// Chunk count of every CIB, in CIB order (filled while [`main_chunks`](Self::main_chunks) reads; the full check uses it).
    pub fn cib_chunk_counts(&self) -> Vec<u32> {
        self.cib_chunk_counts.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The main device's CIB addresses (through the CABs when there are any), in order.
    pub fn main_cib_addresses(&self) -> Result<Vec<u64>> {
        let dev = self.main;
        if u64::from(dev.cib_count) > self.max_chunks || u64::from(dev.cab_count) > self.max_chunks {
            return Err(ApfsError::corrupt(t!("Sm.TooManyChunks")));
        }
        let mut list = Vec::with_capacity(dev.cib_count.min(1_000_000) as usize);
        if dev.cab_count == 0 {
            for i in 0..dev.cib_count {
                list.push(self.array_u64(dev.addr_offset, i)?);
            }
            return Ok(list);
        }
        for c in 0..dev.cab_count {
            let cab_addr = self.array_u64(dev.addr_offset, c)?;
            let cab = self.reader.read_object(cab_addr, TYPE_SPACEMAN_CAB, 0, None)?;
            if bin::u32(&cab, 32)? != c {
                return Err(ApfsError::corrupt(t!("Sm.CabWrongIndex", cab_addr)));
            }
            let n = bin::u32(&cab, 36)?;
            if 40 + u64::from(n) * 8 > cab.len() as u64 {
                return Err(ApfsError::corrupt(t!("Sm.CabCountTooBig", cab_addr)));
            }
            if list.len() as u64 + u64::from(n) > self.max_chunks {
                return Err(ApfsError::corrupt(t!("Sm.TooManyChunks")));
            }
            for i in 0..n as usize {
                list.push(bin::u64(&cab, 40 + i * 8)?);
            }
        }
        Ok(list)
    }

    /// Every chunk info of the main device, in address order.
    pub fn main_chunks(&self) -> Result<&[ChunkInfo]> {
        if let Some(c) = self.chunks.get() {
            return Ok(c);
        }
        let list = self.read_chunks()?;
        Ok(self.chunks.get_or_init(|| list))
    }

    fn read_chunks(&self) -> Result<Vec<ChunkInfo>> {
        let mut list = Vec::new();
        let cibs = self.main_cib_addresses()?;
        let mut counts = self.cib_chunk_counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.clear();
        for (c, &addr) in cibs.iter().enumerate() {
            let cib = self.reader.read_object(addr, TYPE_SPACEMAN_CIB, 0, None)?;
            if bin::u32(&cib, 32)? as usize != c {
                return Err(ApfsError::corrupt(t!("Sm.CibWrongIndex", addr)));
            }
            let n = bin::u32(&cib, 36)?;
            if 40 + u64::from(n) * 32 > cib.len() as u64 {
                return Err(ApfsError::corrupt(t!("Sm.CibCountTooBig", addr)));
            }
            counts.push(n);
            if list.len() as u64 + u64::from(n) > self.max_chunks {
                return Err(ApfsError::corrupt(t!("Sm.TooManyChunks")));
            }
            for i in 0..n as usize {
                let o = 40 + i * 32;
                let ch = ChunkInfo {
                    xid: bin::u64(&cib, o)?,
                    addr: bin::u64(&cib, o + 8)?,
                    block_count: bin::u32(&cib, o + 16)?,
                    free_count: bin::u32(&cib, o + 20)?,
                    bitmap_addr: bin::u64(&cib, o + 24)?,
                };
                // A chunk's bitmap is a single block: the block count cannot exceed it, and the chunk lies inside the
                // container (the writer allocates from it)
                if ch.block_count > self.blocks_per_chunk
                    || !inside(ch.addr, u64::from(ch.block_count), self.container_blocks)
                {
                    return Err(ApfsError::corrupt(t!("Sm.ChunkInvalid", ch.addr)));
                }
                list.push(ch);
            }
        }
        Ok(list)
    }

    /// A chunk's bitmap (1 bit = 1 block, 1 = in use). All zero when `bitmap_addr` is 0.
    pub fn read_chunk_bitmap(&self, chunk: &ChunkInfo) -> Result<Vec<u8>> {
        if chunk.bitmap_addr == 0 {
            Ok(vec![0u8; self.reader.block_size() as usize])
        } else {
            self.reader.read_block(chunk.bitmap_addr)
        }
    }

    /// Blocks the bitmap shows as free (counting as many bits as the chunk has blocks).
    pub fn count_free(bitmap: &[u8], block_count: u32) -> u32 {
        let mut used = 0u32;
        for i in 0..block_count as usize {
            if bitmap[i >> 3] & (1 << (i & 7)) != 0 {
                used += 1;
            }
        }
        block_count - used
    }

    /// Free blocks counted from all bitmaps.
    pub fn count_free_from_bitmaps(&self) -> Result<u64> {
        let mut free = 0u64;
        for ch in self.main_chunks()? {
            free += u64::from(Self::count_free(&self.read_chunk_bitmap(ch)?, ch.block_count));
        }
        Ok(free)
    }

    /// The internal pool's bitmap (1 bit = 1 pool block). The indices at sm_ip_bitmap_offset point into the bitmap ring.
    pub fn read_ip_bitmap(&self) -> Result<Vec<u8>> {
        let bs = self.block_size as usize;
        let mut bm = vec![0u8; self.ip_bm_size_in_blocks as usize * bs];
        for i in 0..self.ip_bm_size_in_blocks {
            let idx = self.array_u16(self.ip_bitmap_offset, i)?;
            if u32::from(idx) >= self.ip_bm_block_count {
                return Err(ApfsError::corrupt(t!("Sm.IpBitmapIndexOutside")));
            }
            let b = self.reader.read_block(self.ip_bm_base + u64::from(idx))?;
            let at = i as usize * bs;
            bm[at..at + bs].copy_from_slice(&b);
        }
        Ok(bm)
    }

    /// The free queue's records in (sfqk_xid, sfqk_paddr) order. A record without a value is a single block.
    pub fn read_free_queue(&self, which: usize) -> Result<Vec<FreeQueueEntry>> {
        let q = self.free_queues[which];
        if q.tree_oid == 0 {
            return Ok(Vec::new());
        }
        let root = self
            .checkpoint
            .find(q.tree_oid)
            .ok_or_else(|| ApfsError::corrupt(t!("Sm.FreeQueueTreeNotMapped", q.tree_oid)))?;
        let cp = self.checkpoint.clone();
        let resolve: ResolveVirtual = Arc::new(move |oid| match cp.find(oid) {
            Some(m) => Ok((m.paddr, false)),
            None => Err(ApfsError::corrupt(t!("Sm.FreeQueueNodeNotMapped", oid))),
        });
        let tree = BTree::new(self.reader.clone(), root.paddr, TYPE_SPACEMAN_FREE_QUEUE, Some(resolve), false, None)?;
        let mut out = Vec::new();
        tree.scan(&|_| Ok(Ordering::Equal), true, &mut |k, v| {
            if k.len() < 16 {
                return Err(ApfsError::corrupt(t!("Sm.FreeQueueKeyTooShort")));
            }
            let len = if v.len() >= 8 { bin::u64(v, 0)? } else { 1 };
            out.push(FreeQueueEntry { xid: bin::u64(k, 0)?, paddr: bin::u64(k, 8)?, length: len });
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        Ok(out)
    }

    /// Whether a block is in use in the main device's bitmap.
    pub fn is_allocated(&self, paddr: u64) -> Result<bool> {
        let chunk_index = paddr / u64::from(self.blocks_per_chunk);
        let chunks = self.main_chunks()?;
        let ch = chunks
            .get(usize::try_from(chunk_index).unwrap_or(usize::MAX))
            .ok_or_else(|| ApfsError::corrupt(t!("Sm.BlockOutOfRange", paddr)))?;
        if ch.bitmap_addr == 0 {
            return Ok(false);
        }
        let bit = paddr.wrapping_sub(ch.addr);
        let bm = self.read_chunk_bitmap(ch)?;
        let byte = usize::try_from(bit >> 3).ok().and_then(|i| bm.get(i)).copied();
        Ok(byte.is_some_and(|b| b & (1 << (bit & 7)) != 0))
    }
}
