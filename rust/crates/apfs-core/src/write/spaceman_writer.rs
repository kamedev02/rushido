//! The write side of the space manager (kept in memory for a write session). Rules (checked against apfsck and
//! mkapfs/linux-apfs-rw images):
//! * A block freed in transaction T is QUARANTINED during T: it stays used in the bitmap and is given to no allocation;
//!   at T's commit it is marked free in the bitmap (it does not go into the free queue). So blocks the (durable)
//!   checkpoint before T points to are never reused within T; after T is durable they may be. Free-queue records left by
//!   macOS are returned to the bitmap in the session's first transaction. A block allocated and freed in the same
//!   transaction was never durable and is freed at once.
//! * Chunk bitmaps, CIBs and CABs are never changed in place: at commit they are written to a new copy in the internal
//!   pool and the old one goes into the pool's quarantine. The pool's own bitmap is written to the next free slot of its
//!   16-copy ring.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use super::key_order;
use super::mutable_btree::{LoadFn, MutableBTree, NewOidFn};
use super::node_codec::TreeShape;
use crate::btree::BTreeEntry;
use crate::container::checkpoint::{Checkpoint, CheckpointMapping};
use crate::container::constants::*;
use crate::container::object_reader::ObjectReader;
use crate::container::spaceman::{ChunkInfo, SFQ_IP, SFQ_MAIN, Spaceman};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::{bin, fletcher64};

/// Who will write the data of allocated blocks (a volume's oid); `None` for metadata.
pub type DataOwner = Option<u64>;

pub struct SpacemanWriter {
    reader: Arc<ObjectReader>,
    bs: u32,
    /// The space manager object (the copy that is changed).
    raw: Vec<u8>,
    block_count: u64,
    blocks_per_chunk: u32,
    chunks_per_cib: u32,

    chunks: Vec<ChunkInfo>,
    /// Chunk index → bitmap (loaded).
    bitmaps: HashMap<usize, Vec<u8>>,
    dirty_chunks: BTreeSet<usize>,
    cib_addrs: Vec<u64>,
    ip_bitmap: Vec<u8>,
    ip_base: u64,
    ip_block_count: u64,

    /// Allocated in this transaction (freed at once when released; value = who writes its data).
    allocated_this_tx: HashMap<u64, DataOwner>,
    /// Durable blocks released in this transaction (freed at commit): non-overlapping [start, end) ranges with adjacent
    /// ones merged, keyed by start. (Up to C# 1.9.0 one entry per block: deleting a 1 TB file needed ~13 GB.)
    quarantine_main: BTreeMap<u64, u64>,
    quarantine_ip: HashSet<u64>,
    allocated_ip_this_tx: HashSet<u64>,

    fq_ip: MutableBTree,
    fq_main: MutableBTree,
    search_hint: usize,
    /// The pool bitmap differs from its last copy on disk (must go to a new ring slot).
    ip_dirty: bool,
    pub mapping: CheckpointMapping,
    /// Blocks allocated from the main device during the session (tests: what commit allocates ≤ the commit need).
    pub allocated_total: u64,
}

fn entry(e: &BTreeEntry) -> Result<(u64, u64, u64)> {
    let len = if e.value.len() >= 8 { bin::u64(&e.value, 0)? } else { 1 };
    Ok((bin::u64(&e.key, 0)?, bin::u64(&e.key, 8)?, len))
}

fn bit(bm: &[u8], i: u64) -> bool {
    bm[(i >> 3) as usize] & (1 << (i & 7)) != 0
}

fn state_text(used: bool) -> String {
    if used { t!("SmWriter.StateUsed") } else { t!("SmWriter.StateFree") }
}

impl SpacemanWriter {
    /// `new_oid`: gives new free-queue nodes their ephemeral oid (the session's nx_next_oid counter).
    pub fn new(cp: &Arc<Checkpoint>, new_oid: impl Fn() -> u64 + Clone + Send + 'static) -> Result<Self> {
        let reader = cp.reader().clone();
        let bs = reader.block_size();
        let sm = Spaceman::read(cp)?;
        if sm.tier2.block_count != 0 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("SmWriter.FusionSpaceman")));
        }
        if sm.ip_bm_size_in_blocks != 1 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("SmWriter.MultiBlockIpBitmap")));
        }
        if sm.main.cab_count != 0 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("SmWriter.CibUnsupported")));
        }
        let shape = TreeShape {
            subtype: TYPE_SPACEMAN_FREE_QUEUE,
            storage_flag: OBJ_EPHEMERAL,
            fixed_key_size: 16,
            fixed_val_size: 8,
            compare: key_order::free_queue,
            block_size: bs as usize,
        };
        let tree = |oid: u64| -> Result<MutableBTree> {
            let c = cp.clone();
            let load: LoadFn = Box::new(move |oid, _| c.read_ephemeral(oid));
            let f = new_oid.clone();
            let new: NewOidFn = Box::new(f);
            MutableBTree::new(shape, oid, load, Some(new))
        };
        let fq_ip = tree(sm.free_queues[SFQ_IP].tree_oid)?;
        let fq_main = tree(sm.free_queues[SFQ_MAIN].tree_oid)?;
        Ok(Self {
            reader,
            bs,
            raw: sm.raw.clone(),
            block_count: sm.main.block_count,
            blocks_per_chunk: sm.blocks_per_chunk,
            chunks_per_cib: sm.chunks_per_cib,
            chunks: sm.main_chunks()?.to_vec(),
            bitmaps: HashMap::new(),
            dirty_chunks: BTreeSet::new(),
            cib_addrs: sm.main_cib_addresses()?,
            ip_bitmap: sm.read_ip_bitmap()?,
            ip_base: sm.ip_base,
            ip_block_count: sm.ip_block_count,
            allocated_this_tx: HashMap::new(),
            quarantine_main: BTreeMap::new(),
            quarantine_ip: HashSet::new(),
            allocated_ip_this_tx: HashSet::new(),
            fq_ip,
            fq_main,
            search_hint: 0,
            ip_dirty: false,
            mapping: sm.mapping,
            allocated_total: 0,
        })
    }

    pub fn free_queue_ip(&mut self) -> &mut MutableBTree {
        &mut self.fq_ip
    }

    pub fn free_queue_main(&mut self) -> &mut MutableBTree {
        &mut self.fq_main
    }

    /// Free blocks of the main device (not counting the free queues: those cannot be used yet).
    pub fn free_blocks(&self) -> u64 {
        bin::u64(&self.raw, 72).unwrap_or(0)
    }

    fn set_free_blocks(&mut self, v: u64) {
        bin::put_u64(&mut self.raw, 72, v);
    }

    // ---- Start of a transaction: give the blocks earlier transactions released back to the bitmap ----

    /// At the start of a new transaction (xid): every free-queue record (all from older transactions) goes back to the
    /// bitmaps and the queues are emptied.
    pub fn begin_transaction(&mut self, xid: u64) -> Result<()> {
        for e in self.fq_main.scan(&|_| Ok(Ordering::Equal), true)? {
            let (fx, paddr, len) = entry(&e)?;
            if fx >= xid {
                return Err(ApfsError::corrupt(t!("SmWriter.FreeQueueFutureTx")));
            }
            for b in paddr..paddr.saturating_add(len) {
                self.set_main(b, false)?;
            }
            self.fq_main.delete(&e.key)?;
        }
        for e in self.fq_ip.scan(&|_| Ok(Ordering::Equal), true)? {
            let (fx, paddr, len) = entry(&e)?;
            if fx >= xid {
                return Err(ApfsError::corrupt(t!("SmWriter.IpFreeQueueFutureTx")));
            }
            for b in paddr..paddr.saturating_add(len) {
                self.set_ip(b, false)?;
            }
            self.fq_ip.delete(&e.key)?;
        }
        Ok(())
    }

    // ---- Main device ----

    fn chunk_of(&self, paddr: u64) -> Result<usize> {
        let c = (paddr / u64::from(self.blocks_per_chunk)) as usize;
        if c >= self.chunks.len() {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", paddr)));
        }
        Ok(c)
    }

    fn bitmap(&mut self, chunk: usize) -> Result<&mut Vec<u8>> {
        if !self.bitmaps.contains_key(&chunk) {
            let ch = self.chunks[chunk];
            let bm = if ch.bitmap_addr == 0 {
                vec![0u8; self.bs as usize]
            } else {
                self.reader.read_block(ch.bitmap_addr)?
            };
            self.bitmaps.insert(chunk, bm);
        }
        Ok(self.bitmaps.get_mut(&chunk).expect("inserted above"))
    }

    pub fn is_allocated(&mut self, paddr: u64) -> Result<bool> {
        let c = self.chunk_of(paddr)?;
        let b = paddr - self.chunks[c].addr;
        Ok(bit(self.bitmap(c)?, b))
    }

    fn set_main(&mut self, paddr: u64, used: bool) -> Result<()> {
        if paddr >= self.block_count {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", paddr)));
        }
        let c = self.chunk_of(paddr)?;
        let b = paddr - self.chunks[c].addr;
        let bm = self.bitmap(c)?;
        let mask = 1u8 << (b & 7);
        let byte = &mut bm[(b >> 3) as usize];
        if (*byte & mask != 0) == used {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockAlreadyState", paddr, state_text(used))));
        }
        if used {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
        let ch = &mut self.chunks[c];
        ch.free_count = if used { ch.free_count.wrapping_sub(1) } else { ch.free_count + 1 };
        self.dirty_chunks.insert(c);
        let f = self.free_blocks();
        self.set_free_blocks(if used { f.wrapping_sub(1) } else { f + 1 });
        Ok(())
    }

    /// Allocates at most `max_blocks` consecutive free blocks (at least 1); DiskFull when none. `reserve` blocks always
    /// stay free. `data_owner`: the volume that will write the blocks' data (`WriteSession::write_data` allows only it);
    /// `None` for metadata.
    pub fn allocate(&mut self, max_blocks: u64, reserve: u64, data_owner: DataOwner) -> Result<(u64, u64)> {
        if max_blocks == 0 {
            return Err(ApfsError::internal("max_blocks"));
        }
        if self.free_blocks() <= reserve {
            return Err(ApfsError::code_only(ErrorCode::DiskFull));
        }
        let max_blocks = max_blocks.min(self.free_blocks() - reserve);
        let n_chunks = self.chunks.len();
        for pass in 0..n_chunks {
            let c = (self.search_hint + pass) % n_chunks;
            let ch = self.chunks[c];
            if ch.free_count == 0 {
                continue;
            }
            let bm = self.bitmap(c)?;
            let count = u64::from(ch.block_count);
            let Some(i) = next_free(bm, 0, count) else { continue };
            let mut n = 0u64;
            while n < max_blocks && i + n < count && !bit(bm, i + n) {
                n += 1;
            }
            let start = ch.addr + i;
            for b in start..start + n {
                self.set_main(b, true)?;
                self.allocated_this_tx.insert(b, data_owner);
            }
            self.allocated_total += n;
            self.search_hint = c;
            return Ok((start, n));
        }
        Err(ApfsError::code_only(ErrorCode::DiskFull))
    }

    /// In how many runs consecutive [`allocate`](Self::allocate) calls would give `blocks` blocks (nothing changes): the
    /// same order — chunks in turn from the hint chunk, in each chunk the unbroken free runs from the first free bit.
    /// When there are not enough free blocks, the runs found are returned (the caller's space check refuses anyway).
    pub fn count_runs(&mut self, mut blocks: u64) -> Result<u64> {
        let mut runs = 0u64;
        let n_chunks = self.chunks.len();
        let mut pass = 0;
        while pass < n_chunks && blocks > 0 {
            let c = (self.search_hint + pass) % n_chunks;
            pass += 1;
            let ch = self.chunks[c];
            if ch.free_count == 0 {
                continue;
            }
            let count = u64::from(ch.block_count);
            let bm = self.bitmap(c)?;
            let mut i = 0u64;
            while blocks > 0 {
                let Some(f) = next_free(bm, i, count) else { break };
                let mut n = 0u64;
                while n < blocks && f + n < count && !bit(bm, f + n) {
                    n += 1;
                }
                runs += 1;
                blocks -= n;
                i = f + n;
            }
        }
        Ok(runs)
    }

    /// Whether the block was allocated in this transaction (no durable checkpoint points to it yet; it may be changed in
    /// place).
    pub fn is_allocated_this_tx(&self, paddr: u64) -> bool {
        self.allocated_this_tx.contains_key(&paddr)
    }

    /// Whether the block was allocated in this transaction for `owner`'s data.
    pub fn is_data_owned_this_tx(&self, paddr: u64, owner: u64) -> bool {
        matches!(self.allocated_this_tx.get(&paddr), Some(Some(o)) if *o == owner)
    }

    /// Allocates a single block (metadata nodes).
    pub fn allocate_block(&mut self) -> Result<u64> {
        Ok(self.allocate(1, 0, None)?.0)
    }

    /// How many blocks of [start, +count) were allocated in this transaction (nothing changes).
    pub fn count_allocated_this_tx(&self, start: u64, count: u64) -> u64 {
        if count == 0 || self.allocated_this_tx.is_empty() {
            return 0;
        }
        let end = start.saturating_add(count);
        if count <= self.allocated_this_tx.len() as u64 {
            (start..end).filter(|b| self.allocated_this_tx.contains_key(b)).count() as u64
        } else {
            self.allocated_this_tx.keys().filter(|&&b| b >= start && b < end).count() as u64
        }
    }

    /// Releases blocks. Those allocated in this transaction are freed at once; the others are quarantined (stay used in
    /// the bitmap, freed at commit). Quarantine is kept as ranges; releasing a block that is not used, or one already
    /// quarantined (overlapping ranges), means corruption.
    pub fn free(&mut self, paddr: u64, count: u64) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let end = paddr.checked_add(count);
        let end = match end {
            Some(e) if e <= self.block_count => e,
            Some(e) => return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", e - 1))),
            None => return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", paddr))),
        };
        self.require_allocated(paddr, end)?;
        let mut mine: Vec<u64> = if self.allocated_this_tx.is_empty() {
            Vec::new()
        } else if count <= self.allocated_this_tx.len() as u64 {
            (paddr..end).filter(|b| self.allocated_this_tx.contains_key(b)).collect()
        } else {
            self.allocated_this_tx.keys().copied().filter(|&b| b >= paddr && b < end).collect()
        };
        if mine.is_empty() {
            return self.quarantine(paddr, end);
        }
        mine.sort_unstable();
        let mut pos = paddr;
        for b in mine {
            if b > pos {
                self.quarantine(pos, b)?;
            }
            self.allocated_this_tx.remove(&b);
            self.set_main(b, false)?;
            pos = b + 1;
        }
        if pos < end {
            self.quarantine(pos, end)?;
        }
        Ok(())
    }

    /// Every block of [start, end) must be used in the bitmap; otherwise corruption with the first free one.
    fn require_allocated(&mut self, start: u64, end: u64) -> Result<()> {
        let mut p = start;
        while p < end {
            let c = self.chunk_of(p)?;
            let ch = self.chunks[c];
            let chunk_end = end.min(ch.addr + u64::from(ch.block_count));
            if chunk_end <= p {
                return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", p)));
            }
            let bm = self.bitmap(c)?;
            let (mut i, last) = (p - ch.addr, chunk_end - ch.addr);
            while i < last {
                if i & 7 == 0 && i + 8 <= last && bm[(i >> 3) as usize] == 0xFF {
                    i += 8;
                    continue;
                }
                if !bit(bm, i) {
                    return Err(ApfsError::corrupt(t!("SmWriter.FreeingFreeBlock", ch.addr + i)));
                }
                i += 1;
            }
            p = chunk_end;
        }
        Ok(())
    }

    /// Adds [start, end) to the quarantine (merging with adjacent ranges); overlap with a quarantined range is corruption.
    fn quarantine(&mut self, mut start: u64, mut end: u64) -> Result<()> {
        let below = self.quarantine_main.range(..=start).next_back().map(|(&s, &e)| (s, e));
        if let Some((_, be)) = below
            && be > start
        {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockFreedTwice", start)));
        }
        let above = self.quarantine_main.range(start + 1..).next().map(|(&s, &e)| (s, e));
        if let Some((a_s, _)) = above
            && a_s < end
        {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockFreedTwice", a_s)));
        }
        if let Some((bs, be)) = below
            && be == start
        {
            self.quarantine_main.remove(&bs);
            start = bs;
        }
        if let Some((a_s, a_e)) = above
            && a_s == end
        {
            self.quarantine_main.remove(&a_s);
            end = a_e;
        }
        self.quarantine_main.insert(start, end);
        Ok(())
    }

    /// Quarantined ranges (tests).
    pub fn quarantined_ranges(&self) -> usize {
        self.quarantine_main.len()
    }

    /// Frees [start, end) in the main bitmap in bulk (all must be used); chunk and device counters too.
    fn free_range(&mut self, start: u64, end: u64) -> Result<()> {
        let mut p = start;
        while p < end {
            let c = self.chunk_of(p)?;
            let ch = self.chunks[c];
            let chunk_end = end.min(ch.addr + u64::from(ch.block_count));
            if chunk_end <= p {
                return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideContainer", p)));
            }
            let bm = self.bitmap(c)?;
            let (mut i, last) = (p - ch.addr, chunk_end - ch.addr);
            while i < last {
                let byte = &mut bm[(i >> 3) as usize];
                if i & 7 == 0 && i + 8 <= last {
                    if *byte != 0xFF {
                        return Err(ApfsError::corrupt(t!(
                            "SmWriter.BlockAlreadyState",
                            ch.addr + i,
                            t!("SmWriter.StateFree")
                        )));
                    }
                    *byte = 0;
                    i += 8;
                    continue;
                }
                let mask = 1u8 << (i & 7);
                if *byte & mask == 0 {
                    return Err(ApfsError::corrupt(t!(
                        "SmWriter.BlockAlreadyState",
                        ch.addr + i,
                        t!("SmWriter.StateFree")
                    )));
                }
                *byte &= !mask;
                i += 1;
            }
            let n = chunk_end - p;
            self.chunks[c].free_count += n as u32;
            self.dirty_chunks.insert(c);
            let f = self.free_blocks();
            self.set_free_blocks(f + n);
            p = chunk_end;
        }
        Ok(())
    }

    // ---- Internal pool ----

    fn set_ip(&mut self, paddr: u64, used: bool) -> Result<()> {
        if paddr < self.ip_base || paddr >= self.ip_base + self.ip_block_count {
            return Err(ApfsError::corrupt(t!("SmWriter.BlockOutsideIp", paddr)));
        }
        let b = paddr - self.ip_base;
        let mask = 1u8 << (b & 7);
        let byte = &mut self.ip_bitmap[(b >> 3) as usize];
        if (*byte & mask != 0) == used {
            return Err(ApfsError::corrupt(t!("SmWriter.IpBlockAlreadyState", paddr, state_text(used))));
        }
        if used {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
        self.ip_dirty = true;
        Ok(())
    }

    fn allocate_ip(&mut self) -> Result<u64> {
        for i in 0..self.ip_block_count {
            if !bit(&self.ip_bitmap, i) {
                self.set_ip(self.ip_base + i, true)?;
                self.allocated_ip_this_tx.insert(self.ip_base + i);
                return Ok(self.ip_base + i);
            }
        }
        Err(ApfsError::corrupt(t!("SmWriter.IpFull")))
    }

    fn free_ip(&mut self, paddr: u64) -> Result<()> {
        if self.allocated_ip_this_tx.remove(&paddr) {
            self.set_ip(paddr, false)
        } else if !self.quarantine_ip.insert(paddr) {
            Err(ApfsError::corrupt(t!("SmWriter.IpBlockFreedTwice", paddr)))
        } else {
            Ok(())
        }
    }

    // ---- Commit ----

    /// Closes the transaction: the changed chunks' bitmaps and CIBs go to new copies in the internal pool, the pool bitmap
    /// to a new ring slot; the space manager object (ephemeral, written with the checkpoint) is updated. The returned
    /// (address, block) pairs must be written before the first barrier.
    pub fn prepare_commit(&mut self, xid: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut writes = Vec::new();
        let mut dirty_cibs = BTreeSet::new();

        // 0) Quarantined main-device blocks become free (free in this checkpoint; usable from the next transaction)
        for (start, end) in std::mem::take(&mut self.quarantine_main) {
            self.free_range(start, end)?;
        }

        // 1) Chunk bitmaps: to a new internal-pool block
        for c in std::mem::take(&mut self.dirty_chunks) {
            let ch = self.chunks[c];
            let new_bm = self.allocate_ip()?;
            if ch.bitmap_addr != 0 {
                self.free_ip(ch.bitmap_addr)?;
            }
            writes.push((new_bm, self.bitmap(c)?.clone()));
            self.chunks[c].xid = xid;
            self.chunks[c].bitmap_addr = new_bm;
            dirty_cibs.insert(c / self.chunks_per_cib.max(1) as usize);
        }

        // 2) CIBs: to a new internal-pool block
        let addr_offset = bin::u32(&self.raw, 48 + 32)? as usize;
        for ci in dirty_cibs {
            let new_cib = self.allocate_ip()?;
            let old = *self.cib_addrs.get(ci).ok_or_else(|| ApfsError::corrupt(t!("Sm.TooManyChunks")))?;
            self.free_ip(old)?;
            self.cib_addrs[ci] = new_cib;
            writes.push((new_cib, self.build_cib(ci, new_cib, xid)));
            let at = addr_offset + ci * 8;
            if at + 8 > self.raw.len() {
                return Err(ApfsError::corrupt(t!("Sm.ArrayOutside", addr_offset)));
            }
            bin::put_u64(&mut self.raw, at, new_cib);
        }

        // 3) The pool quarantine (old bitmap/CIB copies) becomes free; AFTER the allocations (not reused in this commit)
        for b in std::mem::take(&mut self.quarantine_ip) {
            self.set_ip(b, false)?;
        }
        // The free queues are always empty (emptied in the first transaction): count 0, oldest xid 0
        let n = count_queue(&mut self.fq_main)?;
        self.write_free_queue_info(SFQ_MAIN, n, xid)?;
        let n = count_queue(&mut self.fq_ip)?;
        self.write_free_queue_info(SFQ_IP, n, xid)?;

        // 4) The pool bitmap: a new slot from the head of the ring's free list; the old one to its tail
        if self.ip_dirty {
            writes.push(self.rotate_ip_bitmap(xid)?);
            self.ip_dirty = false;
        }

        self.allocated_this_tx.clear();
        self.allocated_ip_this_tx.clear();
        bin::put_u64(&mut self.raw, 16, xid);
        Ok(writes)
    }

    fn write_free_queue_info(&mut self, which: usize, count: u64, xid: u64) -> Result<()> {
        let o = 200 + which * 40;
        bin::put_u64(&mut self.raw, o, count);
        // Only this transaction's records stay in the queue
        bin::put_u64(&mut self.raw, o + 16, if count == 0 { 0 } else { xid });
        let limit = bin::u16(&self.raw, o + 24)?;
        let tree = if which == SFQ_MAIN { &self.fq_main } else { &self.fq_ip };
        if tree.node_count() > u64::from(limit) {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("SmWriter.TooManyFreed")));
        }
        Ok(())
    }

    fn build_cib(&self, cib_index: usize, paddr: u64, xid: u64) -> Vec<u8> {
        let per = self.chunks_per_cib as usize;
        let first = cib_index * per;
        let count = per.min(self.chunks.len().saturating_sub(first));
        let mut b = vec![0u8; self.bs as usize];
        bin::put_u64(&mut b, 8, paddr);
        bin::put_u64(&mut b, 16, xid);
        bin::put_u32(&mut b, 24, OBJ_PHYSICAL | TYPE_SPACEMAN_CIB);
        bin::put_u32(&mut b, 32, cib_index as u32);
        bin::put_u32(&mut b, 36, count as u32);
        for i in 0..count {
            let ch = &self.chunks[first + i];
            let o = 40 + i * 32;
            bin::put_u64(&mut b, o, ch.xid);
            bin::put_u64(&mut b, o + 8, ch.addr);
            bin::put_u32(&mut b, o + 16, ch.block_count);
            bin::put_u32(&mut b, o + 20, ch.free_count);
            bin::put_u64(&mut b, o + 24, ch.bitmap_addr);
        }
        fletcher64::seal(&mut b);
        b
    }

    fn rotate_ip_bitmap(&mut self, xid: u64) -> Result<(u64, Vec<u8>)> {
        let ring_len = bin::u32(&self.raw, 164)?;
        let ring_base = bin::u64(&self.raw, 168)?;
        let bitmap_off = bin::u32(&self.raw, 328)? as usize;
        let xid_off = bin::u32(&self.raw, 324)? as usize;
        let next_off = bin::u32(&self.raw, 332)? as usize;
        let head = bin::u16(&self.raw, 320)?;
        let tail = bin::u16(&self.raw, 322)?;
        let old = bin::u16(&self.raw, bitmap_off)?;
        let slot = head;
        let raw_len = self.raw.len();
        let pos = |i: u16| -> Result<usize> {
            let p = next_off + usize::from(i) * 2;
            if p + 2 > raw_len {
                return Err(ApfsError::corrupt(t!("Sm.ArrayOutside", next_off)));
            }
            Ok(p)
        };
        if u32::from(slot) >= ring_len || slot == tail || xid_off + 8 > raw_len {
            return Err(ApfsError::corrupt(t!("SmWriter.IpRingNoSlot")));
        }

        let new_head = bin::u16(&self.raw, pos(slot)?)?; // the new slot leaves the list
        let (p_slot, p_tail, p_old) = (pos(slot)?, pos(tail)?, pos(old)?);
        bin::put_u16(&mut self.raw, p_slot, 0xFFFF);
        bin::put_u16(&mut self.raw, p_tail, old); // the old slot goes to the end of the list
        bin::put_u16(&mut self.raw, p_old, 0xFFFF);
        bin::put_u16(&mut self.raw, 320, new_head);
        bin::put_u16(&mut self.raw, 322, old);
        bin::put_u16(&mut self.raw, bitmap_off, slot);
        bin::put_u64(&mut self.raw, xid_off, xid);
        Ok((ring_base + u64::from(slot), self.ip_bitmap.clone()))
    }

    /// The space manager object's (ephemeral) final state; the checkpoint writer computes its checksum.
    pub fn raw_for_checkpoint(&self) -> &[u8] {
        &self.raw
    }
}

fn count_queue(tree: &mut MutableBTree) -> Result<u64> {
    let mut total = 0u64;
    for e in tree.scan(&|_| Ok(Ordering::Equal), true)? {
        total += entry(&e)?.2;
    }
    Ok(total)
}

/// The first free bit from `i` on (`None` when there is none before `count`); full bytes are skipped in bulk.
fn next_free(bm: &[u8], mut i: u64, count: u64) -> Option<u64> {
    while i < count {
        if i & 7 == 0 {
            let from = (i >> 3) as usize;
            let to = (count.div_ceil(8) as usize).min(bm.len());
            let skip = bm.get(from..to)?.iter().position(|&b| b != 0xFF)?;
            i += skip as u64 * 8;
            if i >= count {
                return None;
            }
        }
        if !bit(bm, i) {
            return Some(i);
        }
        i += 1;
    }
    None
}
