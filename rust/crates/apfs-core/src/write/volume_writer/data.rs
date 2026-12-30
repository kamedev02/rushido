//! File data. Rules:
//! * Durable data is never changed in place: a written range goes to new blocks and the old blocks are released by
//!   dropping their reference count (a clone's sibling keeps its data). Only blocks allocated in this transaction are
//!   updated in place.
//! * Extents run from 0 without gaps; a hole = an extent with physical address 0. Allocated size = the sum of the extents
//!   (holes included); hole bytes are in the SPARSE_BYTES field and the INODE_IS_SPARSE flag.
//! * Every data block has a physical extent record in the extentref tree (owner = data stream id, reference count).
//! * The bytes of the last block after the end of file are always zero (zeroed on truncation). While a file grows, zeros
//!   are read from the old end to the new one: allocated blocks past the end of file (macOS's preallocation) become a
//!   hole and a dirty last block is rewritten (`plan_stale_zeroing`).
//! * On an encrypted volume (ONEKEY) every data extent carries a crypto_id: a newly written block gets crypto_id = the
//!   physical block it was first written to (macOS's rule); the right part of a split extent gets +k; merging only when
//!   the crypto_ids are consecutive too. Data tweak = crypto_id × (block/512) + unit.

use zeroize::{Zeroize, Zeroizing};

use super::space::{RESIZE_COST, Room, extend_cost, mergeable_pairs, write_cost};
use super::{VolumeHandle, now_ns};
use crate::btree::BTreeEntry;
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;
use crate::volume::records::{Inode, JType, jkey};
use crate::write::records::{self, InodeRecord};

/// An extent in blocks; `phys` 0 = hole. `flags` = the top 8 bits of len_and_flags (on an encrypted volume
/// FEXT_CRYPTO_ID_IS_TWEAK on a data extent); kept on split.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Ext {
    pub start: u64,
    pub blocks: u64,
    pub phys: u64,
    pub crypto: u64,
    pub flags: u8,
}

impl Ext {
    pub fn end(&self) -> u64 {
        self.start + self.blocks
    }

    /// The crypto_id of the extent's k-th block (0 when unencrypted).
    pub fn crypto_at(&self, k: u64) -> u64 {
        if self.crypto == 0 { 0 } else { self.crypto + k }
    }

    /// Both holes, or physically and crypto_id-wise consecutive with the same flags.
    pub fn mergeable_with(&self, r: &Ext) -> bool {
        self.end() == r.start
            && ((self.phys == 0 && r.phys == 0)
                || (self.phys != 0
                    && r.phys == self.phys + self.blocks
                    && r.crypto == self.crypto_at(self.blocks)
                    && r.flags == self.flags))
    }
}

/// A physical extent record (extentref tree).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Phys {
    pub start: u64,
    pub blocks: u64,
    pub owner: u64,
    pub refcnt: i32,
    pub kind: u8,
}

impl Phys {
    pub fn end(&self) -> u64 {
        self.start + self.blocks
    }
}

/// FEXT_CRYPTO_ID_IS_TWEAK: the crypto_id field is a tweak (macOS puts it on every data extent of a ONEKEY volume).
pub const FEXT_CRYPTO_ID_IS_TWEAK: u8 = 0x1;

/// Extension zeroing. macOS may allocate blocks past the end of file (preallocation); their content was never zeroed
/// (another, deleted file's data). When the file grows that area becomes visible: full blocks after the old end become a
/// hole (blocks released, no write); when the old last block is partly used and the bytes after the end are not zero,
/// that block is written to a new block with its tail zeroed.
pub(super) struct StalePlan {
    hole_from: u64,
    hole_to: u64,
    tail_block: u64,
    tail: Option<Zeroizing<Vec<u8>>>,
    cost: super::OpCost,
    data_blocks: u64,
}

impl VolumeHandle<'_> {
    /// The crypto_id of a newly written data block: its physical address on an encrypted volume, 0 otherwise.
    fn new_crypto_id(&self, phys: u64) -> u64 {
        if self.w.crypto.is_none() { 0 } else { phys }
    }

    /// The flags of a newly written data extent.
    fn new_extent_flags(&self) -> u8 {
        if self.w.crypto.is_none() { 0 } else { FEXT_CRYPTO_ID_IS_TWEAK }
    }

    /// The default crypto_id of new files on an encrypted volume: CRYPTO_SW_ID (4 on macOS ONEKEY volumes).
    fn new_default_crypto_id(&self) -> u64 {
        if self.w.crypto.is_none() { 0 } else { 4 }
    }

    pub(super) fn load_extents(&self, stream_id: u64) -> Result<Vec<Ext>> {
        let bs = self.bs();
        let mut list = Vec::new();
        for e in self.fs_scan(stream_id, JType::FileExtent)? {
            let logical = bin::u64(&e.key, 8)?;
            let lf = bin::u64(&e.value, 0)?;
            let len = lf & 0x00FF_FFFF_FFFF_FFFF;
            if logical % bs != 0 || len % bs != 0 || len == 0 {
                return Err(ApfsError::corrupt(t!("VolWriter.UnalignedExtent", stream_id)));
            }
            let (phys, crypto) = (bin::u64(&e.value, 8)?, bin::u64(&e.value, 16)?);
            if self.w.crypto.is_none() && crypto != 0 {
                return Err(ApfsError::new(ErrorCode::Unsupported, t!("VolWriter.EncryptedExtentOnPlain")));
            }
            if self.w.crypto.is_some() && phys != 0 && crypto == 0 {
                return Err(ApfsError::corrupt(t!("VolWriter.ExtentWithoutCryptoId", stream_id)));
            }
            list.push(Ext {
                start: logical / bs,
                blocks: len / bs,
                phys,
                crypto: if phys == 0 { 0 } else { crypto },
                flags: (lf >> 56) as u8,
            });
        }
        Ok(list)
    }

    fn put_extent(&mut self, stream_id: u64, x: Ext) -> Result<()> {
        let bs = self.bs();
        self.fs_put(
            records::file_extent_key(stream_id, x.start * bs),
            Some(records::file_extent_val(x.blocks * bs, x.phys, x.crypto, x.flags)),
        )
    }

    pub(super) fn delete_extent(&mut self, stream_id: u64, x: Ext) -> Result<()> {
        let bs = self.bs();
        self.fs_delete(&records::file_extent_key(stream_id, x.start * bs)).map(|_| ())
    }

    // ---- Physical extent records (extentref tree) ----

    /// Physical extent records crossing [start, start+n), in address order.
    pub(super) fn phys_overlapping(&mut self, start: u64, n: u64) -> Result<Vec<Phys>> {
        let floor = self.w.ext_ref.floor(&records::phys_ext_key(start))?;
        let from = match floor {
            Some(f) => jkey::obj_id(&f.key)?,
            None => start,
        };
        let end = start.saturating_add(n);
        let found: Vec<BTreeEntry> = self.w.ext_ref.scan(
            &|k| {
                let id = jkey::obj_id(k)?;
                Ok(if id < from {
                    std::cmp::Ordering::Less
                } else if id >= end {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                })
            },
            false,
        )?;
        let mut list = Vec::new();
        for e in found {
            let lk = bin::u64(&e.value, 0)?;
            let p = Phys {
                start: jkey::obj_id(&e.key)?,
                blocks: lk & 0x0FFF_FFFF_FFFF_FFFF,
                owner: bin::u64(&e.value, 8)?,
                refcnt: bin::i32(&e.value, 16)?,
                kind: (lk >> 60) as u8,
            };
            if p.end() > start {
                list.push(p);
            }
        }
        Ok(list)
    }

    fn put_phys(&mut self, p: Phys) -> Result<()> {
        self.w.ext_ref.put(records::phys_ext_key(p.start), Some(records::phys_ext_val(p.blocks, p.owner, p.refcnt, p.kind)))
    }

    /// A record with reference count 1 for newly allocated data blocks (merged with an adjacent record of the same
    /// owner).
    fn add_phys(&mut self, start: u64, n: u64, owner: u64) -> Result<()> {
        let mut p = Phys { start, blocks: n, owner, refcnt: 1, kind: records::PE_KIND_NEW };
        if start > 0
            && let [left] = self.phys_overlapping(start - 1, 1)?.as_slice()
            && left.end() == start
            && left.owner == owner
            && left.refcnt == 1
            && left.kind == p.kind
        {
            self.w.ext_ref.delete(&records::phys_ext_key(left.start))?;
            p.start = left.start;
            p.blocks = left.blocks + n;
        }
        self.put_phys(p)
    }

    /// Drops the reference count of blocks [start, start+n) by one, splitting records as needed. Blocks whose count
    /// reaches 0 are released.
    pub(super) fn dec_ref(&mut self, start: u64, n: u64) -> Result<()> {
        let end = start + n;
        let mut covered = 0;
        for p in self.phys_overlapping(start, n)? {
            self.w.ext_ref.delete(&records::phys_ext_key(p.start))?;
            let (a, b) = (p.start.max(start), p.end().min(end));
            covered += b - a;
            if p.start < a {
                self.put_phys(Phys { blocks: a - p.start, ..p })?;
            }
            if b < p.end() {
                self.put_phys(Phys { start: b, blocks: p.end() - b, ..p })?;
            }
            if p.refcnt > 1 {
                self.put_phys(Phys { start: a, blocks: b - a, refcnt: p.refcnt - 1, ..p })?;
            } else {
                self.free_data(a, b - a)?;
            }
        }
        if covered != n {
            return Err(ApfsError::corrupt(t!("VolWriter.PhysExtentMissing", start, n)));
        }
        Ok(())
    }

    fn alloc_data(&mut self, max_blocks: u64) -> Result<(u64, u64)> {
        let reserve = self.reserve_blocks();
        let r = self.s.allocate_data(self.w.oid, max_blocks, reserve)?;
        super::add_alloc(&mut self.w.apsb, r.1 as i64);
        Ok(r)
    }

    fn free_data(&mut self, start: u64, n: u64) -> Result<()> {
        self.s.spaceman.free(start, n)?;
        super::add_alloc(&mut self.w.apsb, -(n as i64));
        Ok(())
    }

    /// The end of the unbroken stretch of a [blk, last) write that goes to new blocks: the first block allocated in this
    /// transaction (written in place) or `last`. Allocation goes stretch by stretch: the blocks allocated match exactly
    /// what the check counted (`new_blocks_plan`).
    fn segment_end(&self, exts: &[Ext], blk: u64, last: u64) -> u64 {
        for x in exts {
            // sorted by start, non-overlapping: the first block found is the smallest
            if x.phys == 0 || x.end() <= blk + 1 || x.start >= last {
                continue;
            }
            for b in x.start.max(blk + 1)..x.end().min(last) {
                if self.s.spaceman.is_allocated_this_tx(x.phys + (b - x.start)) {
                    return b;
                }
            }
        }
        last
    }

    // ---- Replacing a range in the extent list ----

    /// Replaces logical [start, start+n) with `phys` (0 = hole). The range's old physical blocks are released (reference
    /// dropped). When the range is past the allocated end, a hole goes in between. Neighbouring extents are merged.
    fn replace_range(&mut self, stream_id: u64, exts: &mut Vec<Ext>, start: u64, n: u64, phys: u64, crypto: u64) -> Result<()> {
        let end = start + n;
        let alloc_end = exts.last().map_or(0, Ext::end);
        let mut result = Vec::with_capacity(exts.len() + 3);
        for &x in exts.iter() {
            if x.end() <= start || x.start >= end {
                result.push(x);
                continue;
            }
            self.delete_extent(stream_id, x)?;
            if x.start < start {
                let left = Ext { blocks: start - x.start, ..x };
                result.push(left);
                self.put_extent(stream_id, left)?;
            }
            let (a, b) = (x.start.max(start), x.end().min(end));
            if x.phys != 0 {
                self.dec_ref(x.phys + (a - x.start), b - a)?;
            }
            if end < x.end() {
                let right = Ext {
                    start: end,
                    blocks: x.end() - end,
                    phys: if x.phys == 0 { 0 } else { x.phys + (end - x.start) },
                    crypto: x.crypto_at(end - x.start),
                    flags: x.flags,
                };
                result.push(right);
                self.put_extent(stream_id, right)?;
            }
        }
        if start > alloc_end {
            let gap = Ext { start: alloc_end, blocks: start - alloc_end, ..Default::default() };
            result.push(gap);
            self.put_extent(stream_id, gap)?;
        }
        let nw = Ext {
            start,
            blocks: n,
            phys,
            crypto: if phys == 0 { 0 } else { crypto },
            flags: if phys == 0 { 0 } else { self.new_extent_flags() },
        };
        result.push(nw);
        result.sort_by_key(|e| e.start);
        self.put_extent(stream_id, nw)?;
        if phys != 0 {
            self.add_phys(phys, n, stream_id)?;
        }

        // Merge with neighbours (both holes, or physically consecutive; on an encrypted volume crypto_ids consecutive)
        let mut i = result.len();
        while i > 1 {
            i -= 1;
            let (l, r) = (result[i - 1], result[i]);
            if !l.mergeable_with(&r) {
                continue;
            }
            self.delete_extent(stream_id, l)?;
            self.delete_extent(stream_id, r)?;
            let m = Ext { blocks: l.blocks + r.blocks, ..l };
            self.put_extent(stream_id, m)?;
            result[i - 1] = m;
            result.remove(i);
        }
        *exts = result;
        Ok(())
    }

    /// Cuts the logical block range from its end (everything after `new_end` is released).
    fn truncate_extents(&mut self, stream_id: u64, exts: &mut Vec<Ext>, new_end: u64) -> Result<()> {
        while let Some(&x) = exts.last() {
            if x.end() <= new_end {
                break;
            }
            self.delete_extent(stream_id, x)?;
            let keep = new_end.saturating_sub(x.start);
            if x.phys != 0 {
                self.dec_ref(x.phys + keep, x.blocks - keep)?;
            }
            if keep > 0 {
                let i = exts.len() - 1;
                exts[i] = Ext { blocks: keep, ..x };
                self.put_extent(stream_id, exts[i])?;
                break;
            }
            exts.pop();
        }
        Ok(())
    }

    // ---- The inode's data stream fields ----

    pub(super) fn update_stream(&mut self, id: u64, mut ino: InodeRecord, size: u64, exts: &[Ext]) -> Result<()> {
        let bs = self.bs();
        let alloced = exts.last().map_or(0, Ext::end) * bs;
        let sparse: u64 = exts.iter().filter(|x| x.phys == 0).map(|x| x.blocks * bs).sum();
        let old = ino.find(records::XT_DSTREAM).map(|f| f.data.clone());
        let field = |o: usize| old.as_ref().and_then(|d| bin::u64(d, o).ok());
        let (written, read) = (field(24).unwrap_or(0), field(32).unwrap_or(0));
        let default_crypto = match &old {
            None => self.new_default_crypto_id(),
            Some(_) => field(16).unwrap_or(0), // the existing value is kept
        };
        ino.set(records::XT_DSTREAM, records::XF_SYSTEM_FIELD, records::dstream(size, alloced, default_crypto, written, read));
        if sparse > 0 {
            ino.set(
                records::XT_SPARSE_BYTES,
                records::XF_SYSTEM_FIELD | records::XF_CHILDREN_INHERIT,
                sparse.to_le_bytes().to_vec(),
            );
            ino.internal_flags |= records::INODE_IS_SPARSE;
        } else {
            ino.remove(records::XT_SPARSE_BYTES);
            ino.internal_flags &= !records::INODE_IS_SPARSE;
        }
        // The file data stream's reference record (when the stream is first created)
        let ds_key = records::key(ino.private_id, JType::DstreamId, 0);
        if self.fs_get(&ds_key)?.is_none() {
            self.fs_put(ds_key, Some(records::dstream_id_val(1)))?;
        }
        let now = now_ns();
        if !self.w.keep_mod_time {
            ino.mod_ns = now;
        }
        ino.change_ns = now;
        self.put_inode(id, &ino)?;
        self.touch();
        Ok(())
    }

    fn mutate_content(&mut self, keep_mod_time: bool, change: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        self.mutate(|h| {
            h.w.keep_mod_time = keep_mod_time;
            let r = change(h);
            h.w.keep_mod_time = false;
            r
        })
    }

    // ---- Past the old end of file on extension ----

    /// In the check phase (nothing changes): the plan for the old area that becomes visible as a file of `size` bytes
    /// grows; `None` when there is nothing to zero. `up_to`: the end (block) of the area the operation does not rewrite
    /// itself (the new block count when growing the size; the first block of a write — that block is put into the buffer
    /// reading zeros after the end of file).
    fn plan_stale_zeroing(&mut self, exts: &[Ext], size: u64, up_to: u64) -> Result<Option<StalePlan>> {
        let bs = self.bs();
        let alloc_end = exts.last().map_or(0, Ext::end);
        let hole_from = size.div_ceil(bs);
        let hole_to = up_to.min(alloc_end);
        let punch = hole_to > hole_from && exts.iter().any(|x| x.phys != 0 && x.end() > hole_from && x.start < hole_to);
        let tail_block = size / bs;
        let mut tail = None;
        if size % bs != 0
            && tail_block < up_to
            && let Some(t) = exts.iter().find(|x| x.phys != 0 && x.start <= tail_block && tail_block < x.end())
        {
            let mut block = Zeroizing::new(vec![0u8; bs as usize]);
            self.s.reader.read_blocks(t.phys + (tail_block - t.start), 0, &mut block)?;
            if let Some(c) = &self.w.crypto {
                c.decrypt_data(&mut block, t.crypto_at(tail_block - t.start), 0)?;
            }
            let after = &mut block[(size % bs) as usize..];
            if after.iter().any(|&b| b != 0) {
                after.fill(0);
                tail = Some(block);
            }
        }
        if !punch && tail.is_none() {
            return Ok(None);
        }
        let mut cost = super::OpCost::default();
        let mut data = 0;
        if punch {
            let o = self.overlap(exts, hole_from, hole_to)?;
            cost += write_cost(1, o, mergeable_pairs(exts));
        }
        if tail.is_some() {
            let (blocks, runs) = self.new_blocks_plan(exts, tail_block, tail_block + 1)?;
            // The rewrite's replace_range merges every mergeable pair of the list; not counted when the hole already did
            let o = self.overlap(exts, tail_block, tail_block + 1)?;
            cost += write_cost(runs + 1, o, if punch { 0 } else { mergeable_pairs(exts) });
            data = blocks;
        }
        Ok(Some(StalePlan {
            hole_from,
            hole_to: if punch { hole_to } else { hole_from },
            tail_block,
            tail,
            cost,
            data_blocks: data,
        }))
    }

    /// The plan of `plan_stale_zeroing` in the change phase: the hole, then the last block (the size does not change
    /// yet).
    fn apply_stale_zeroing(&mut self, id: u64, stream_id: u64, exts: &mut Vec<Ext>, p: StalePlan, size: u64) -> Result<()> {
        if p.hole_to > p.hole_from {
            self.replace_range(stream_id, exts, p.hole_from, p.hole_to - p.hole_from, 0, 0)?;
        }
        if let Some(tail) = p.tail {
            self.replace_blocks(id, stream_id, exts, p.tail_block, &tail, size)?;
        }
        Ok(())
    }

    pub(super) fn require_writable_file(&self, id: u64) -> Result<InodeRecord> {
        let ino = self.get_inode(id)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, format!("inode {id}")))?;
        if ino.mode & Inode::MODE_TYPE_MASK != Inode::MODE_REGULAR {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.NotAFile")));
        }
        // The flag would stay: the Mac could download the cloud's version over the change
        if ino.bsd_flags & Inode::BSD_FLAG_DATALESS != 0 {
            return Err(ApfsError::content_not_on_disk());
        }
        if ino.bsd_flags & Inode::BSD_FLAG_COMPRESSED != 0 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("VolWriter.CompressedReadOnly")));
        }
        if self.is_cloned(&ino)? {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("VolWriter.ClonedReadOnly")));
        }
        Ok(ino)
    }

    // ---- Public operations ----

    /// Whether the file's content cannot be changed in this version (cloud-only, compressed by macOS, or a clone; as in
    /// `require_writable_file`, query only). Rename, delete, times and the hidden flag are allowed on these files too.
    pub fn is_content_read_only(&self, id: u64) -> Result<bool> {
        let Some(ino) = self.get_inode(id)? else { return Ok(false) };
        Ok(ino.mode & Inode::MODE_TYPE_MASK == Inode::MODE_REGULAR
            && (ino.bsd_flags & (Inode::BSD_FLAG_COMPRESSED | Inode::BSD_FLAG_DATALESS) != 0 || self.is_cloned(&ino)?))
    }

    /// The file's visible size (the session's current view).
    pub fn get_size(&self, id: u64) -> Result<u64> {
        Ok(self.get_inode(id)?.and_then(|i| i.dstream()).map_or(0, |d| d.0))
    }

    /// Tests: imitates macOS's preallocation (F_PREALLOCATE) — the file's size becomes `size`, its blocks and their
    /// content stay (allocated size unchanged; bytes past the end of file are not zeroed). Not used by product code.
    pub fn set_size_keeping_blocks(&mut self, id: u64, size: u64) -> Result<()> {
        let ino = self.require_writable_file(id)?;
        let exts = self.load_extents(ino.private_id)?;
        if size > exts.last().map_or(0, Ext::end) * self.bs() {
            return Err(ApfsError::internal("size"));
        }
        self.ensure_space(Room::Metadata, RESIZE_COST, 0, 0)?;
        self.mutate(|h| {
            let ino = h.get_inode(id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
            h.update_stream(id, ino, size, &exts)
        })
    }

    /// Tests: imitates macOS's inline (embedded) xattr — a `name` record of `length` bytes with an XATTR_DATA_EMBEDDED
    /// value on `id` (a big record exercises B-tree splitting). Product code does not write xattrs.
    pub fn set_embedded_xattr_for_test(&mut self, id: u64, name: &str, length: usize) -> Result<()> {
        if self.get_inode(id)?.is_none() {
            return Err(ApfsError::new(ErrorCode::NotFound, format!("inode {id}")));
        }
        let key = records::xattr_key(id, name);
        let mut val = vec![0u8; 4 + length];
        bin::put_u16(&mut val, 0, records::XATTR_DATA_EMBEDDED);
        bin::put_u16(&mut val, 2, length as u16);
        for i in 0..length {
            val[4 + i] = b'a' + (i % 26) as u8;
        }
        let cost = super::OpCost::new(1, 1, 1, (key.len() + val.len() + 8) as u64);
        self.ensure_space(Room::Metadata, cost, 0, 0)?;
        self.mutate(|h| {
            h.fs_put(key, Some(val))?;
            h.touch();
            Ok(())
        })
    }

    /// Reads from the file (holes read as zero); returns the bytes read. A size beyond what is allocated is an error, as in
    /// the reader: no zeros are made up.
    pub fn read(&self, id: u64, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        let ino = self.get_inode(id)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, format!("inode {id}")))?;
        let size = ino.dstream().map_or(0, |d| d.0);
        if offset >= size {
            return Ok(0);
        }
        let bs = self.bs();
        let n = (buffer.len() as u64).min(size - offset) as usize;
        let exts = self.load_extents(ino.private_id)?;
        let covered = exts.last().map_or(0, Ext::end) * bs;
        if offset + n as u64 > covered {
            return Err(ApfsError::corrupt(t!("Volume.DataBeyondAllocation", size, covered)));
        }
        buffer[..n].fill(0);
        for x in exts {
            let (xs, xe) = (x.start * bs, x.end() * bs);
            let (a, b) = (xs.max(offset), xe.min(offset + n as u64));
            if a >= b || x.phys == 0 {
                continue;
            }
            let dst = &mut buffer[(a - offset) as usize..(b - offset) as usize];
            match &self.w.crypto {
                None => self.s.reader.read_blocks(x.phys, a - xs, dst)?,
                Some(c) => {
                    // Encrypted: read the covering blocks, decrypt with the block's crypto_id, copy the wanted part
                    let (k0, k1) = ((a - xs) / bs, (b - xs).div_ceil(bs));
                    let mut blocks = Zeroizing::new(vec![0u8; ((k1 - k0) * bs) as usize]);
                    self.s.reader.read_blocks(x.phys + k0, 0, &mut blocks)?;
                    c.decrypt_data(&mut blocks, x.crypto_at(k0), 0)?;
                    let from = (a - xs - k0 * bs) as usize;
                    dst.copy_from_slice(&blocks[from..from + dst.len()]);
                }
            }
        }
        Ok(n)
    }

    /// Writes to the file (extending it when needed). Partial first/last blocks are completed with the existing content;
    /// the blocks go to new blocks through `replace_blocks`. The new blocks needed are compared with the free space first
    /// (DiskFull with nothing changed when they do not fit). `keep_mod_time`: the modification time does not change (the
    /// change time is still "now") — on Windows, once a handle's write time is set explicitly, later writes through that
    /// handle do not update it (NTFS).
    pub fn write(&mut self, id: u64, offset: u64, data: &[u8], keep_mod_time: bool) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        // Check (nothing changes; see mutate)
        let ino = self.require_writable_file(id)?;
        let max = self.max_file_size();
        if offset > max || data.len() as u64 > max - offset {
            self.require_within_max_size(u64::MAX)?;
        }
        let ino = self.with_own_stream_id(id, ino)?;
        let bs = self.bs();
        let size = ino.dstream().map_or(0, |d| d.0);
        let end = offset + data.len() as u64;
        let (first, last) = (offset / bs, end.div_ceil(bs));
        let mut buf = Zeroizing::new(vec![0u8; ((last - first) * bs) as usize]);
        let read_first = offset % bs != 0 && first * bs < size;
        if read_first {
            self.read(id, first * bs, &mut buf[..bs as usize])?;
        }
        if end % bs != 0 && (last - 1) * bs < size && !(last - 1 == first && read_first) {
            let at = ((last - 1 - first) * bs) as usize;
            self.read(id, (last - 1) * bs, &mut buf[at..at + bs as usize])?;
        }
        let at = (offset - first * bs) as usize;
        buf[at..at + data.len()].copy_from_slice(data);
        let mut exts = self.load_extents(ino.private_id)?;
        let (mut new_blocks, runs) = self.new_blocks_plan(&exts, first, last)?;
        let o = self.overlap(&exts, first, last)?;
        let mut cost = write_cost(runs, o, mergeable_pairs(&exts));
        // Writing past the end of file: the old area in between must read as zero
        let stale = if end > size { self.plan_stale_zeroing(&exts, size, first)? } else { None };
        if let Some(st) = &stale {
            cost += st.cost;
            new_blocks += st.data_blocks;
        }
        let room = if new_blocks > 0 { Room::Data } else { Room::Metadata };
        self.ensure_space(room, cost, new_blocks, 0)?;
        let stream = ino.private_id;
        self.mutate_content(keep_mod_time, move |h| {
            if let Some(st) = stale {
                h.apply_stale_zeroing(id, stream, &mut exts, st, size)?;
            }
            h.replace_blocks(id, stream, &mut exts, first, &buf, size.max(end))
        })
    }

    /// Replaces the content of logical blocks [first, first + buf/block) with `buf` (whole blocks) and sets the size to
    /// `new_size`. Blocks allocated in this transaction are written in place, the others to new blocks. Change phase: the
    /// caller must have checked the new block need (`ensure_space`, `new_blocks_plan`); `exts` is the stream's current
    /// extent list (updated in place).
    fn replace_blocks(&mut self, id: u64, stream_id: u64, exts: &mut Vec<Ext>, first: u64, buf: &[u8], new_size: u64) -> Result<()> {
        let bs = self.bs();
        let last = first + buf.len() as u64 / bs;
        let (mut blk, mut pos) = (first, 0usize);
        let crypto = self.w.crypto.clone();
        let owner = self.w.oid;
        while blk < last {
            let in_place = exts
                .iter()
                .find(|x| {
                    x.phys != 0
                        && x.start <= blk
                        && blk < x.end()
                        && self.s.spaceman.is_allocated_this_tx(x.phys + (blk - x.start))
                })
                .copied();
            if let Some(ip) = in_place {
                let mut run = 1;
                while blk + run < last.min(ip.end()) && self.s.spaceman.is_allocated_this_tx(ip.phys + (blk + run - ip.start)) {
                    run += 1;
                }
                let len = (run * bs) as usize;
                self.s.write_data(owner, crypto.as_deref(), ip.phys + (blk - ip.start), &buf[pos..pos + len], ip.crypto_at(blk - ip.start))?;
                blk += run;
                pos += len;
                continue;
            }
            let want = self.segment_end(exts, blk, last) - blk;
            let (p, cnt) = self.alloc_data(want)?;
            let len = (cnt * bs) as usize;
            let cid = self.new_crypto_id(p);
            self.s.write_data(owner, crypto.as_deref(), p, &buf[pos..pos + len], cid)?;
            self.replace_range(stream_id, exts, blk, cnt, p, cid)?;
            blk += cnt;
            pos += len;
        }
        let ino = self.get_inode(id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
        self.update_stream(id, ino, new_size, exts)
    }

    /// Changes the file size: truncation releases the trailing blocks and zeroes the rest of the last block; extension
    /// adds a hole. The zeroed last partial block on truncation is written to a new block: that block is checked first
    /// (DiskFull with nothing changed on a full disk). Cut blocks allocated in this transaction free at once and count
    /// towards that block. A truncation that frees space may use the reserve, a sparse extension only grows metadata.
    /// `keep_mod_time`: see [`write`](Self::write).
    pub fn set_size(&mut self, id: u64, new_size: u64, keep_mod_time: bool) -> Result<()> {
        // Check (nothing changes; see mutate)
        let ino = self.require_writable_file(id)?;
        self.require_within_max_size(new_size)?;
        let size = ino.dstream().map_or(0, |d| d.0);
        if new_size == size && ino.dstream().is_some() {
            return Ok(());
        }
        let ino = self.with_own_stream_id(id, ino)?;
        let bs = self.bs();
        let mut exts = self.load_extents(ino.private_id)?;
        let alloc_end = exts.last().map_or(0, Ext::end);
        let new_blocks = new_size.div_ceil(bs);

        let mut room = if new_size < size { Room::Release } else { Room::Metadata };
        let mut cost = RESIZE_COST;
        let mut credit = 0;
        if new_blocks < alloc_end {
            cost = self.truncate_cost(id, ino.private_id, &exts, new_blocks)?;
            room = Room::Release;
            for x in &exts {
                if x.phys == 0 || x.end() <= new_blocks {
                    continue;
                }
                let from = x.start.max(new_blocks);
                credit += self.s.spaceman.count_allocated_this_tx(x.phys + (from - x.start), x.end() - from);
            }
        } else if new_blocks > alloc_end {
            cost = extend_cost(mergeable_pairs(&exts));
        }

        // On truncation the bytes of the last partial block after the end of file must be zeroed (so they do not show
        // after a later extension). A hole block is zero already. Its content (up to the new end) is read before the
        // change.
        let last_block = new_size / bs;
        let mut tail: Option<Zeroizing<Vec<u8>>> = None;
        let mut data = 0;
        if new_size < size
            && new_size % bs != 0
            && exts.iter().any(|x| x.phys != 0 && x.start <= last_block && last_block < x.end())
        {
            let mut t = Zeroizing::new(vec![0u8; bs as usize]);
            let keep = (new_size - last_block * bs) as usize;
            self.read(id, last_block * bs, &mut t[..keep])?;
            let (tb, truns) = self.new_blocks_plan(&exts, last_block, last_block + 1)?;
            let o = self.overlap(&exts, last_block, last_block + 1)?;
            cost += write_cost(truns, o, mergeable_pairs(&exts));
            if tb > 0 {
                data = tb;
                room = Room::Data;
            }
            tail = Some(t);
        }
        // On extension zeros must read from the old end to the new: preallocated blocks become a hole, a dirty last block
        // is rewritten
        let stale = if new_size > size { self.plan_stale_zeroing(&exts, size, new_blocks)? } else { None };
        if let Some(st) = &stale {
            cost += st.cost;
            if st.data_blocks > 0 {
                data += st.data_blocks;
                room = Room::Data;
            }
        }
        self.ensure_space(room, cost, data, credit)?;

        let stream = ino.private_id;
        self.mutate_content(keep_mod_time, move |h| {
            if new_blocks < alloc_end {
                h.truncate_extents(stream, &mut exts, new_blocks)?;
            }
            if let Some(st) = stale {
                h.apply_stale_zeroing(id, stream, &mut exts, st, size)?;
            }
            if new_blocks > alloc_end {
                h.replace_range(stream, &mut exts, alloc_end, new_blocks - alloc_end, 0, 0)?;
            }
            let ino = h.get_inode(id)?.ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
            h.update_stream(id, ino, new_size, &exts)?;
            if let Some(mut t) = tail {
                h.replace_blocks(id, stream, &mut exts, last_block, &t, new_size)?;
                t.zeroize();
            }
            Ok(())
        })
    }

    /// Whether the file's data stream is shared (a duplicated/cloned file on the Mac). A file without a stream field has
    /// no part in the stream its `private_id` names (see `may_share_stream_id`).
    pub(super) fn is_cloned(&self, ino: &InodeRecord) -> Result<bool> {
        if ino.dstream().is_none() {
            return Ok(false);
        }
        Ok(match self.fs_get(&records::key(ino.private_id, JType::DstreamId, 0))? {
            Some(ds) => bin::u32(&ds, 0)? > 1,
            None => false,
        })
    }

    /// Whether the stream `private_id` names may be ANOTHER file's: the file has no stream field, but its id is not its
    /// own or a stream of that id exists. macOS leaves the clone of an empty or compressed file so, without counting it
    /// in the stream's reference count: such a stream must not be written, released or counted down through this file.
    pub(super) fn may_share_stream_id(&self, id: u64, ino: &InodeRecord) -> Result<bool> {
        Ok(ino.dstream().is_none()
            && (ino.private_id != id || self.fs_get(&records::key(ino.private_id, JType::DstreamId, 0))?.is_some()))
    }

    /// Before the first content of a file: a stream id of its own when `private_id` may be another file's
    /// (`may_share_stream_id`). Only the inode changes; what is seen of the file stays the same.
    fn with_own_stream_id(&mut self, id: u64, mut ino: InodeRecord) -> Result<InodeRecord> {
        if !self.may_share_stream_id(id, &ino)? {
            return Ok(ino);
        }
        self.ensure_space(Room::Metadata, super::space::OpCost::new(1, 0, 1, 0), 0, 0)?;
        self.mutate(|h| {
            ino.private_id = h.next_obj_id();
            h.put_inode(id, &ino)?;
            h.touch();
            Ok(ino)
        })
    }
}
