//! Space checks. Commit never changes durable data in place: every changed tree node, the volume superblock and the
//! object map object want a NEW block at commit; blocks released in this transaction stay quarantined until commit (not
//! free). A commit that cannot make these allocations faults the session (changes since the last save are lost). So
//! every changing operation asks in its CHECK phase:
//! `free ≥ reserve + commit bound (with this operation) + new data blocks` — otherwise DiskFull with nothing changed.
//! The reserve has three tiers ([`Room`]): data writes leave the full reserve ([`VolumeHandle::reserve_blocks`]; for
//! macOS's own work); operations that only grow metadata (create, rename, times, sparse extension) leave only a small
//! deletion reserve; operations that free space (delete, truncate) may use the whole reserve — their commit must still
//! fit. So on a disk full of data files can still be created and renamed, and deleting always frees space.

use std::ops::Add;

use super::data::Ext;
use super::{VolumeHandle, VolumeWriter, lock};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;
use crate::volume::records::JType;
use crate::write::records;

/// The metadata an operation may add to the commit (goes to `MutableBTree::growth`). In the fs tree: at most the leaves
/// it touches (every record may be in its own leaf), at most the leaves an added or grown record goes into, the number
/// of consecutive key ranges whose first key may change (an object's records — inode, attributes, extents — are
/// consecutive) and the added bytes. The same in the extentref tree (fixed-size keys: no ranges).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpCost {
    pub fs_touch: u64,
    pub fs_grow: u64,
    pub fs_ranges: u64,
    pub fs_bytes: u64,
    pub ext_touch: u64,
    pub ext_grow: u64,
    pub ext_bytes: u64,
}

impl OpCost {
    pub const fn new(fs_touch: u64, fs_grow: u64, fs_ranges: u64, fs_bytes: u64) -> Self {
        Self { fs_touch, fs_grow, fs_ranges, fs_bytes, ext_touch: 0, ext_grow: 0, ext_bytes: 0 }
    }

    pub const fn with_ext(self, ext_touch: u64, ext_grow: u64, ext_bytes: u64) -> Self {
        Self { ext_touch, ext_grow, ext_bytes, ..self }
    }
}

impl Add for OpCost {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        Self {
            fs_touch: self.fs_touch + b.fs_touch,
            fs_grow: self.fs_grow + b.fs_grow,
            fs_ranges: self.fs_ranges + b.fs_ranges,
            fs_bytes: self.fs_bytes + b.fs_bytes,
            ext_touch: self.ext_touch + b.ext_touch,
            ext_grow: self.ext_grow + b.ext_grow,
            ext_bytes: self.ext_bytes + b.ext_bytes,
        }
    }
}

impl std::ops::AddAssign for OpCost {
    fn add_assign(&mut self, b: Self) {
        *self = *self + b;
    }
}

/// Which reserve the check keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Room {
    /// A write that allocates new data blocks: the full reserve.
    Data,
    /// An operation that only grows metadata: part of the reserve.
    Metadata,
    /// An operation that frees space (delete, truncate): may use the reserve, only its commit must fit.
    Release,
}

// Record sizes (bytes; key + value + table-of-contents entry, generous): extent 16 + 24 + 8, physical extent 8 + 20 + 8,
// object map 16 + 16 + 4. Records carrying a name (inode NAME field, directory entry; name at most 255 bytes UTF-8) at
// most ~1 KiB.
pub(super) const EXTENT_RECORD_BYTES: u64 = 56;
pub(super) const PHYS_RECORD_BYTES: u64 = 40;
pub(super) const NAMED_RECORD_BYTES: u64 = 1024;
pub(super) const INODE_GROWTH_BYTES: u64 = 128;
pub const OMAP_RECORD_BYTES: u64 = 40;

/// Deleting an ordinary file: directory entry, parent folder, inode, dstream_id, one extent; one physical record.
const TYPICAL_DELETE_COST: OpCost = OpCost::new(5, 0, 3, 0).with_ext(2, 1, 2 * PHYS_RECORD_BYTES);

/// New file/folder: new inode (new id: its own range), directory entry, the parent's inode.
pub(super) const fn create_cost() -> OpCost {
    OpCost::new(3, 2, 3, 2 * NAMED_RECORD_BYTES)
}

/// Times or the hidden flag: only the inode (key and size unchanged).
pub(super) const INODE_ONLY_COST: OpCost = OpCost::new(1, 0, 0, 0);

/// Rename: old and new directory entry, both parents, the inode (NAME field) and the sibling record.
pub(super) const RENAME_COST: OpCost = OpCost::new(6, 3, 6, 2 * NAMED_RECORD_BYTES);

/// Sparse extension: a hole extent (may merge with the previous), inode and dstream_id; previously unmerged pairs.
pub(super) const fn extend_cost(mergeable_pairs: u64) -> OpCost {
    OpCost::new(4 + 2 * mergeable_pairs, 2 + mergeable_pairs, 2, (2 + mergeable_pairs) * EXTENT_RECORD_BYTES + INODE_GROWTH_BYTES)
}

/// Only the size (same block count): inode and dstream_id.
pub(super) const RESIZE_COST: OpCost = OpCost::new(2, 1, 1, INODE_GROWTH_BYTES);

/// Extents crossing a range and their physical records ([`VolumeHandle::overlap`]): shared (reference count above 1)
/// records are split; records reaching past the range (partly covered) are deleted and their rest put back.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Overlapped {
    pub extents: u64,
    pub phys: u64,
    pub shared_phys: u64,
    pub partial_phys: u64,
}

// Delete + put with the same key (remaining part, merged neighbour): when the key is a leaf's first record the separator
// moves and the record goes into the PREVIOUS leaf — that leaf changes too and may be full. So every such record counts
// one more leaf and one insertion.

/// Writing blocks [first, last) to new blocks in `runs` runs. fs: the crossing extents (their left part put back with the
/// same key), two neighbours that may merge, a hole, inode and dstream_id (two ranges: inode and stream id), the file's
/// `mergeable_pairs` adjacent extent pairs not merged before (the merge loop walks the whole list). Extentref: every run's
/// record and its merge with the adjacent left record, the records of released blocks.
pub(super) fn write_cost(runs: u64, o: Overlapped, mergeable_pairs: u64) -> OpCost {
    OpCost::new(
        2 * o.extents + 6 + 2 * mergeable_pairs,
        o.extents + 2 + mergeable_pairs,
        2,
        (2 * runs + 2 + o.extents + mergeable_pairs) * EXTENT_RECORD_BYTES + INODE_GROWTH_BYTES,
    )
    .with_ext(
        2 * runs + o.phys + o.partial_phys,
        runs + o.shared_phys + o.partial_phys,
        (runs + 2 * o.shared_phys + 2 * o.partial_phys) * PHYS_RECORD_BYTES,
    )
}

/// Adjacent pairs already in the extent list that `replace_range` will merge (macOS does not always merge adjacent
/// extents): the same condition — both holes, or physically and crypto_id-wise consecutive with the same flags.
pub(super) fn mergeable_pairs(exts: &[Ext]) -> u64 {
    exts.windows(2).filter(|w| w[0].mergeable_with(&w[1])).count() as u64
}

impl VolumeWriter {
    /// Upper bound of the blocks this volume allocates from the main device at commit; with `acting` the operation `c`
    /// counts as done. Allocations ([`VolumeWriter::flush`]): every changed node of the extentref and fs trees, the
    /// object map's changed nodes and its new object, the volume superblock. `clean`: as if no node were changed (right
    /// after a commit).
    pub(crate) fn commit_need(&self, c: OpCost, acting: bool, clean: bool) -> u64 {
        if !self.dirty && !acting {
            return 0; // only a changed volume is flushed
        }
        let fs = lock(&self.fs);
        let (fs_touched, fs_created) = fs.growth(c.fs_touch, c.fs_grow, c.fs_ranges, c.fs_bytes, clean);
        let fs_nodes = if clean { 0 } else { fs.dirty_count() } + fs_touched + fs_created;
        let (ext_touched, ext_created) = self.ext_ref.growth(c.ext_touch, c.ext_grow, 0, c.ext_bytes, clean);
        let ext = if clean { 0 } else { self.ext_ref.dirty_count() } + ext_touched + ext_created;
        // Object map (relocate/remove): every written fs node renews its record (delete + add with the same id: when the
        // record is a leaf's first, the separator moves and it goes into the PREVIOUS leaf — at most once per leaf),
        // every node leaving the tree deletes its record (counted in fs: changed or touched), every new node adds one —
        // new ids are the largest and go into the last leaf
        let records = fs_nodes + if clean { 0 } else { fs.deleted_oids().len() as u64 };
        let inserts_created = if clean { 0 } else { fs.created_count() };
        drop(fs);
        let omap = lock(&self.omap);
        let rerouted = records.min(omap.node_count());
        let inserts = inserts_created + fs_created + rerouted;
        let (omap_touched, omap_created) =
            omap.growth(2 * records, 1 + rerouted, 0, inserts * OMAP_RECORD_BYTES, clean);
        let omap_nodes = if clean { 0 } else { omap.dirty_count() } + omap_touched + omap_created + 1; // + omap object
        ext + fs_nodes + omap_nodes + 1 // + volume superblock
    }
}

impl VolumeHandle<'_> {
    /// The reserve (always left free for macOS's own work): 1% of the disk, at least 4 MiB, at most 64 MiB (and 10% of
    /// the disk).
    pub(super) fn reserve_blocks(&self) -> u64 {
        let total = self.s.total_blocks();
        let mib = 1024 * 1024 / self.bs();
        (total / 100).max(4 * mib).min(64 * mib).min(total / 10)
    }

    fn reserve_for(&self, room: Room) -> u64 {
        match room {
            Room::Data => self.reserve_blocks(),
            Room::Metadata => self.metadata_reserve(),
            Room::Release => 0,
        }
    }

    /// The reserve metadata-only operations leave: the clean (post-commit) bound of deleting an ordinary file, at least
    /// 1 MiB, at most half the full reserve. Metadata operations can use most of the reserve, but a deletion always fits
    /// once the metadata share is gone (the way to free space never closes).
    fn metadata_reserve(&self) -> u64 {
        let mib = 1024 * 1024 / self.bs();
        let own = self.w.commit_need(TYPICAL_DELETE_COST, true, true);
        (self.reserve_blocks() / 2).min(mib.max(self.s.clean_commit_need_with(own)))
    }

    /// The largest file size: an extent length is 56 bits on disk; a larger size or offset used to be cut silently and
    /// break the structure. A block multiple below 2^56.
    pub fn max_file_size(&self) -> u64 {
        (1u64 << 56) - self.bs()
    }

    pub(super) fn require_within_max_size(&self, end: u64) -> Result<()> {
        if end > self.max_file_size() {
            return Err(ApfsError::new(ErrorCode::DiskFull, t!("VolWriter.FileTooLarge", self.max_file_size())));
        }
        Ok(())
    }

    /// In the check phase: the operation (`cost`) and `data_blocks` new data blocks must fit in the free space together
    /// with the `room` reserve and the commit bound; otherwise DiskFull with nothing changed. `credit`: blocks (allocated
    /// in this transaction) the operation frees right before it allocates. A nested call (Delete inside Rename) is not
    /// checked: the outer operation's check covers it.
    pub(super) fn ensure_space(&mut self, room: Room, cost: OpCost, data_blocks: u64, credit: u64) -> Result<()> {
        if self.w.mutation_depth > 0 {
            return Ok(());
        }
        let need = self.s.commit_need_with(self.w.commit_need(cost, true, false));
        self.w.last_checked_need = need;
        self.w.space_checks += 1;
        let free = self.s.free_blocks() + credit;
        if free < self.reserve_for(room) + need + data_blocks {
            return Err(ApfsError::code_only(ErrorCode::DiskFull));
        }
        Ok(())
    }

    // ---- Operation costs (in the check phase, nothing changes) ----

    /// Truncation: cut extents are deleted or shortened (the shortened put back with the same key), the inode's sparse
    /// field may grow; physical records are released. Touched leaves are counted from their keys (a file's extents are
    /// consecutive).
    pub(super) fn truncate_cost(&mut self, id: u64, stream_id: u64, exts: &[Ext], new_blocks: u64) -> Result<OpCost> {
        let mut fs_keys = vec![records::key(id, JType::Inode, 0), records::key(stream_id, JType::DstreamId, 0)];
        let mut ext_keys = Vec::new();
        let (shared, partial) = self.collect_extent_keys(stream_id, exts, new_blocks, &mut fs_keys, &mut ext_keys)?;
        let fs_leaves = self.w.fs().distinct_leaves(fs_keys.iter().map(Vec::as_slice))?;
        let ext_leaves = self.w.ext_ref.distinct_leaves(ext_keys.iter().map(Vec::as_slice))?;
        Ok(OpCost::new(fs_leaves + 1, 2, 2, INODE_GROWTH_BYTES + EXTENT_RECORD_BYTES).with_ext(
            ext_leaves + partial,
            shared + partial,
            2 * (shared + partial) * PHYS_RECORD_BYTES,
        ))
    }

    /// The fs keys of the extents cut/deleted after `from_block` and the extentref keys of their physical records;
    /// returns: shared (reference count above 1) and partial (reaching past the released range; the rest put back).
    fn collect_extent_keys(
        &mut self,
        stream_id: u64,
        exts: &[Ext],
        from_block: u64,
        fs_keys: &mut Vec<Vec<u8>>,
        ext_keys: &mut Vec<Vec<u8>>,
    ) -> Result<(u64, u64)> {
        let (mut shared, mut partial) = (0, 0);
        let bs = self.bs();
        for x in exts {
            if x.end() <= from_block {
                continue;
            }
            fs_keys.push(records::file_extent_key(stream_id, x.start * bs));
            if x.phys == 0 {
                continue;
            }
            let keep = from_block.saturating_sub(x.start);
            let (start, end) = (x.phys + keep, x.phys + x.blocks);
            for p in self.phys_overlapping(start, end - start)? {
                ext_keys.push(records::phys_ext_key(p.start));
                if p.refcnt > 1 {
                    shared += 1;
                }
                if p.start < start || p.end() > end {
                    partial += 1;
                }
            }
        }
        Ok((shared, partial))
    }

    /// Extents crossing [first, last) and the extentref records of their physical blocks (shared, partly covered).
    pub(super) fn overlap(&mut self, exts: &[Ext], first: u64, last: u64) -> Result<Overlapped> {
        let mut o = Overlapped::default();
        for x in exts {
            if x.end() <= first || x.start >= last {
                continue;
            }
            o.extents += 1;
            if x.phys == 0 {
                continue;
            }
            let (a, b) = (x.start.max(first), x.end().min(last));
            let start = x.phys + (a - x.start);
            let end = start + (b - a);
            for p in self.phys_overlapping(start, b - a)? {
                o.phys += 1;
                if p.refcnt > 1 {
                    o.shared_phys += 1;
                }
                if p.start < start || p.end() > end {
                    o.partial_phys += 1;
                }
            }
        }
        Ok(o)
    }

    /// The new data blocks and the upper bound of runs for writing [first, last): every block except those allocated in
    /// this transaction (written in place) goes to a new block; allocation restarts in every unbroken stretch (between
    /// in-place blocks) and the space manager splits each stretch by its free runs (`SpacemanWriter::count_runs`).
    pub(super) fn new_blocks_plan(&mut self, exts: &[Ext], first: u64, last: u64) -> Result<(u64, u64)> {
        let (mut blocks, mut segments, mut pos) = (0u64, 0u64, first);
        let mut in_segment = false;
        for x in exts {
            // sorted by start, non-overlapping
            if x.end() <= first || x.start >= last {
                continue;
            }
            let (a, b) = (x.start.max(first), x.end().min(last));
            if a > pos {
                // the gap before it (hole / end of file)
                blocks += a - pos;
                if !in_segment {
                    segments += 1;
                }
                in_segment = true;
            }
            for blk in a..b {
                if x.phys != 0 && self.s.spaceman.is_allocated_this_tx(x.phys + (blk - x.start)) {
                    in_segment = false;
                    continue;
                }
                blocks += 1;
                if !in_segment {
                    segments += 1;
                }
                in_segment = true;
            }
            pos = b;
        }
        if last > pos {
            blocks += last - pos;
            if !in_segment {
                segments += 1;
            }
        }
        if blocks == 0 {
            return Ok((0, 0));
        }
        // Without room the run count does not matter (the check refuses anyway); the scan is bounded by free space
        let runs = if blocks > self.s.free_blocks() { 1 } else { self.s.spaceman.count_runs(blocks)? };
        Ok((blocks, runs + segments))
    }

    /// Deleting an entry: directory entry, parent folder; for the last link the inode, its attributes (with their
    /// streams), sibling records and maps, dstream_id and its own stream (a clone only drops the count); with other
    /// links the sibling record and the primary name. Touched leaves are counted from the keys of the records to delete;
    /// deleting adds no record (only on a primary link whose name changes).
    pub(super) fn delete_cost(&mut self, parent_id: u64, drec_key: &[u8], id: u64, target: &records::InodeRecord) -> Result<OpCost> {
        let mut fs_keys =
            vec![drec_key.to_vec(), records::key(parent_id, JType::Inode, 0), records::key(id, JType::Inode, 0)];
        let mut ranges = 3u64; // directory entry, parent folder, the object's range (inode, attributes, siblings, dstream_id)
        for (sib, _, _) in self.siblings(id)? {
            fs_keys.push(super::namespace::sibling_link_key(id, sib));
            fs_keys.push(records::key(sib, JType::SiblingMap, 0));
            ranges += 1; // the sibling map by sibling id
        }
        if !target.is_directory() && target.children_or_links > 1 {
            let leaves = self.w.fs().distinct_leaves(fs_keys.iter().map(Vec::as_slice))?;
            return Ok(OpCost::new(leaves, 1, ranges, NAMED_RECORD_BYTES));
        }

        let mut ext_keys = Vec::new();
        let (mut shared, mut partial) = (0u64, 0u64);
        let mut streams = Vec::new();
        for e in self.fs_scan(id, JType::Xattr)? {
            fs_keys.push(e.key.clone());
            if e.value.len() >= 4 + 8 && bin::u16(&e.value, 0)? & records::XATTR_DATA_STREAM != 0 {
                streams.push(bin::u64(&e.value, 4)?);
            }
        }
        if self.may_share_stream_id(id, target)? {
            // another file's stream: not touched
        } else if self.is_cloned(target)? {
            fs_keys.push(records::key(target.private_id, JType::DstreamId, 0));
        } else {
            streams.push(target.private_id);
        }
        for stream_id in streams {
            fs_keys.push(records::key(stream_id, JType::DstreamId, 0));
            let exts = self.load_extents(stream_id)?;
            let (s, p) = self.collect_extent_keys(stream_id, &exts, 0, &mut fs_keys, &mut ext_keys)?;
            shared += s;
            partial += p;
            if stream_id != id {
                ranges += 1;
            }
        }
        let fs_leaves = self.w.fs().distinct_leaves(fs_keys.iter().map(Vec::as_slice))?;
        let ext_leaves = self.w.ext_ref.distinct_leaves(ext_keys.iter().map(Vec::as_slice))?;
        Ok(OpCost::new(fs_leaves, 0, ranges, 0).with_ext(
            ext_leaves + partial,
            shared + partial,
            2 * (shared + partial) * PHYS_RECORD_BYTES,
        ))
    }

    // ---- Free space reported to Explorer, and preallocation ----

    /// Data that can be written to a new file now (bytes): free space minus the reserve, the commit bound (if a file is
    /// created and written in one run) and the same growth once more (nodes that change while writing goes on). Explorer
    /// compares it with the file size before copying.
    pub fn available_bytes(&self) -> u64 {
        let cost = create_cost() + write_cost(1, Overlapped::default(), 0);
        let now = self.s.commit_need_with(self.w.commit_need(OpCost::default(), false, false));
        let need = self.s.commit_need_with(self.w.commit_need(cost, true, false));
        let want = self.reserve_blocks() + need + need.saturating_sub(now);
        let free = self.s.free_blocks();
        if free > want { (free - want) * self.bs() } else { 0 }
    }

    /// Preallocation of a file about to be created (or rewritten from scratch: `replacing`): whether `allocation_size`
    /// bytes of data fit. The unshared blocks of a rewritten file count (freed at the next commit once cut). Nothing
    /// changes; DiskFull when it does not fit. An estimate (one run, like [`available_bytes`](Self::available_bytes)).
    pub fn ensure_new_file_room(&mut self, allocation_size: u64, replacing: Option<u64>) -> Result<()> {
        if allocation_size == 0 {
            return Ok(());
        }
        self.require_within_max_size(allocation_size)?;
        let blocks = allocation_size.div_ceil(self.bs());
        let released = match replacing {
            Some(id) => match self.get_inode(id)? {
                Some(ino) if self.may_share_stream_id(id, &ino)? => 0, // the blocks are another file's
                Some(ino) => {
                    let exts = self.load_extents(ino.private_id)?;
                    self.unshared_blocks(&exts)?
                }
                None => 0,
            },
            None => 0,
        };
        self.ensure_space(Room::Data, create_cost() + write_cost(1, Overlapped::default(), 0), blocks, released)
    }

    /// Preallocation (WinFsp allocation size): whether the not-yet-backed blocks of [0, `allocation_size`) of the file
    /// would fit if written now (one-run estimate). Nothing is allocated or changed (APFS has no preallocation);
    /// DiskFull when it does not fit — Explorer stops the copy before it starts instead of half way.
    pub fn ensure_allocation_room(&mut self, id: u64, allocation_size: u64) -> Result<()> {
        let ino = self.require_writable_file(id)?;
        self.require_within_max_size(allocation_size)?;
        let bs = self.bs();
        let blocks = allocation_size.div_ceil(bs);
        let exts = self.load_extents(ino.private_id)?;
        // Blocks beyond the end of file (preallocated) do not count: extension turns them into a hole
        let within = blocks.min(self.get_size(id)?.div_ceil(bs));
        let mapped: u64 =
            exts.iter().filter(|x| x.phys != 0 && x.start < within).map(|x| x.end().min(within) - x.start).sum();
        if blocks <= mapped {
            return Ok(());
        }
        let o = Overlapped { extents: exts.len() as u64, ..Default::default() };
        self.ensure_space(Room::Data, write_cost(1, o, 0), blocks - mapped, 0)
    }

    /// Physical blocks of the extents whose reference count is 1 (freed when deleted).
    fn unshared_blocks(&mut self, exts: &[Ext]) -> Result<u64> {
        let mut n = 0;
        for x in exts {
            if x.phys == 0 {
                continue;
            }
            for p in self.phys_overlapping(x.phys, x.blocks)? {
                if p.refcnt == 1 {
                    n += p.end().min(x.phys + x.blocks) - p.start.max(x.phys);
                }
            }
        }
        Ok(n)
    }
}

