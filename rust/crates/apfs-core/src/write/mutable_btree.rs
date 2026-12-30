//! A modifiable B-tree. Nodes are loaded as needed and changed in memory; they reach the disk only at the end of a
//! transaction through [`MutableBTree::flush_physical`], [`MutableBTree::flush_virtual`] or
//! [`MutableBTree::flush_ephemeral`] (copy-on-write: no node is changed in place). Rules (same as apfsck): a non-leaf node
//! is never empty; a key in an index node is its child's first key; the summary on the root (record count, node count,
//! longest key/value) is always right.
//!
//! In a physical tree a changed node changes all its ancestors up to the root (their ids are block addresses); in
//! virtual and ephemeral trees ids are stable and only the changed node is rewritten.
//!
//! Nodes live in an arena; a node's identity is its index (C# compared object references). The root is always index 0.

use std::cmp::Ordering;
use std::collections::HashSet;

use super::node_codec::{self, FOOTER_SIZE, HEADER_SIZE, MNode, TreeShape};
use crate::btree::BTreeEntry;
use crate::error::{ApfsError, Result};
use crate::t;
use crate::util::bin;

/// (id, is root) → validated block.
pub type LoadFn = Box<dyn FnMut(u64, bool) -> Result<Vec<u8>> + Send>;
/// Gives a new node its id in a virtual/ephemeral tree.
pub type NewOidFn = Box<dyn FnMut() -> u64 + Send>;

const ROOT: usize = 0;
type Path = Vec<(usize, usize)>;

pub struct MutableBTree {
    shape: TreeShape,
    load: LoadFn,
    new_oid: Option<NewOidFn>,
    physical: bool,
    nodes: Vec<MNode>,
    free_slots: Vec<usize>,
    deleted_oids: Vec<u64>,
    /// Changed nodes: marked only by `mark_dirty`, cleared once written or removed from the tree. Commit gives each a new
    /// block (in physical and virtual trees), so the count is exactly how many blocks commit allocates for this tree.
    dirty_nodes: HashSet<usize>,
    /// New virtual/ephemeral node ids with nothing on disk yet (a new physical node has id 0).
    created_oids: HashSet<u64>,
}

impl MutableBTree {
    /// `new_oid`: gives a new node its id in a virtual/ephemeral tree; `None` for a physical tree (ids are given while
    /// writing).
    pub fn new(shape: TreeShape, root_oid: u64, mut load: LoadFn, new_oid: Option<NewOidFn>) -> Result<Self> {
        let mut root = node_codec::parse(&load(root_oid, true)?, &shape, true)?;
        root.oid = root_oid;
        Ok(Self {
            shape,
            load,
            physical: new_oid.is_none(),
            new_oid,
            nodes: vec![root],
            free_slots: Vec::new(),
            deleted_oids: Vec::new(),
            dirty_nodes: HashSet::new(),
            created_oids: HashSet::new(),
        })
    }

    pub fn shape(&self) -> &TreeShape {
        &self.shape
    }

    pub fn root_oid(&self) -> u64 {
        self.nodes[ROOT].oid
    }

    pub fn is_dirty(&self) -> bool {
        self.nodes[ROOT].dirty
    }

    fn footer(&self) -> &[u8] {
        self.nodes[ROOT].footer.as_deref().unwrap_or(&[0u8; FOOTER_SIZE])
    }

    pub fn key_count(&self) -> u64 {
        bin::u64(self.footer(), 24).unwrap_or(0)
    }

    pub fn node_count(&self) -> u64 {
        bin::u64(self.footer(), 32).unwrap_or(0)
    }

    /// Ids of removed nodes that existed on disk; freed while writing.
    pub fn deleted_oids(&self) -> &[u64] {
        &self.deleted_oids
    }

    /// Nodes commit will write (each wants a new block).
    pub fn dirty_count(&self) -> u64 {
        self.dirty_nodes.len() as u64
    }

    /// Virtual nodes created in this transaction and not yet written (each adds an object-map record at commit; an upper
    /// bound).
    pub fn created_count(&self) -> u64 {
        self.created_oids.len() as u64
    }

    /// Number of levels (a single leaf = 1).
    pub fn levels(&self) -> u64 {
        self.nodes[ROOT].level as u64 + 1
    }

    /// A node of the arena (tests and checks).
    pub fn node(&self, id: usize) -> &MNode {
        &self.nodes[id]
    }

    fn mark_dirty(&mut self, n: usize) {
        self.nodes[n].dirty = true;
        self.dirty_nodes.insert(n);
    }

    fn alloc(&mut self, node: MNode) -> usize {
        match self.free_slots.pop() {
            Some(i) => {
                self.nodes[i] = node;
                i
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        }
    }

    // ---------------- Space needed by commit ----------------

    /// Number of distinct leaves the given keys fall into (or would be inserted into): nodes are loaded, nothing changes.
    pub fn distinct_leaves<'k>(&mut self, keys: impl IntoIterator<Item = &'k [u8]>) -> Result<u64> {
        let mut leaves = HashSet::new();
        for k in keys {
            leaves.insert(self.find_leaf(k, None)?);
        }
        Ok(leaves.len() as u64)
    }

    /// If a transaction adds, changes or removes records in at most `touch_leaves` leaves of this tree — added or grown
    /// records go into at most `grow_leaves` leaves, `inserted_bytes` bytes in total; at most `ranges` consecutive key
    /// ranges whose first key may change (variable-size keys only; 0 for fixed-size keys) — by how much at most does the
    /// number of changed nodes grow: clean nodes that will change and new nodes. An EXACT upper bound that ignores how full
    /// the nodes are:
    /// * A record operation changes the nodes of a single root-to-leaf path → at most `levels` clean nodes per leaf.
    /// * A leaf overflows only with added/grown records: every leaf that takes records may already be full (one split),
    ///   each further split needs at least a quarter node of new bytes — except for the part that carries a big record
    ///   (macOS's 3–4 KB xattr): it may stay nearly full; there each small record causes at most one split, and added
    ///   records are counted in the leaf share.
    /// * A node on an upper level overflows with the new separator of a split below or the grown separator of a child
    ///   whose first key changed. In a range at most two nodes change their first key: splits on level l ≤ those on
    ///   l-1 + 2 × ranges. The root may grow once.
    ///
    /// `clean`: as if there were no changed nodes (the state right after a commit).
    pub fn growth(&self, touch_leaves: u64, grow_leaves: u64, ranges: u64, inserted_bytes: u64, clean: bool) -> (u64, u64) {
        if touch_leaves == 0 && inserted_bytes == 0 {
            return (0, 0);
        }
        let levels = self.levels() + 1; // the root growing once
        let nodes = self.node_count();
        let dirty = if clean { 0 } else { self.dirty_count() };
        let clean_nodes = nodes.saturating_sub(dirty);
        let touched = clean_nodes.min(touch_leaves.saturating_mul(levels));
        let quarter = ((self.shape.block_size - HEADER_SIZE - FOOTER_SIZE) / 4).max(1) as u64;
        let mut splits =
            if inserted_bytes == 0 { 0 } else { grow_leaves.max(1).min(nodes) + inserted_bytes.div_ceil(quarter) };
        let separators = if self.shape.is_fixed() { 0 } else { 2 * ranges };
        let mut created = if splits + separators == 0 { 0 } else { 1 }; // the root growing
        for _ in 0..levels {
            created += splits;
            splits += separators;
        }
        (touched, created)
    }

    // ---------------- Memory ----------------

    /// Nodes held in memory.
    pub fn loaded_nodes(&self) -> usize {
        self.nodes.len() - self.free_slots.len()
    }

    /// Lets go of every node but the root; they are loaded again as needed. Only while the WHOLE tree is clean (nothing
    /// changed, removed or waiting to be written): every parent then holds its children's ids as they are on disk and
    /// nothing is lost. Otherwise nothing happens. Returns whether nodes were dropped.
    pub fn drop_clean_nodes(&mut self) -> bool {
        let root = &self.nodes[ROOT];
        if root.is_leaf() || root.dirty || !self.dirty_nodes.is_empty() || !self.deleted_oids.is_empty() || !self.created_oids.is_empty() {
            return false;
        }
        self.nodes[ROOT].children.fill(None);
        self.nodes.truncate(1);
        self.nodes.shrink_to_fit();
        self.free_slots = Vec::new();
        true
    }

    // ---------------- Reading ----------------

    fn child(&mut self, n: usize, i: usize) -> Result<usize> {
        if let Some(c) = self.nodes[n].children[i] {
            return Ok(c);
        }
        let oid = bin::u64(self.nodes[n].vals[i].as_deref().unwrap_or(&[]), 0)?;
        let block = (self.load)(oid, false)?;
        let mut child = node_codec::parse(&block, &self.shape, false)?;
        child.oid = oid;
        if child.level + 1 != self.nodes[n].level {
            return Err(ApfsError::corrupt(t!("MBTree.LevelInconsistent")));
        }
        if child.count() == 0 {
            return Err(ApfsError::corrupt(t!("MBTree.EmptyNode")));
        }
        let id = self.alloc(child);
        self.nodes[n].children[i] = Some(id);
        Ok(id)
    }

    /// The child of an index node a key goes into: the last child whose first key is not above the key (0 when none).
    fn child_index(&self, n: usize, key: &[u8]) -> usize {
        let node = &self.nodes[n];
        let (mut lo, mut hi, mut ans) = (0isize, node.count() as isize - 1, 0usize);
        while lo <= hi {
            let mid = ((lo + hi) >> 1) as usize;
            if (self.shape.compare)(&node.keys[mid], key) != Ordering::Greater {
                ans = mid;
                lo = mid as isize + 1;
            } else {
                hi = mid as isize - 1;
            }
        }
        ans
    }

    /// Binary search in a leaf: `Ok(index)` when found, `Err(insert position)` otherwise.
    fn leaf_search(&self, n: usize, key: &[u8]) -> std::result::Result<usize, usize> {
        let node = &self.nodes[n];
        node.keys.binary_search_by(|k| (self.shape.compare)(k, key))
    }

    fn find_leaf(&mut self, key: &[u8], mut path: Option<&mut Path>) -> Result<usize> {
        let mut n = ROOT;
        while !self.nodes[n].is_leaf() {
            let i = self.child_index(n, key);
            if let Some(p) = path.as_deref_mut() {
                p.push((n, i));
            }
            n = self.child(n, i)?;
        }
        Ok(n)
    }

    /// The key's value; `None` when absent. A ghost record gives an empty value.
    pub fn try_get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let leaf = self.find_leaf(key, None)?;
        Ok(match self.leaf_search(leaf, key) {
            Ok(i) => Some(self.nodes[leaf].vals[i].clone().unwrap_or_default()),
            Err(_) => None,
        })
    }

    /// The largest record not above the key (`None` when none). Index separators are their child's first key, so it is
    /// always in the chosen leaf.
    pub fn floor(&mut self, key: &[u8]) -> Result<Option<BTreeEntry>> {
        let leaf = self.find_leaf(key, None)?;
        let i = match self.leaf_search(leaf, key) {
            Ok(i) => i,
            Err(0) => return Ok(None),
            Err(i) => i - 1,
        };
        let n = &self.nodes[leaf];
        Ok(Some(BTreeEntry { key: n.keys[i].clone(), value: n.vals[i].clone().unwrap_or_default() }))
    }

    /// Ordered scan; `compare` follows the same contract as the reader's `BTree::scan` (Less: below the range, Equal: in
    /// it, Greater: above it).
    pub fn scan(&mut self, compare: &dyn Fn(&[u8]) -> Result<Ordering>, include_ghosts: bool) -> Result<Vec<BTreeEntry>> {
        let mut results = Vec::new();
        self.scan_node(ROOT, compare, include_ghosts, &mut results)?;
        Ok(results)
    }

    fn scan_node(
        &mut self,
        n: usize,
        compare: &dyn Fn(&[u8]) -> Result<Ordering>,
        ghosts: bool,
        results: &mut Vec<BTreeEntry>,
    ) -> Result<bool> {
        if self.nodes[n].is_leaf() {
            let node = &self.nodes[n];
            for i in 0..node.count() {
                match compare(&node.keys[i])? {
                    Ordering::Less => continue,
                    Ordering::Greater => return Ok(false),
                    Ordering::Equal => {}
                }
                match &node.vals[i] {
                    Some(v) => results.push(BTreeEntry { key: node.keys[i].clone(), value: v.clone() }),
                    None if ghosts => results.push(BTreeEntry { key: node.keys[i].clone(), value: Vec::new() }),
                    None => {}
                }
            }
            return Ok(true);
        }
        let count = self.nodes[n].count();
        for i in 0..count {
            if compare(&self.nodes[n].keys[i])? == Ordering::Greater {
                return Ok(false);
            }
            if i + 1 < count && compare(&self.nodes[n].keys[i + 1])? == Ordering::Less {
                continue;
            }
            let c = self.child(n, i)?;
            if !self.scan_node(c, compare, ghosts, results)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ---------------- Changing ----------------

    /// Adds the record; when the key exists, replaces its value. `value` `None` makes a ghost record.
    pub fn put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<()> {
        if self.shape.is_fixed() && key.len() != self.shape.fixed_key_size {
            return Err(ApfsError::internal(t!("MBTree.FixedKeySizeMismatch")));
        }
        let mut path = Path::new();
        let leaf = self.find_leaf(&key, Some(&mut path))?;
        let (key_len, val_len) = (key.len(), value.as_ref().map_or(0, Vec::len));
        match self.leaf_search(leaf, &key) {
            Ok(i) => {
                if self.nodes[leaf].vals[i] == value {
                    return Ok(());
                }
                self.nodes[leaf].vals[i] = value;
            }
            Err(i) => {
                let node = &mut self.nodes[leaf];
                node.keys.insert(i, key);
                node.vals.insert(i, value);
                node.children.insert(i, None);
                self.adjust_footer(1, 0);
            }
        }
        self.update_longest(key_len, val_len);
        self.touch(leaf, &path);
        self.fix_separators(leaf, &path);
        self.ensure_fits(leaf, &path)
    }

    /// Every node on the path (bottom up) must fit in a block. Besides the record added to the leaf, in a variable-size
    /// tree a grown separator can overflow the parent too.
    fn ensure_fits(&mut self, leaf: usize, path: &Path) -> Result<()> {
        let mut nodes: Vec<usize> = path.iter().map(|&(n, _)| n).collect();
        nodes.push(leaf);
        for level in (0..nodes.len()).rev() {
            let n = nodes[level];
            if node_codec::fits(&self.nodes[n], &self.shape, n == ROOT) {
                continue;
            }
            self.split_if_needed(n, path[..level].to_vec())?;
        }
        Ok(())
    }

    /// Removes the record; `false` when absent.
    pub fn delete(&mut self, key: &[u8]) -> Result<bool> {
        let mut path = Path::new();
        let leaf = self.find_leaf(key, Some(&mut path))?;
        let Ok(i) = self.leaf_search(leaf, key) else {
            return Ok(false);
        };
        let node = &mut self.nodes[leaf];
        node.keys.remove(i);
        node.vals.remove(i);
        node.children.remove(i);
        self.adjust_footer(-1, 0);
        self.touch(leaf, &path);
        self.remove_empty(leaf, path)?;
        Ok(true)
    }

    /// Marks the node changed; in a physical tree all its ancestors too (their ids will change). The root always changes
    /// (summary).
    fn touch(&mut self, node: usize, path: &Path) {
        self.mark_dirty(node);
        if self.physical {
            for &(p, _) in path {
                self.mark_dirty(p);
            }
        }
        self.mark_dirty(ROOT);
    }

    /// Index keys stay equal to their child's first key (bottom up).
    fn fix_separators(&mut self, node: usize, path: &Path) {
        let mut child = node;
        for &(p, idx) in path.iter().rev() {
            let Some(first) = self.nodes[child].keys.first() else {
                return;
            };
            if self.nodes[p].keys[idx] == *first {
                return;
            }
            self.nodes[p].keys[idx] = first.clone();
            self.mark_dirty(p);
            child = p;
            if idx != 0 {
                return; // the separator above changes only when the first child changes
            }
        }
    }

    fn split_if_needed(&mut self, mut node: usize, mut path: Path) -> Result<()> {
        loop {
            let is_root = node == ROOT;
            if node_codec::fits(&self.nodes[node], &self.shape, is_root) {
                return Ok(());
            }
            if self.nodes[node].count() < 2 {
                return Err(ApfsError::internal(t!("MBTree.SingleRecordTooBig")));
            }

            if is_root {
                // The root keeps its id: its content moves to a new left child and the root goes up one level.
                let level = self.nodes[node].level;
                let left = self.new_node(level);
                let count = self.nodes[node].count();
                self.move_records(node, left, 0, count);
                let first = self.nodes[left].keys[0].clone();
                let r = &mut self.nodes[node];
                r.level = level + 1;
                r.keys.push(first);
                r.vals.push(Some(vec![0u8; 8]));
                r.children.push(Some(left));
                self.mark_dirty(node);
                path.insert(0, (node, 0));
                node = left;
                continue;
            }

            let (parent, idx) = path.pop().ok_or_else(|| ApfsError::internal(t!("MBTree.LevelInconsistent")))?;
            let cuts = self.split_cuts(node)?;
            // From the end: each part goes right after the node, keeping the order; the left part stays in the node (its
            // separator does not change)
            let level = self.nodes[node].level;
            for &cut in cuts.iter().rev() {
                let right = self.new_node(level);
                let count = self.nodes[node].count() - cut;
                self.move_records(node, right, cut, count);
                let first = self.nodes[right].keys[0].clone();
                let p = &mut self.nodes[parent];
                p.keys.insert(idx + 1, first);
                p.vals.insert(idx + 1, Some(vec![0u8; 8]));
                p.children.insert(idx + 1, Some(right));
            }
            self.mark_dirty(parent);
            node = parent;
        }
    }

    /// Record indices where the new nodes of an overflowing (non-root) node start. When both halves fit, a single cut
    /// near the middle ([`split_point`]). Otherwise — next to a big record (macOS's 3–4 KB inline xattr) the halves fall
    /// unevenly — records are packed greedily left to right: each part takes as many records as fit (fewest parts for
    /// sorted records). Adding one record to a fitting node (or growing one) gives at most three parts — left of the
    /// record, the record, right of it — and three only when the record is larger than about half a node: the
    /// [`growth`](MutableBTree::growth) bound holds (every quarter node of added bytes counts one split).
    fn split_cuts(&self, node: usize) -> Result<Vec<usize>> {
        let n = &self.nodes[node];
        let half = split_point(n);
        if self.fits_range(n, 0, half) && self.fits_range(n, half, n.count() - half) {
            return Ok(vec![half]);
        }
        let mut cuts = Vec::new();
        let mut start = 0;
        while start < n.count() {
            let (mut end, mut bytes) = (start, 0usize);
            while end < n.count()
                && node_codec::fits_counts(end - start + 1, bytes + n.record_bytes(end), n.is_leaf(), &self.shape, false)
            {
                bytes += n.record_bytes(end);
                end += 1;
            }
            if end == start {
                return Err(ApfsError::internal(t!("MBTree.SingleRecordTooBig")));
            }
            if start > 0 {
                cuts.push(start);
            }
            start = end;
        }
        Ok(cuts)
    }

    fn fits_range(&self, n: &MNode, start: usize, count: usize) -> bool {
        let bytes: usize = (start..start + count).map(|i| n.record_bytes(i)).sum();
        node_codec::fits_counts(count, bytes, n.is_leaf(), &self.shape, false)
    }

    fn move_records(&mut self, from: usize, to: usize, start: usize, count: usize) {
        let f = &mut self.nodes[from];
        let keys: Vec<_> = f.keys.drain(start..start + count).collect();
        let vals: Vec<_> = f.vals.drain(start..start + count).collect();
        let children: Vec<_> = f.children.drain(start..start + count).collect();
        let t = &mut self.nodes[to];
        t.keys.extend(keys);
        t.vals.extend(vals);
        t.children.extend(children);
        self.mark_dirty(from);
        self.mark_dirty(to);
    }

    fn new_node(&mut self, level: usize) -> usize {
        self.adjust_footer(0, 1);
        let oid = self.new_oid.as_mut().map_or(0, |f| f());
        let id = self.alloc(MNode { oid, level, ..Default::default() });
        self.mark_dirty(id);
        if !self.physical {
            self.created_oids.insert(oid);
        }
        id
    }

    /// Takes an emptied non-root node out of its parent; brings an index root with a single child down a level.
    fn remove_empty(&mut self, mut node: usize, mut path: Path) -> Result<()> {
        while self.nodes[node].count() == 0 {
            let Some((parent, idx)) = path.pop() else { break };
            let p = &mut self.nodes[parent];
            p.keys.remove(idx);
            p.vals.remove(idx);
            p.children.remove(idx);
            self.mark_dirty(parent);
            self.forget(node);
            node = parent;
        }
        if self.nodes[node].count() > 0 {
            self.fix_separators(node, &path);
            self.ensure_fits(node, &path)?;
        }

        // An index root with a single child takes over the child's content (the root keeps its id). The root carries the
        // 40-byte summary, so the content is merged only when it fits; otherwise the root keeps one child (a valid tree).
        while !self.nodes[ROOT].is_leaf() && self.nodes[ROOT].count() == 1 {
            let only = self.child(ROOT, 0)?;
            let o = &self.nodes[only];
            let data: usize = (0..o.count()).map(|i| o.record_bytes(i)).sum();
            if !node_codec::fits_counts(o.count(), data, o.is_leaf(), &self.shape, true) {
                break;
            }
            let o = &mut self.nodes[only];
            let (keys, vals, children, level) =
                (std::mem::take(&mut o.keys), std::mem::take(&mut o.vals), std::mem::take(&mut o.children), o.level);
            let r = &mut self.nodes[ROOT];
            r.keys = keys;
            r.vals = vals;
            r.children = children;
            r.level = level;
            self.mark_dirty(ROOT);
            self.forget(only);
        }
        Ok(())
    }

    fn forget(&mut self, node: usize) {
        self.adjust_footer(0, -1);
        self.dirty_nodes.remove(&node);
        let oid = self.nodes[node].oid;
        let new_unwritten = !self.physical && self.created_oids.contains(&oid);
        if oid != 0 && !new_unwritten {
            self.deleted_oids.push(oid);
        }
        self.nodes[node] = MNode::default();
        self.free_slots.push(node);
    }

    fn adjust_footer(&mut self, keys: i64, nodes: i64) {
        if let Some(f) = self.nodes[ROOT].footer.as_mut() {
            let k = bin::u64(f, 24).unwrap_or(0).wrapping_add(keys as u64);
            let n = bin::u64(f, 32).unwrap_or(0).wrapping_add(nodes as u64);
            bin::put_u64(f, 24, k);
            bin::put_u64(f, 32, n);
        }
        self.mark_dirty(ROOT);
    }

    fn update_longest(&mut self, key_len: usize, val_len: usize) {
        if let Some(f) = self.nodes[ROOT].footer.as_mut() {
            if key_len as u64 > u64::from(bin::u32(f, 16).unwrap_or(0)) {
                bin::put_u32(f, 16, key_len as u32);
            }
            if val_len as u64 > u64::from(bin::u32(f, 20).unwrap_or(0)) {
                bin::put_u32(f, 20, val_len as u32);
            }
        }
    }

    // ---------------- Writing ----------------

    /// Writes a physical tree: every changed node gets a new block (its old block is freed), child addresses are written
    /// into the ancestors. Returns the new root address.
    pub fn flush_physical(
        &mut self,
        xid: u64,
        allocate: &mut dyn FnMut() -> Result<u64>,
        free: &mut dyn FnMut(u64) -> Result<()>,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<u64> {
        if !self.physical {
            return Err(ApfsError::internal(t!("MBTree.NotPhysical")));
        }
        for oid in std::mem::take(&mut self.deleted_oids) {
            free(oid)?;
        }
        if self.nodes[ROOT].dirty {
            self.flush_physical_node(ROOT, xid, allocate, free, write)?;
        }
        self.dirty_nodes.clear();
        Ok(self.nodes[ROOT].oid)
    }

    fn flush_physical_node(
        &mut self,
        n: usize,
        xid: u64,
        allocate: &mut dyn FnMut() -> Result<u64>,
        free: &mut dyn FnMut(u64) -> Result<()>,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        if !self.nodes[n].is_leaf() {
            for i in 0..self.nodes[n].count() {
                let Some(c) = self.nodes[n].children[i] else { continue };
                if self.nodes[c].dirty {
                    self.flush_physical_node(c, xid, allocate, free, write)?;
                }
                let coid = self.nodes[c].oid;
                if let Some(v) = self.nodes[n].vals[i].as_mut() {
                    bin::put_u64(v, 0, coid);
                }
            }
        }
        let paddr = allocate()?;
        if self.nodes[n].oid != 0 {
            free(self.nodes[n].oid)?;
        }
        self.nodes[n].oid = paddr;
        let block = node_codec::serialize(&self.nodes[n], &self.shape, n == ROOT, paddr, xid)?;
        write(paddr, block)?;
        self.nodes[n].dirty = false;
        Ok(())
    }

    /// Writes a virtual tree: every changed node goes to a new block and `relocate(oid, new block)` updates the object map
    /// (which frees the old block). Removed nodes leave the map through `remove`.
    pub fn flush_virtual(
        &mut self,
        xid: u64,
        allocate: &mut dyn FnMut() -> Result<u64>,
        relocate: &mut dyn FnMut(u64, u64) -> Result<()>,
        remove: &mut dyn FnMut(u64) -> Result<()>,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        if self.physical {
            return Err(ApfsError::internal(t!("MBTree.NotVirtual")));
        }
        for oid in std::mem::take(&mut self.deleted_oids) {
            remove(oid)?;
        }
        self.flush_virtual_node(ROOT, xid, allocate, relocate, write)?;
        self.created_oids.clear();
        self.dirty_nodes.clear();
        Ok(())
    }

    fn flush_virtual_node(
        &mut self,
        n: usize,
        xid: u64,
        allocate: &mut dyn FnMut() -> Result<u64>,
        relocate: &mut dyn FnMut(u64, u64) -> Result<()>,
        write: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        if !self.nodes[n].is_leaf() {
            for i in 0..self.nodes[n].count() {
                let Some(c) = self.nodes[n].children[i] else { continue };
                let coid = self.nodes[c].oid;
                if let Some(v) = self.nodes[n].vals[i].as_mut() {
                    bin::put_u64(v, 0, coid);
                }
                self.flush_virtual_node(c, xid, allocate, relocate, write)?;
            }
        }
        if !self.nodes[n].dirty {
            return Ok(());
        }
        let paddr = allocate()?;
        let oid = self.nodes[n].oid;
        write(paddr, node_codec::serialize(&self.nodes[n], &self.shape, n == ROOT, oid, xid)?)?;
        relocate(oid, paddr)?;
        self.nodes[n].dirty = false;
        Ok(())
    }

    /// Writes an ephemeral tree (free queue): every node is rewritten at every checkpoint. `place(oid, block)`.
    pub fn flush_ephemeral(&mut self, xid: u64, place: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>) -> Result<()> {
        if self.physical {
            return Err(ApfsError::internal(t!("MBTree.NotEphemeral")));
        }
        self.deleted_oids.clear();
        self.created_oids.clear();
        self.flush_ephemeral_node(ROOT, xid, place)?;
        self.dirty_nodes.clear();
        Ok(())
    }

    fn flush_ephemeral_node(
        &mut self,
        n: usize,
        xid: u64,
        place: &mut dyn FnMut(u64, Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        if !self.nodes[n].is_leaf() {
            for i in 0..self.nodes[n].count() {
                let c = self.child(n, i)?;
                let coid = self.nodes[c].oid;
                if let Some(v) = self.nodes[n].vals[i].as_mut() {
                    bin::put_u64(v, 0, coid);
                }
                self.flush_ephemeral_node(c, xid, place)?;
            }
        }
        let oid = self.nodes[n].oid;
        place(oid, node_codec::serialize(&self.nodes[n], &self.shape, n == ROOT, oid, xid)?)?;
        self.nodes[n].dirty = false;
        Ok(())
    }

    /// Every node (loading them), depth first; for tests and checks.
    pub fn all_nodes(&mut self) -> Result<Vec<usize>> {
        let mut out = Vec::new();
        let mut stack = vec![ROOT];
        while let Some(n) = stack.pop() {
            out.push(n);
            if !self.nodes[n].is_leaf() {
                for i in (0..self.nodes[n].count()).rev() {
                    stack.push(self.child(n, i)?);
                }
            }
        }
        Ok(out)
    }
}

/// Splits about the middle by bytes (both halves at least one record).
fn split_point(n: &MNode) -> usize {
    let size = |i: usize| n.keys[i].len() + n.vals[i].as_ref().map_or(0, Vec::len) + 8;
    let total: usize = (0..n.count()).map(size).sum();
    let mut acc = 0;
    for i in 0..n.count() - 1 {
        acc += size(i);
        if acc * 2 >= total {
            return (i + 1).max(1);
        }
    }
    n.count() - 1
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::container::constants::*;
    use crate::write::key_order;

    fn empty_root(shape: &TreeShape) -> Vec<u8> {
        let mut footer = vec![0u8; FOOTER_SIZE];
        bin::put_u32(&mut footer, 4, shape.block_size as u32);
        bin::put_u32(&mut footer, 8, shape.fixed_key_size as u32);
        bin::put_u32(&mut footer, 12, shape.fixed_val_size as u32);
        bin::put_u64(&mut footer, 32, 1);
        let root = MNode { footer: Some(footer), ..Default::default() };
        node_codec::serialize(&root, shape, true, 1, 1).unwrap()
    }

    fn omap_key(oid: u64) -> Vec<u8> {
        let mut k = vec![0u8; 16];
        bin::put_u64(&mut k, 0, oid);
        k
    }

    /// Builds a physical tree in a fake disk, adds/removes many records, flushes, reloads and compares.
    #[test]
    fn physical_tree_round_trip() {
        let shape = TreeShape {
            subtype: TYPE_OMAP,
            storage_flag: OBJ_PHYSICAL,
            fixed_key_size: 16,
            fixed_val_size: 16,
            compare: key_order::omap,
            block_size: 4096,
        };
        let disk: Arc<Mutex<HashMap<u64, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        disk.lock().unwrap().insert(100, empty_root(&shape));
        let d = disk.clone();
        let load: LoadFn = Box::new(move |oid, _| Ok(d.lock().unwrap()[&oid].clone()));
        let mut t = MutableBTree::new(shape, 100, load, None).unwrap();
        for i in 0..5000u64 {
            t.put(omap_key(i * 7 % 5003), Some(vec![i as u8; 16])).unwrap();
        }
        for i in 0..1000u64 {
            assert!(t.delete(&omap_key(i * 7 % 5003)).unwrap());
        }
        assert_eq!(t.key_count(), 4000);
        let mut next = 1000u64;
        let w = disk.clone();
        let root = t
            .flush_physical(
                2,
                &mut || {
                    next += 1;
                    Ok(next)
                },
                &mut |_| Ok(()),
                &mut |p, b| {
                    w.lock().unwrap().insert(p, b);
                    Ok(())
                },
            )
            .unwrap();
        let d = disk.clone();
        let load: LoadFn = Box::new(move |oid, _| Ok(d.lock().unwrap()[&oid].clone()));
        let mut back = MutableBTree::new(shape, root, load, None).unwrap();
        let all = back.scan(&|_| Ok(Ordering::Equal), true).unwrap();
        assert_eq!(all.len(), 4000);
        assert!(all.windows(2).all(|w| key_order::omap(&w[0].key, &w[1].key) == Ordering::Less));
        assert_eq!(back.node_count(), back.all_nodes().unwrap().len() as u64);
        let f = back.floor(&omap_key(u64::MAX)).unwrap().unwrap();
        assert_eq!(f.key, all.last().unwrap().key);
    }
}
