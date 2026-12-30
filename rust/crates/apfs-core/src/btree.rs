//! Read-only APFS B-tree (btree_node_phys_t). Reads both physical (omap) and virtual (fs-tree) trees.
//!
//! Safety: the node level drops by exactly one on every descent (no cycle possible) and the depth is at most 16. A scan
//! never descends into the same node (physical address) twice: a shared child (DAG) is corrupt data — otherwise every
//! pointer walks the child again and a single lookup grows exponentially with ~1000 pointers per level (1.8.1). Keys of the
//! same oid with different xids spreading over several children is legitimate; descending into the same NODE twice is not.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::container::constants::*;
use crate::container::object_reader::{Block, DecryptBlock, ObjectReader};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;

pub const MAX_DEPTH: usize = 16;

/// Resolves a child node oid of a virtual tree to its physical address and whether it is encrypted.
pub type ResolveVirtual = Arc<dyn Fn(u64) -> Result<(u64, bool)> + Send + Sync>;

/// A record of a leaf (copies of key and value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BTreeEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// A node of the tree (for the full check). `obj_type`: the whole o_type field (flags included, decrypted).
#[derive(Debug, Clone, Copy)]
pub struct NodeVisit {
    pub paddr: u64,
    pub oid: u64,
    pub level: u16,
    pub count: u32,
    pub obj_type: u32,
}

/// What the scan callback returns: keep going or stop.
pub type Flow = ControlFlow<()>;

/// Scan callback: gets each record (key, value) and may stop the scan.
pub type ScanFn<'a> = dyn FnMut(&[u8], &[u8]) -> Result<Flow> + 'a;

/// Node walk callback.
pub type NodeFn<'a> = dyn FnMut(NodeVisit) -> Result<()> + 'a;

pub struct BTree {
    reader: Arc<ObjectReader>,
    resolve_virtual: Option<ResolveVirtual>,
    crypto: Option<Arc<dyn DecryptBlock>>,
    root_paddr: u64,
    root_encrypted: bool,
    subtype: u32,
    fixed_key_size: u32,
    fixed_val_size: u32,
    height: u16,
}

impl BTree {
    /// * `root_paddr` — physical address of the root node.
    /// * `subtype` — the tree's type (OMAP, FSTREE…); the nodes' o_subtype must match (0: any).
    /// * `resolve_virtual` — for virtual trees, turns child oids into physical addresses; `None` for physical trees.
    /// * `crypto` — decrypts nodes on an encrypted volume (for nodes the omap marks encrypted).
    pub fn new(
        reader: Arc<ObjectReader>,
        root_paddr: u64,
        subtype: u32,
        resolve_virtual: Option<ResolveVirtual>,
        root_encrypted: bool,
        crypto: Option<Arc<dyn DecryptBlock>>,
    ) -> Result<Self> {
        if root_encrypted && crypto.is_none() {
            return Err(ApfsError::new(ErrorCode::Encrypted, t!("BTree.NoKeyForEncryptedNode")));
        }
        let dec = if root_encrypted { crypto.as_deref() } else { None };
        let root = reader.read_object(root_paddr, TYPE_BTREE, 0, dec)?;
        check_subtype(subtype, &root, root_paddr)?;
        if bin::u16(&root, 32)? & BTNODE_ROOT == 0 {
            return Err(ApfsError::corrupt(t!("BTree.RootNotMarked", root_paddr)));
        }
        let info = root.len() - BTREE_INFO_SIZE;
        let node_size = bin::u32(&root, info + 4)?;
        if node_size != reader.block_size() {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("BTree.NodeSizeMismatch", node_size)));
        }
        let fixed_key_size = bin::u32(&root, info + 8)?;
        let fixed_val_size = bin::u32(&root, info + 12)?;
        let height = bin::u16(&root, 34)?;
        Ok(Self {
            reader,
            resolve_virtual,
            crypto,
            root_paddr,
            root_encrypted,
            subtype,
            fixed_key_size,
            fixed_val_size,
            height,
        })
    }

    /// Level of the root node (0 = a tree that is a single leaf).
    pub fn height(&self) -> u16 {
        self.height
    }

    pub fn root_paddr(&self) -> u64 {
        self.root_paddr
    }

    pub fn reader(&self) -> &Arc<ObjectReader> {
        &self.reader
    }

    /// Ordered scan. `compare` tells, for a key, whether it is below the range (`Less`), in it (`Equal`) or above it
    /// (`Greater`); it must look only at the key's sort prefix (an error — e.g. a key too short to compare — ends the scan). `f` gets each record in the range (key, value) and may stop
    /// the scan. With `include_ghosts`, records without a value (the space manager's free queue stores one-block extents
    /// like this) are passed with an empty value; otherwise they are skipped.
    pub fn scan(
        &self,
        compare: &dyn Fn(&[u8]) -> Result<Ordering>,
        include_ghosts: bool,
        f: &mut ScanFn<'_>,
    ) -> Result<()> {
        let mut visited = None;
        let mut ctx = ScanCtx { compare, include_ghosts, f, visited: &mut visited };
        let _ = self.scan_node(self.root_paddr, self.root_encrypted, TYPE_BTREE, None, 0, &mut ctx)?;
        Ok(())
    }

    /// [`scan`](Self::scan) that collects every record in the range.
    pub fn scan_vec(&self, compare: &dyn Fn(&[u8]) -> Result<Ordering>, include_ghosts: bool) -> Result<Vec<BTreeEntry>> {
        let mut out = Vec::new();
        self.scan(compare, include_ghosts, &mut |k, v| {
            out.push(BTreeEntry { key: k.to_vec(), value: v.to_vec() });
            Ok(Flow::Continue(()))
        })?;
        Ok(out)
    }

    fn read_node(&self, paddr: u64, encrypted: bool, obj_type: u32, expected_level: Option<u16>) -> Result<(Block, Node)> {
        if encrypted && self.crypto.is_none() {
            return Err(ApfsError::new(ErrorCode::Encrypted, t!("BTree.NoKeyForEncryptedNode")));
        }
        let dec = if encrypted { self.crypto.as_deref() } else { None };
        let data = self.reader.read_object(paddr, obj_type, 0, dec)?;
        check_subtype(self.subtype, &data, paddr)?;
        let node = Node::parse(&data, paddr, self.fixed_key_size, self.fixed_val_size)?;
        if expected_level.is_some_and(|l| node.level != l) {
            return Err(ApfsError::corrupt(t!("BTree.LevelInconsistent", paddr)));
        }
        if node.is_leaf() != (node.level == 0) {
            return Err(ApfsError::corrupt(t!("BTree.LeafFlagLevelMismatch", paddr)));
        }
        Ok((data, node))
    }

    fn child(&self, data: &[u8], e: &EntryLoc, paddr: u64) -> Result<(u64, bool)> {
        let Some(val) = e.val.filter(|v| v.1 >= 8) else {
            return Err(ApfsError::corrupt(t!("BTree.InvalidIndexValue", paddr)));
        };
        let child_oid = bin::u64(data, val.0)?;
        match &self.resolve_virtual {
            None => Ok((child_oid, false)),
            Some(r) => r(child_oid),
        }
    }

    fn scan_node(
        &self,
        paddr: u64,
        encrypted: bool,
        obj_type: u32,
        expected_level: Option<u16>,
        depth: usize,
        ctx: &mut ScanCtx<'_>,
    ) -> Result<Flow> {
        if depth > MAX_DEPTH {
            return Err(ApfsError::corrupt(t!("BTree.TooDeep")));
        }
        let (data, node) = self.read_node(paddr, encrypted, obj_type, expected_level)?;

        if node.is_leaf() {
            for i in 0..node.count {
                let e = node.entry(&data, i, true)?;
                let key = &data[e.key.0..e.key.0 + e.key.1];
                match (ctx.compare)(key)? {
                    Ordering::Less => continue,
                    Ordering::Greater => return Ok(Flow::Break(())),
                    Ordering::Equal => {}
                }
                let flow = match e.val {
                    // record without a value (ghost)
                    None if ctx.include_ghosts => (ctx.f)(key, &[])?,
                    None => continue,
                    Some((off, len)) => (ctx.f)(key, &data[off..off + len])?,
                };
                if flow.is_break() {
                    return Ok(flow);
                }
            }
            return Ok(Flow::Continue(()));
        }

        for i in 0..node.count {
            let e = node.entry(&data, i, false)?;
            if (ctx.compare)(&data[e.key.0..e.key.0 + e.key.1])? == Ordering::Greater {
                return Ok(Flow::Break(())); // this child and the ones after it lie beyond the range
            }
            if i + 1 < node.count {
                let next = node.entry(&data, i + 1, false)?;
                if (ctx.compare)(&data[next.key.0..next.key.0 + next.key.1])? == Ordering::Less {
                    continue; // all of this child is below the range
                }
            }
            let (child_paddr, child_enc) = self.child(&data, &e, paddr)?;
            visit(ctx.visited, paddr, child_paddr)?;
            let flow = self.scan_node(child_paddr, child_enc, TYPE_BTREE_NODE, Some(node.level - 1), depth + 1, ctx)?;
            if flow.is_break() {
                return Ok(flow);
            }
        }
        Ok(Flow::Continue(()))
    }

    /// Reads the nodes of a physical tree ahead, level by level ([`ObjectReader::prefetch`]). Damage is left to the real
    /// walk to report; only I/O errors are returned.
    pub fn prefetch(&self, max_blocks: usize) -> Result<()> {
        if self.resolve_virtual.is_some() {
            return Ok(());
        }
        let mut level = vec![self.root_paddr];
        for height in (1..=self.height.min(MAX_DEPTH as u16)).rev() {
            let mut below = Vec::new();
            for &paddr in &level {
                let ty = if paddr == self.root_paddr { TYPE_BTREE } else { TYPE_BTREE_NODE };
                let (data, node) = match self.read_node(paddr, false, ty, Some(height)) {
                    Ok(n) => n,
                    Err(e) if e.code == ErrorCode::IoError => return Err(e),
                    Err(_) => return Ok(()),
                };
                for i in 0..node.count {
                    match node.entry(&data, i, false).and_then(|e| self.child(&data, &e, paddr)) {
                        Ok((child, _)) => below.push(child),
                        Err(_) => return Ok(()),
                    }
                }
            }
            // A damaged tree can point at the same node many times
            below.sort_unstable();
            below.dedup();
            if below.len() > max_blocks {
                return Ok(());
            }
            self.reader.prefetch(below.clone(), max_blocks, &mut |_| {})?;
            level = below;
        }
        Ok(())
    }

    /// Walks every node of the tree (root included) depth first. The same checks as the read path apply (level, leaf flag,
    /// subtype, depth, shared child). With `order`, key order is checked as well (see [`KeyOrderCheck`]).
    pub fn enumerate_nodes(
        &self,
        mut order: Option<&mut KeyOrderCheck<'_>>,
        f: &mut NodeFn<'_>,
    ) -> Result<()> {
        let mut visited = None;
        self.enumerate_node(self.root_paddr, self.root_encrypted, TYPE_BTREE, None, 0, &mut visited, &mut order, f)
    }

    #[allow(clippy::too_many_arguments)]
    fn enumerate_node(
        &self,
        paddr: u64,
        encrypted: bool,
        obj_type: u32,
        expected_level: Option<u16>,
        depth: usize,
        visited: &mut Option<HashSet<u64>>,
        order: &mut Option<&mut KeyOrderCheck<'_>>,
        f: &mut NodeFn<'_>,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(ApfsError::corrupt(t!("BTree.TooDeep")));
        }
        let (data, node) = self.read_node(paddr, encrypted, obj_type, expected_level)?;
        f(NodeVisit { paddr, oid: bin::u64(&data, 8)?, level: node.level, count: node.count, obj_type: bin::u32(&data, 24)? })?;
        let non_root = node.flags & BTNODE_ROOT == 0;
        if node.is_leaf() {
            if let Some(o) = order.as_deref_mut() {
                for i in 0..node.count {
                    let k = node.entry(&data, i, true)?;
                    o.see(&data, k.key.0, k.key.1, paddr, i == 0 && non_root, true, i == 0);
                }
            }
            return Ok(());
        }
        for i in 0..node.count {
            let e = node.entry(&data, i, false)?;
            if let Some(o) = order.as_deref_mut() {
                o.see(&data, e.key.0, e.key.1, paddr, i == 0 && non_root, false, i == 0);
            }
            let (child_paddr, child_enc) = self.child(&data, &e, paddr)?;
            visit(visited, paddr, child_paddr)?;
            self.enumerate_node(child_paddr, child_enc, TYPE_BTREE_NODE, Some(node.level - 1), depth + 1, visited, order, f)?;
        }
        Ok(())
    }
}

struct ScanCtx<'a> {
    compare: &'a dyn Fn(&[u8]) -> Result<Ordering>,
    include_ghosts: bool,
    f: &'a mut ScanFn<'a>,
    visited: &'a mut Option<HashSet<u64>>,
}

/// Before descending into a child: a scan never descends into the same node twice. The set is created on the scan whose
/// root is an internal node (never allocated for a single-leaf tree or in a leaf); the root is in it too.
fn visit(visited: &mut Option<HashSet<u64>>, parent: u64, child: u64) -> Result<()> {
    let set = visited.get_or_insert_with(|| HashSet::from([parent]));
    if !set.insert(child) {
        return Err(ApfsError::corrupt(t!("BTree.SharedChild", child)));
    }
    Ok(())
}

fn check_subtype(expected: u32, data: &[u8], paddr: u64) -> Result<()> {
    let subtype = bin::u32(data, 28)? & OBJECT_TYPE_MASK;
    if expected != 0 && subtype != expected {
        return Err(ApfsError::corrupt(t!("BTree.UnexpectedSubtype", paddr)));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrderProblem {
    OutOfOrder,
    IndexKeyNotFirst,
    Repeated,
}

/// Comparison of two keys in tree order.
pub type KeyComparison<'a> = &'a dyn Fn(&[u8], &[u8]) -> Ordering;

/// Key order (1.9.1; apfsck btree.c parse_subtree): keys seen in a depth-first walk never decrease, strictly increase in a
/// leaf (no repeats), and the first key of every non-root node equals the separator above it (the index node key). The
/// reader's binary/ordered search and the writer's insert position rely on this order: in a badly ordered leaf a record
/// silently looks "missing".
pub struct KeyOrderCheck<'a> {
    compare: KeyComparison<'a>,
    last: Option<Vec<u8>>,
    pub problems: Vec<(KeyOrderProblem, u64)>,
    pub problem_count: usize,
}

impl<'a> KeyOrderCheck<'a> {
    const MAX_PROBLEMS: usize = 5;

    pub fn new(compare: KeyComparison<'a>) -> Self {
        Self { compare, last: None, problems: Vec::new(), problem_count: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    fn see(&mut self, data: &[u8], off: usize, len: usize, paddr: u64, first_in_non_root: bool, leaf: bool, first_in_node: bool) {
        let key = &data[off..off + len];
        if let Some(last) = &self.last {
            let c = (self.compare)(last, key);
            if c == Ordering::Greater {
                self.add(KeyOrderProblem::OutOfOrder, paddr);
            } else if first_in_non_root && c != Ordering::Equal {
                self.add(KeyOrderProblem::IndexKeyNotFirst, paddr);
            } else if leaf && !first_in_node && c == Ordering::Equal {
                self.add(KeyOrderProblem::Repeated, paddr);
            }
        }
        self.last = Some(key.to_vec());
    }

    fn add(&mut self, kind: KeyOrderProblem, paddr: u64) {
        if self.problem_count < Self::MAX_PROBLEMS {
            self.problems.push((kind, paddr));
        }
        self.problem_count += 1;
    }
}

/// Location of a record in a node: key (offset, length) and value (offset, length), `None` for a record without a value.
struct EntryLoc {
    key: (usize, usize),
    val: Option<(usize, usize)>,
}

/// The parsed header of one node.
struct Node {
    flags: u16,
    level: u16,
    count: u32,
    toc_start: usize,
    key_start: usize,
    val_end: usize,
    key_size: usize,
    val_size: usize,
    fixed: bool,
}

impl Node {
    fn is_leaf(&self) -> bool {
        self.flags & BTNODE_LEAF != 0
    }

    fn parse(data: &[u8], paddr: u64, key_size: u32, val_size: u32) -> Result<Self> {
        let flags = bin::u16(data, 32)?;
        let level = bin::u16(data, 34)?;
        let nkeys = bin::u32(data, 36)?;
        let toc_off = bin::u16(data, 40)? as usize;
        let toc_len = bin::u16(data, 42)? as usize;
        let is_root = flags & BTNODE_ROOT != 0;
        let fixed = flags & BTNODE_FIXED_KV_SIZE != 0;

        if level as usize >= MAX_DEPTH {
            return Err(ApfsError::corrupt(t!("BTree.InvalidLevel", paddr)));
        }
        let toc_start = BTREE_NODE_HEADER_SIZE + toc_off;
        let key_start = toc_start + toc_len;
        let val_end = data.len().saturating_sub(if is_root { BTREE_INFO_SIZE } else { 0 });
        let entry_size: u64 = if fixed { 4 } else { 8 };
        if key_start > val_end || u64::from(nkeys) * entry_size > toc_len as u64 {
            return Err(ApfsError::corrupt(t!("BTree.InvalidToc", paddr)));
        }
        let len = data.len() as u64;
        if fixed && (key_size == 0 || u64::from(key_size) > len || u64::from(val_size) > len) {
            return Err(ApfsError::corrupt(t!("BTree.InvalidFixedKvSize", paddr)));
        }
        Ok(Self {
            flags,
            level,
            count: nkeys,
            toc_start,
            key_start,
            val_end,
            key_size: key_size as usize,
            val_size: val_size as usize,
            fixed,
        })
    }

    /// Location of record `i`.
    fn entry(&self, data: &[u8], i: u32, leaf: bool) -> Result<EntryLoc> {
        let i = i as usize;
        let (k_off, k_len, v_off, v_len);
        if self.fixed {
            let t = self.toc_start + i * 4;
            k_off = bin::u16(data, t)? as usize;
            v_off = bin::u16(data, t + 2)?;
            k_len = self.key_size;
            v_len = if leaf { self.val_size } else { 8 };
        } else {
            let t = self.toc_start + i * 8;
            k_off = bin::u16(data, t)? as usize;
            k_len = bin::u16(data, t + 2)? as usize;
            v_off = bin::u16(data, t + 4)?;
            v_len = bin::u16(data, t + 6)? as usize;
        }
        let k_start = self.key_start + k_off;
        if k_start + k_len > self.val_end {
            return Err(ApfsError::corrupt(t!("BTree.KeyOutOfNode")));
        }
        if v_off == 0xFFFF {
            return Ok(EntryLoc { key: (k_start, k_len), val: None });
        }
        let v_start = self.val_end.checked_sub(v_off as usize);
        match v_start {
            Some(v) if v >= self.key_start && v + v_len <= self.val_end => {
                Ok(EntryLoc { key: (k_start, k_len), val: Some((v, v_len)) })
            }
            _ => Err(ApfsError::corrupt(t!("BTree.ValueOutOfNode"))),
        }
    }
}
