//! Reads a B-tree node from its on-disk form and writes it back (btree_node_phys_t).

use super::key_order::KeyComparer;
use crate::btree::MAX_DEPTH;
use crate::container::constants::*;
use crate::error::{ApfsError, Result};
use crate::t;
use crate::util::{bin, fletcher64};

/// A B-tree's format: subtype, storage kind (physical/virtual/ephemeral), fixed key/value sizes and order. In fixed-size
/// trees (omap, free queue) the table of contents is reserved up front for as many records as a node can hold and records
/// are 8-byte aligned; in variable-size trees the table grows in steps of 16 entries and records are packed.
#[derive(Clone, Copy)]
pub struct TreeShape {
    pub subtype: u32,
    pub storage_flag: u32,
    pub fixed_key_size: usize,
    pub fixed_val_size: usize,
    pub compare: KeyComparer,
    pub block_size: usize,
}

pub const HEADER_SIZE: usize = BTREE_NODE_HEADER_SIZE; // 56
pub const FOOTER_SIZE: usize = BTREE_INFO_SIZE; // 40
pub const TOC_INCREMENT: usize = 16;
pub const NO_OFFSET: u16 = 0xFFFF;

impl TreeShape {
    pub fn is_fixed(&self) -> bool {
        self.fixed_key_size > 0
    }

    /// Record slots in a fixed-size node's table of contents (same as apfsck's node_min_table_size).
    pub fn fixed_capacity(&self, leaf: bool) -> usize {
        (self.block_size - HEADER_SIZE) / (self.fixed_key_size + if leaf { self.fixed_val_size } else { 8 } + 4)
    }
}

/// An in-memory, modifiable B-tree node. Children are indices into the owning tree's node arena.
#[derive(Debug, Clone, Default)]
pub struct MNode {
    /// On-disk identity: block address in a physical tree (0 when not yet written), object id in a virtual/ephemeral tree.
    pub oid: u64,
    pub level: usize,
    pub dirty: bool,
    pub keys: Vec<Vec<u8>>,
    /// Values; `None` in a leaf = ghost record. In an index node the 8-byte child id.
    pub vals: Vec<Option<Vec<u8>>>,
    /// Loaded children of an index node (same order as `keys`; `None` when not loaded).
    pub children: Vec<Option<usize>>,
    /// btree_info_t (40 bytes) on the root; `None` elsewhere.
    pub footer: Option<Vec<u8>>,
}

impl MNode {
    pub fn is_leaf(&self) -> bool {
        self.level == 0
    }

    pub fn count(&self) -> usize {
        self.keys.len()
    }

    /// Key + value bytes record `i` takes in the node (without its table-of-contents entry).
    pub fn record_bytes(&self, i: usize) -> usize {
        self.keys[i].len() + self.vals[i].as_ref().map_or(0, Vec::len)
    }

    fn data_length(&self) -> usize {
        (0..self.count()).map(|i| self.record_bytes(i)).sum()
    }
}

pub fn parse(b: &[u8], shape: &TreeShape, is_root: bool) -> Result<MNode> {
    let flags = bin::u16(b, 32)?;
    let level = bin::u16(b, 34)? as usize;
    let n = bin::u32(b, 36)? as usize;
    let toc_off = bin::u16(b, 40)? as usize;
    let toc_len = bin::u16(b, 42)? as usize;
    let root = flags & BTNODE_ROOT != 0;
    let leaf = flags & BTNODE_LEAF != 0;
    let fixed_kv = flags & BTNODE_FIXED_KV_SIZE != 0;
    if root != is_root {
        return Err(ApfsError::corrupt(t!("Codec.RootFlagMismatch")));
    }
    if leaf != (level == 0) {
        return Err(ApfsError::corrupt(t!("Codec.LeafFlagLevelMismatch")));
    }
    if fixed_kv != shape.is_fixed() {
        return Err(ApfsError::corrupt(t!("Codec.FixedFlagMismatch")));
    }
    if level >= MAX_DEPTH {
        return Err(ApfsError::corrupt(t!("Codec.InvalidLevel")));
    }
    let toc_start = HEADER_SIZE + toc_off;
    let key_start = toc_start + toc_len;
    let val_end = b.len().saturating_sub(if root { FOOTER_SIZE } else { 0 });
    let entry = if fixed_kv { 4 } else { 8 };
    if key_start > val_end || (n as u64) * entry as u64 > toc_len as u64 {
        return Err(ApfsError::corrupt(t!("Codec.InvalidToc")));
    }

    let mut node = MNode { oid: bin::u64(b, 8)?, level, ..Default::default() };
    for i in 0..n {
        let tp = toc_start + i * entry;
        let (k_off, k_len, v_off, v_len) = if fixed_kv {
            (
                bin::u16(b, tp)? as usize,
                shape.fixed_key_size,
                bin::u16(b, tp + 2)?,
                if leaf { shape.fixed_val_size } else { 8 },
            )
        } else {
            (
                bin::u16(b, tp)? as usize,
                bin::u16(b, tp + 2)? as usize,
                bin::u16(b, tp + 4)?,
                bin::u16(b, tp + 6)? as usize,
            )
        };
        if key_start + k_off + k_len > val_end {
            return Err(ApfsError::corrupt(t!("Codec.KeyOutOfBounds")));
        }
        node.keys.push(b[key_start + k_off..key_start + k_off + k_len].to_vec());
        if v_off == NO_OFFSET {
            if !leaf {
                return Err(ApfsError::corrupt(t!("Codec.GhostInIndex")));
            }
            node.vals.push(None);
        } else {
            let v_start = val_end as i64 - i64::from(v_off);
            if v_start < key_start as i64 || v_start as usize + v_len > val_end {
                return Err(ApfsError::corrupt(t!("Codec.ValueOutOfBounds")));
            }
            if !leaf && v_len != 8 {
                return Err(ApfsError::corrupt(t!("Codec.IndexValueNot8")));
            }
            let v_start = v_start as usize;
            node.vals.push(Some(b[v_start..v_start + v_len].to_vec()));
        }
        node.children.push(None);
    }
    if root {
        node.footer = Some(b[b.len() - FOOTER_SIZE..].to_vec());
    }
    Ok(node)
}

fn toc_length(count: usize, leaf: bool, shape: &TreeShape) -> usize {
    if shape.is_fixed() {
        shape.fixed_capacity(leaf) * 4
    } else {
        count.max(1).div_ceil(TOC_INCREMENT) * TOC_INCREMENT * 8
    }
}

/// Whether the node fits in a block (on the root the 40-byte info footer counts too).
pub fn fits(node: &MNode, shape: &TreeShape, is_root: bool) -> bool {
    fits_counts(node.count(), node.data_length(), node.is_leaf(), shape, is_root)
}

/// Whether `count` records with `data_bytes` key + value bytes in total fit in one node.
pub fn fits_counts(count: usize, data_bytes: usize, leaf: bool, shape: &TreeShape, is_root: bool) -> bool {
    if shape.is_fixed() && count > shape.fixed_capacity(leaf) {
        return false;
    }
    let avail = shape.block_size - HEADER_SIZE - if is_root { FOOTER_SIZE } else { 0 };
    toc_length(count, leaf, shape) + data_bytes <= avail
}

/// Writes the node in on-disk form and computes its checksum.
pub fn serialize(node: &MNode, shape: &TreeShape, is_root: bool, oid: u64, xid: u64) -> Result<Vec<u8>> {
    if !fits(node, shape, is_root) {
        return Err(ApfsError::internal(t!("Codec.NodeTooBig")));
    }
    let bs = shape.block_size;
    let mut s = vec![0u8; bs];
    bin::put_u64(&mut s, 8, oid);
    bin::put_u64(&mut s, 16, xid);
    let obj_type = if is_root { TYPE_BTREE } else { TYPE_BTREE_NODE } | shape.storage_flag;
    bin::put_u32(&mut s, 24, obj_type);
    bin::put_u32(&mut s, 28, shape.subtype);

    let flags = if is_root { BTNODE_ROOT } else { 0 }
        | if node.is_leaf() { BTNODE_LEAF } else { 0 }
        | if shape.is_fixed() { BTNODE_FIXED_KV_SIZE } else { 0 };
    bin::put_u16(&mut s, 32, flags);
    bin::put_u16(&mut s, 34, node.level as u16);
    bin::put_u32(&mut s, 36, node.count() as u32);
    let toc_len = toc_length(node.count(), node.is_leaf(), shape);
    bin::put_u16(&mut s, 40, 0); // table_space.off
    bin::put_u16(&mut s, 42, toc_len as u16); // table_space.len

    let key_start = HEADER_SIZE + toc_len;
    let val_end = bs - if is_root { FOOTER_SIZE } else { 0 };
    let (mut k_pos, mut v_pos) = (0usize, 0usize);
    for i in 0..node.count() {
        let key = &node.keys[i];
        if shape.is_fixed() && key.len() != shape.fixed_key_size {
            return Err(ApfsError::internal(t!("Codec.FixedKeySizeMismatch")));
        }
        s[key_start + k_pos..key_start + k_pos + key.len()].copy_from_slice(key);
        let mut v_off_field = NO_OFFSET;
        if let Some(val) = &node.vals[i] {
            v_pos += val.len();
            s[val_end - v_pos..val_end - v_pos + val.len()].copy_from_slice(val);
            v_off_field = v_pos as u16;
        }
        let tp = HEADER_SIZE + i * if shape.is_fixed() { 4 } else { 8 };
        if shape.is_fixed() {
            bin::put_u16(&mut s, tp, k_pos as u16);
            bin::put_u16(&mut s, tp + 2, v_off_field);
        } else {
            bin::put_u16(&mut s, tp, k_pos as u16);
            bin::put_u16(&mut s, tp + 2, key.len() as u16);
            bin::put_u16(&mut s, tp + 4, v_off_field);
            bin::put_u16(&mut s, tp + 6, node.vals[i].as_ref().map_or(0, Vec::len) as u16);
        }
        k_pos += key.len();
    }
    let free_len = val_end - v_pos - (key_start + k_pos);
    bin::put_u16(&mut s, 44, k_pos as u16); // free_space.off (from the start of the key area)
    bin::put_u16(&mut s, 46, free_len as u16); // free_space.len
    bin::put_u16(&mut s, 48, NO_OFFSET); // key_free_list: empty
    bin::put_u16(&mut s, 50, 0);
    bin::put_u16(&mut s, 52, NO_OFFSET); // val_free_list: empty
    bin::put_u16(&mut s, 54, 0);

    if is_root {
        let footer = node.footer.as_ref().ok_or_else(|| ApfsError::internal(t!("Codec.RootNoFooter")))?;
        s[bs - FOOTER_SIZE..].copy_from_slice(footer);
    }
    fletcher64::seal(&mut s);
    Ok(s)
}
