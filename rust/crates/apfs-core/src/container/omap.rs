//! Object map (omap_phys_t): virtual oid + xid → physical address.

use std::cmp::Ordering;
use std::sync::Arc;

use super::constants::*;
use super::object_reader::{Block, ObjectReader};
use crate::btree::{BTree, Flow};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;
use crate::util::lru::LruCache;

/// omap_val_t: the physical location of a virtual object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapValue {
    pub paddr: u64,
    pub flags: u32,
    pub size: u32,
    pub xid: u64,
}

impl OmapValue {
    pub fn is_encrypted(&self) -> bool {
        self.flags & OMAP_VAL_ENCRYPTED != 0
    }
}

/// One object map record (omap_key_t + omap_val_t).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmapRecord {
    pub oid: u64,
    pub xid: u64,
    pub flags: u32,
    pub size: u32,
    pub paddr: u64,
}

pub struct ObjectMap {
    tree: BTree,
    raw: Block,
    tree_type: u32,
    // Every fs-tree node access needs an omap lookup; the disk does not change, so results are cached safely.
    cache: LruCache<(u64, u64), Option<OmapValue>>,
}

impl ObjectMap {
    pub fn open(reader: Arc<ObjectReader>, omap_paddr: u64) -> Result<Self> {
        let omap = reader.read_object(omap_paddr, TYPE_OMAP, 0, None)?;
        let tree_type = bin::u32(&omap, 40)?;
        let tree_oid = bin::u64(&omap, 48)?;
        if tree_type & OBJECT_TYPE_FLAGS_MASK != OBJ_PHYSICAL {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Omap.NonPhysicalTree")));
        }
        let tree = BTree::new(reader, tree_oid, TYPE_OMAP, None, false, None)?;
        Ok(Self { tree, raw: omap, tree_type, cache: LruCache::new(65_536) })
    }

    pub fn tree_type(&self) -> u32 {
        self.tree_type
    }

    /// The raw bytes of the omap_phys_t object.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The object map tree (the full check walks its nodes).
    pub fn tree(&self) -> &BTree {
        &self.tree
    }

    /// Every record of the map in key order (not cached).
    pub fn for_each_record(&self, f: &mut dyn FnMut(OmapRecord) -> Result<Flow>) -> Result<()> {
        self.tree.scan(&|_| Ok(Ordering::Equal), false, &mut |k, v| {
            if k.len() < 16 || v.len() < 16 {
                return Err(ApfsError::corrupt(t!("Omap.RecordTooShort")));
            }
            f(OmapRecord {
                oid: bin::u64(k, 0)?,
                xid: bin::u64(k, 8)?,
                flags: bin::u32(v, 0)?,
                size: bin::u32(v, 4)?,
                paddr: bin::u64(v, 8)?,
            })
        })
    }

    /// The newest mapping of `oid` whose xid is not above `max_xid`.
    pub fn lookup(&self, oid: u64, max_xid: u64) -> Result<Option<OmapValue>> {
        self.cache.get_or_add((oid, max_xid), |&(oid, xid)| self.lookup_uncached(oid, xid))
    }

    fn lookup_uncached(&self, oid: u64, max_xid: u64) -> Result<Option<OmapValue>> {
        let mut best: Option<OmapValue> = None;
        let cmp = |k: &[u8]| Ok(bin::u64(k, 0)?.cmp(&oid));
        self.tree.scan(&cmp, false, &mut |k, v| {
            let xid = bin::u64(k, 8)?;
            if xid <= max_xid && best.is_none_or(|b| xid >= b.xid) {
                best = Some(OmapValue { paddr: bin::u64(v, 8)?, flags: bin::u32(v, 0)?, size: bin::u32(v, 4)?, xid });
            }
            Ok(Flow::Continue(()))
        })?;
        Ok(best.filter(|b| b.flags & OMAP_VAL_DELETED == 0))
    }

    /// [`lookup`](Self::lookup) that fails with corrupt data when nothing is found.
    pub fn resolve(&self, oid: u64, max_xid: u64) -> Result<OmapValue> {
        self.lookup(oid, max_xid)?.ok_or_else(|| ApfsError::corrupt(t!("Omap.ObjectNotFound", oid)))
    }
}
