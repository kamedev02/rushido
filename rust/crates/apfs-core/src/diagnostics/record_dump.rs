//! Development: the raw records of a path in the file-system tree (directory entry, inode, data stream, extents,
//! attributes…) in hex. Used to compare the records the writer produces with those of macOS/Linux. Read-only.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::ControlFlow;

use crate::btree::BTree;
use crate::container::constants::TYPE_BLOCK_REF_TREE;
use crate::error::Result;
use crate::t;
use crate::util::bin;
use crate::volume::records::{JType, jkey};
use crate::volume::{ApfsVolume, XATTR_DATA_STREAM};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn type_name(raw: u8) -> String {
    JType::from_raw(raw).map_or_else(|| raw.to_string(), |t| format!("{t:?}"))
}

pub fn lines(v: &ApfsVolume, path: &str) -> Result<Vec<String>> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (ino, _) = v.lookup_components(&parts)?;
    let mut ids: HashSet<u64> = [ino.id, ino.private_id].into_iter().collect();
    for x in v.list_xattrs(ino.id)? {
        if x.data.len() >= 8 && x.flags & XATTR_DATA_STREAM != 0 {
            ids.insert(bin::u64(&x.data, 0)?);
        }
    }
    let mut out = Vec::new();
    let mut phys_blocks = Vec::new();
    v.for_each_record(&mut |k, val| {
        let (id, ty) = (jkey::obj_id(k)?, jkey::type_raw(k)?);
        if ty == JType::FileExtent as u8 && ids.contains(&id) && val.len() >= 16 && bin::u64(val, 8)? != 0 {
            phys_blocks.push(bin::u64(val, 8)?);
        }
        let drec_here = ty == JType::DirRec as u8
            && id == ino.parent_id
            && ApfsVolume::parse_dir_rec(k, val)?.is_some_and(|d| d.file_id == ino.id);
        if ids.contains(&id) || drec_here {
            out.push(t!("Dump.RecordKey", type_name(ty), id, hex(&k[8..])));
            out.push(t!("Dump.RecordValue", val.len(), hex(val)));
        }
        Ok(ControlFlow::Continue(()))
    })?;
    // The file's physical extent records (extentref tree)
    let tree = BTree::new(v.reader().clone(), v.extent_ref_tree_oid(), TYPE_BLOCK_REF_TREE, None, false, None)?;
    tree.scan(&|_| Ok(Ordering::Equal), false, &mut |k, val| {
        let paddr = jkey::obj_id(k)?;
        let lk = bin::u64(val, 0)?;
        let len = lk & 0x0FFF_FFFF_FFFF_FFFF;
        if phys_blocks.iter().any(|&b| b >= paddr && b < paddr + len) {
            out.push(t!("Dump.PhysExtent", paddr, len, lk >> 60, bin::u64(val, 8)?, bin::i32(val, 16)?));
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(out)
}
