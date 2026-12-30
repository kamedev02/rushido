//! B-tree key orders (the same rules as apfsck's keycmp). Records must sit in the tree in this order; a wrong order breaks
//! lookups and makes the disk look corrupt. Keys too short to hold a field compare as if it were zero (the full check's
//! order check compares every key on disk, corrupt ones included).

use std::cmp::Ordering;

use crate::volume::records::JType;

/// A key comparison of one tree.
pub type KeyComparer = fn(&[u8], &[u8]) -> Ordering;

fn le64(k: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    if off < k.len() {
        let n = (k.len() - off).min(8);
        b[..n].copy_from_slice(&k[off..off + n]);
    }
    u64::from_le_bytes(b)
}

fn le32(k: &[u8], off: usize) -> u32 {
    le64(k, off) as u32
}

/// omap_key_t: (oid, xid).
pub fn omap(a: &[u8], b: &[u8]) -> Ordering {
    le64(a, 0).cmp(&le64(b, 0)).then_with(|| le64(a, 8).cmp(&le64(b, 8)))
}

/// spaceman_free_queue_key_t: (xid, paddr).
pub fn free_queue(a: &[u8], b: &[u8]) -> Ordering {
    omap(a, b)
}

/// j_phys_ext_key_t: physical address (the object-id part of j_key).
pub fn extent_ref(a: &[u8], b: &[u8]) -> Ordering {
    fs(a, b)
}

const ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;

/// File-system tree: (object id, type, type-specific number, name). Number: the name hash of a hashed directory entry
/// (length bits masked), the logical offset of an extent, the sibling id of a sibling link; name: directory entry and
/// attribute name (byte by byte).
pub fn fs(a: &[u8], b: &[u8]) -> Ordering {
    let (ha, hb) = (le64(a, 0), le64(b, 0));
    (ha & ID_MASK)
        .cmp(&(hb & ID_MASK))
        .then_with(|| (ha >> 60).cmp(&(hb >> 60)))
        .then_with(|| {
            let ty = (ha >> 60) as u8;
            number(ty, a).cmp(&number(ty, b)).then_with(|| name(ty, a).cmp(name(ty, b)))
        })
}

fn number(ty: u8, k: &[u8]) -> u64 {
    match ty {
        t if t == JType::DirRec as u8 && is_hashed_drec(k) => u64::from(le32(k, 8) & !0x3FF),
        t if t == JType::FileExtent as u8 || t == JType::SiblingLink as u8 => le64(k, 8),
        t if t == JType::FileInfo as u8 => le64(k, 8) & 0x00FF_FFFF_FFFF_FFFF,
        _ => 0,
    }
}

/// The name (without the trailing NUL; compared like C strcmp up to the NUL).
fn name(ty: u8, k: &[u8]) -> &[u8] {
    let s: &[u8] = match ty {
        // A short (corrupt) key counts as an empty name
        t if t == JType::DirRec as u8 => {
            if is_hashed_drec(k) {
                &k[12..]
            } else if k.len() > 10 {
                &k[10..]
            } else {
                &[]
            }
        }
        t if t == JType::Xattr as u8 || t == JType::SnapName as u8 => {
            if k.len() > 10 {
                &k[10..]
            } else {
                &[]
            }
        }
        _ => &[],
    };
    match s.iter().position(|&c| c == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Whether the key is hashed (j_drec_hashed_key_t): key length is 12 + name length.
pub fn is_hashed_drec(k: &[u8]) -> bool {
    k.len() >= 12 && 12 + (le32(k, 8) & 0x3FF) as usize == k.len()
}
