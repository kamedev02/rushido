//! Encoders of file-system records (j_*_key_t / j_*_val_t). Every record that is decoded and re-encoded must come out
//! byte-for-byte the same (tested); the writer touches only the fields it changes.

use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::{bin, names};
use crate::volume::records::{DirEntryType, Inode, JType, jkey};

/// An extended field (x_field_t + its data). Unknown fields are kept as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XField {
    pub ty: u8,
    pub flags: u8,
    pub data: Vec<u8>,
}

// Inode extended field types and flags
pub const XT_NAME: u8 = 4;
pub const XT_DSTREAM: u8 = 8;
pub const XT_SPARSE_BYTES: u8 = 13;
pub const XF_DO_NOT_COPY: u8 = 0x02;
pub const XF_CHILDREN_INHERIT: u8 = 0x08;
pub const XF_SYSTEM_FIELD: u8 = 0x20;
// Inode internal flags
pub const INODE_NO_RSRC_FORK: u64 = 0x8000;
pub const INODE_IS_SPARSE: u64 = 0x200;
// Attribute flags
pub const XATTR_DATA_STREAM: u16 = 0x1;
pub const XATTR_DATA_EMBEDDED: u16 = 0x2;
pub const XATTR_FILE_SYSTEM_OWNED: u16 = 0x4;

pub const PE_KIND_NEW: u8 = 1;

pub fn key(id: u64, ty: JType, extra: usize) -> Vec<u8> {
    let mut k = vec![0u8; 8 + extra];
    bin::put_u64(&mut k, 0, (id & jkey::OBJ_ID_MASK) | ((ty as u64) << jkey::TYPE_SHIFT));
    k
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

// ---- xf_blob ----

pub fn parse_xfields(blob: &[u8]) -> Result<Vec<XField>> {
    let mut list = Vec::new();
    if blob.is_empty() {
        return Ok(list);
    }
    let n = bin::u16(blob, 0)? as usize;
    // The used data size (at 2) is not relied on: macOS disks have a few inodes where it is wrong (see full_check
    // `xfield_problem`). Every field must lie inside the blob by its own size.
    let mut data = 4 + n * 4;
    for i in 0..n {
        let h = 4 + i * 4;
        let size = bin::u16(blob, h + 2)? as usize;
        list.push(XField { ty: blob[h], flags: blob[h + 1], data: bin::slice(blob, data, size)?.to_vec() });
        data += align8(size);
    }
    Ok(list)
}

pub fn encode_xfields(fields: &[XField]) -> Vec<u8> {
    if fields.is_empty() {
        return Vec::new();
    }
    let used: usize = fields.iter().map(|f| align8(f.data.len())).sum();
    let mut b = vec![0u8; 4 + fields.len() * 4 + used];
    bin::put_u16(&mut b, 0, fields.len() as u16);
    bin::put_u16(&mut b, 2, used as u16);
    let mut data = 4 + fields.len() * 4;
    for (i, f) in fields.iter().enumerate() {
        let h = 4 + i * 4;
        b[h] = f.ty;
        b[h + 1] = f.flags;
        bin::put_u16(&mut b, h + 2, f.data.len() as u16);
        b[data..data + f.data.len()].copy_from_slice(&f.data);
        data += align8(f.data.len());
    }
    b
}

/// A name as stored on disk: UTF-8 with a trailing NUL.
pub fn name_z(name: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 1);
    v.extend_from_slice(name.as_bytes());
    v.push(0);
    v
}

pub fn name_xfield(name: &str) -> Vec<u8> {
    name_z(name)
}

/// j_dstream_t (40 bytes): size, allocated, default crypto_id, total written, total read.
pub fn dstream(size: u64, alloced: u64, crypto_id: u64, written: u64, read: u64) -> Vec<u8> {
    let mut d = vec![0u8; 40];
    bin::put_u64(&mut d, 0, size);
    bin::put_u64(&mut d, 8, alloced);
    bin::put_u64(&mut d, 16, crypto_id);
    bin::put_u64(&mut d, 24, written);
    bin::put_u64(&mut d, 32, read);
    d
}

// ---- directory entry ----

/// j_drec_hashed_key_t (on a hashed volume) or j_drec_key_t.
pub fn drec_key(parent: u64, name: &str, hashed: bool, case_insensitive: bool) -> Result<Vec<u8>> {
    let nb = name_z(name);
    if nb.len() > 255 + 1 && hashed {
        return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Records.NameTooLong")));
    }
    if hashed {
        let mut k = key(parent, JType::DirRec, 4 + nb.len());
        bin::put_u32(&mut k, 8, (names::name_hash(name, case_insensitive) << 10) | nb.len() as u32);
        k[12..].copy_from_slice(&nb);
        return Ok(k);
    }
    let mut u = key(parent, JType::DirRec, 2 + nb.len());
    bin::put_u16(&mut u, 8, nb.len() as u16);
    u[10..].copy_from_slice(&nb);
    Ok(u)
}

/// j_drec_val_t: file id, date added, flags (DT_* type) + optional extended fields.
pub fn drec_val(file_id: u64, date_added_ns: i64, ty: DirEntryType, xfields: Option<&[u8]>) -> Vec<u8> {
    let x = xfields.unwrap_or(&[]);
    let mut v = vec![0u8; 18 + x.len()];
    bin::put_u64(&mut v, 0, file_id);
    bin::put_u64(&mut v, 8, date_added_ns as u64);
    bin::put_u16(&mut v, 16, u16::from(ty.0));
    v[18..].copy_from_slice(x);
    v
}

// ---- data stream ----

pub fn dstream_id_val(refcnt: u32) -> Vec<u8> {
    refcnt.to_le_bytes().to_vec()
}

pub fn file_extent_key(private_id: u64, logical: u64) -> Vec<u8> {
    let mut k = key(private_id, JType::FileExtent, 8);
    bin::put_u64(&mut k, 8, logical);
    k
}

/// j_file_extent_val_t: length (+ flags in the top 8 bits), physical block (0 = hole), crypto_id.
pub fn file_extent_val(length_bytes: u64, phys_block: u64, crypto_id: u64, flags: u8) -> Vec<u8> {
    let mut v = vec![0u8; 24];
    bin::put_u64(&mut v, 0, (length_bytes & 0x00FF_FFFF_FFFF_FFFF) | (u64::from(flags) << 56));
    bin::put_u64(&mut v, 8, phys_block);
    bin::put_u64(&mut v, 16, crypto_id);
    v
}

/// j_phys_ext_key_t (extent-reference tree): physical address, type EXTENT.
pub fn phys_ext_key(paddr: u64) -> Vec<u8> {
    key(paddr, JType::Extent, 0)
}

/// j_phys_ext_val_t: length (blocks) + kind (top 4 bits), owner object id, reference count.
pub fn phys_ext_val(blocks: u64, owner_id: u64, refcnt: i32, kind: u8) -> Vec<u8> {
    let mut v = vec![0u8; 20];
    bin::put_u64(&mut v, 0, (blocks & 0x0FFF_FFFF_FFFF_FFFF) | (u64::from(kind) << 60));
    bin::put_u64(&mut v, 8, owner_id);
    bin::put_u32(&mut v, 16, refcnt as u32);
    v
}

// ---- attribute ----

pub fn xattr_key(id: u64, name: &str) -> Vec<u8> {
    let nb = name_z(name);
    let mut k = key(id, JType::Xattr, 2 + nb.len());
    bin::put_u16(&mut k, 8, nb.len() as u16);
    k[10..].copy_from_slice(&nb);
    k
}

/// The modifiable form of j_inode_val_t: the known fixed fields and the extended field list; [`encode`](Self::encode)
/// reproduces a decoded record byte for byte.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InodeRecord {
    pub parent_id: u64,
    pub private_id: u64,
    pub create_ns: i64,
    pub mod_ns: i64,
    pub change_ns: i64,
    pub access_ns: i64,
    pub internal_flags: u64,
    pub children_or_links: i32,
    pub default_protection_class: u32,
    pub write_generation_counter: u32,
    pub bsd_flags: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    pub pad1: u16,
    pub uncompressed_size: u64,
    pub xfields: Vec<XField>,
}

impl InodeRecord {
    pub const BASE_SIZE: usize = 92;

    pub fn parse(v: &[u8]) -> Result<Self> {
        if v.len() < Self::BASE_SIZE {
            return Err(ApfsError::corrupt(t!("Records.InodeTooShort")));
        }
        Ok(Self {
            parent_id: bin::u64(v, 0)?,
            private_id: bin::u64(v, 8)?,
            create_ns: bin::i64(v, 16)?,
            mod_ns: bin::i64(v, 24)?,
            change_ns: bin::i64(v, 32)?,
            access_ns: bin::i64(v, 40)?,
            internal_flags: bin::u64(v, 48)?,
            children_or_links: bin::i32(v, 56)?,
            default_protection_class: bin::u32(v, 60)?,
            write_generation_counter: bin::u32(v, 64)?,
            bsd_flags: bin::u32(v, 68)?,
            owner: bin::u32(v, 72)?,
            group: bin::u32(v, 76)?,
            mode: bin::u16(v, 80)?,
            pad1: bin::u16(v, 82)?,
            uncompressed_size: bin::u64(v, 84)?,
            xfields: parse_xfields(&v[Self::BASE_SIZE..])?,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let x = encode_xfields(&self.xfields);
        let mut v = vec![0u8; Self::BASE_SIZE + x.len()];
        bin::put_u64(&mut v, 0, self.parent_id);
        bin::put_u64(&mut v, 8, self.private_id);
        bin::put_u64(&mut v, 16, self.create_ns as u64);
        bin::put_u64(&mut v, 24, self.mod_ns as u64);
        bin::put_u64(&mut v, 32, self.change_ns as u64);
        bin::put_u64(&mut v, 40, self.access_ns as u64);
        bin::put_u64(&mut v, 48, self.internal_flags);
        bin::put_u32(&mut v, 56, self.children_or_links as u32);
        bin::put_u32(&mut v, 60, self.default_protection_class);
        bin::put_u32(&mut v, 64, self.write_generation_counter);
        bin::put_u32(&mut v, 68, self.bsd_flags);
        bin::put_u32(&mut v, 72, self.owner);
        bin::put_u32(&mut v, 76, self.group);
        bin::put_u16(&mut v, 80, self.mode);
        bin::put_u16(&mut v, 82, self.pad1);
        bin::put_u64(&mut v, 84, self.uncompressed_size);
        v[Self::BASE_SIZE..].copy_from_slice(&x);
        v
    }

    pub fn find(&self, ty: u8) -> Option<&XField> {
        self.xfields.iter().find(|f| f.ty == ty)
    }

    pub fn set(&mut self, ty: u8, flags: u8, data: Vec<u8>) {
        let f = XField { ty, flags, data };
        match self.xfields.iter().position(|x| x.ty == ty) {
            Some(i) => self.xfields[i] = f,
            None => self.xfields.push(f),
        }
        // Stable sort, like C#'s List.Sort on distinct types
        self.xfields.sort_by_key(|x| x.ty);
    }

    pub fn remove(&mut self, ty: u8) {
        self.xfields.retain(|f| f.ty != ty);
    }

    pub fn is_directory(&self) -> bool {
        self.mode & Inode::MODE_TYPE_MASK == Inode::MODE_DIR
    }

    /// The data stream field: (size, allocated); `None` when absent.
    pub fn dstream(&self) -> Option<(u64, u64)> {
        let f = self.find(XT_DSTREAM)?;
        if f.data.len() < 16 {
            return None;
        }
        Some((bin::u64(&f.data, 0).ok()?, bin::u64(&f.data, 8).ok()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_round_trip() {
        let mut r = InodeRecord { parent_id: 2, private_id: 77, mode: 0x81A4, ..Default::default() };
        r.set(XT_DSTREAM, 0, dstream(10, 4096, 0, 0, 0));
        r.set(XT_NAME, 0, name_xfield("abc"));
        assert_eq!(r.xfields[0].ty, XT_NAME);
        let enc = r.encode();
        let back = InodeRecord::parse(&enc).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.encode(), enc);
        assert_eq!(back.dstream(), Some((10, 4096)));
    }

    #[test]
    fn hashed_drec_key_is_detected() {
        let k = drec_key(5, "hello", true, true).unwrap();
        assert!(super::super::key_order::is_hashed_drec(&k));
        let u = drec_key(5, "hello", false, false).unwrap();
        assert!(!super::super::key_order::is_hashed_drec(&u));
    }
}
