//! File system record types (j_obj_types), inodes, directory entries and file extents.

use std::cmp::Ordering;

use crate::error::{ApfsError, Result};
use crate::t;
use crate::util::bin;

/// File system record types (j_obj_types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum JType {
    Any = 0,
    SnapMetadata = 1,
    Extent = 2,
    Inode = 3,
    Xattr = 4,
    SiblingLink = 5,
    DstreamId = 6,
    CryptoState = 7,
    FileExtent = 8,
    DirRec = 9,
    DirStats = 10,
    SnapName = 11,
    SiblingMap = 12,
    FileInfo = 13,
}

impl JType {
    /// The record type of a raw j_key type nibble; `None` for values APFS does not define.
    pub fn from_raw(v: u8) -> Option<Self> {
        use JType::*;
        Some(match v {
            0 => Any,
            1 => SnapMetadata,
            2 => Extent,
            3 => Inode,
            4 => Xattr,
            5 => SiblingLink,
            6 => DstreamId,
            7 => CryptoState,
            8 => FileExtent,
            9 => DirRec,
            10 => DirStats,
            11 => SnapName,
            12 => SiblingMap,
            13 => FileInfo,
            _ => return None,
        })
    }
}

/// Directory entry type (DT_*). Unknown values are kept as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirEntryType(pub u8);

impl DirEntryType {
    pub const UNKNOWN: Self = Self(0);
    pub const FIFO: Self = Self(1);
    pub const CHAR_DEVICE: Self = Self(2);
    pub const DIRECTORY: Self = Self(4);
    pub const BLOCK_DEVICE: Self = Self(6);
    pub const REGULAR: Self = Self(8);
    pub const SYMLINK: Self = Self(10);
    pub const SOCKET: Self = Self(12);
    pub const WHITEOUT: Self = Self(14);
}

/// j_key_t helpers: the top 4 bits are the type, the low 60 bits the object id.
pub mod jkey {
    use super::*;

    pub const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
    pub const TYPE_SHIFT: u32 = 60;

    pub fn obj_id(key: &[u8]) -> Result<u64> {
        Ok(bin::u64(key, 0)? & OBJ_ID_MASK)
    }

    /// The raw type nibble (0–15).
    pub fn type_raw(key: &[u8]) -> Result<u8> {
        Ok((bin::u64(key, 0)? >> TYPE_SHIFT) as u8)
    }

    /// Compare by the (oid, type) prefix; used in B-tree scans.
    pub fn compare_prefix(key: &[u8], oid: u64, ty: JType) -> Result<Ordering> {
        let k = bin::u64(key, 0)?;
        Ok((k & OBJ_ID_MASK).cmp(&oid).then(((k >> TYPE_SHIFT) as u8).cmp(&(ty as u8))))
    }
}

/// Inode extended field types (INO_EXT_TYPE_*).
pub mod inode_xfield {
    pub const SNAP_XID: u8 = 1;
    pub const DELTA_TREE_OID: u8 = 2;
    pub const DOCUMENT_ID: u8 = 3;
    pub const NAME: u8 = 4;
    pub const PREV_FSIZE: u8 = 5;
    pub const FINDER_INFO: u8 = 7;
    pub const DSTREAM: u8 = 8;
    pub const DIR_STATS_KEY: u8 = 10;
    pub const FS_UUID: u8 = 11;
    pub const SPARSE_BYTES: u8 = 13;
    pub const RDEV: u8 = 14;
}

/// xf_blob_t parser: (type, data) pairs.
pub fn parse_xfields(blob: &[u8], offset: usize) -> Result<Vec<(u8, &[u8])>> {
    if offset >= blob.len() {
        return Ok(vec![]);
    }
    let num = usize::from(bin::u16(blob, offset)?);
    let mut data_pos = offset + 4 + num * 4;
    let mut out = Vec::with_capacity(num);
    for i in 0..num {
        let h = offset + 4 + i * 4;
        let ty = bin::u8_at(blob, h)?;
        let size = usize::from(bin::u16(blob, h + 2)?);
        out.push((ty, bin::slice(blob, data_pos, size)?));
        data_pos += (size + 7) & !7; // every field is aligned to 8 bytes
    }
    Ok(out)
}

/// j_inode_val_t: properties of a file or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inode {
    pub id: u64,
    pub parent_id: u64,
    /// The id the data stream's extents belong to (private_id).
    pub private_id: u64,
    pub create_time_ns: i64,
    pub mod_time_ns: i64,
    pub change_time_ns: i64,
    pub access_time_ns: i64,
    pub internal_flags: u64,
    /// Children count for a folder, link count for a file.
    pub children_or_links: i32,
    pub bsd_flags: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    pub name: Option<String>,
    /// Logical size of the data stream (j_dstream_t.size); 0 without a data stream.
    pub data_size: u64,
    pub allocated_size: u64,
    pub has_data_stream: bool,
    /// j_inode_val_t.uncompressed_size; valid only when [`has_uncompressed_size`](Self::has_uncompressed_size).
    pub uncompressed_size: u64,
}

impl Inode {
    pub const ROOT_DIR_PARENT: u64 = 1;
    pub const ROOT_DIR_ID: u64 = 2;

    pub const MODE_TYPE_MASK: u16 = 0xF000;
    pub const MODE_DIR: u16 = 0x4000;
    pub const MODE_REGULAR: u16 = 0x8000;
    pub const MODE_SYMLINK: u16 = 0xA000;

    pub const BSD_FLAG_HIDDEN: u32 = 0x8000;
    pub const BSD_FLAG_COMPRESSED: u32 = 0x20;
    /// SF_DATALESS: the content is not on the disk, only in the cloud (xnu bsd/sys/stat.h).
    pub const BSD_FLAG_DATALESS: u32 = 0x4000_0000;

    pub const INTERNAL_HAS_RSRC_FORK: u64 = 0x4000;
    pub const INTERNAL_IS_SPARSE: u64 = 0x200;
    pub const INTERNAL_HAS_UNCOMPRESSED_SIZE: u64 = 0x40000;

    pub fn has_uncompressed_size(&self) -> bool {
        self.internal_flags & Self::INTERNAL_HAS_UNCOMPRESSED_SIZE != 0
    }
    pub fn is_directory(&self) -> bool {
        self.mode & Self::MODE_TYPE_MASK == Self::MODE_DIR
    }
    pub fn is_regular_file(&self) -> bool {
        self.mode & Self::MODE_TYPE_MASK == Self::MODE_REGULAR
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & Self::MODE_TYPE_MASK == Self::MODE_SYMLINK
    }
    pub fn is_compressed(&self) -> bool {
        self.bsd_flags & Self::BSD_FLAG_COMPRESSED != 0
    }
    pub fn is_dataless(&self) -> bool {
        self.bsd_flags & Self::BSD_FLAG_DATALESS != 0
    }
    pub fn is_hidden(&self) -> bool {
        self.bsd_flags & Self::BSD_FLAG_HIDDEN != 0
    }

    pub fn parse(id: u64, v: &[u8]) -> Result<Self> {
        if v.len() < 92 {
            return Err(ApfsError::corrupt(t!("Volume.InodeRecordShort", id)));
        }
        let (mut name, mut size, mut alloc, mut has_ds) = (None, 0, 0, false);
        if v.len() > 92 {
            for (ty, data) in parse_xfields(v, 92)? {
                match ty {
                    inode_xfield::NAME => name = Some(bin::utf8_name_z(data)),
                    inode_xfield::DSTREAM if data.len() >= 16 => {
                        size = bin::u64(data, 0)?;
                        alloc = bin::u64(data, 8)?;
                        has_ds = true;
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            id,
            parent_id: bin::u64(v, 0)?,
            private_id: bin::u64(v, 8)?,
            create_time_ns: bin::i64(v, 16)?,
            mod_time_ns: bin::i64(v, 24)?,
            change_time_ns: bin::i64(v, 32)?,
            access_time_ns: bin::i64(v, 40)?,
            internal_flags: bin::u64(v, 48)?,
            children_or_links: bin::i32(v, 56)?,
            bsd_flags: bin::u32(v, 68)?,
            owner: bin::u32(v, 72)?,
            group: bin::u32(v, 76)?,
            mode: bin::u16(v, 80)?,
            uncompressed_size: bin::u64(v, 84)?,
            name,
            data_size: size,
            allocated_size: alloc,
            has_data_stream: has_ds,
        })
    }
}

/// APFS timestamp (SIGNED nanoseconds since 1970, UTC; 1677-09-21 … 2262-04-11) → Windows FILETIME (100 ns since 1601).
/// Before 1970 is negative.
pub fn ns_to_filetime(ns: i64) -> i64 {
    const EPOCH_DIFF: i64 = 116_444_736_000_000_000;
    ns / 100 + EPOCH_DIFF
}

/// An entry in a folder (j_drec).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub file_id: u64,
    pub ty: DirEntryType,
    pub date_added_ns: i64,
}

/// A piece of file data (j_file_extent). `phys_block` 0 means a sparse (empty) area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileExtent {
    pub logical_offset: u64,
    pub length: u64,
    pub phys_block: u64,
    pub crypto_id: u64,
}
