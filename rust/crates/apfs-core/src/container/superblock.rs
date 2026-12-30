//! nx_superblock_t: the container superblock.

use uuid::Uuid;

use super::constants::{NX_MAGIC, NX_MAX_FILE_SYSTEMS};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;

#[derive(Debug, Clone, Default)]
pub struct NxSuperblock {
    pub paddr: u64,
    pub xid: u64,
    pub block_size: u32,
    pub block_count: u64,
    pub features: u64,
    pub incompatible_features: u64,
    pub uuid: Uuid,
    pub xp_desc_blocks: u32,
    pub xp_desc_base: u64,
    pub omap_oid: u64,
    pub xp_desc_index: u32,
    pub xp_desc_len: u32,
    pub spaceman_oid: u64,
    pub max_file_systems: u32,
    /// Non-zero volume oids, in slot order.
    pub fs_oids: Vec<u64>,
    pub keylocker_start: u64,
    pub keylocker_block_count: u64,

    // Fields the writer and the full check need (the read path does not use them)
    pub read_only_compatible_features: u64,
    pub next_oid: u64,
    pub next_xid: u64,
    pub xp_data_blocks: u32,
    pub xp_data_base: u64,
    pub xp_desc_next: u32,
    pub xp_data_next: u32,
    pub xp_data_index: u32,
    pub xp_data_len: u32,
    pub reaper_oid: u64,
    pub blocked_out_start: u64,
    pub blocked_out_count: u64,
    pub evict_mapping_tree_oid: u64,
    pub flags: u64,
    pub efi_jumpstart: u64,
    pub mkb_locker_start: u64,
    pub mkb_locker_block_count: u64,
}

impl NxSuperblock {
    pub fn parse(b: &[u8], paddr: u64) -> Result<Self> {
        if bin::u32(b, 32)? != NX_MAGIC {
            return Err(ApfsError::new(ErrorCode::NotApfs, t!("Nx.NoSignature")));
        }
        let max_fs = bin::u32(b, 180)?;
        let mut fs_oids = Vec::new();
        for i in 0..max_fs.min(NX_MAX_FILE_SYSTEMS) as usize {
            let oid = bin::u64(b, 184 + i * 8)?;
            if oid != 0 {
                fs_oids.push(oid);
            }
        }
        Ok(Self {
            paddr,
            xid: bin::u64(b, 16)?,
            block_size: bin::u32(b, 36)?,
            block_count: bin::u64(b, 40)?,
            features: bin::u64(b, 48)?,
            incompatible_features: bin::u64(b, 64)?,
            uuid: bin::uuid(b, 72)?,
            xp_desc_blocks: bin::u32(b, 104)?,
            xp_desc_base: bin::u64(b, 112)?,
            omap_oid: bin::u64(b, 160)?,
            xp_desc_index: bin::u32(b, 136)?,
            xp_desc_len: bin::u32(b, 140)?,
            spaceman_oid: bin::u64(b, 152)?,
            max_file_systems: max_fs,
            fs_oids,
            keylocker_start: bin::u64(b, 1296)?,
            keylocker_block_count: bin::u64(b, 1304)?,
            read_only_compatible_features: bin::u64(b, 56)?,
            next_oid: bin::u64(b, 88)?,
            next_xid: bin::u64(b, 96)?,
            xp_data_blocks: bin::u32(b, 108)?,
            xp_data_base: bin::u64(b, 120)?,
            xp_desc_next: bin::u32(b, 128)?,
            xp_data_next: bin::u32(b, 132)?,
            xp_data_index: bin::u32(b, 144)?,
            xp_data_len: bin::u32(b, 148)?,
            reaper_oid: bin::u64(b, 168)?,
            blocked_out_start: bin::u64(b, 1240)?,
            blocked_out_count: bin::u64(b, 1248)?,
            evict_mapping_tree_oid: bin::u64(b, 1256)?,
            flags: bin::u64(b, 1264)?,
            efi_jumpstart: bin::u64(b, 1272)?,
            mkb_locker_start: bin::u64(b, 1392)?,
            mkb_locker_block_count: bin::u64(b, 1400)?,
        })
    }
}
