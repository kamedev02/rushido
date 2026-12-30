//! Constants from the Apple File System Reference (only as many as the reader and writer need).

pub const NX_MAGIC: u32 = 0x4253_584E; // 'NXSB'
pub const APFS_MAGIC: u32 = 0x4253_5041; // 'APSB'

pub const OBJ_HEADER_SIZE: usize = 32;
pub const MIN_BLOCK_SIZE: u32 = 4096;
pub const MAX_BLOCK_SIZE: u32 = 65536;
pub const NX_MAX_FILE_SYSTEMS: u32 = 100;

// obj_phys_t.o_type
pub const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
pub const OBJECT_TYPE_FLAGS_MASK: u32 = 0xFFFF_0000;
pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;
pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
pub const OBJ_NO_HEADER: u32 = 0x2000_0000;
pub const OBJ_ENCRYPTED: u32 = 0x1000_0000;

pub const TYPE_NX_SUPERBLOCK: u32 = 0x01;
pub const TYPE_BTREE: u32 = 0x02;
pub const TYPE_BTREE_NODE: u32 = 0x03;
pub const TYPE_SPACEMAN: u32 = 0x05;
pub const TYPE_SPACEMAN_CAB: u32 = 0x06;
pub const TYPE_SPACEMAN_CIB: u32 = 0x07;
pub const TYPE_SPACEMAN_BITMAP: u32 = 0x08;
pub const TYPE_SPACEMAN_FREE_QUEUE: u32 = 0x09;
pub const TYPE_OMAP: u32 = 0x0B;
pub const TYPE_CHECKPOINT_MAP: u32 = 0x0C;
pub const TYPE_FS: u32 = 0x0D;
pub const TYPE_FS_TREE: u32 = 0x0E;
pub const TYPE_BLOCK_REF_TREE: u32 = 0x0F;
pub const TYPE_SNAP_META_TREE: u32 = 0x10;
pub const TYPE_NX_REAPER: u32 = 0x11;
pub const TYPE_NX_REAP_LIST: u32 = 0x12;
pub const TYPE_OMAP_SNAPSHOT: u32 = 0x13;
pub const TYPE_ER_STATE: u32 = 0x18;
pub const TYPE_FEXT_TREE: u32 = 0x1F;

// nx_incompatible_features
pub const NX_INCOMPAT_VERSION1: u64 = 0x1;
pub const NX_INCOMPAT_VERSION2: u64 = 0x2;
pub const NX_INCOMPAT_FUSION: u64 = 0x100;

/// Set when the checkpoint descriptor area is not contiguous.
pub const XP_DESC_BLOCKS_NON_CONTIGUOUS: u32 = 0x8000_0000;

// omap_val_t.ov_flags
pub const OMAP_VAL_DELETED: u32 = 0x1;
pub const OMAP_VAL_SAVED: u32 = 0x2;
pub const OMAP_VAL_ENCRYPTED: u32 = 0x4;
pub const OMAP_VAL_NO_HEADER: u32 = 0x8;

// omap_phys_t.om_flags: encryption or key rolling in progress
pub const OMAP_ENCRYPTING: u32 = 0x10;
pub const OMAP_DECRYPTING: u32 = 0x20;
pub const OMAP_KEYROLLING: u32 = 0x40;
pub const OMAP_CRYPTO_GENERATION: u32 = 0x80;

// nx_flags
pub const NX_CRYPTO_SW: u64 = 0x4;

// btree_node_phys_t.btn_flags
pub const BTNODE_ROOT: u16 = 0x1;
pub const BTNODE_LEAF: u16 = 0x2;
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x4;
pub const BTNODE_HASHED: u16 = 0x8;
pub const BTNODE_NOHEADER: u16 = 0x10;

// btree_info_fixed_t.bt_flags
pub const BTREE_PHYSICAL: u32 = 0x10;
pub const BTREE_HASHED: u32 = 0x80;
pub const BTREE_NOHEADER: u32 = 0x100;

pub const BTREE_INFO_SIZE: usize = 40;
pub const BTREE_NODE_HEADER_SIZE: usize = 56;

// apfs_superblock_t.apfs_incompatible_features
pub const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x1;
pub const APFS_INCOMPAT_DATALESS_SNAPS: u64 = 0x2;
pub const APFS_INCOMPAT_ENC_ROLLED: u64 = 0x4;
pub const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x8;
pub const APFS_INCOMPAT_INCOMPLETE_RESTORE: u64 = 0x10;
pub const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x20;

// apfs_superblock_t.apfs_fs_flags
pub const APFS_FS_UNENCRYPTED: u64 = 0x1;
pub const APFS_FS_ONEKEY: u64 = 0x8;

// apfs_superblock_t.apfs_role
pub const ROLE_NONE: u16 = 0x0000;
pub const ROLE_SYSTEM: u16 = 0x0001;
pub const ROLE_USER: u16 = 0x0002;
pub const ROLE_RECOVERY: u16 = 0x0004;
pub const ROLE_VM: u16 = 0x0008;
pub const ROLE_PREBOOT: u16 = 0x0010;
pub const ROLE_INSTALLER: u16 = 0x0020;
pub const ROLE_DATA: u16 = 0x0040;
pub const ROLE_BASEBAND: u16 = 0x0080;
pub const ROLE_UPDATE: u16 = 0x00C0;
pub const ROLE_XART: u16 = 0x0100;
pub const ROLE_HARDWARE: u16 = 0x0140;
pub const ROLE_BACKUP: u16 = 0x0180;
