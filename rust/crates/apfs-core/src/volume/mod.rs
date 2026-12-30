//! An APFS volume (apfs_superblock_t) and read-only operations on its file system tree.

pub mod directory_index;
pub mod file_data;
pub mod records;
pub mod rolling;
pub mod windows_name_map;

pub use directory_index::{DirectoryIndex, EntryRef};
pub use file_data::{DataReader, FileDataReader, MemoryReader};
pub use records::{DirEntry, DirEntryType, FileExtent, Inode, JType};
pub use rolling::EncryptionRolling;
pub use windows_name_map::WindowsNameMap;

use std::cmp::Ordering;
use std::sync::{Arc, Mutex, RwLock};

use uuid::Uuid;

use self::directory_index::COMPACT_THRESHOLD;
use self::file_data::VolumeData;
use self::records::jkey;
use crate::btree::{BTree, BTreeEntry, Flow, ResolveVirtual};
use crate::compression::decmpfs;
use crate::container::constants::*;
use crate::container::object_reader::{DecryptBlock, ObjectReader};
use crate::container::omap::ObjectMap;
use crate::container::ApfsContainer;
use crate::crypto::{VolumeCrypto, VolumeKey, keys};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::util::bin;
use crate::util::lru::LruCache;
use crate::{t, u};

/// What is shown to the user when asking for a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeLockInfo {
    pub oid: u64,
    pub name: String,
    pub uuid: Uuid,
    pub role: u16,
    pub hint: Option<String>,
}

/// Asked for the password of an encrypted volume; `None` = no password (the volume stays locked).
pub type PasswordProvider<'a> = &'a dyn Fn(&VolumeLockInfo) -> Option<String>;

/// A record callback of a scan.
pub type RecordFn<'a> = dyn FnMut(&[u8], &[u8]) -> Result<Flow> + 'a;

/// The scan of a write session's in-memory tree (records come from it instead of the disk).
pub type SessionScan = Arc<dyn Fn(&dyn Fn(&[u8]) -> Result<Ordering>) -> Result<Vec<BTreeEntry>> + Send + Sync>;

pub const XATTR_DATA_STREAM: u16 = 0x1;
pub const XATTR_DATA_EMBEDDED: u16 = 0x2;

/// Upper bound of a symlink target (PATH_MAX is 1024 on macOS; up to 64 MiB used to be allocated).
pub const MAX_SYMLINK_TARGET: usize = 4096;

/// Upper bound of the shown size: Windows keeps sizes as signed 64 bits. Such a file is corrupt anyway; how much can be
/// read is decided by the reader's bounds.
pub const MAX_FILE_SIZE: u64 = i64::MAX as u64;

/// The largest folder kept in the large-folder slot (memory bound; larger ones are scanned every time as before).
pub const MAX_LARGE_DIRECTORY_ENTRIES: usize = 2_000_000;

/// One extended attribute: name, flags and data (for one stored in a data stream, the data is its j_xattr_dstream_t).
#[derive(Debug, Clone)]
pub struct Xattr {
    pub name: String,
    pub flags: u16,
    pub data: Vec<u8>,
}

pub struct ApfsVolume {
    container: Arc<ApfsContainer>,
    omap: Arc<ObjectMap>,
    fs_tree: BTree,
    data: VolumeData,
    raw_superblock: Vec<u8>,

    pub oid: u64,
    pub paddr: u64,
    pub index: u32,
    pub name: String,
    pub uuid: Uuid,
    pub role: u16,
    pub features: u64,
    pub incompatible_features: u64,
    pub fs_flags: u64,
    pub root_tree_type: u32,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub allocated_blocks: u64,
    pub last_mod_time_ns: i64,

    // Caches (never stale: the disk is opened read-only; the bounds are only for memory).
    inodes: LruCache<u64, Arc<Inode>>,
    dir_capacity: usize,
    dirs: LruCache<u64, Arc<DirectoryIndex>>,
    /// The compact index of the last folder that does not fit in the folder cache (500,000 entries or more): one slot, a
    /// new one replaces the old. Without it every name lookup in such a folder rescanned and reindexed the whole folder
    /// (O(n²) in Explorer).
    large_dir: Mutex<Option<(u64, Arc<DirectoryIndex>)>>,
    extents: LruCache<u64, Arc<[FileExtent]>>,
    session_scan: RwLock<Option<SessionScan>>,
}

impl ApfsVolume {
    /// Opens the volume. On an encrypted volume `password_provider` is called (no provider or `None` → Encrypted error,
    /// wrong password → WrongPassword error; both carry the hint).
    pub fn open(container: &Arc<ApfsContainer>, oid: u64, password_provider: Option<PasswordProvider<'_>>) -> Result<Self> {
        let (paddr, sb) = Self::read_superblock(container, oid)?;
        Self::new(container.clone(), oid, paddr, sb, password_provider, None)
    }

    /// Opens the volume with an already unlocked key (no password asked). On an unencrypted volume the key is ignored; a key
    /// of another volume is InvalidArgument, a wrong key a checksum error on the first node.
    pub fn open_with_key(container: &Arc<ApfsContainer>, oid: u64, key: &VolumeKey) -> Result<Self> {
        let (paddr, sb) = Self::read_superblock(container, oid)?;
        Self::new(container.clone(), oid, paddr, sb, None, Some(key))
    }

    fn read_superblock(container: &ApfsContainer, oid: u64) -> Result<(u64, Vec<u8>)> {
        let loc = container.omap().resolve(oid, container.xid())?;
        let sb = container.reader().read_object(loc.paddr, TYPE_FS, oid, None)?;
        if bin::u32(&sb, 32)? != APFS_MAGIC {
            return Err(ApfsError::corrupt(t!("Volume.NoApsbMagic", oid)));
        }
        Ok((loc.paddr, sb.to_vec()))
    }

    fn new(
        container: Arc<ApfsContainer>,
        oid: u64,
        paddr: u64,
        sb: Vec<u8>,
        password_provider: Option<PasswordProvider<'_>>,
        key: Option<&VolumeKey>,
    ) -> Result<Self> {
        let reader = container.reader().clone();
        let name = bin::utf8z(bin::slice(&sb, 704, 256)?);
        let incompatible_features = bin::u64(&sb, 56)?;
        let root_tree_type = bin::u32(&sb, 116)?;
        let uuid = bin::uuid(&sb, 240)?;
        let fs_flags = bin::u64(&sb, 264)?;
        let role = bin::u16(&sb, 964)?;
        let rolling = EncryptionRolling::read(&reader, bin::u64(&sb, 976)?)?.map(Arc::new); // apfs_er_state_oid

        if incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Volume.SealedSystemVolume", &name)));
        }
        if root_tree_type & OBJECT_TYPE_FLAGS_MASK != OBJ_VIRTUAL {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Volume.PhysicalFsTree")));
        }

        let encrypted = fs_flags & 3 != APFS_FS_UNENCRYPTED;
        let crypto: Option<Arc<VolumeCrypto>> = if encrypted {
            if let Some(key) = key {
                if key.volume_uuid() != uuid {
                    return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Volume.KeyNotForVolume", &name)));
                }
                Some(Arc::new(key.create_crypto(container.block_size())?))
            } else {
                let info = VolumeLockInfo { oid, name: name.clone(), uuid, role, hint: keys::password_hint(&container, uuid) };
                let Some(password) = password_provider.and_then(|p| p(&info)) else {
                    let suffix = info.hint.as_ref().map(|h| t!("Volume.PasswordHintSuffix", h)).unwrap_or_default();
                    return Err(ApfsError::new(ErrorCode::Encrypted, t!("Volume.LockedName", &name, suffix)));
                };
                let password = zeroize::Zeroizing::new(password);
                let vek = keys::unlock(&container, uuid, &password, &|| false)?;
                Some(Arc::new(VolumeCrypto::new(&vek, container.block_size())?))
            }
        } else {
            None
        };

        let omap_oid = bin::u64(&sb, 128)?;
        let root_tree_oid = bin::u64(&sb, 136)?;
        let opened = (|| -> Result<(Arc<ObjectMap>, BTree)> {
            let omap = Arc::new(ObjectMap::open(reader.clone(), omap_oid)?);
            let xid = container.xid();
            let resolve: ResolveVirtual = {
                let omap = omap.clone();
                Arc::new(move |oid| {
                    let v = omap.resolve(oid, xid)?;
                    Ok((v.paddr, v.is_encrypted()))
                })
            };
            let (root_paddr, root_enc) = resolve(root_tree_oid)?;
            let dec: Option<Arc<dyn DecryptBlock>> = crypto.clone().map(|c| c as Arc<dyn DecryptBlock>);
            let tree = BTree::new(reader.clone(), root_paddr, TYPE_FS_TREE, Some(resolve), root_enc, dec)?;
            Ok((omap, tree))
        })();
        let (omap, fs_tree) = match opened {
            Ok(v) => v,
            Err(e) => {
                // the crypto of a volume that failed to open must not stay in memory
                if let Some(c) = &crypto {
                    c.release();
                }
                return Err(e);
            }
        };

        Ok(Self {
            omap,
            fs_tree,
            data: VolumeData { reader, crypto, rolling },
            oid,
            paddr,
            index: bin::u32(&sb, 36)?,
            features: bin::u64(&sb, 40)?,
            incompatible_features,
            root_tree_type,
            omap_oid,
            root_tree_oid,
            num_files: bin::u64(&sb, 184)?,
            num_directories: bin::u64(&sb, 192)?,
            num_symlinks: bin::u64(&sb, 200)?,
            allocated_blocks: bin::u64(&sb, 88)?,
            uuid,
            fs_flags,
            name,
            role,
            last_mod_time_ns: bin::i64(&sb, 256)?,
            raw_superblock: sb,
            container,
            inodes: LruCache::new(65_536),
            dir_capacity: COMPACT_THRESHOLD,
            dirs: LruCache::with_weight(COMPACT_THRESHOLD as u64, |d: &Arc<DirectoryIndex>| d.count() as u64 + 1),
            large_dir: Mutex::new(None),
            extents: LruCache::with_weight(1_000_000, |e: &Arc<[FileExtent]>| e.len() as u64 + 1),
            session_scan: RwLock::new(None),
        })
    }

    /// Releases the encrypted volume's crypto (AES keys derived from the VEK) — 1.9.1. Whoever opened the volume releases
    /// it: the read-only drive on detach, the write session's view when the session ends, the full check and the command
    /// line when done. Encrypted nodes and data cannot be read afterwards. No effect on an unencrypted volume; several calls
    /// are harmless.
    pub fn release_key(&self) {
        if let Some(c) = &self.data.crypto {
            c.release();
        }
    }

    /// The ongoing encryption change (when macOS stopped half way while encrypting the volume).
    pub fn rolling(&self) -> Option<&EncryptionRolling> {
        self.data.rolling.as_deref()
    }

    /// The unlocked encrypted volume's decryptor; `None` on an unencrypted volume.
    pub fn crypto(&self) -> Option<&Arc<VolumeCrypto>> {
        self.data.crypto.as_ref()
    }

    pub fn container(&self) -> &Arc<ApfsContainer> {
        &self.container
    }

    pub fn reader(&self) -> &Arc<ObjectReader> {
        &self.data.reader
    }

    pub fn is_case_insensitive(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_CASE_INSENSITIVE != 0
    }

    pub fn is_normalization_insensitive(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE != 0
    }

    pub fn is_sealed(&self) -> bool {
        self.incompatible_features & APFS_INCOMPAT_SEALED_VOLUME != 0
    }

    /// Software-encrypted volume (the low two bits of apfs_fs_flags are not APFS_FS_UNENCRYPTED; the same rule as apfs-fuse).
    pub fn is_encrypted(&self) -> bool {
        self.fs_flags & 3 != APFS_FS_UNENCRYPTED
    }

    /// Does the volume carry the user's files? Role-less, User, Data and Backup volumes are mounted by default; macOS's
    /// internal volumes (System, Preboot, Recovery, VM…) are hidden (the CLI mounts them with --all).
    pub fn is_user_visible(&self) -> bool {
        is_user_visible_role(self.role)
    }

    pub fn role_name(&self) -> String {
        match self.role {
            ROLE_NONE => String::new(),
            ROLE_SYSTEM => u!("Volume.RoleSystem"),
            ROLE_USER => u!("Volume.RoleUser"),
            ROLE_RECOVERY => u!("Volume.RoleRecovery"),
            ROLE_VM => u!("Volume.RoleVm"),
            ROLE_PREBOOT => u!("Volume.RolePreboot"),
            ROLE_INSTALLER => u!("Volume.RoleInstaller"),
            ROLE_DATA => u!("Volume.RoleData"),
            ROLE_UPDATE => u!("Volume.RoleUpdate"),
            ROLE_BACKUP => u!("Volume.RoleBackup"),
            r => format!("0x{r:x}"),
        }
    }

    // ---- Record access ----

    fn records(&self, oid: u64, ty: JType, f: &mut RecordFn<'_>) -> Result<()> {
        let cmp = move |k: &[u8]| jkey::compare_prefix(k, oid, ty);
        let session = self.session_scan.read().unwrap_or_else(|e| e.into_inner()).clone();
        match session {
            Some(scan) => {
                for e in scan(&cmp)? {
                    if f(&e.key, &e.value)?.is_break() {
                        break;
                    }
                }
                Ok(())
            }
            None => self.fs_tree.scan(&cmp, false, f),
        }
    }

    fn records_vec(&self, oid: u64, ty: JType) -> Result<Vec<BTreeEntry>> {
        let mut out = Vec::new();
        self.records(oid, ty, &mut |k, v| {
            out.push(BTreeEntry { key: k.to_vec(), value: v.to_vec() });
            Ok(Flow::Continue(()))
        })?;
        Ok(out)
    }

    // ---- The write session's view (the read path does not use these) ----

    /// Makes this volume object the current view of a write session: records are read from the session's in-memory tree,
    /// not from the tree on disk. Caches of changed records are dropped with [`invalidate_record`](Self::invalidate_record).
    pub fn use_session_source(&self, scan: SessionScan) {
        *self.session_scan.write().unwrap_or_else(|e| e.into_inner()) = Some(scan);
        self.inodes.clear();
        self.dirs.clear();
        *self.large_dir.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.extents.clear();
    }

    /// Test: the folder cache's bound (to exercise the large folder path with a small image).
    pub fn limit_directory_cache(&mut self, entries: usize) {
        self.dir_capacity = entries;
        self.dirs = LruCache::with_weight(entries as u64, |d: &Arc<DirectoryIndex>| d.count() as u64 + 1);
        *self.large_dir.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Test: the folder in the large folder slot.
    pub fn large_directory_id(&self) -> Option<u64> {
        self.large_dir.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(id, _)| *id)
    }

    fn cached_dir(&self, dir_id: u64) -> Option<Arc<DirectoryIndex>> {
        if let Some(d) = self.dirs.get(&dir_id) {
            return Some(d);
        }
        let big = self.large_dir.lock().unwrap_or_else(|e| e.into_inner());
        big.as_ref().filter(|(id, _)| *id == dir_id).map(|(_, d)| d.clone())
    }

    /// The writer added/changed a directory entry: the cached folder index is updated in place (not rebuilt).
    pub fn session_dir_add(&self, dir_id: u64, e: DirEntry) {
        if let Some(d) = self.cached_dir(dir_id) {
            d.session_add(e);
        }
    }

    /// The writer removed a directory entry.
    pub fn session_dir_remove(&self, dir_id: u64, name: &str) {
        if let Some(d) = self.cached_dir(dir_id) {
            d.session_remove(name);
        }
    }

    /// The name in a directory entry key (hashed or not).
    pub fn drec_key_name(key: &[u8]) -> Result<String> {
        let hashed_len = (bin::u32(key, 8)? & 0x3FF) as usize;
        if 12 + hashed_len == key.len() {
            return Ok(bin::utf8_name_z(bin::slice(key, 12, hashed_len)?));
        }
        Ok(bin::utf8_name_z(bin::slice(key, 10, usize::from(bin::u16(key, 8)?))?))
    }

    /// The writer changed a record: drops the matching cache entry.
    pub fn invalidate_record(&self, ty: JType, id: u64) {
        match ty {
            JType::Inode => self.inodes.remove(&id),
            JType::DirRec => {
                self.dirs.remove(&id);
                let mut big = self.large_dir.lock().unwrap_or_else(|e| e.into_inner());
                if big.as_ref().is_some_and(|(b, _)| *b == id) {
                    *big = None;
                }
            }
            JType::FileExtent => self.extents.remove(&id),
            _ => {}
        }
    }

    // ---- Inodes and folders ----

    pub fn inode(&self, id: u64) -> Result<Arc<Inode>> {
        self.try_inode(id)?.ok_or_else(|| ApfsError::new(ErrorCode::NotFound, format!("inode {id}")))
    }

    pub fn try_inode(&self, id: u64) -> Result<Option<Arc<Inode>>> {
        if let Some(c) = self.inodes.get(&id) {
            return Ok(Some(c));
        }
        let mut found = None;
        self.records(id, JType::Inode, &mut |_, v| {
            found = Some(Arc::new(Inode::parse(id, v)?));
            Ok(Flow::Break(()))
        })?;
        if let Some(ino) = &found {
            self.inodes.add(id, ino.clone());
        }
        Ok(found)
    }

    pub fn root(&self) -> Result<Arc<Inode>> {
        self.inode(Inode::ROOT_DIR_ID)
    }

    /// The folder's entries (B-tree order; from the cache).
    pub fn list_directory(&self, dir_id: u64) -> Result<Vec<EntryRef>> {
        Ok(self.directory(dir_id)?.entries())
    }

    /// The whole folder is scanned once and indexed by name; later lookups are O(1). A large folder that does not fit in
    /// the cache is kept with a compact index in a single slot. Built outside the lock: the same folder may be built twice
    /// (harmless).
    pub fn directory(&self, dir_id: u64) -> Result<Arc<DirectoryIndex>> {
        if let Some(d) = self.cached_dir(dir_id) {
            return Ok(d);
        }
        let list = self.scan_directory(dir_id)?;
        let large = list.len() + 1 > self.dir_capacity; // the cache's weight measure: what does not fit counts as large
        let n = list.len();
        let idx = Arc::new(DirectoryIndex::with_mode(list, self.is_case_insensitive(), large));
        if !large {
            self.dirs.add(dir_id, idx.clone());
        } else if n <= MAX_LARGE_DIRECTORY_ENTRIES {
            *self.large_dir.lock().unwrap_or_else(|e| e.into_inner()) = Some((dir_id, idx.clone()));
        }
        Ok(idx)
    }

    /// Diagnostics: (name, stored hash) pairs of the folder's hashed keys. Empty on a volume with unhashed keys.
    pub fn list_directory_hashes(&self, dir_id: u64) -> Result<Vec<(String, u32)>> {
        let mut out = Vec::new();
        self.records(dir_id, JType::DirRec, &mut |k, _| {
            let hashed_len = (bin::u32(k, 8)? & 0x3FF) as usize;
            if 12 + hashed_len == k.len() {
                out.push((bin::utf8_name_z(bin::slice(k, 12, hashed_len)?), bin::u32(k, 8)? >> 10));
            }
            Ok(Flow::Continue(()))
        })?;
        Ok(out)
    }

    fn scan_directory(&self, dir_id: u64) -> Result<Vec<DirEntry>> {
        let mut out = Vec::new();
        self.records(dir_id, JType::DirRec, &mut |k, v| {
            if let Some(e) = Self::parse_dir_rec(k, v)? {
                out.push(e);
            }
            Ok(Flow::Continue(()))
        })?;
        Ok(out)
    }

    /// j_drec_hashed_key_t (8 + 4 + name) or j_drec_key_t (8 + 2 + name). Which one is told by the key length, so it reads
    /// right even when the volume flags are odd.
    pub fn parse_dir_rec(key: &[u8], val: &[u8]) -> Result<Option<DirEntry>> {
        let hashed_len = (bin::u32(key, 8)? & 0x3FF) as usize;
        let plain_len = usize::from(bin::u16(key, 8)?);
        let name = if 12 + hashed_len == key.len() {
            bin::utf8_name_z(bin::slice(key, 12, hashed_len)?)
        } else if 10 + plain_len == key.len() {
            bin::utf8_name_z(bin::slice(key, 10, plain_len)?)
        } else {
            return Err(ApfsError::corrupt(t!("Volume.DirEntryKeyLength")));
        };
        if val.len() < 18 {
            return Err(ApfsError::corrupt(t!("Volume.DirEntryValueShort")));
        }
        let file_id = bin::u64(val, 0)?;
        let added = bin::i64(val, 8)?;
        let ty = DirEntryType((bin::u16(val, 16)? & 0xF) as u8);
        if name.is_empty() {
            return Ok(None);
        }
        Ok(Some(DirEntry { name, file_id, ty, date_added_ns: added }))
    }

    /// The extents of a data stream, sorted by logical offset (from the cache).
    pub fn extents(&self, private_id: u64) -> Result<Arc<[FileExtent]>> {
        self.extents.get_or_add(private_id, |&id| self.scan_extents(id).map(Arc::from))
    }

    fn scan_extents(&self, private_id: u64) -> Result<Vec<FileExtent>> {
        let mut list = Vec::new();
        self.records(private_id, JType::FileExtent, &mut |k, v| {
            if k.len() < 16 || v.len() < 24 {
                return Err(ApfsError::corrupt(t!("Volume.FileExtentShort")));
            }
            let len_and_flags = bin::u64(v, 0)?;
            list.push(FileExtent {
                logical_offset: bin::u64(k, 8)?,
                length: len_and_flags & 0x00FF_FFFF_FFFF_FFFF,
                phys_block: bin::u64(v, 8)?,
                crypto_id: bin::u64(v, 16)?,
            });
            Ok(Flow::Continue(()))
        })?;
        list.sort_by_key(|e| e.logical_offset);
        Ok(list)
    }

    // ---- Extended attributes ----

    pub fn list_xattrs(&self, id: u64) -> Result<Vec<Xattr>> {
        let mut out = Vec::new();
        self.records(id, JType::Xattr, &mut |k, v| {
            let name_len = usize::from(bin::u16(k, 8)?);
            let name = bin::utf8z(bin::slice(k, 10, name_len)?);
            let flags = bin::u16(v, 0)?;
            let data_len = usize::from(bin::u16(v, 2)?);
            out.push(Xattr { name, flags, data: bin::slice(v, 4, data_len)?.to_vec() });
            Ok(Flow::Continue(()))
        })?;
        Ok(out)
    }

    fn file_reader(&self, extents: Arc<[FileExtent]>, size: u64, stream_id: u64) -> Result<FileDataReader> {
        FileDataReader::new(self.data.clone(), extents, size, stream_id)
    }

    /// Reads an attribute's content (embedded or in a data stream). `None` when absent.
    pub fn read_xattr(&self, id: u64, name: &str, max_size: usize) -> Result<Option<Vec<u8>>> {
        let Some(x) = self.list_xattrs(id)?.into_iter().find(|x| x.name == name) else { return Ok(None) };
        if x.flags & XATTR_DATA_EMBEDDED != 0 {
            return Ok(Some(x.data));
        }
        if x.flags & XATTR_DATA_STREAM != 0 {
            if x.data.len() < 16 {
                return Err(ApfsError::corrupt(t!("Volume.XattrDstreamShort")));
            }
            let stream_id = bin::u64(&x.data, 0)?;
            let size = bin::u64(&x.data, 8)?;
            if size > max_size as u64 {
                return Err(ApfsError::new(ErrorCode::Unsupported, t!("Volume.XattrTooLarge", size)));
            }
            let reader = self.file_reader(self.extents(stream_id)?, size, stream_id)?;
            // Before allocating: an attribute stream cannot be larger than its allocation (no large allocation from a size
            // on disk)
            let covered = reader.covered_length().unwrap_or(0);
            if size > covered {
                return Err(ApfsError::corrupt(t!("Volume.DataBeyondAllocation", size, covered)));
            }
            let mut buf = vec![0u8; size as usize];
            reader.read(0, &mut buf)?;
            return Ok(Some(buf));
        }
        Err(ApfsError::corrupt(t!("Volume.XattrUnknownStorage", name)))
    }

    /// A symlink's target.
    pub fn read_symlink_target(&self, id: u64) -> Result<Option<String>> {
        Ok(self.read_xattr(id, "com.apple.fs.symlink", MAX_SYMLINK_TARGET)?.map(|d| bin::utf8z(&d)))
    }

    /// Reader of an attribute stored in a data stream (e.g. the resource fork); a memory reader for embedded ones.
    pub fn open_xattr_stream(&self, id: u64, name: &str) -> Result<Option<Box<dyn DataReader>>> {
        let Some(x) = self.list_xattrs(id)?.into_iter().find(|x| x.name == name) else { return Ok(None) };
        if x.flags & XATTR_DATA_STREAM != 0 {
            if x.data.len() < 16 {
                return Err(ApfsError::corrupt(t!("Volume.XattrDstreamShort")));
            }
            let stream_id = bin::u64(&x.data, 0)?;
            let r = self.file_reader(self.extents(stream_id)?, bin::u64(&x.data, 8)?, stream_id)?;
            return Ok(Some(Box::new(r)));
        }
        if x.flags & XATTR_DATA_EMBEDDED != 0 {
            return Ok(Some(Box::new(MemoryReader(x.data))));
        }
        Err(ApfsError::corrupt(t!("Volume.XattrUnknownStorage", name)))
    }

    // ---- Paths and files ----

    /// Resolves a "/"-separated APFS path. "\" is a valid character in APFS names, so it is not a separator. Names compare
    /// by the volume's rules (see [`DirectoryIndex`]).
    pub fn lookup(&self, path: &str) -> Result<Arc<Inode>> {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        Ok(self.lookup_components(&parts)?.0)
    }

    /// Resolves a path from name components; also returns the real names on disk.
    pub fn lookup_components(&self, components: &[&str]) -> Result<(Arc<Inode>, Vec<String>)> {
        let mut actual = Vec::with_capacity(components.len());
        let mut current = self.root()?;
        for part in components {
            let not_found = || ApfsError::new(ErrorCode::NotFound, components.join("/"));
            if !current.is_directory() {
                return Err(not_found());
            }
            let entry = self.find_entry(current.id, part)?.ok_or_else(not_found)?;
            actual.push(entry.name.clone());
            current = self.inode(entry.file_id)?;
        }
        Ok((current, actual))
    }

    pub fn find_entry(&self, dir_id: u64, name: &str) -> Result<Option<EntryRef>> {
        Ok(self.directory(dir_id)?.find(name))
    }

    /// The file's data reader; compressed files are decoded as they are read. A file whose content is only in the cloud is
    /// not opened.
    pub fn open_file(&self, inode: &Inode) -> Result<Box<dyn DataReader>> {
        if inode.is_directory() {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Volume.DirectoryAsFile")));
        }
        if inode.is_dataless() {
            return Err(ApfsError::content_not_on_disk());
        }
        if inode.is_compressed() {
            return decmpfs::open(self, inode);
        }
        let extents: Arc<[FileExtent]> = if inode.has_data_stream { self.extents(inode.private_id)? } else { Arc::from([]) };
        Ok(Box::new(self.file_reader(extents, inode.data_size, inode.private_id)?))
    }

    /// The file's size as shown to the user. For a compressed file the decoded size: the inode's uncompressed_size (with
    /// INODE_HAS_UNCOMPRESSED_SIZE) or the decmpfs header. 0 when unreadable (the file still shows in the list). I/O errors
    /// propagate.
    pub fn file_size(&self, inode: &Inode) -> Result<u64> {
        Ok(self.raw_file_size(inode)?.min(MAX_FILE_SIZE))
    }

    fn raw_file_size(&self, inode: &Inode) -> Result<u64> {
        if !inode.is_compressed() {
            return Ok(inode.data_size);
        }
        if inode.has_uncompressed_size() {
            return Ok(inode.uncompressed_size);
        }
        let r = self
            .read_xattr(inode.id, decmpfs::ATTR_NAME, 64 * 1024)
            .and_then(|a| a.map(|a| decmpfs::parse_header(&a).map(|h| h.uncompressed_size)).transpose());
        match r {
            Ok(v) => Ok(v.unwrap_or(0)),
            Err(e) if e.code == ErrorCode::IoError => Err(e),
            Err(_) => Ok(0),
        }
    }

    // ---- Access for the full check (the read path does not use these) ----

    /// The raw bytes of apfs_superblock_t.
    pub fn raw_superblock(&self) -> &[u8] {
        &self.raw_superblock
    }
    pub fn omap(&self) -> &Arc<ObjectMap> {
        &self.omap
    }
    pub fn fs_tree(&self) -> &BTree {
        &self.fs_tree
    }
    fn sb_u64(&self, off: usize) -> u64 {
        bin::u64(&self.raw_superblock, off).unwrap_or(0)
    }
    fn sb_u32(&self, off: usize) -> u32 {
        bin::u32(&self.raw_superblock, off).unwrap_or(0)
    }
    pub fn extent_ref_tree_oid(&self) -> u64 {
        self.sb_u64(144)
    }
    pub fn extent_ref_tree_type(&self) -> u32 {
        self.sb_u32(120)
    }
    pub fn snap_meta_tree_oid(&self) -> u64 {
        self.sb_u64(152)
    }
    pub fn snap_meta_tree_type(&self) -> u32 {
        self.sb_u32(124)
    }
    pub fn next_obj_id(&self) -> u64 {
        self.sb_u64(176)
    }
    pub fn num_other_fs_objects(&self) -> u64 {
        self.sb_u64(208)
    }
    pub fn num_snapshots(&self) -> u64 {
        self.sb_u64(216)
    }

    /// Every record of the file system tree, in key order.
    pub fn for_each_record(&self, f: &mut RecordFn<'_>) -> Result<()> {
        self.fs_tree.scan(&|_| Ok(Ordering::Equal), false, f)
    }

    /// Records of one (oid, type) prefix (through the session's view when there is one).
    pub fn records_of(&self, oid: u64, ty: JType) -> Result<Vec<BTreeEntry>> {
        self.records_vec(oid, ty)
    }
}

pub fn is_user_visible_role(role: u16) -> bool {
    matches!(role, ROLE_NONE | ROLE_USER | ROLE_DATA | ROLE_BACKUP)
}

/// The result of opening one volume of a container: its slot index and the volume or the error.
pub struct VolumeOpenResult {
    pub index: usize,
    pub volume: Result<ApfsVolume>,
}

impl ApfsContainer {
    /// Opens every volume of the container. Volumes that fail come back with their error; one corrupt volume does not
    /// affect the others. For encrypted volumes `password_provider` is called (without it they fail with Encrypted).
    /// `keys`: already unlocked volume keys; a volume whose UUID matches a key is not asked for a password. I/O errors end
    /// the whole call.
    pub fn open_volumes(
        self: &Arc<Self>,
        password_provider: Option<PasswordProvider<'_>>,
        keys: &[VolumeKey],
    ) -> Result<Vec<VolumeOpenResult>> {
        let mut result = Vec::new();
        let mut uuids: std::collections::HashMap<Uuid, u64> = std::collections::HashMap::new();
        for (i, &oid) in self.superblock().fs_oids.iter().enumerate() {
            let attempt = (|| -> Result<ApfsVolume> {
                // A volume UUID is unique in the container (1.9.1): keys and passwords are matched by UUID, so a second
                // volume with the same UUID (another oid) would have been tried with the first one's key. A repeat of the
                // same oid is another matter (the service mounts it once).
                let uuid = match self.volume_uuid(oid) {
                    Ok(u) => Some(u),
                    Err(e) if e.code == ErrorCode::IoError => return Err(e),
                    Err(_) => None,
                };
                if let Some(u) = uuid {
                    if let Some(&first) = uuids.get(&u)
                        && first != oid
                    {
                        return Err(ApfsError::corrupt(t!("Container.VolumeUuidRepeated", u, first)));
                    }
                    uuids.entry(u).or_insert(oid);
                }
                let key = if keys.is_empty() {
                    None
                } else {
                    let u = match uuid {
                        Some(u) => u,
                        None => self.volume_uuid(oid)?,
                    };
                    keys.iter().find(|k| k.volume_uuid() == u)
                };
                match key {
                    Some(k) => ApfsVolume::open_with_key(self, oid, k),
                    None => ApfsVolume::open(self, oid, password_provider),
                }
            })();
            match attempt {
                Err(e) if e.code == ErrorCode::IoError => return Err(e),
                volume => result.push(VolumeOpenResult { index: i, volume }),
            }
        }
        Ok(result)
    }
}
