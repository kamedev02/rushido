//! A volume's write side. The file-system tree (virtual), the volume object map (physical) and the extent-reference tree
//! (physical) are changed in memory; [`VolumeWriter::flush`] runs the copy-on-write chain at commit: extentref → fs tree
//! nodes (to new blocks; omap records updated) → omap tree → omap object → volume superblock (to a new block; the
//! container omap is updated). The volume block counter (apfs_fs_alloc_count) is updated on every allocation/release; the
//! volume superblock itself is not counted (same rule as apfsck).
//!
//! Public operations live on [`VolumeHandle`], which borrows the session core and the writer together.

mod data;
mod namespace;
mod space;

use std::cell::RefCell;
use std::sync::{Arc, Mutex, MutexGuard};

pub use self::space::{OMAP_RECORD_BYTES, OpCost};
use super::key_order;
use super::mutable_btree::{LoadFn, MutableBTree, NewOidFn};
use super::node_codec::TreeShape;
use super::records::{self, InodeRecord};
use super::session::{SessionCore, load_physical, load_virtual, omap_oid_cmp, seal};
use crate::container::constants::*;
use crate::crypto::keys::{VolumeCrypto, VolumeKey};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::bin;
use crate::volume::directory_index::{DirectoryIndex, EntryRef};
use crate::volume::records::{DirEntry, DirEntryType, JType, jkey};
use crate::volume::{ApfsVolume, SessionScan};

const MODE_DIR: u16 = 0x4000;
const MODE_FILE: u16 = 0x8000;
/// "Unknown": on the Mac it matches every user.
pub const DEFAULT_OWNER: u32 = 99;
pub const DEFAULT_GROUP: u32 = 99;
const SOFTWARE_ID: &str = "apfs-for-windows 1.2.0";
pub const UF_HIDDEN: u32 = 0x8000;

/// Nodes kept in memory per tree between two transactions; with fewer than some 70,000 files visited it is never reached.
const NODE_LIMIT: usize = 8192;

fn lock(m: &Mutex<MutableBTree>) -> MutexGuard<'_, MutableBTree> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Nanoseconds since 1970 (100 ns precision, like .NET ticks).
pub fn now_ns() -> i64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    (d.as_nanos() / 100 * 100) as i64
}

/// APFS name rules: not empty, not "." / "..", no "/" or NUL, at most 255 bytes of UTF-8. Characters of the escape range
/// for invalid UTF-8 bytes are not written either: the reader uses that range to show invalid Mac names; writing the same
/// character would mix the two up.
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.InvalidName")));
    }
    if name.contains('/') || name.contains('\0') {
        return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.InvalidNameChar")));
    }
    if name.len() > 255 {
        return Err(ApfsError::new(ErrorCode::NameTooLong, t!("VolWriter.NameTooLong")));
    }
    if name.chars().any(|c| (bin::NAME_ESCAPE_FIRST..=bin::NAME_ESCAPE_LAST).contains(&c)) {
        return Err(ApfsError::new(ErrorCode::InvalidName, t!("VolWriter.InvalidNameEscape")));
    }
    Ok(())
}

pub struct VolumeWriter {
    oid: u64,
    apsb: Vec<u8>,
    apsb_paddr: u64,
    omap_obj: Vec<u8>,
    omap_obj_paddr: u64,
    omap: Arc<Mutex<MutableBTree>>,
    fs: Arc<Mutex<MutableBTree>>,
    ext_ref: MutableBTree,
    dirty: bool,
    dirty_ever: bool,
    modified_by_stamped: bool,
    key: Option<VolumeKey>,
    /// The encryptor of an encrypted volume (fs tree nodes and file data); `None` on an unencrypted volume.
    crypto: Option<Arc<VolumeCrypto>>,
    case_insensitive: bool,
    /// Directory entry keys are hashed (normalization-insensitive volume).
    hashed: bool,
    mutation_depth: u32,
    view: Option<Arc<ApfsVolume>>,
    /// Content changes leave the modification time alone (only in Write/SetSize's change phase).
    keep_mod_time: bool,
    /// The commit bound the last space check computed (tests: the real need after the operation must not exceed it).
    pub last_checked_need: u64,
    /// Number of space checks made (tests).
    pub space_checks: u64,
    /// [`NODE_LIMIT`] (tests make it smaller).
    pub node_limit: usize,
    /// How often a tree's nodes were dropped (tests).
    pub node_drops: u64,
}

impl VolumeWriter {
    pub(crate) fn new(s: &SessionCore, oid: u64, apsb_paddr: u64, apsb: Vec<u8>, key: Option<&VolumeKey>) -> Result<Self> {
        let reader = s.reader.clone();
        let bs = reader.block_size();
        let fs_flags = bin::u64(&apsb, 264)?;
        let (key, crypto) = if fs_flags & 3 != APFS_FS_UNENCRYPTED {
            // Encrypted volume: software encryption with a single key (ONEKEY) only; an unlocked key is required
            let key = key.ok_or_else(|| ApfsError::new(ErrorCode::Encrypted, t!("VolWriter.EncryptedNoKey")))?;
            if fs_flags & APFS_FS_ONEKEY == 0 {
                return Err(ApfsError::new(ErrorCode::Unsupported, t!("VolWriter.PerFileKeys")));
            }
            if key.volume_uuid() != bin::uuid(&apsb, 240)? {
                return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.KeyWrongVolume")));
            }
            let crypto = Arc::new(key.create_crypto(bs)?);
            (Some(key.clone()), Some(crypto))
        } else {
            (None, None)
        };

        let incompat = bin::u64(&apsb, 56)?;
        let case_insensitive = incompat & APFS_INCOMPAT_CASE_INSENSITIVE != 0;
        let hashed = case_insensitive || incompat & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE != 0;

        let omap_obj_paddr = bin::u64(&apsb, 128)?;
        let omap_obj = load_physical(&reader, omap_obj_paddr, TYPE_OMAP)?;
        let shape = |subtype, storage_flag, fixed, compare| TreeShape {
            subtype,
            storage_flag,
            fixed_key_size: fixed,
            fixed_val_size: fixed,
            compare,
            block_size: bs as usize,
        };
        let r = reader.clone();
        let load: LoadFn = Box::new(move |paddr, _| load_physical(&r, paddr, 0));
        let omap = Arc::new(Mutex::new(MutableBTree::new(
            shape(TYPE_OMAP, OBJ_PHYSICAL, 16, key_order::omap),
            bin::u64(&omap_obj, 48)?,
            load,
            None,
        )?));
        // An encrypted volume's fs tree nodes carry OBJ_ENCRYPTED (apfsck object.c; Mac First Aid calls an unmarked root
        // corrupt)
        let fs_flag = OBJ_VIRTUAL | if crypto.is_some() { OBJ_ENCRYPTED } else { 0 };
        let (r, om, c) = (reader.clone(), omap.clone(), crypto.clone());
        let load: LoadFn = Box::new(move |oid, _| {
            let paddr = resolve_omap(&mut lock(&om), oid)?;
            load_virtual(&r, oid, paddr, c.as_deref())
        });
        let counter = s.oid_counter();
        let new_oid: NewOidFn = Box::new(move || counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let fs = Arc::new(Mutex::new(MutableBTree::new(
            shape(TYPE_FS_TREE, fs_flag, 0, key_order::fs),
            bin::u64(&apsb, 136)?,
            load,
            Some(new_oid),
        )?));
        let r = reader.clone();
        let load: LoadFn = Box::new(move |paddr, _| load_physical(&r, paddr, 0));
        let ext_ref = MutableBTree::new(
            shape(TYPE_BLOCK_REF_TREE, OBJ_PHYSICAL, 0, key_order::extent_ref),
            bin::u64(&apsb, 144)?,
            load,
            None,
        )?;
        Ok(Self {
            oid,
            apsb,
            apsb_paddr,
            omap_obj,
            omap_obj_paddr,
            omap,
            fs,
            ext_ref,
            dirty: false,
            dirty_ever: false,
            modified_by_stamped: false,
            key,
            crypto,
            case_insensitive,
            hashed,
            mutation_depth: 0,
            view: None,
            keep_mod_time: false,
            last_checked_need: 0,
            space_checks: 0,
            node_limit: NODE_LIMIT,
            node_drops: 0,
        })
    }

    pub fn oid(&self) -> u64 {
        self.oid
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Nodes of the three trees held in memory.
    pub fn loaded_nodes(&self) -> usize {
        self.fs().loaded_nodes() + self.ext_ref.loaded_nodes() + lock(&self.omap).loaded_nodes()
    }

    /// Drops the nodes of the trees that hold too many: every folder looked at while writing is on used to stay in memory
    /// until the session ended. Does nothing with uncommitted changes.
    pub(crate) fn trim_nodes(&mut self) {
        if self.dirty || self.mutation_depth > 0 {
            return;
        }
        let limit = self.node_limit;
        let trim = |t: &mut MutableBTree| u64::from(t.loaded_nodes() > limit && t.drop_clean_nodes());
        let drops = trim(&mut lock(&self.fs)) + trim(&mut self.ext_ref) + trim(&mut lock(&self.omap));
        self.node_drops += drops;
    }

    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub fn hashed(&self) -> bool {
        self.hashed
    }

    pub fn name(&self) -> String {
        bin::utf8z(&self.apsb[704..960])
    }

    /// At the end of the session the key copy is wiped; the session view's encryptor is dropped too.
    pub(crate) fn release_key(&mut self) {
        self.key = None; // VolumeKey zeroizes on drop
        if let Some(c) = &self.crypto {
            c.release();
        }
        if let Some(v) = &self.view {
            v.release_key();
        }
    }

    fn fs(&self) -> MutexGuard<'_, MutableBTree> {
        lock(&self.fs)
    }

    /// The session's current view: every reader feature (name lookup, compressed files, symlinks, attributes) works on
    /// the session's in-memory tree. Data blocks are read from the device (those written in this transaction are already
    /// there).
    pub(crate) fn view(&mut self, s: &SessionCore) -> Result<Arc<ApfsVolume>> {
        if let Some(v) = &self.view {
            return Ok(v.clone());
        }
        if s.container().xid() != s.committed_xid() && self.dirty_ever {
            return Err(ApfsError::internal(t!("VolWriter.ViewTooLate")));
        }
        let v = match &self.key {
            None => ApfsVolume::open(s.container(), self.oid, None)?,
            Some(k) => ApfsVolume::open_with_key(s.container(), self.oid, k)?,
        };
        let fs = self.fs.clone();
        let scan: SessionScan = Arc::new(move |compare| lock(&fs).scan(compare, false));
        v.use_session_source(scan);
        let v = Arc::new(v);
        self.view = Some(v.clone());
        Ok(v)
    }

    /// The commit's copy-on-write chain; returns (oid, new block, old block) so the session can record the volume
    /// superblock's new place in the container omap.
    pub(crate) fn flush(&mut self, s: &mut SessionCore, xid: u64) -> Result<(u64, u64, u64)> {
        let node_flags = self.node_flags();
        let crypto = self.crypto.clone();
        let bs = s.block_size();
        let ctx = RefCell::new(FlushCtx { s, apsb: &mut self.apsb });

        // 1) extentref tree (physical)
        if self.ext_ref.is_dirty() {
            let root = self.ext_ref.flush_physical(
                xid,
                &mut || ctx.borrow_mut().alloc_meta(),
                &mut |p| ctx.borrow_mut().free_meta(p),
                &mut |p, b| {
                    ctx.borrow_mut().s.queue_write(p, b);
                    Ok(())
                },
            )?;
            bin::put_u64(ctx.borrow_mut().apsb, 144, root);
        }

        // 2) fs tree (virtual): changed nodes to new blocks, omap records updated
        {
            let omap = &self.omap;
            let relocate_or_remove = |oid: u64, paddr: Option<u64>| -> Result<()> {
                let mut om = lock(omap);
                for e in om.scan(&|k| omap_oid_cmp(k, oid), false)? {
                    om.delete(&e.key)?;
                    ctx.borrow_mut().free_meta(bin::u64(&e.value, 8)?)?;
                }
                if let Some(paddr) = paddr {
                    let mut key = vec![0u8; 16];
                    bin::put_u64(&mut key, 0, oid);
                    bin::put_u64(&mut key, 8, ctx.borrow().s.transaction_xid());
                    let mut val = vec![0u8; 16];
                    bin::put_u32(&mut val, 0, node_flags);
                    bin::put_u32(&mut val, 4, bs);
                    bin::put_u64(&mut val, 8, paddr);
                    om.put(key, Some(val))?;
                }
                Ok(())
            };
            lock(&self.fs).flush_virtual(
                xid,
                &mut || ctx.borrow_mut().alloc_meta(),
                &mut |oid, paddr| relocate_or_remove(oid, Some(paddr)),
                &mut |oid| relocate_or_remove(oid, None),
                &mut |paddr, mut node| {
                    // The node comes sealed over the plain text; on an encrypted volume it is encrypted with tweak =
                    // physical block (only the fs tree; omap, extentref and superblocks are plain)
                    if let Some(c) = &crypto {
                        c.encrypt_block(&mut node, paddr)?;
                    }
                    ctx.borrow_mut().s.queue_write(paddr, node);
                    Ok(())
                },
            )?;
        }

        // 3) omap tree (physical) and omap object (copy-on-write)
        let mut om = lock(&self.omap);
        if om.is_dirty() {
            let root = om.flush_physical(
                xid,
                &mut || ctx.borrow_mut().alloc_meta(),
                &mut |p| ctx.borrow_mut().free_meta(p),
                &mut |p, b| {
                    ctx.borrow_mut().s.queue_write(p, b);
                    Ok(())
                },
            )?;
            let mut c = ctx.borrow_mut();
            let new_obj = c.alloc_meta()?;
            c.free_meta(self.omap_obj_paddr)?;
            bin::put_u64(&mut self.omap_obj, 48, root);
            self.omap_obj_paddr = new_obj;
            let sealed = seal(&self.omap_obj, new_obj, xid);
            c.s.queue_write(new_obj, sealed);
            bin::put_u64(c.apsb, 128, new_obj);
        }
        drop(om);

        // 4) volume superblock: counters, modified-by record, last change time; to a new block (the session updates the
        // container omap)
        let FlushCtx { s, apsb } = ctx.into_inner();
        stamp_modified_by(apsb, &mut self.modified_by_stamped, xid);
        bin::put_u64(apsb, 256, now_ns() as u64);
        let new_apsb = s.spaceman.allocate_block()?;
        let old = self.apsb_paddr;
        self.apsb_paddr = new_apsb;
        let sealed = seal(apsb, self.oid, xid);
        s.queue_write(new_apsb, sealed);
        self.dirty = false;
        Ok((self.oid, new_apsb, old))
    }

    /// On an encrypted volume the omap records of fs tree nodes carry OMAP_VAL_ENCRYPTED (apfsck btree.c checks both ways).
    fn node_flags(&self) -> u32 {
        if self.crypto.is_none() { 0 } else { OMAP_VAL_ENCRYPTED }
    }
}

fn resolve_omap(omap: &mut MutableBTree, oid: u64) -> Result<u64> {
    let found = omap.scan(&|k| omap_oid_cmp(k, oid), false)?;
    match found.as_slice() {
        [] => Err(ApfsError::corrupt(t!("VolWriter.NotInVolumeOmap", oid))),
        [e] => {
            if bin::u32(&e.value, 0)? & OMAP_VAL_DELETED != 0 {
                return Err(ApfsError::corrupt(t!("VolWriter.OmapDeleted", oid)));
            }
            bin::u64(&e.value, 8)
        }
        _ => Err(ApfsError::corrupt(t!("VolWriter.MultipleOmapRecords", oid))),
    }
}

/// apfs_modified_by: on the session's first commit the list shifts by one and our record goes first; afterwards only
/// the last xid is updated.
fn stamp_modified_by(apsb: &mut [u8], stamped: &mut bool, xid: u64) {
    const BASE: usize = 320;
    const ENTRY: usize = 48;
    const COUNT: usize = 8;
    if !*stamped {
        apsb.copy_within(BASE..BASE + ENTRY * (COUNT - 1), BASE + ENTRY);
        apsb[BASE..BASE + ENTRY].fill(0);
        apsb[BASE..BASE + SOFTWARE_ID.len()].copy_from_slice(SOFTWARE_ID.as_bytes());
        bin::put_u64(apsb, BASE + 32, now_ns() as u64);
        *stamped = true;
    }
    bin::put_u64(apsb, BASE + 40, xid);
}

fn counter(apsb: &mut [u8], offset: usize, delta: i64) {
    let v = bin::u64(apsb, offset).unwrap_or(0).wrapping_add(delta as u64);
    bin::put_u64(apsb, offset, v);
}

/// The volume block counter plus the total-allocated / total-freed counters.
fn add_alloc(apsb: &mut [u8], delta: i64) {
    counter(apsb, 88, delta);
    let at = if delta > 0 { 224 } else { 232 };
    counter(apsb, at, delta.unsigned_abs() as i64);
}

/// What metadata allocation during a flush needs.
struct FlushCtx<'a> {
    s: &'a mut SessionCore,
    apsb: &'a mut Vec<u8>,
}

impl FlushCtx<'_> {
    fn alloc_meta(&mut self) -> Result<u64> {
        let b = self.s.spaceman.allocate_block()?;
        add_alloc(self.apsb, 1);
        Ok(b)
    }

    fn free_meta(&mut self, paddr: u64) -> Result<()> {
        self.s.spaceman.free(paddr, 1)?;
        add_alloc(self.apsb, -1);
        Ok(())
    }
}

/// A volume writer together with its session: every public write operation of a volume.
pub struct VolumeHandle<'a> {
    s: &'a mut SessionCore,
    w: &'a mut VolumeWriter,
}

impl<'a> VolumeHandle<'a> {
    pub(crate) fn new(s: &'a mut SessionCore, w: &'a mut VolumeWriter) -> Self {
        Self { s, w }
    }

    pub fn writer(&self) -> &VolumeWriter {
        self.w
    }

    pub fn session(&self) -> &SessionCore {
        self.s
    }

    pub fn oid(&self) -> u64 {
        self.w.oid
    }

    pub fn name(&self) -> String {
        self.w.name()
    }

    pub fn case_insensitive(&self) -> bool {
        self.w.case_insensitive
    }

    pub fn hashed(&self) -> bool {
        self.w.hashed
    }

    pub fn is_dirty(&self) -> bool {
        self.w.dirty
    }

    /// The session's current view of this volume (see [`VolumeWriter::view`]).
    pub fn view(&mut self) -> Result<Arc<ApfsVolume>> {
        self.w.view(self.s)
    }

    fn bs(&self) -> u64 {
        u64::from(self.s.block_size())
    }

    // ---- Block counter ----

    fn counter(&mut self, offset: usize, delta: i64) {
        counter(&mut self.w.apsb, offset, delta);
    }

    fn next_obj_id(&mut self) -> u64 {
        let id = bin::u64(&self.w.apsb, 176).unwrap_or(0);
        bin::put_u64(&mut self.w.apsb, 176, id + 1);
        id
    }

    fn touch(&mut self) {
        self.w.dirty = true;
        self.w.dirty_ever = true;
    }

    // ---- Changing operations have two phases ----

    /// The SECOND phase of a changing operation. Every public changing operation first runs only READING checks (name,
    /// existence, type, read-only content, free space…): an error there changed nothing and the session goes on ("disk
    /// full", "name exists", "not found" are ordinary errors). The change happens inside this: ANY error here may have
    /// left the in-memory volume half changed and the next commit would write it → the session faults (the existing
    /// "drop without saving" path; the disk stays at the last commit). A nested call (Delete inside Rename) joins the
    /// outer phase: only the outermost reports the fault, with the first error. No change starts on a faulted session.
    fn mutate<T>(&mut self, change: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.s.throw_if_faulted()?;
        let outermost = self.w.mutation_depth == 0;
        self.w.mutation_depth += 1;
        let r = change(self);
        self.w.mutation_depth -= 1;
        if outermost && let Err(e) = &r {
            self.s.fault(e);
        }
        r
    }

    // ---- The single place every fs tree change goes through: the view's cache is dropped here ----

    fn fs_put(&mut self, key: Vec<u8>, value: Option<Vec<u8>>) -> Result<()> {
        let (ty, id) = (jkey::type_raw(&key)?, jkey::obj_id(&key)?);
        let entry = match &value {
            Some(v) if ty == JType::DirRec as u8 && self.w.view.is_some() => ApfsVolume::parse_dir_rec(&key, v)?,
            _ => None,
        };
        self.w.fs().put(key, value)?;
        if let Some(view) = &self.w.view {
            match entry {
                Some(de) => view.session_dir_add(id, de),
                None => {
                    if let Some(t) = JType::from_raw(ty) {
                        view.invalidate_record(t, id);
                    }
                }
            }
        }
        Ok(())
    }

    fn fs_delete(&mut self, key: &[u8]) -> Result<bool> {
        let removed = self.w.fs().delete(key)?;
        if let Some(view) = &self.w.view {
            let (ty, id) = (jkey::type_raw(key)?, jkey::obj_id(key)?);
            if ty == JType::DirRec as u8 {
                view.session_dir_remove(id, &ApfsVolume::drec_key_name(key)?);
            } else if let Some(t) = JType::from_raw(ty) {
                view.invalidate_record(t, id);
            }
        }
        Ok(removed)
    }

    fn fs_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.w.fs().try_get(key)
    }

    fn fs_scan(&self, oid: u64, ty: JType) -> Result<Vec<crate::btree::BTreeEntry>> {
        self.w.fs().scan(&|k| jkey::compare_prefix(k, oid, ty), false)
    }

    /// A folder's index: from the view's (in-place updated) cache when there is a view, otherwise built from the tree.
    fn index_of(&self, dir_id: u64) -> Result<Arc<DirectoryIndex>> {
        match &self.w.view {
            Some(v) => v.directory(dir_id),
            None => Ok(Arc::new(DirectoryIndex::new(self.list_directory(dir_id)?, self.w.case_insensitive))),
        }
    }

    // ---- Reading (the session's current view) ----

    pub(crate) fn get_inode(&self, id: u64) -> Result<Option<InodeRecord>> {
        match self.fs_get(&records::key(id, JType::Inode, 0))? {
            Some(v) => Ok(Some(InodeRecord::parse(&v)?)),
            None => Ok(None),
        }
    }

    fn put_inode(&mut self, id: u64, ino: &InodeRecord) -> Result<()> {
        self.fs_put(records::key(id, JType::Inode, 0), Some(ino.encode()))
    }

    /// The entries of a folder (in key order).
    pub fn list_directory(&self, dir_id: u64) -> Result<Vec<DirEntry>> {
        let mut list = Vec::new();
        for e in self.fs_scan(dir_id, JType::DirRec)? {
            if let Some(de) = ApfsVolume::parse_dir_rec(&e.key, &e.value)? {
                list.push(de);
            }
        }
        Ok(list)
    }

    /// The entry by name (the same as the reader's DirectoryIndex; on a sensitive volume it also finds a case-only
    /// difference with a single candidate).
    pub fn find_entry(&self, dir_id: u64, name: &str) -> Result<Option<EntryRef>> {
        Ok(self.index_of(dir_id)?.find(name))
    }

    /// Whether this name already exists in the folder by the volume's STRICT rule: folded name on a case-insensitive
    /// volume, NFD on a normalization-insensitive one, byte for byte on a fully sensitive one.
    pub fn find_collision(&self, dir_id: u64, name: &str) -> Result<Option<EntryRef>> {
        Ok(self.index_of(dir_id)?.find_collision(name, self.w.hashed))
    }

    fn require_directory(&self, dir_id: u64) -> Result<InodeRecord> {
        let dir = self
            .get_inode(dir_id)?
            .ok_or_else(|| ApfsError::new(ErrorCode::NotFound, t!("VolWriter.DirectoryId", dir_id)))?;
        if !dir.is_directory() {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("VolWriter.NotADirectory")));
        }
        Ok(dir)
    }

    // ---- File-system operations ----

    /// Creates a folder; returns its id. `hidden`: with UF_HIDDEN (in one operation).
    pub fn create_directory(&mut self, parent_id: u64, name: &str, hidden: bool) -> Result<u64> {
        self.create_node(parent_id, name, true, hidden)
    }

    /// Creates an empty file; returns its id. `hidden`: with UF_HIDDEN (in one operation).
    pub fn create_file(&mut self, parent_id: u64, name: &str, hidden: bool) -> Result<u64> {
        self.create_node(parent_id, name, false, hidden)
    }

    fn create_node(&mut self, parent_id: u64, name: &str, is_directory: bool, hidden: bool) -> Result<u64> {
        validate_name(name)?;
        let parent = self.require_directory(parent_id)?;
        if self.find_collision(parent_id, name)?.is_some() {
            return Err(ApfsError::new(ErrorCode::AlreadyExists, name.to_string()));
        }
        self.ensure_space(space::Room::Metadata, space::create_cost(), 0, 0)?;
        self.mutate(|h| h.create_node_core(parent_id, parent, name, is_directory, hidden))
    }

    fn create_node_core(
        &mut self,
        parent_id: u64,
        mut parent: InodeRecord,
        name: &str,
        is_directory: bool,
        hidden: bool,
    ) -> Result<u64> {
        let now = now_ns();
        let id = self.next_obj_id();
        let mut ino = InodeRecord {
            parent_id,
            private_id: id,
            create_ns: now,
            mod_ns: now,
            change_ns: now,
            access_ns: now,
            internal_flags: records::INODE_NO_RSRC_FORK,
            children_or_links: if is_directory { 0 } else { 1 },
            owner: DEFAULT_OWNER,
            group: DEFAULT_GROUP,
            mode: if is_directory { MODE_DIR | 0o755 } else { MODE_FILE | 0o644 },
            // On an encrypted volume files get PROTECTION_CLASS_C (3), folders 0: as macOS writes them
            default_protection_class: if self.w.crypto.is_some() && !is_directory { 3 } else { 0 },
            bsd_flags: if hidden { UF_HIDDEN } else { 0 },
            ..Default::default()
        };
        ino.set(records::XT_NAME, records::XF_DO_NOT_COPY, records::name_xfield(name));
        self.put_inode(id, &ino)?;
        let ty = if is_directory { DirEntryType::DIRECTORY } else { DirEntryType::REGULAR };
        self.fs_put(
            records::drec_key(parent_id, name, self.w.hashed, self.w.case_insensitive)?,
            Some(records::drec_val(id, now, ty, None)),
        )?;

        parent.children_or_links += 1;
        parent.mod_ns = now;
        parent.change_ns = now;
        self.put_inode(parent_id, &parent)?;
        self.counter(if is_directory { 192 } else { 184 }, 1);
        self.touch();
        Ok(id)
    }
}
