//! A write session on a container. Opened only with the write gate's grant; not opened when the disk changed since the
//! grant (another xid). Changes accumulate in transactions and become durable with [`WriteSession::commit`]. Commit order:
//! 1. new physical objects (tree nodes, internal-pool bitmap/CIB copies) + ephemeral objects (in the data ring, AFTER the
//!    current checkpoint's objects) + checkpoint map → **barrier**;
//! 2. the new container superblock (in the descriptor ring) → **barrier**;
//! 3. the block-0 copy only when the session closes ([`WriteSession::close`]) → **barrier**.
//!
//! No step changes a block the current (durable) checkpoint points to; when writing stops half way the disk opens with
//! the old checkpoint.
//!
//! Rust layout: the session's shared state lives in [`SessionCore`]; volume writers are separate and act through a
//! [`VolumeHandle`] that borrows both (C# had the session and its writers point at each other). The session is not
//! thread-safe: drivers sharing it wrap it in a mutex (C#'s `SyncRoot`).

use std::cell::RefCell;
use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use super::key_order;
use super::mutable_btree::{LoadFn, MutableBTree};
use super::node_codec::TreeShape;
use super::spaceman_writer::SpacemanWriter;
use super::volume_writer::{OMAP_RECORD_BYTES, OpCost, VolumeHandle, VolumeWriter};
use crate::container::ApfsContainer;
use crate::container::checkpoint::{self, Checkpoint, CheckpointMapping};
use crate::container::constants::*;
use crate::container::object_reader::ObjectReader;
use crate::container::reaper::ReaperState;
use crate::container::superblock::NxSuperblock;
use crate::crypto::keys::{VolumeCrypto, VolumeKey};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::io::{BlockDevice, WritableBlockDevice, WriteGrant};
use crate::t;
use crate::util::{bin, fletcher64};

/// Receives warnings: a commit is durable but a later device step failed (only for the log).
pub type WarningFn = Box<dyn Fn(&str) + Send + Sync>;

/// Reads and validates a physical object: checksum, id = address, type (when given). Uncached: blocks are reused within a
/// write session, so the object reader's cache cannot be trusted.
pub(crate) fn load_physical(reader: &ObjectReader, paddr: u64, ty: u32) -> Result<Vec<u8>> {
    let b = reader.read_block(paddr)?;
    if !fletcher64::verify(&b) {
        return Err(ApfsError::new(ErrorCode::ChecksumMismatch, t!("Write.Block", paddr)));
    }
    if bin::u64(&b, 8)? != paddr {
        return Err(ApfsError::corrupt(t!("Write.PhysOidNotAddress", paddr)));
    }
    if ty != 0 && bin::u32(&b, 24)? & OBJECT_TYPE_MASK != ty {
        return Err(ApfsError::corrupt(t!("Write.WrongObjectType", paddr)));
    }
    Ok(b)
}

/// Reads and validates a virtual object (from the block the object map points to). An encrypted node is decrypted
/// FIRST, THEN validated: the checksum is over the plain text.
pub(crate) fn load_virtual(reader: &ObjectReader, oid: u64, paddr: u64, crypto: Option<&VolumeCrypto>) -> Result<Vec<u8>> {
    let mut b = reader.read_block(paddr)?;
    if let Some(c) = crypto {
        c.decrypt_block(&mut b, paddr)?;
    }
    if !fletcher64::verify(&b) {
        return Err(ApfsError::new(ErrorCode::ChecksumMismatch, t!("Write.Block", paddr)));
    }
    if bin::u64(&b, 8)? != oid {
        return Err(ApfsError::corrupt(t!("Write.OidMismatch", paddr, oid)));
    }
    Ok(b)
}

/// A copy of the object with id, xid and checksum written in.
pub(crate) fn seal(obj: &[u8], oid: u64, xid: u64) -> Vec<u8> {
    let mut b = obj.to_vec();
    bin::put_u64(&mut b, 8, oid);
    bin::put_u64(&mut b, 16, xid);
    fletcher64::seal(&mut b);
    b
}

/// The device could not be reached (read/write I/O error, device closed, Windows blocked raw writing) — not a problem
/// with the data itself.
fn is_device_failure(e: &ApfsError) -> bool {
    matches!(e.code, ErrorCode::IoError | ErrorCode::AccessDenied)
}

/// The session's shared state (everything except the volume writers).
pub struct SessionCore {
    device: Arc<dyn WritableBlockDevice>,
    pub(crate) reader: Arc<ObjectReader>,
    container: Arc<ApfsContainer>,
    /// The last durable container superblock (raw).
    nx: Vec<u8>,
    sb: NxSuperblock,
    cp: Arc<Checkpoint>,
    next_oid: Arc<AtomicU64>,
    pub(crate) spaceman: SpacemanWriter,
    reaper: Vec<u8>,
    /// The empty list macOS leaves after a deletion; carried over as is.
    reap_lists: Vec<(CheckpointMapping, Vec<u8>)>,
    tx_xid: u64,
    pending_writes: Vec<(u64, Vec<u8>)>,
    /// Container object map (where the volume superblocks are).
    c_omap: MutableBTree,
    c_omap_obj: Vec<u8>,
    c_omap_obj_paddr: u64,
    /// The xid of the last commit that could not be read back (verified); 0 = none.
    unverified_xid: u64,
    fault: Option<(ErrorCode, String)>,
    warning: Option<WarningFn>,
    /// What the OTHER volumes' commit needs (blocks, number of volumes), set before a volume acts.
    pub(crate) others_need: (u64, u64),
    closed: bool,
}

impl SessionCore {
    pub fn committed_xid(&self) -> u64 {
        self.sb.xid
    }

    pub fn transaction_xid(&self) -> u64 {
        self.tx_xid
    }

    pub fn total_blocks(&self) -> u64 {
        self.sb.block_count
    }

    /// Usable free blocks (not counting those released in this transaction).
    pub fn free_blocks(&self) -> u64 {
        self.spaceman.free_blocks()
    }

    pub fn block_size(&self) -> u32 {
        self.reader.block_size()
    }

    pub fn container(&self) -> &Arc<ApfsContainer> {
        &self.container
    }

    pub fn is_faulted(&self) -> bool {
        self.fault.is_some()
    }

    /// The first error that faulted the session (code, message).
    pub fn fault_cause(&self) -> Option<&(ErrorCode, String)> {
        self.fault.as_ref()
    }

    /// The nx_next_oid counter new ephemeral/virtual objects draw their ids from.
    pub(crate) fn oid_counter(&self) -> Arc<AtomicU64> {
        self.next_oid.clone()
    }

    pub(crate) fn queue_write(&mut self, paddr: u64, block: Vec<u8>) {
        self.pending_writes.push((paddr, block));
    }

    /// Faults the session (the first cause is kept): a commit stopped half way, or a changing operation failed in its
    /// change phase. The in-memory volume may be half changed; from now on not a byte goes to the device.
    pub(crate) fn fault(&mut self, e: &ApfsError) {
        if self.fault.is_none() {
            self.fault = Some((e.code, e.to_string()));
        }
    }

    pub(crate) fn throw_if_faulted(&self) -> Result<()> {
        if self.fault.is_some() {
            return Err(ApfsError::new(ErrorCode::IoError, t!("Write.SessionFaulted")));
        }
        Ok(())
    }

    fn warn(&self, message: &str) {
        if let Some(w) = &self.warning {
            // A listener's panic must not turn a durable commit into a fault (log only)
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w(message)));
        }
    }

    /// Upper bound of the blocks commit allocates from the main device: the changed volumes' allocations and the
    /// container object map (every written volume deletes and re-adds its record; a new omap object). `own`: the acting
    /// volume's need (0 when it would not be written). The space manager's copies go to the internal pool and the
    /// ephemeral objects to the checkpoint ring (they do not eat the main device's free space).
    pub(crate) fn commit_need_with(&self, own: u64) -> u64 {
        let (mut need, mut volumes) = self.others_need;
        if own > 0 {
            need += own;
            volumes += 1;
        }
        if volumes == 0 {
            return 0;
        }
        let emptied = volumes.min(self.c_omap.node_count());
        let (touched, created) = self.c_omap.growth(2 * volumes, emptied, 0, emptied * OMAP_RECORD_BYTES, false);
        need + self.c_omap.dirty_count() + touched + created + 1
    }

    /// With no changed node (right after a commit): the commit bound of one volume's operation whose own clean need is
    /// `own` (container object map included; only this volume is written).
    pub(crate) fn clean_commit_need_with(&self, own: u64) -> u64 {
        let (touched, created) = self.c_omap.growth(2, 1, 0, OMAP_RECORD_BYTES, true);
        own + touched + created + 1
    }

    /// Allocates at most `max_blocks` consecutive blocks for `owner`'s file data; in this transaction only that volume
    /// may write them through [`write_data`](Self::write_data). When the last commit could not be verified it is verified
    /// first.
    pub(crate) fn allocate_data(&mut self, owner: u64, max_blocks: u64, reserve: u64) -> Result<(u64, u64)> {
        self.ensure_last_commit_verified()?;
        self.spaceman.allocate(max_blocks, reserve, Some(owner))
    }

    /// When the last commit's checkpoint could not be read back because of a device error, the blocks that commit
    /// released now count as free; if the checkpoint was actually written badly the disk opens from the one before, and
    /// writing over those blocks would damage it. So before any new block is allocated the checkpoint is read again:
    /// valid → go on; unreadable or invalid → IoError (nothing more is written to the device).
    fn ensure_last_commit_verified(&mut self) -> Result<()> {
        match self.try_verify_last_commit()? {
            None => Ok(()),
            Some(e) => Err(ApfsError::new(
                ErrorCode::IoError,
                t!("Write.CommitStillUnverified", self.unverified_xid, e.detail_or_code()),
            )),
        }
    }

    /// Reads the checkpoint of an unverified last commit again: `None` = verified (or there was none); `Some` = still
    /// unreadable; an invalid checkpoint is an IoError (that commit is not sound on disk).
    fn try_verify_last_commit(&mut self) -> Result<Option<ApfsError>> {
        if self.unverified_xid == 0 {
            return Ok(None);
        }
        let cp = match Checkpoint::read(&self.reader, &self.sb) {
            Ok(cp) => cp,
            Err(e) if is_device_failure(&e) => return Ok(Some(e)),
            Err(e) => return Err(e),
        };
        if !cp.is_valid() {
            return Err(ApfsError::new(ErrorCode::IoError, t!("Write.WrittenCheckpointInvalid", cp.problems.join("; "))));
        }
        self.cp = Arc::new(cp);
        self.unverified_xid = 0;
        Ok(None)
    }

    /// Writes `owner`'s file data right away. Only blocks allocated in this transaction for THAT volume's data
    /// ([`allocate_data`](Self::allocate_data)) may be written: no durable checkpoint points to them and they are not
    /// another volume's or a metadata block; anything else is a programming error. An encrypted volume's data is written
    /// ONLY encrypted (`crypto_id` = the first block's crypto_id, never 0 there); plain data never reaches an encrypted
    /// volume's block.
    pub(crate) fn write_data(
        &mut self,
        owner: u64,
        crypto: Option<&VolumeCrypto>,
        paddr: u64,
        data: &[u8],
        crypto_id: u64,
    ) -> Result<()> {
        // A half-done space manager may count a block of the last sound checkpoint as free
        self.throw_if_faulted()?;
        let bs = u64::from(self.reader.block_size());
        if data.len() as u64 % bs != 0 {
            return Err(ApfsError::internal(t!("Write.DataNotBlockMultiple")));
        }
        if crypto.is_some() && crypto_id == 0 {
            return Err(ApfsError::internal(t!("Write.CryptoIdZero")));
        }
        for b in paddr..paddr + data.len() as u64 / bs {
            if !self.spaceman.is_allocated_this_tx(b) {
                return Err(ApfsError::internal(t!("Write.BlockNotAllocatedThisTx", b)));
            }
            if !self.spaceman.is_data_owned_this_tx(b, owner) {
                return Err(ApfsError::internal(t!("Write.BlockNotOwnedThisTx", b)));
            }
        }
        match crypto {
            None => self.device.write(paddr * bs, data),
            Some(c) => {
                // The plain text's copy is encrypted in place
                let mut buf = zeroize::Zeroizing::new(data.to_vec());
                c.encrypt_data(&mut buf, crypto_id, 0)?;
                self.device.write(paddr * bs, &buf)
            }
        }
    }

    fn begin_transaction(&mut self) -> Result<()> {
        self.tx_xid = self.sb.next_xid;
        self.spaceman.begin_transaction(self.tx_xid)
    }

    fn resolve_container_omap(&mut self, oid: u64) -> Result<u64> {
        let found = self.c_omap.scan(&|k| Ok(bin::u64(k, 0)?.cmp(&oid)), false)?;
        match found.as_slice() {
            [] => Err(ApfsError::corrupt(t!("Write.NotInContainerOmap", oid))),
            [e] => bin::u64(&e.value, 8),
            _ => Err(ApfsError::corrupt(t!("Write.MultipleOmapRecords", oid))),
        }
    }

    fn relocate_volume(&mut self, oid: u64, paddr: u64, xid: u64) -> Result<()> {
        for e in self.c_omap.scan(&|k| Ok(bin::u64(k, 0)?.cmp(&oid)), false)? {
            self.c_omap.delete(&e.key)?;
        }
        let mut key = vec![0u8; 16];
        bin::put_u64(&mut key, 0, oid);
        bin::put_u64(&mut key, 8, xid);
        let mut val = vec![0u8; 16];
        bin::put_u32(&mut val, 4, self.reader.block_size());
        bin::put_u64(&mut val, 8, paddr);
        self.c_omap.put(key, Some(val))
    }
}

pub struct WriteSession {
    core: SessionCore,
    /// Volume writers in the order they were opened.
    volumes: Vec<VolumeWriter>,
}

impl WriteSession {
    /// Opens a session on the container's (writable) device.
    pub fn open(device: Arc<dyn WritableBlockDevice>, grant: &WriteGrant) -> Result<Self> {
        let read_dev: Arc<dyn BlockDevice> = device.clone();
        let container = Arc::new(ApfsContainer::open(read_dev, false)?);
        let sb = container.superblock().clone();
        if sb.uuid != grant.container_uuid() || sb.xid != grant.xid() {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Write.ChangedSinceGrant")));
        }
        if !container.warnings.is_empty() {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Write.OpenWarnings")));
        }
        let reader = container.reader().clone();
        let cp = Checkpoint::read(&reader, &sb)?;
        if !cp.is_valid() {
            return Err(ApfsError::new(ErrorCode::Corrupt, t!("Write.CheckpointInvalid", cp.problems.join("; "))));
        }
        let cp = Arc::new(cp);
        let nx = reader.read_block(sb.paddr)?;

        let next_oid = Arc::new(AtomicU64::new(sb.next_oid));
        let counter = next_oid.clone();
        let spaceman = SpacemanWriter::new(&cp, move || counter.fetch_add(1, AtomicOrdering::Relaxed))?;
        // Commit rewrites only the ephemeral objects it knows; when there is anything else (or a deletion is running)
        // stop before writing anything
        let reaper = ReaperState::read(&cp, &sb)?;
        if let Some(busy) = &reaper.problem {
            return Err(ApfsError::new(ErrorCode::Unsupported, busy.clone()));
        }
        if let Some(unknown) = reaper.not_rewritten_by_writer(&cp, &sb).first() {
            return Err(ApfsError::new(
                ErrorCode::Unsupported,
                t!("Write.UnknownEphemeral", unknown.oid, unknown.ty, unknown.subtype),
            ));
        }
        let c_omap_obj = load_physical(&reader, sb.omap_oid, TYPE_OMAP)?;
        let shape = TreeShape {
            subtype: TYPE_OMAP,
            storage_flag: OBJ_PHYSICAL,
            fixed_key_size: 16,
            fixed_val_size: 16,
            compare: key_order::omap,
            block_size: reader.block_size() as usize,
        };
        let r = reader.clone();
        let load: LoadFn = Box::new(move |paddr, _| load_physical(&r, paddr, 0));
        let c_omap = MutableBTree::new(shape, bin::u64(&c_omap_obj, 48)?, load, None)?;
        let mut core = SessionCore {
            device,
            reader,
            container,
            nx,
            c_omap_obj_paddr: sb.omap_oid,
            sb,
            cp,
            next_oid,
            spaceman,
            reaper: reaper.raw,
            reap_lists: reaper.lists,
            tx_xid: 0,
            pending_writes: Vec::new(),
            c_omap,
            c_omap_obj,
            unverified_xid: 0,
            fault: None,
            warning: None,
            others_need: (0, 0),
            closed: false,
        };
        core.begin_transaction()?;
        Ok(Self { core, volumes: Vec::new() })
    }

    pub fn core(&self) -> &SessionCore {
        &self.core
    }

    /// The container opened from disk when the session was opened (volume views are built on it; their records come
    /// from the session).
    pub fn container(&self) -> &Arc<ApfsContainer> {
        &self.core.container
    }

    /// Receives warnings (a commit is durable but reading it back or writing block 0 failed). Log only.
    pub fn set_warning_handler(&mut self, f: WarningFn) {
        self.core.warning = Some(f);
    }

    pub fn committed_xid(&self) -> u64 {
        self.core.sb.xid
    }

    pub fn transaction_xid(&self) -> u64 {
        self.core.tx_xid
    }

    pub fn free_blocks(&self) -> u64 {
        self.core.free_blocks()
    }

    pub fn is_faulted(&self) -> bool {
        self.core.is_faulted()
    }

    pub fn fault_cause(&self) -> Option<&(ErrorCode, String)> {
        self.core.fault_cause()
    }

    /// Whether any volume has uncommitted changes in the open transaction.
    pub fn has_uncommitted_changes(&self) -> bool {
        self.volumes.iter().any(VolumeWriter::is_dirty)
    }

    /// Upper bound of the blocks the commit of the current state allocates (no acting volume).
    pub fn commit_need(&mut self) -> u64 {
        self.core.others_need = self.others_need(None);
        self.core.commit_need_with(0)
    }

    fn others_need(&self, except: Option<usize>) -> (u64, u64) {
        let (mut need, mut count) = (0u64, 0u64);
        for (i, v) in self.volumes.iter().enumerate() {
            if Some(i) == except {
                continue;
            }
            let n = v.commit_need(OpCost::default(), false, false);
            if n > 0 {
                need += n;
                count += 1;
            }
        }
        (need, count)
    }

    /// The writer of the container's `index`-th volume. An encrypted volume needs its unlocked `key` (the writer takes a
    /// copy); ignored for an unencrypted volume. A volume's writer can be opened only BEFORE the session's FIRST commit:
    /// its view is built on the container read from disk when the session opened, and commits may reuse that container's
    /// old blocks (a volume opened later would read stale/garbage). In a multi-volume session open every volume to be
    /// written up front.
    pub fn volume(&mut self, index: usize, key: Option<&VolumeKey>) -> Result<VolumeHandle<'_>> {
        let oid = *self.core.sb.fs_oids.get(index).ok_or_else(|| ApfsError::code_only(ErrorCode::NotFound))?;
        let i = match self.volumes.iter().position(|v| v.oid() == oid) {
            Some(i) => i,
            None => {
                if self.core.sb.xid != self.core.container.xid() {
                    return Err(ApfsError::internal(t!("VolWriter.ViewTooLate")));
                }
                let paddr = self.core.resolve_container_omap(oid)?;
                let apsb = load_virtual(&self.core.reader, oid, paddr, None)?;
                if bin::u32(&apsb, 32)? != APFS_MAGIC {
                    return Err(ApfsError::corrupt(t!("Write.NoApsbMagic")));
                }
                // The gate lets writing start next to an Update volume only because it is never written
                if !matches!(bin::u16(&apsb, 964)?, ROLE_NONE | ROLE_USER) {
                    return Err(ApfsError::new(ErrorCode::Unsupported, "a macOS system volume is not written".to_owned()));
                }
                let mut vw = VolumeWriter::new(&self.core, oid, paddr, apsb, key)?;
                // The view is built AT ONCE: later commits may reuse the container's old omap blocks
                vw.view(&self.core)?;
                self.volumes.push(vw);
                self.volumes.len() - 1
            }
        };
        Ok(self.handle(i))
    }

    /// An already opened volume writer by its oid.
    pub fn volume_by_oid(&mut self, oid: u64) -> Option<VolumeHandle<'_>> {
        let i = self.volumes.iter().position(|v| v.oid() == oid)?;
        Some(self.handle(i))
    }

    fn handle(&mut self, i: usize) -> VolumeHandle<'_> {
        self.core.others_need = self.others_need(Some(i));
        VolumeHandle::new(&mut self.core, &mut self.volumes[i])
    }

    /// Bounds the tree nodes the volumes hold in memory: at the end of a commit, and now and then while files are only read
    /// (that never commits). Nothing happens while the last commit could not be read back: the nodes would come from it.
    pub fn trim_nodes(&mut self) {
        if !self.core.closed && !self.core.is_faulted() && self.core.unverified_xid == 0 {
            self.volumes.iter_mut().for_each(VolumeWriter::trim_nodes);
        }
    }

    /// Makes the open transaction durable and starts a new one. On failure the session is faulted.
    pub fn commit(&mut self) -> Result<()> {
        self.commit_keeping_nodes()?;
        self.trim_nodes();
        Ok(())
    }

    /// [`commit`](Self::commit) before the computer sleeps: the disk may not answer for a while afterwards, so what is in
    /// memory stays there.
    pub fn commit_keeping_nodes(&mut self) -> Result<()> {
        if self.core.closed {
            return Err(ApfsError::internal("session closed"));
        }
        self.core.throw_if_faulted()?;
        let r = self.commit_core();
        if let Err(e) = &r {
            self.core.fault(e);
        }
        r
    }

    fn commit_core(&mut self) -> Result<()> {
        self.core.ensure_last_commit_verified()?; // commit allocates blocks
        let xid = self.core.tx_xid;
        let bs = self.core.reader.block_size();

        // ---- 1) physical writes ----
        // Volumes: copy-on-write chain; volume superblocks to new blocks, the container omap is updated
        for vw in self.volumes.iter_mut().filter(|v| v.is_dirty()) {
            let (oid, new_paddr, old_paddr) = vw.flush(&mut self.core, xid)?;
            self.core.spaceman.free(old_paddr, 1)?;
            self.core.relocate_volume(oid, new_paddr, xid)?;
        }
        let core = &mut self.core;
        if core.c_omap.is_dirty() {
            let sm = RefCell::new(&mut core.spaceman);
            let pending = RefCell::new(&mut core.pending_writes);
            let root = core.c_omap.flush_physical(
                xid,
                &mut || sm.borrow_mut().allocate_block(),
                &mut |p| sm.borrow_mut().free(p, 1),
                &mut |p, b| {
                    pending.borrow_mut().push((p, b));
                    Ok(())
                },
            )?;
            let new_obj = core.spaceman.allocate_block()?;
            core.spaceman.free(core.c_omap_obj_paddr, 1)?;
            bin::put_u64(&mut core.c_omap_obj, 48, root);
            core.c_omap_obj_paddr = new_obj;
            let sealed = seal(&core.c_omap_obj, new_obj, xid);
            core.queue_write(new_obj, sealed);
        }
        // The space manager last: every allocation/release above must be done
        let sm_writes = core.spaceman.prepare_commit(xid)?;
        core.pending_writes.extend(sm_writes);

        // ---- ephemeral objects (mapping order: reaper, reap list, space manager, free-queue nodes) ----
        let mut ephemeral: Vec<(CheckpointMapping, Vec<u8>)> = Vec::new();
        let add = |eph: &mut Vec<(CheckpointMapping, Vec<u8>)>, mut obj: Vec<u8>, ty: u32, subtype: u32, oid: u64| {
            bin::put_u64(&mut obj, 16, xid);
            fletcher64::seal(&mut obj);
            let m = CheckpointMapping { ty, subtype, size: obj.len() as u32, fs_oid: 0, oid, paddr: 0 };
            eph.push((m, obj));
        };
        let reaper = core.reaper.clone();
        let (rt, rs) = (bin::u32(&reaper, 24)?, bin::u32(&reaper, 28)?);
        add(&mut ephemeral, reaper, rt, rs, core.sb.reaper_oid);
        for (map, raw) in &core.reap_lists {
            add(&mut ephemeral, raw.clone(), map.ty, map.subtype, map.oid);
        }
        let sm = core.spaceman.raw_for_checkpoint().to_vec();
        let (st, ss) = (bin::u32(&sm, 24)?, bin::u32(&sm, 28)?);
        add(&mut ephemeral, sm, st, ss, core.sb.spaceman_oid);
        for ip in [true, false] {
            let tree = if ip { core.spaceman.free_queue_ip() } else { core.spaceman.free_queue_main() };
            tree.flush_ephemeral(xid, &mut |oid, block| {
                let m = CheckpointMapping {
                    ty: bin::u32(&block, 24)?,
                    subtype: bin::u32(&block, 28)?,
                    size: block.len() as u32,
                    fs_oid: 0,
                    oid,
                    paddr: 0,
                };
                ephemeral.push((m, block));
                Ok(())
            })?;
        }

        // Room in the data ring: after the current checkpoint's objects
        let sb = &core.sb;
        let (data_blocks, desc_blocks) = (sb.xp_data_blocks, sb.xp_desc_blocks);
        let need: u32 = ephemeral.iter().map(|e| e.1.len() as u32 / bs).sum();
        if need > data_blocks - sb.xp_data_len {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Write.CheckpointDataAreaFull")));
        }
        let data_index = sb.xp_data_next;
        let mut idx = data_index;
        let mut placed = Vec::with_capacity(ephemeral.len());
        let mut writes = Vec::new();
        for (map, data) in &ephemeral {
            let paddr = checkpoint::data_block(sb, idx);
            let n = data.len() as u32 / bs;
            for k in 0..n {
                let at = (k * bs) as usize;
                writes.push((checkpoint::data_block(sb, idx + k), data[at..at + bs as usize].to_vec()));
            }
            placed.push(CheckpointMapping { paddr, ..*map });
            idx = ((u64::from(idx) + u64::from(n)) % u64::from(data_blocks)) as u32;
        }
        let data_len = need;

        // Checkpoint map blocks and the superblock: in the descriptor ring after the current checkpoint
        let per_block = ((bs - 40) / 40) as usize;
        let map_blocks = placed.len().div_ceil(per_block).max(1);
        if map_blocks as u64 + 1 > u64::from(desc_blocks - sb.xp_desc_len) {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Write.CheckpointDescAreaFull")));
        }
        let desc_index = sb.xp_desc_next;
        for m in 0..map_blocks {
            let paddr = checkpoint::desc_block(sb, desc_index + m as u32);
            let mut b = vec![0u8; bs as usize];
            bin::put_u64(&mut b, 8, paddr);
            bin::put_u64(&mut b, 16, xid);
            bin::put_u32(&mut b, 24, OBJ_PHYSICAL | TYPE_CHECKPOINT_MAP);
            let slice: Vec<_> = placed.iter().skip(m * per_block).take(per_block).collect();
            bin::put_u32(&mut b, 32, if m == map_blocks - 1 { checkpoint::MAP_LAST } else { 0 });
            bin::put_u32(&mut b, 36, slice.len() as u32);
            for (i, e) in slice.iter().enumerate() {
                let o = 40 + i * 40;
                bin::put_u32(&mut b, o, e.ty);
                bin::put_u32(&mut b, o + 4, e.subtype);
                bin::put_u32(&mut b, o + 8, e.size);
                bin::put_u64(&mut b, o + 16, e.fs_oid);
                bin::put_u64(&mut b, o + 24, e.oid);
                bin::put_u64(&mut b, o + 32, e.paddr);
            }
            fletcher64::seal(&mut b);
            writes.push((paddr, b));
        }
        core.pending_writes.extend(writes);

        // ---- barrier 1 ----
        let bs64 = u64::from(bs);
        for (paddr, block) in std::mem::take(&mut core.pending_writes) {
            core.device.write(paddr * bs64, &block)?;
        }
        core.device.flush()?;

        // ---- 2) container superblock ----
        let mut nx = core.nx.clone();
        let desc_len = map_blocks as u32 + 1;
        let sb_paddr = checkpoint::desc_block(&core.sb, desc_index + map_blocks as u32);
        bin::put_u64(&mut nx, 16, xid);
        bin::put_u64(&mut nx, 88, core.next_oid.load(AtomicOrdering::Relaxed));
        bin::put_u64(&mut nx, 160, core.c_omap_obj_paddr);
        bin::put_u64(&mut nx, 96, xid + 1);
        bin::put_u32(&mut nx, 128, ((u64::from(desc_index) + u64::from(desc_len)) % u64::from(desc_blocks)) as u32); // desc_next
        bin::put_u32(&mut nx, 132, ((u64::from(data_index) + u64::from(data_len)) % u64::from(data_blocks)) as u32); // data_next
        bin::put_u32(&mut nx, 136, desc_index % desc_blocks);
        bin::put_u32(&mut nx, 140, desc_len);
        bin::put_u32(&mut nx, 144, data_index % data_blocks);
        bin::put_u32(&mut nx, 148, data_len);
        fletcher64::seal(&mut nx);
        core.device.write(sb_paddr * bs64, &nx)?;
        core.device.flush()?;

        // ---- adopt the new state ----
        // The superblock passed the barrier: the commit is durable. Failing to READ the device from here on does not
        // fault the session (it goes to the log); an INVALID checkpoint read back means the device does not keep what it
        // was given: fault (that commit cannot be trusted and the next commit would reuse blocks the old checkpoint
        // released).
        core.sb = NxSuperblock::parse(&nx, sb_paddr)?;
        core.nx = nx;
        core.begin_transaction()?;
        let written = match Checkpoint::read(&core.reader, &core.sb) {
            Ok(cp) => cp,
            Err(e) if is_device_failure(&e) => {
                core.unverified_xid = xid; // re-read before the blocks it released are reused
                core.warn(&t!("Write.CommitUnverified", xid, e.detail_or_code()));
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if !written.is_valid() {
            return Err(ApfsError::internal(t!("Write.WrittenCheckpointInvalid", written.problems.join("; "))));
        }
        core.cp = Arc::new(written);
        Ok(())
    }

    /// Checks that nobody else wrote to the container since this session's last commit: the superblock this session wrote
    /// (or opened) is still there byte for byte, and neither the descriptor ring nor block 0 holds a newer valid one. A
    /// disk that was used on a Mac while this computer slept fails here: the session faults, so nothing is written over
    /// the other side's data. A read error changes nothing (the caller tries again later).
    pub fn verify_unchanged(&mut self) -> Result<()> {
        self.core.throw_if_faulted()?;
        let core = &mut self.core;
        let bs = core.reader.block_size() as usize;
        let mut changed = core.reader.read_block(core.sb.paddr)? != core.nx;
        let newer = |b: &[u8]| -> Result<bool> {
            Ok(bin::u32(b, 32)? == NX_MAGIC && bin::u64(b, 16)? > core.sb.xid && fletcher64::verify(b))
        };
        let mut ring = vec![0u8; core.sb.xp_desc_blocks as usize * bs];
        core.reader.read_blocks(core.sb.xp_desc_base, 0, &mut ring)?;
        for b in ring.chunks_exact(bs) {
            changed |= newer(b)?;
        }
        changed |= newer(&core.reader.read_block(0)?)?;
        if changed {
            let e = ApfsError::new(ErrorCode::IoError, "the disk was changed outside this session".to_owned());
            core.fault(&e);
            return Err(e);
        }
        Ok(())
    }

    /// Closes the session: uncommitted changes are committed, then a copy of the superblock goes to block 0 (the disk's
    /// "cleanly unmounted" mark).
    pub fn close(&mut self) -> Result<()> {
        if self.core.closed {
            return Ok(());
        }
        self.core.throw_if_faulted()?;
        // Nothing changed since the last commit: nothing to save, only block 0 goes to the device. An unverified last
        // commit is only re-read; if it still cannot be verified block 0 is not written (macOS scans the checkpoints
        // itself at the next mount).
        if self.has_uncommitted_changes() {
            self.commit()?;
        }
        if self.core.try_verify_last_commit()?.is_some() {
            self.core.closed = true;
            return Ok(());
        }
        // The last commit is durable: if block 0 cannot be written the changes are still SAVED (log only)
        let r = self.core.device.write(0, &self.core.nx).and_then(|()| self.core.device.flush());
        if let Err(e) = r {
            if !is_device_failure(&e) {
                return Err(e);
            }
            self.core.warn(&t!("Write.Block0Failed", self.core.sb.xid, e.detail_or_code()));
        }
        self.core.closed = true;
        Ok(())
    }

    /// Releases the volume keys (also done on drop).
    pub fn release_keys(&mut self) {
        for vw in &mut self.volumes {
            vw.release_key();
        }
    }
}

impl Drop for WriteSession {
    /// A session dropped without closing: the open transaction is NOT written (the disk stays at the last commit; block
    /// 0 old = not cleanly unmounted).
    fn drop(&mut self) {
        self.core.closed = true;
        self.release_keys();
    }
}

/// Helpers the volume writer uses on the container omap's key order.
pub(crate) fn omap_oid_cmp(k: &[u8], oid: u64) -> Result<Ordering> {
    Ok(bin::u64(k, 0)?.cmp(&oid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::{FileImageDevice, FileImageWriter};
    use crate::volume::records::Inode;
    use crate::write::gate::{self, GateResult};

    fn gate_of(path: &str) -> GateResult {
        let c = Arc::new(ApfsContainer::open(Arc::new(FileImageDevice::open(path).unwrap()), false).unwrap());
        gate::evaluate(&c, &[]).unwrap()
    }

    fn session(path: &str) -> WriteSession {
        let grant = gate_of(path).grant.expect("the gate allows writing");
        WriteSession::open(Arc::new(FileImageWriter::open(path, &grant).unwrap()), &grant).unwrap()
    }

    fn empty(h: &mut VolumeHandle<'_>, dir: u64) {
        let v = h.view().unwrap();
        let entries: Vec<_> = v.directory(dir).unwrap().entries().iter().map(|e| (e.name.clone(), e.file_id)).collect();
        for (name, id) in entries {
            if v.inode(id).unwrap().is_directory() {
                empty(h, id);
            }
            h.delete(dir, &name).unwrap();
        }
    }

    /// Adds a second, empty volume with this role: a copy of the (emptied, so single-node) first one's metadata under new
    /// ids. Returns its metadata blocks.
    fn add_volume(path: &str, name: &str, role: u16) -> Vec<u64> {
        let mut s = session(path);
        empty(&mut s.volume(0, None).unwrap(), Inode::ROOT_DIR_ID);
        s.commit().unwrap();
        s.close().unwrap();
        let mut s = session(path);
        let core = &mut s.core;
        let xid = core.tx_xid;
        let old = core.sb.fs_oids[0];
        let at = core.resolve_container_omap(old).unwrap();
        let mut apsb = load_virtual(&core.reader, old, at, None).unwrap();
        let (oid, root) = (core.next_oid.fetch_add(1, AtomicOrdering::Relaxed), core.next_oid.fetch_add(1, AtomicOrdering::Relaxed));
        let mut blocks = Vec::new();
        let mut put = |core: &mut SessionCore, data: &[u8], oid: Option<u64>| {
            let p = core.spaceman.allocate_block().unwrap();
            core.queue_write(p, seal(data, oid.unwrap_or(p), xid));
            blocks.push(p);
            p
        };
        let single = |b: &[u8]| assert_eq!(bin::u16(b, 34).unwrap(), 0, "a single-node tree");
        for off in [144, 152] {
            let b = load_physical(&core.reader, bin::u64(&apsb, off).unwrap(), 0).unwrap();
            single(&b);
            let p = put(core, &b, None);
            bin::put_u64(&mut apsb, off, p);
        }
        let mut omap = load_physical(&core.reader, bin::u64(&apsb, 128).unwrap(), TYPE_OMAP).unwrap();
        let mut node = load_physical(&core.reader, bin::u64(&omap, 48).unwrap(), 0).unwrap();
        single(&node);
        assert_eq!(bin::u32(&node, 36).unwrap(), 1, "one file-system tree node");
        let old_root = bin::u64(&apsb, 136).unwrap();
        // The only record: key {oid, xid} and value {flags, size, paddr}, found by their bytes
        let key = (56..4096 - 8).find(|&i| bin::u64(&node, i).unwrap() == old_root).unwrap();
        let root_at = bin::u64(&node, 4096 - 40 - 8).unwrap();
        let tree = load_virtual(&core.reader, old_root, root_at, None).unwrap();
        single(&tree);
        let p = put(core, &tree, Some(root));
        bin::put_u64(&mut node, key, root);
        bin::put_u64(&mut node, key + 8, xid);
        bin::put_u64(&mut node, 4096 - 40 - 8, p);
        let p = put(core, &node, None);
        bin::put_u64(&mut omap, 48, p);
        let p = put(core, &omap, None);
        bin::put_u64(&mut apsb, 128, p);
        bin::put_u64(&mut apsb, 136, root);
        bin::put_u32(&mut apsb, 36, 1);
        apsb[240] ^= 0xFF; // another UUID
        apsb[704..960].fill(0);
        apsb[704..704 + name.len()].copy_from_slice(name.as_bytes());
        apsb[964..966].copy_from_slice(&role.to_le_bytes());
        let p = put(core, &apsb, Some(oid));
        core.relocate_volume(oid, p, xid).unwrap();
        bin::put_u64(&mut core.nx, 184 + 8, oid);
        s.commit().unwrap();
        s.close().unwrap();
        blocks
    }

    /// Writing next to a macOS "Update" volume: allowed, and that volume's blocks stay as they are; next to any other
    /// system volume it stays refused. Needs an image of a macOS container with one plain volume:
    /// `RUSHIDO_TEST_IMAGE=<image> cargo test -p apfs-core -- --ignored`. The original is not written; the image with
    /// the two volumes is left at `<image>.update.bin` (to try through the drive).
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn an_update_volume_is_left_untouched() {
        let image = std::env::var("RUSHIDO_TEST_IMAGE").unwrap();
        for role in [ROLE_PREBOOT, ROLE_RECOVERY, ROLE_SYSTEM, ROLE_DATA, ROLE_BACKUP] {
            let path = format!("{image}.other.bin");
            std::fs::copy(&image, &path).unwrap();
            add_volume(&path, "Other", role);
            let g = gate_of(&path);
            assert!(!g.allowed && g.reason_keys == ["Gate.SystemVolume"], "{role:#x}: {:?}", g.reason_keys);
            std::fs::remove_file(&path).unwrap();
        }

        let path = format!("{image}.update.bin");
        std::fs::copy(&image, &path).unwrap();
        let blocks = add_volume(&path, "Update", ROLE_UPDATE);
        let update = |path: &str| {
            let all = std::fs::read(path).unwrap();
            blocks.iter().flat_map(|&b| all[b as usize * 4096..(b as usize + 1) * 4096].to_vec()).collect::<Vec<u8>>()
        };
        let before = update(&path);
        let mut s = session(&path);
        assert!(s.volume(1, None).is_err(), "the Update volume cannot be opened for writing");
        let paddr = s.core.resolve_container_omap(s.core.sb.fs_oids[1]).unwrap();
        for round in 0..20u64 {
            let mut h = s.volume(0, None).unwrap();
            let id = h.create_file(Inode::ROOT_DIR_ID, &format!("f{round}"), false).unwrap();
            h.write(id, 0, &vec![round as u8; 50_000], false).unwrap();
            if round > 2 {
                h.delete(Inode::ROOT_DIR_ID, &format!("f{}", round - 2)).unwrap();
            }
            s.commit().unwrap();
        }
        assert_eq!(s.core.resolve_container_omap(s.core.sb.fs_oids[1]).unwrap(), paddr);
        s.close().unwrap();
        assert!(update(&path) == before, "the Update volume's blocks changed");
        let g = gate_of(&path);
        assert!(g.allowed && g.report.unwrap().is_clean());

        // Alone it is no reason to write
        let alone = format!("{image}.alone.bin");
        std::fs::copy(&image, &alone).unwrap();
        let mut s = session(&alone);
        let at = s.core.resolve_container_omap(s.core.sb.fs_oids[0]).unwrap();
        let mut apsb = s.core.reader.read_block(at).unwrap();
        apsb[964..966].copy_from_slice(&ROLE_UPDATE.to_le_bytes());
        fletcher64::seal(&mut apsb);
        s.core.device.write(at * 4096, &apsb).unwrap();
        drop(s);
        assert_eq!(gate_of(&alone).reason_keys, ["Gate.SystemVolume"]);
        std::fs::remove_file(&alone).unwrap();
    }

    /// macOS lets the clone of an empty or compressed file keep the source's stream id without being one of its owners.
    /// Deleting, writing or resizing such a file must leave the source's data alone (upstream 1.9.4).
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn a_file_without_a_stream_leaves_the_one_its_id_names_alone() {
        let path = format!("{}.shared.bin", std::env::var("RUSHIDO_TEST_IMAGE").unwrap());
        std::fs::copy(std::env::var("RUSHIDO_TEST_IMAGE").unwrap(), &path).unwrap();
        let root = Inode::ROOT_DIR_ID;
        let data: Vec<u8> = (0..30_000u32).map(|i| (i * 7) as u8).collect();
        let mut s = session(&path);
        let mut h = s.volume(0, None).unwrap();
        let source = h.create_file(root, "source", false).unwrap();
        h.write(source, 0, &data, false).unwrap();
        let ids: Vec<u64> = ["deleted", "written", "resized"]
            .iter()
            .map(|n| {
                let id = h.create_file(root, n, false).unwrap();
                h.share_stream_id_for_test(id, source);
                id
            })
            .collect();
        s.commit().unwrap();
        s.close().unwrap();
        drop(s);
        assert!(gate_of(&path).allowed, "the full check knows such files");

        let mut s = session(&path);
        let mut h = s.volume(0, None).unwrap();
        h.delete(root, "deleted").unwrap();
        h.write(ids[1], 5, b"own content", false).unwrap();
        h.set_size(ids[2], 9000, false).unwrap();
        let mut back = vec![0u8; data.len()];
        assert_eq!(h.read(source, 0, &mut back).unwrap(), data.len());
        assert!(back == data, "the source's data changed");
        let mut own = [1u8; 16];
        assert_eq!(h.read(ids[1], 0, &mut own).unwrap(), 16);
        assert_eq!(&own, b"\0\0\0\0\0own content");
        s.commit().unwrap();
        s.close().unwrap();
        let g = gate_of(&path);
        let (allowed, errors) = (g.allowed, g.report.as_ref().map(|r| r.errors.clone()));
        drop((g, s)); // they keep the image open
        assert!(allowed, "{errors:?}");
        std::fs::remove_file(&path).unwrap();
    }

    /// Renaming one hard link to the name of the other in the same folder is a collision, not a change of case (upstream
    /// 1.9.9): it left two entries of one name.
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn renaming_onto_the_other_hard_link_leaves_one_name() {
        let path = format!("{}.links.bin", std::env::var("RUSHIDO_TEST_IMAGE").unwrap());
        std::fs::copy(std::env::var("RUSHIDO_TEST_IMAGE").unwrap(), &path).unwrap();
        let root = Inode::ROOT_DIR_ID;
        let mut s = session(&path);
        let mut h = s.volume(0, None).unwrap();
        let id = h.create_file(root, "one", false).unwrap();
        h.write(id, 0, b"linked", false).unwrap();
        h.hard_link_for_test(root, "one", "two");
        s.commit().unwrap();
        s.close().unwrap();
        drop(s);
        assert!(gate_of(&path).allowed);

        let mut s = session(&path);
        let mut h = s.volume(0, None).unwrap();
        // "TWO" is the same name only on a case-insensitive volume: the image must be one
        for target in ["two", "TWO"] {
            assert_eq!(h.rename(root, "one", root, target, false).unwrap_err().code, ErrorCode::AlreadyExists, "{target}");
        }
        h.rename(root, "one", root, "One", false).unwrap(); // a change of case stays free
        h.rename(root, "One", root, "TWO", true).unwrap();
        let v = h.view().unwrap();
        let names: Vec<_> = v.directory(root).unwrap().entries().iter().filter(|e| e.file_id == id).map(|e| e.name.clone()).collect();
        assert_eq!(names, ["TWO"]);
        drop(v);
        s.commit().unwrap();
        s.close().unwrap();
        let g = gate_of(&path);
        let (allowed, errors) = (g.allowed, g.report.as_ref().map(|r| r.errors.clone()));
        drop((g, s)); // they keep the image open
        assert!(allowed, "{errors:?}");
        std::fs::remove_file(&path).unwrap();
    }

    /// A file whose content is only in the cloud is neither read as empty or zeros nor changed; deleting and renaming it
    /// work. The image is left at `<image>.cloud.bin` (to try through the drive).
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn cloud_only_files_are_refused_not_read_as_empty() {
        let path = format!("{}.cloud.bin", std::env::var("RUSHIDO_TEST_IMAGE").unwrap());
        std::fs::copy(std::env::var("RUSHIDO_TEST_IMAGE").unwrap(), &path).unwrap();
        let root = Inode::ROOT_DIR_ID;
        let mut s = session(&path);
        let mut h = s.volume(0, None).unwrap();
        let mut ids = Vec::new();
        for (name, size) in [("cloud sized.txt", Some(5000)), ("cloud empty.txt", None), ("gone.txt", None)] {
            let id = h.create_file(root, name, false).unwrap();
            h.make_dataless_for_test(id, size);
            ids.push(id);
        }
        for &id in &ids {
            let refused = |r: Result<()>| {
                let e = r.unwrap_err();
                assert!(e.code == ErrorCode::Unsupported && e.to_string().contains("iCloud"), "{e}");
            };
            assert!(h.is_content_read_only(id).unwrap());
            refused(h.write(id, 0, b"x", false));
            refused(h.set_size(id, 0, false));
            let v = h.view().unwrap();
            refused(v.open_file(&v.inode(id).unwrap()).map(|_| ()));
        }
        // No zeros are made up for a size that nothing backs
        assert_eq!(h.read(ids[0], 0, &mut [0; 10]).unwrap_err().code, ErrorCode::Corrupt);
        h.delete(root, "gone.txt").unwrap();
        h.delete(root, "cloud sized.txt").unwrap(); // the full check refuses a size without blocks
        h.rename(root, "cloud empty.txt", root, "cloud empty 2.txt", false).unwrap();
        s.commit().unwrap();
        s.close().unwrap();
    }

    /// Letting go of the trees' nodes after each commit changes nothing: every file is still there with its content, new
    /// and old, and the disk is sound.
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn dropping_nodes_between_commits_loses_nothing() {
        let path = format!("{}.trim.bin", std::env::var("RUSHIDO_TEST_IMAGE").unwrap());
        std::fs::copy(std::env::var("RUSHIDO_TEST_IMAGE").unwrap(), &path).unwrap();
        let mut s = session(&path);
        s.volume(0, None).unwrap();
        s.volumes[0].node_limit = 3;
        let mut files: std::collections::BTreeMap<String, (u64, Vec<u8>)> = Default::default();
        let mut seed = 1u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        for round in 0..150u32 {
            let mut h = s.volume(0, None).unwrap();
            let dir = h.create_directory(Inode::ROOT_DIR_ID, &format!("d{round}"), false).unwrap();
            for i in 0..12 {
                let name = format!("round {round} file {i} with a rather long name to fill the nodes");
                let id = h.create_file(dir, &name, false).unwrap();
                let data = vec![round as u8 ^ i; next(9000) as usize];
                h.write(id, 0, &data, false).unwrap();
                files.insert(format!("{dir}/{name}"), (id, data));
            }
            for _ in 0..6 {
                let key = files.keys().nth(next(files.len() as u64) as usize).unwrap().clone();
                let (dir, name) = key.split_once('/').unwrap();
                let dir: u64 = dir.parse().unwrap();
                let (id, mut data) = files.remove(&key).unwrap();
                match next(3) {
                    0 => h.delete(dir, name).unwrap(),
                    1 => {
                        let to = format!("r {name}");
                        h.rename(dir, name, dir, &to, false).unwrap();
                        files.insert(format!("{dir}/{to}"), (id, data));
                    }
                    _ => {
                        let at = next(12_000) as usize;
                        h.write(id, at as u64, b"patched", false).unwrap();
                        data.resize(data.len().max(at + 7), 0);
                        data[at..at + 7].copy_from_slice(b"patched");
                        files.insert(key, (id, data));
                    }
                }
            }
            // With uncommitted changes nothing is dropped
            let (before, drops) = (s.volumes[0].loaded_nodes(), s.volumes[0].node_drops);
            s.trim_nodes();
            assert_eq!((s.volumes[0].loaded_nodes(), s.volumes[0].node_drops), (before, drops));
            if round % 10 == 9 {
                s.commit_keeping_nodes().unwrap();
                assert!(s.volumes[0].loaded_nodes() > 3);
                s.trim_nodes();
            } else {
                s.commit().unwrap();
            }
            assert!(s.volumes[0].loaded_nodes() <= 9, "{}", s.volumes[0].loaded_nodes());
        }
        assert!(s.volumes[0].node_drops > 200, "{}", s.volumes[0].node_drops);
        let check = |s: &mut WriteSession| {
            let mut h = s.volume(0, None).unwrap();
            for (key, (id, data)) in &files {
                let (dir, name) = key.split_once('/').unwrap();
                let e = h.view().unwrap().find_entry(dir.parse().unwrap(), name).unwrap();
                assert_eq!(e.map(|e| e.file_id), Some(*id), "{key}");
                let mut got = vec![0; data.len() + 1];
                assert_eq!(h.read(*id, 0, &mut got).unwrap(), data.len(), "{key}");
                assert!(got[..data.len()] == data[..], "{key}");
            }
        };
        check(&mut s);
        s.close().unwrap();
        drop(s);
        let mut s = session(&path); // through the gate's full check
        check(&mut s);
        drop(s);
        std::fs::remove_file(&path).unwrap();
    }

    /// A device that counts its reads and what they would take on a USB hard disk (12 ms per jump, 80 MB/s).
    struct Hdd {
        inner: Arc<dyn BlockDevice>,
        state: std::sync::Mutex<(u64, u64, f64)>,
    }

    impl BlockDevice for Hdd {
        fn len(&self) -> u64 {
            self.inner.len()
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
            let mut s = self.state.lock().unwrap();
            s.1 += 1;
            s.2 += if s.0 == offset { 0.0 } else { 0.012 } + buf.len() as f64 / 80e6;
            s.0 = offset + buf.len() as u64;
            drop(s);
            self.inner.read(offset, buf)
        }
    }

    impl WritableBlockDevice for Hdd {
        fn write(&self, _: u64, _: &[u8]) -> Result<()> {
            panic!("nothing is written")
        }
        fn flush(&self) -> Result<()> {
            Ok(())
        }
    }

    /// The full check of a volume with many files reads the metadata in big sorted runs, not node by node (that took
    /// hours on a hard disk). `RUSHIDO_TEST_IMAGE` as above (the 1 GB image).
    #[test]
    #[ignore = "needs RUSHIDO_TEST_IMAGE"]
    fn the_full_check_is_quick_on_a_hard_disk() {
        let path = format!("{}.many.bin", std::env::var("RUSHIDO_TEST_IMAGE").unwrap());
        if !std::path::Path::new(&path).exists() {
            std::fs::copy(std::env::var("RUSHIDO_TEST_IMAGE").unwrap(), &path).unwrap();
            let mut s = session(&path);
            let dirs: Vec<u64> = (0..50)
                .map(|i| s.volume(0, None).unwrap().create_directory(Inode::ROOT_DIR_ID, &format!("folder {i}"), false).unwrap())
                .collect();
            for i in 0..60_000usize {
                let mut h = s.volume(0, None).unwrap();
                let id = h.create_file(dirs[i * 7919 % 50], &format!("a file with a longer name {:05}.txt", i * 7919 % 60_000), false).unwrap();
                h.write(id, 0, b"x", false).unwrap();
                if i % 4000 == 3999 {
                    s.commit().unwrap();
                }
            }
            s.close().unwrap();
        }
        let hdd = Arc::new(Hdd { inner: Arc::new(FileImageDevice::open(&path).unwrap()), state: Default::default() });
        let c = Arc::new(ApfsContainer::open(hdd.clone(), false).unwrap());
        let begun = std::time::Instant::now();
        let last = std::cell::Cell::new(0.0f32);
        let g = gate::evaluate_with_progress(&c, &[], &|p| {
            assert!(p >= last.get() && p <= 1.0);
            last.set(p);
        });
        let grant = g.unwrap().grant.unwrap();
        assert!(last.get() > 0.8);
        println!("gate alone: {:?}", *hdd.state.lock().unwrap());
        let mut s = WriteSession::open(hdd.clone(), &grant).unwrap();
        s.volume(0, None).unwrap();
        drop(s);
        let (_, reads, hdd_time) = *hdd.state.lock().unwrap();
        println!("{reads} reads, {hdd_time:.1} s on a hard disk, {:.1} s here", begun.elapsed().as_secs_f32());
        assert!(reads < 2000, "{reads} reads");
    }
}
