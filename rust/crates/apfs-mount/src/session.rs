//! A write session shared by the drives of one container: the lock around it, the periodic commit and the rules when
//! nothing more may be written.
//!
//! - Changes become durable every [`COMMIT_EVERY`], on a program's flush, and when the session is saved.
//! - A fault (a commit or a change that stopped half way, or a panic) is final: nothing more goes to the disk, the owner
//!   sees it in [`SharedSession::fault`] and must drop the drives and [`abandon`](SharedSession::abandon) the session. The
//!   disk then opens in its last committed state.
//! - After a pause ([`RECHECK_AFTER`], sleep included) the disk is read again before anything is written: if it was
//!   changed elsewhere (a Mac) meanwhile, the session faults instead of writing over it.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak, mpsc};
use std::time::{Duration, Instant};

use apfs_core::io::{BlockDevice, WritableBlockDevice, WriteGrant};
use apfs_core::volume::ApfsVolume;
use apfs_core::write::session::WriteSession;
use apfs_core::write::volume_writer::VolumeHandle;
use apfs_core::{ApfsError, ErrorCode, Result};

use crate::winfsp::*;

pub const COMMIT_EVERY: Duration = Duration::from_secs(5);
const RECHECK_AFTER: Duration = Duration::from_secs(20);
/// How long a suspend may be held up to save (Windows gives a service about 2 s).
const SUSPEND_BUDGET: Duration = Duration::from_millis(1500);

/// The device of a session with an off switch: once frozen, not a byte is written any more.
struct Gated {
    inner: Arc<dyn WritableBlockDevice>,
    frozen: Arc<AtomicBool>,
}

impl Gated {
    fn check(&self) -> Result<()> {
        if self.frozen.load(Ordering::SeqCst) {
            return Err(ApfsError::new(ErrorCode::IoError, "writing was stopped (the computer went to sleep)".to_owned()));
        }
        Ok(())
    }
}

impl BlockDevice for Gated {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read(offset, buf)
    }
}

impl WritableBlockDevice for Gated {
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        self.check()?;
        self.inner.write(offset, data)
    }
    fn flush(&self) -> Result<()> {
        self.check()?;
        self.inner.flush()
    }
}

/// Why a file system call did not succeed.
pub(crate) enum Fail {
    /// Answered as is, nothing to report.
    Status(NtStatus),
    Apfs(ApfsError),
}

impl From<ApfsError> for Fail {
    fn from(e: ApfsError) -> Self {
        Fail::Apfs(e)
    }
}

struct Inner {
    /// `None` once saved or abandoned (the device is released then).
    session: Option<WriteSession>,
    /// The last time the disk was known to be as this session left it.
    last_sure: Instant,
}

pub struct SharedSession {
    inner: Mutex<Inner>,
    frozen: Arc<AtomicBool>,
    /// No change and no commit any more (being abandoned).
    stopped: AtomicBool,
    fault: Mutex<Option<String>>,
    free: AtomicU64,
}

/// The running sessions, for [`suspend_all`].
static LIVE: Mutex<Vec<Weak<SharedSession>>> = Mutex::new(Vec::new());

/// What a call works with while it holds the session.
pub(crate) struct Ctx<'a> {
    shared: &'a SharedSession,
    session: &'a mut WriteSession,
    oid: u64,
}

impl Ctx<'_> {
    pub(crate) fn volume(&mut self) -> Result<VolumeHandle<'_>> {
        self.session.volume_by_oid(self.oid).ok_or_else(|| ApfsError::internal("the volume's writer is not open"))
    }

    pub(crate) fn view(&mut self) -> Result<Arc<ApfsVolume>> {
        self.volume()?.view()
    }

    /// Runs a changing operation; when it is refused for lack of space (nothing changed then) and there are uncommitted
    /// changes, commits once and tries again: blocks freed in this transaction are only usable after the commit.
    pub(crate) fn with_room<T>(&mut self, mut op: impl FnMut(&mut VolumeHandle<'_>) -> Result<T>) -> std::result::Result<T, Fail> {
        match op(&mut self.volume()?) {
            Err(e) if e.code == ErrorCode::DiskFull && !self.session.is_faulted() && self.session.has_uncommitted_changes() => {
                self.commit()?;
                Ok(op(&mut self.volume()?)?)
            }
            r => Ok(r?),
        }
    }

    pub(crate) fn commit(&mut self) -> std::result::Result<(), Fail> {
        // The cause is noted by `SharedSession::run`
        self.session.commit().map_err(|_| Fail::Status(STATUS_DEVICE_NOT_CONNECTED))?;
        self.shared.note_free(self.session);
        Ok(())
    }
}

impl SharedSession {
    /// Opens the session on the container's device and the writers of the volumes `indexes`. All writers are opened now:
    /// after the first commit none can be.
    pub fn open(device: Arc<dyn WritableBlockDevice>, grant: &WriteGrant, indexes: &[usize], on_warning: Box<dyn Fn(&str) + Send + Sync>) -> Result<Arc<Self>> {
        let frozen = Arc::new(AtomicBool::new(false));
        let mut session = WriteSession::open(Arc::new(Gated { inner: device, frozen: frozen.clone() }), grant)?;
        session.set_warning_handler(on_warning);
        for &i in indexes {
            session.volume(i, None)?;
        }
        let shared = Arc::new(Self {
            free: AtomicU64::new(0),
            inner: Mutex::new(Inner { session: Some(session), last_sure: Instant::now() }),
            frozen,
            stopped: AtomicBool::new(false),
            fault: Mutex::new(None),
        });
        if let Ok(g) = shared.inner.lock()
            && let Some(s) = &g.session
        {
            shared.note_free(s);
        }
        let mut live = LIVE.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|w| w.strong_count() > 0);
        live.push(Arc::downgrade(&shared));
        drop(live);
        let weak = Arc::downgrade(&shared);
        std::thread::Builder::new()
            .name("commit".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(COMMIT_EVERY);
                    match weak.upgrade() {
                        Some(s) if !s.stopped.load(Ordering::SeqCst) => {
                            let _ = s.commit_if_dirty();
                        }
                        _ => break,
                    }
                }
            })
            .map_err(|e| ApfsError::new(ErrorCode::IoError, e.to_string()))?;
        Ok(shared)
    }

    fn note_free(&self, s: &WriteSession) {
        self.free.store(s.free_blocks() * u64::from(s.core().block_size()), Ordering::Relaxed);
    }

    fn set_fault(&self, why: String) {
        self.fault.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(why);
    }

    /// Why the session stopped writing, once it did.
    pub fn fault(&self) -> Option<String> {
        self.fault.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Free bytes of the container (as of the last change).
    pub fn free_bytes(&self) -> u64 {
        self.free.load(Ordering::Relaxed)
    }

    /// The session's lock. A panic while it was held may have left the volume half changed in memory: that is a fault.
    fn lock(&self) -> std::result::Result<MutexGuard<'_, Inner>, Fail> {
        self.inner.lock().map_err(|_| {
            self.set_fault("internal error in the writer".into());
            Fail::Status(STATUS_DEVICE_NOT_CONNECTED)
        })
    }

    /// After a pause: nobody else may have written to the disk.
    fn make_sure(g: &mut Inner) -> std::result::Result<(), Fail> {
        if g.last_sure.elapsed() > RECHECK_AFTER
            && let Some(s) = &mut g.session
        {
            s.verify_unchanged().map_err(|_| Fail::Status(STATUS_DEVICE_NOT_CONNECTED))?;
            g.last_sure = Instant::now();
        }
        Ok(())
    }

    /// Runs `f` on the session with the volume `oid`; `change`: it modifies the volume (refused when nothing may be
    /// written any more).
    pub(crate) fn run<T>(&self, oid: u64, change: bool, f: impl FnOnce(&mut Ctx<'_>) -> std::result::Result<T, Fail>) -> std::result::Result<T, Fail> {
        let mut g = self.lock()?;
        let gone = Fail::Status(STATUS_DEVICE_NOT_CONNECTED);
        if change && (self.stopped.load(Ordering::SeqCst) || self.fault().is_some()) {
            return Err(gone);
        }
        let mut r = if change { Self::make_sure(&mut g) } else { Ok(()) }.map(|()| None);
        let Some(session) = g.session.as_mut() else { return Err(gone) };
        if r.is_ok() {
            r = f(&mut Ctx { shared: self, session, oid }).map(Some);
        }
        if let Some((_, why)) = session.fault_cause() {
            self.set_fault(why.clone());
            return Err(gone);
        }
        if change && r.is_ok() {
            self.note_free(session);
            g.last_sure = Instant::now();
        }
        r.map(|v| v.expect("set when f succeeded"))
    }

    /// A volume's current view (for its name and properties).
    pub(crate) fn view(&self, oid: u64) -> std::result::Result<Arc<ApfsVolume>, String> {
        self.run(oid, false, |c| Ok(c.view()?)).map_err(|f| match f {
            Fail::Apfs(e) => e.to_string(),
            Fail::Status(s) => format!("NTSTATUS {s:#010x}"),
        })
    }

    /// Makes the pending changes durable (timer, a program's flush). Dishonest success is not an option: with unsaved
    /// changes that cannot be saved any more the answer is "device not connected".
    pub fn commit_if_dirty(&self) -> NtStatus {
        self.save(false)
    }

    fn save(&self, going_to_sleep: bool) -> NtStatus {
        let Ok(mut g) = self.lock() else { return STATUS_DEVICE_NOT_CONNECTED };
        let Some(s) = &mut g.session else { return STATUS_SUCCESS };
        if !s.has_uncommitted_changes() {
            if !going_to_sleep {
                s.trim_nodes();
            }
            return if s.is_faulted() { STATUS_DEVICE_NOT_CONNECTED } else { STATUS_SUCCESS };
        }
        if self.stopped.load(Ordering::SeqCst) || self.fault().is_some() {
            return STATUS_DEVICE_NOT_CONNECTED;
        }
        let sure = Self::make_sure(&mut g).is_ok();
        let session = g.session.as_mut().expect("checked above");
        let ok = sure && if going_to_sleep { session.commit_keeping_nodes() } else { session.commit() }.is_ok();
        if let Some((_, why)) = session.fault_cause() {
            self.set_fault(why.clone());
        }
        self.note_free(session);
        if ok {
            g.last_sure = Instant::now();
            STATUS_SUCCESS
        } else {
            STATUS_DEVICE_NOT_CONNECTED
        }
    }

    /// Saves everything, marks the disk as cleanly unmounted and lets go of it. Call it after the drives are gone. `Err`:
    /// the last changes could not be saved; the disk keeps its previous committed state.
    pub fn save_and_close(&self) -> std::result::Result<(), String> {
        let stopped = || self.fault().unwrap_or_else(|| "the session is stopped".into());
        let mut g = self.lock().map_err(|_| stopped())?;
        let sure = Self::make_sure(&mut g);
        let Some(mut s) = g.session.take() else { return Ok(()) };
        self.stopped.store(true, Ordering::SeqCst);
        if sure.is_err() {
            return Err(s.fault_cause().map_or_else(|| "the disk could not be read".to_owned(), |c| c.1.clone()));
        }
        // On a faulted session `close` writes nothing and tells
        s.close().map_err(|e| s.fault_cause().map_or_else(|| e.to_string(), |c| c.1.clone()))
    }

    /// Reads the disk again (after a sleep): changed elsewhere meanwhile = fault.
    pub fn recheck(&self) {
        if let Ok(mut g) = self.lock()
            && let Some(s) = &mut g.session
        {
            if s.verify_unchanged().is_ok() {
                g.last_sure = Instant::now();
            } else if let Some((_, why)) = s.fault_cause() {
                self.set_fault(why.clone());
            }
        }
    }

    /// First step of abandoning: no change and no commit from now on (the drives may still be there).
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Lets go of the disk without writing anything. Returns whether unsaved changes were lost.
    pub fn abandon(&self) -> bool {
        self.stop();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.session.take().is_some_and(|s| s.has_uncommitted_changes() || s.is_faulted())
    }
}

/// The computer goes to sleep: every session saves now. One that does not manage in time is cut off from its disk, so
/// that a commit half done before the sleep cannot go on after it (the disk may have been on a Mac meanwhile). Sessions
/// that saved go on after the wake-up, once the disk was checked (`make_sure`).
pub fn suspend_all() {
    let live: Vec<Arc<SharedSession>> = LIVE.lock().unwrap_or_else(|e| e.into_inner()).iter().filter_map(Weak::upgrade).collect();
    let (tx, rx) = mpsc::channel();
    let mut waiting: Vec<bool> = vec![true; live.len()];
    for (i, s) in live.iter().enumerate() {
        let (s, tx) = (s.clone(), tx.clone());
        std::thread::spawn(move || {
            s.save(true);
            drop(s);
            let _ = tx.send(i);
        });
    }
    drop(tx);
    let deadline = Instant::now() + SUSPEND_BUDGET;
    while let Ok(i) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        waiting[i] = false;
    }
    for (s, late) in live.iter().zip(waiting) {
        if late {
            s.frozen.store(true, Ordering::SeqCst);
        }
    }
}
