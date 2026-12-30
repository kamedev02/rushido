//! Finds APFS disks and mounts their volumes (the heart of the service; port of a part of `Apfs.Service/MountManager.cs`).
//!
//! A scan opens the physical disks that are not in use yet. A new disk with an APFS partition gets its user volumes
//! mounted read-only at free drive letters. Encrypted volumes wait for a password from the app ("unlock").
//!
//! A disk in use is never opened again by the scan (that disturbed copies). Its handle is closed after [`IDLE`] without
//! reads and opened again by the next read: while nothing is read, Windows can eject the disk ("Safely Remove" found the
//! handle open before and said "device in use"; during a copy it still does, as it should). When the disk is gone (a
//! disk-removal notification, or a check), its drives are removed.
//!
//! Writing is turned on per container by the user (`write_on`): the container's drives are removed, the whole container is
//! checked in a thread of its own ([`crate::writing`]), then its volumes come back writable. Whatever stops the writing
//! (the user, an eject, the service stopping, a fault) saves or abandons the session AFTER the drives are gone; the
//! container is then opened read-only again. The state is not remembered: a disk always starts read-only.
//!
//! Scans run when a disk arrives or leaves (notification) and every minute as a fallback.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use apfs_core::lang::Msg;
use apfs_core::tr;
use apfs_core::ErrorCode;
use apfs_core::container::ApfsContainer;
use apfs_core::io::{BlockDevice, OffsetDevice};
use apfs_core::partitions::{ApfsPartition, find_apfs_partitions};
use apfs_core::volume::ApfsVolume;
use apfs_mount::Mount;
use apfs_windows::devices::{self, Action, EjectTarget};
use apfs_windows::{DiskInfo, Presence, RawDiskDevice, scan_disks};

use crate::ipc::{ContainerStatus, DiskStatus, VolumeStatus};
use crate::log;
use crate::writing::{self, Job, Refusal, Target, Writer};

/// Checks in a row (2 s apart) a disk must not answer before its drives are removed (a disk that Windows says is gone is
/// removed at once).
const MISSES_BEFORE_REMOVAL: u32 = 15;

/// A disk handle unused for this long is closed (Windows can then eject the disk).
const IDLE: Duration = Duration::from_secs(2);

/// A disk released for Windows (removal asked, or ejected by the user) is not opened again for this long: opening it
/// would make Windows refuse the removal in progress.
const QUARANTINE: Duration = Duration::from_secs(20);

/// Disk numbers from here are image files (development), never looked for among the physical disks.
const FIRST_IMAGE_NUMBER: u32 = 1000;

/// Granularity of the free space shown for a writable container.
const FREE_STEP: u64 = 100_000_000;

pub type Shared = Arc<Mutex<Manager>>;

pub fn lock(m: &Mutex<Manager>) -> MutexGuard<'_, Manager> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Identity of a disk without APFS: when it changes, the disk at that number is looked at again.
#[derive(Clone, PartialEq, Eq)]
struct Identity {
    length: u64,
    model: String,
}

struct Container {
    part: ApfsPartition,
    /// The read-only view; `None` while writing is on or being prepared, and when it could not be opened again.
    container: Option<Arc<ApfsContainer>>,
    total: u64,
    free: u64,
    mode: Mode,
    /// Why writing could not be turned on, or stopped by itself.
    reason: Option<Msg>,
}

enum Mode {
    ReadOnly,
    /// The check before writing runs in a thread; `token` tells its result from one that comes too late.
    Switching { token: u64, cancel: Arc<AtomicBool>, progress: Arc<AtomicU8> },
    Writable(Writer),
}

enum VolState {
    Mounted(Mount),
    /// Encrypted, waiting for the password (with the password hint stored on the disk, if any).
    Locked(Option<String>),
    Failed(Msg),
    /// Not mounted while its container is being prepared for writing (with the letter it had).
    Switching(String),
    /// A macOS system volume (Preboot, VM, Recovery…): not mounted.
    Hidden(String),
}

struct Volume {
    container: usize,
    index: usize,
    name: String,
    /// Encrypted, locked or not.
    encrypted: bool,
    state: VolState,
}

/// A disk with APFS. Dropping it unmounts its drives and, once nothing uses them, closes the disk handle.
struct Attached {
    label: String,
    volumes: Vec<Volume>,
    containers: Vec<Container>,
    /// The whole disk, to open its containers again.
    base: Arc<dyn BlockDevice>,
    target: Target,
    /// The disk (physical disks): idle handle closing and the liveness check.
    device: Option<Arc<RawDiskDevice>>,
    /// Liveness checks in a row that failed.
    misses: u32,
}

impl Attached {
    fn mounts(&self) -> impl Iterator<Item = &Mount> {
        self.volumes.iter().filter_map(|v| match &v.state {
            VolState::Mounted(m) => Some(m),
            _ => None,
        })
    }

    fn has_open_files(&self) -> bool {
        self.mounts().any(Mount::has_open_files)
    }

    fn is_writable(&self) -> bool {
        self.containers.iter().any(|c| matches!(c.mode, Mode::Writable(_)))
    }

    /// Drives of the container with their volume indexes and letters.
    fn letters(&self, container: usize) -> Vec<(usize, String)> {
        self.volumes
            .iter()
            .filter(|v| v.container == container)
            .filter_map(|v| match &v.state {
                VolState::Mounted(m) => Some((v.index, m.mount_point().to_owned())),
                VolState::Switching(l) => Some((v.index, l.clone())),
                _ => None,
            })
            .collect()
    }

    fn container_has_open_files(&self, container: usize) -> bool {
        self.volumes.iter().any(|v| v.container == container && matches!(&v.state, VolState::Mounted(m) if m.has_open_files()))
    }

    /// Ends the writing on a container (its drives are removed first; afterwards the disk is released). With `save` the
    /// changes are saved; `Err`: some of the last ones could not be.
    fn stop_writing(&mut self, number: u32, container: usize, save: bool) -> Result<(), String> {
        let c = &mut self.containers[container];
        match std::mem::replace(&mut c.mode, Mode::ReadOnly) {
            Mode::ReadOnly => Ok(()),
            Mode::Switching { cancel, .. } => {
                cancel.store(true, Ordering::Relaxed);
                Ok(())
            }
            Mode::Writable(w) => {
                if !save {
                    w.session.stop();
                }
                self.volumes.retain(|v| v.container != container);
                let r = if save {
                    w.session.save_and_close()
                } else if w.session.abandon() {
                    Err(w.session.fault().unwrap_or_else(|| "the disk is gone".into()))
                } else {
                    Ok(())
                };
                drop(w);
                match &r {
                    Ok(()) => log!("disk {number}: writing ended, everything is saved"),
                    Err(e) => log!("disk {number}: writing ended, the changes since the last save are lost: {e}"),
                }
                r
            }
        }
    }

    /// Opens a container read-only again after writing ended or was refused.
    fn reopen(&mut self, number: u32, container: usize, letters: &[(usize, String)], reason: Option<Msg>) {
        self.volumes.retain(|v| v.container != container);
        let part = self.containers[container].part.clone();
        let c = match open_container(number, &self.base, &part, container, letters, &mut self.volumes) {
            Ok(mut c) => {
                c.reason = reason;
                c
            }
            Err(e) => {
                log!("  container at {}: cannot open: {e}", part.offset);
                let old = &self.containers[container];
                let text = reason.unwrap_or_else(|| Msg::new(|| tr!("Không mở lại được phân vùng: {e}", "The partition could not be opened again: {e}", "无法重新打开分区：{e}")));
                Container { part, container: None, total: old.total, free: old.free, mode: Mode::ReadOnly, reason: Some(text) }
            }
        };
        self.containers[container] = c;
        self.volumes.sort_by_key(|v| (v.container, v.index));
    }

    fn log_unmounts(&self, number: u32, why: &str) {
        for v in &self.volumes {
            if let VolState::Mounted(m) = &v.state {
                log!("{} \"{}\" unmounted (disk {number}: {why})", m.mount_point(), v.name);
            }
        }
    }
}

/// What [`Manager::eject`] did.
pub struct Ejected {
    pub label: String,
    /// The device to remove (physical disks).
    pub target: Option<EjectTarget>,
    /// `false`: the last changes could not be saved.
    pub saved: bool,
}

#[derive(Default)]
pub struct Manager {
    /// Disks with APFS, by disk number.
    attached: HashMap<u32, Attached>,
    /// Disks without APFS, not looked at again while they stay the same.
    ignored: HashMap<u32, Identity>,
    /// Disks the user ejected that are still connected (Windows refused to remove them): label. Not mounted again until
    /// unplugged or "remount".
    ejected: HashMap<u32, String>,
    /// Disks released for Windows: not opened until then.
    quarantine: HashMap<u32, Instant>,
    access_denied_logged: bool,
    /// For [`Mode::Switching`].
    last_token: u64,
    /// The service is stopping: nothing is mounted any more.
    stopping: bool,
}

fn identity(d: &DiskInfo) -> Identity {
    Identity { length: d.length, model: d.model.clone() }
}

fn size_text(bytes: u64) -> String {
    let gb = bytes as f64 / 1e9;
    if gb >= 1000.0 { format!("{:.1} TB", gb / 1000.0) } else { format!("{gb:.1} GB") }
}

impl Manager {
    pub fn new() -> Shared {
        Arc::new(Mutex::new(Manager::default()))
    }

    /// Unmounts a disk's drives and lets go of the disk (the handle closes when the drives are gone). Changes are saved
    /// when the disk is still there (`present`); `Err`: some of the last ones could not be.
    fn release(&mut self, number: u32, why: &str, present: bool) -> Result<(), String> {
        let mut result = Ok(());
        if let Some(mut a) = self.attached.remove(&number) {
            log!("disk {number} ({}): {why} — releasing it", a.label);
            a.log_unmounts(number, why);
            for i in 0..a.containers.len() {
                result = result.and(a.stop_writing(number, i, present));
            }
            drop(a);
            self.quarantine.insert(number, Instant::now());
        }
        result
    }

    /// The periodic work: idle disk handles are closed and disks in use checked; with `full`, the disks not in use are
    /// listed (new APFS disks mounted) and every disk is checked, closed handles included (a disk-removal notification or
    /// the minute's fallback).
    pub fn tick(&mut self, full: bool) {
        let mut dead = Vec::new();
        for (&n, a) in &mut self.attached {
            for i in 0..a.containers.len() {
                let fault = match &a.containers[i].mode {
                    Mode::Writable(w) => w.session.fault(),
                    _ => None,
                };
                if let Some(f) = fault
                    && a.device.as_ref().is_none_or(|d| d.presence() != Presence::Gone)
                {
                    log!("disk {n}: writing stopped by a fault: {f}");
                    let letters = a.letters(i);
                    let _ = a.stop_writing(n, i, false);
                    let text = Msg::new(|| tr!("Đã dừng ghi vì có lỗi khi ghi ổ. Các thay đổi trong vài giây cuối có thể chưa được lưu; hãy kiểm tra lại file vừa chép. Chi tiết ở mục Hoạt động.", "Writing stopped because of an error on the disk. Changes from the last few seconds may not be saved; check the files you just copied. Details are under Activity.", "写入磁盘时出错，已停止写入。最后几秒的更改可能未保存；请检查刚复制的文件。详情见“活动”。"));
                    a.reopen(n, i, &letters, Some(text));
                }
            }
            let Some(dev) = &a.device else { continue };
            // A closed handle is only checked on a full tick: checking opens it, and an open handle stops an eject
            let closed = dev.close_if_idle(IDLE);
            if closed && !full && !a.is_writable() {
                continue;
            }
            match dev.presence() {
                Presence::Present => a.misses = 0,
                // Windows says it does not exist: unplugged or ejected
                Presence::Gone => dead.push(n),
                // No answer: a busy disk can miss a query; only a disk that keeps not answering, with no file open on
                // it, is given up
                Presence::Unknown => {
                    a.misses += 1;
                    if a.misses >= MISSES_BEFORE_REMOVAL && !a.has_open_files() {
                        dead.push(n);
                    }
                }
            }
        }
        for n in dead {
            let _ = self.release(n, "the disk is gone (removed or unplugged)", false);
            self.quarantine.remove(&n);
        }
        self.quarantine.retain(|_, since| since.elapsed() < QUARANTINE);
        if full {
            self.scan();
        }
    }

    fn scan(&mut self) {
        if self.stopping {
            return;
        }
        let skip = |n: u32| self.attached.contains_key(&n) || self.quarantine.contains_key(&n);
        let scan = match scan_disks(&skip) {
            Ok(s) => s,
            Err(e) => {
                if !self.access_denied_logged {
                    log!("cannot list disks: {e}");
                    self.access_denied_logged = true;
                }
                return;
            }
        };
        let present: HashMap<u32, Identity> = scan.disks.iter().map(|(i, _)| (i.number, identity(i))).collect();
        let answering = |n: &u32| present.contains_key(n) || scan.unanswered.contains(n);
        // An ejected disk that is gone is forgotten; one still there stays ejected
        self.ejected.retain(|n, _| answering(n));
        self.ignored.retain(|n, id| scan.unanswered.contains(n) || present.get(n) == Some(id));

        for (info, dev) in scan.disks {
            if self.ignored.contains_key(&info.number) || self.ejected.contains_key(&info.number) {
                continue;
            }
            self.attach(info, dev);
        }
    }

    fn attach(&mut self, info: DiskInfo, dev: RawDiskDevice) {
        let label = format!(
            "{} ({}, {})",
            if info.model.is_empty() { "Disk" } else { &info.model },
            info.bus_name(),
            size_text(info.length)
        );
        let number = info.number;
        let dev = Arc::new(dev);
        let parts = match find_apfs_partitions(&*dev) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => {
                self.ignored.insert(number, identity(&info));
                return;
            }
            Err(e) => {
                log!("disk {number} ({label}): partition table unreadable: {e}");
                self.ignored.insert(number, identity(&info));
                return;
            }
        };
        let a = self.open_disk(number, &label, parts, dev.clone() as Arc<dyn BlockDevice>, Target::Disk(number), Some(dev));
        self.attached.insert(number, a);
    }

    /// Development: mounts the APFS volumes of a disk image file (console mode; no administrator rights needed).
    pub fn attach_image(&mut self, path: &str) -> apfs_core::Result<()> {
        let dev = Arc::new(apfs_core::io::FileImageDevice::open(path)?);
        let number = FIRST_IMAGE_NUMBER + self.attached.keys().filter(|&&n| n >= FIRST_IMAGE_NUMBER).count() as u32;
        let name = std::path::Path::new(path).file_name().map_or(path.to_owned(), |n| n.to_string_lossy().into_owned());
        let label = format!("Image {name}");
        let parts = find_apfs_partitions(&*dev)?;
        let a = self.open_disk(number, &label, parts, dev, Target::Image(path.to_owned()), None);
        self.attached.insert(number, a);
        Ok(())
    }

    fn open_disk(
        &self,
        number: u32,
        label: &str,
        parts: Vec<ApfsPartition>,
        base: Arc<dyn BlockDevice>,
        target: Target,
        device: Option<Arc<RawDiskDevice>>,
    ) -> Attached {
        log!("disk {number} ({label}): {} APFS container(s) found", parts.len());
        let mut containers = Vec::new();
        let mut volumes = Vec::new();
        for part in parts {
            match open_container(number, &base, &part, containers.len(), &[], &mut volumes) {
                Ok(c) => containers.push(c),
                Err(e) => log!("  container at {}: cannot open: {e}", part.offset),
            }
        }
        Attached { label: label.to_owned(), volumes, containers, base, target, device, misses: 0 }
    }

    /// Unlocks an encrypted volume with its password and mounts it.
    pub fn unlock(&mut self, disk: u32, container: usize, index: usize, password: &str) -> Result<String, String> {
        let a = self.attached.get_mut(&disk).ok_or_else(|| tr!("Ổ đĩa không còn được cắm.", "The disk is no longer connected.", "磁盘已不再连接。"))?;
        let c = a.containers.get(container).ok_or_else(|| tr!("Không tìm thấy phân vùng APFS.", "The APFS partition was not found.", "未找到 APFS 分区。"))?;
        let view = c.container.as_ref().ok_or_else(|| tr!("Phân vùng đang bận hoặc không mở được.", "The partition is busy or could not be opened.", "分区正忙或无法打开。"))?;
        let v = a.volumes.iter_mut().find(|v| v.container == container && v.index == index).ok_or_else(|| tr!("Không tìm thấy volume.", "The volume was not found.", "未找到宗卷。"))?;
        if !matches!(v.state, VolState::Locked(_)) {
            return Err(tr!("Volume này không chờ mật khẩu.", "This volume is not waiting for a password.", "此宗卷不需要输入密码。"));
        }
        let oid = *view.superblock().fs_oids.get(index).ok_or_else(|| tr!("Không tìm thấy volume.", "The volume was not found.", "未找到宗卷。"))?;
        let pw = password.to_owned();
        let provider = move |_: &apfs_core::volume::VolumeLockInfo| Some(pw.clone());
        match ApfsVolume::open(view, oid, Some(&provider)) {
            Ok(volume) => {
                log!("disk {disk}: volume \"{}\" unlocked", v.name);
                v.state = mount(disk, &v.name, volume, c.total, c.free, None);
                match &v.state {
                    VolState::Mounted(m) => Ok(tr!("Đã mở khóa \"{}\" ở ổ {}", "\"{}\" is unlocked as drive {}", "已解锁“{}”，驱动器为 {}", v.name, m.mount_point())),
                    VolState::Failed(e) => Err(e.text()),
                    _ => Err(tr!("Không mount được.", "The volume could not be mounted.", "无法装载。")),
                }
            }
            Err(e) if e.code == ErrorCode::WrongPassword => Err(tr!("Sai mật khẩu.", "Wrong password.", "密码错误。")),
            Err(e) => Err(tr!("Không mở khóa được: {e}", "Could not unlock: {e}", "无法解锁：{e}")),
        }
    }

    /// The user's eject: removes the drives and lets go of the disk. Returns the label and the device to remove
    /// (physical disks), to be ejected by the caller WITHOUT holding the manager's lock (the removal notifications of the
    /// disk take that lock). `Err((message, busy))`; busy: files are open (ask, then again with `force`).
    pub fn eject(&mut self, disk: u32, force: bool) -> Result<Ejected, (String, bool)> {
        let a = self.attached.get(&disk).ok_or_else(|| (tr!("Ổ đĩa không còn được cắm.", "The disk is no longer connected.", "磁盘已不再连接。"), false))?;
        if !force && a.has_open_files() {
            return Err((tr!("Có file đang mở hoặc đang được chép trên ổ này.", "Files on this disk are open or being copied.", "此磁盘上有文件正在打开或复制。"), true));
        }
        let label = a.label.clone();
        let physical = disk < FIRST_IMAGE_NUMBER;
        let target = if physical { devices::eject_target(disk) } else { None };
        let saved = self.release(disk, "removed by the user", true);
        if physical {
            self.ejected.insert(disk, label.clone());
        }
        Ok(Ejected { label, target, saved: saved.is_ok() })
    }

    /// Mounts an ejected disk again (when Windows did not remove it).
    pub fn remount(&mut self, disk: u32) -> Result<String, String> {
        let label = self.ejected.remove(&disk).ok_or_else(|| tr!("Ổ đĩa không còn được cắm.", "The disk is no longer connected.", "磁盘已不再连接。"))?;
        self.quarantine.remove(&disk);
        self.scan();
        Ok(tr!("Đã gắn lại \"{label}\".", "\"{label}\" is mounted again.", "已重新装载“{label}”。"))
    }

    /// Turns writing on for a container: its drives are removed and the check starts in a thread of its own; the status
    /// tells how it ends. `Err((message, busy))` as for [`Manager::eject`].
    pub fn write_on(shared: &Shared, disk: u32, container: usize, force: bool) -> Result<String, (String, bool)> {
        let no = |m: String| Err((m, false));
        let mut m = lock(shared);
        if m.stopping {
            return no(tr!("Dịch vụ đang dừng.", "The service is stopping.", "服务正在停止。"));
        }
        m.last_token += 1;
        let token = m.last_token;
        let Some(a) = m.attached.get_mut(&disk) else { return no(tr!("Ổ đĩa không còn được cắm.", "The disk is no longer connected.", "磁盘已不再连接。")) };
        let Some(c) = a.containers.get(container) else { return no(tr!("Không tìm thấy phân vùng APFS.", "The APFS partition was not found.", "未找到 APFS 分区。")) };
        match c.mode {
            Mode::ReadOnly => {}
            Mode::Switching { .. } => return no(tr!("Đang kiểm tra ổ để bật ghi, vui lòng chờ.", "The disk is already being checked for writing, please wait.", "正在检查磁盘以启用写入，请稍候。")),
            Mode::Writable(_) => return no(tr!("Ổ này đã bật ghi.", "Writing is already on for this disk.", "此磁盘已启用写入。")),
        }
        if a.volumes.iter().any(|v| v.container == container && v.encrypted) {
            return Err((tr!("Không bật ghi được: {}", "Writing cannot be turned on: {}", "无法启用写入：{}", writing::encrypted()), false));
        }
        if !force && a.container_has_open_files(container) {
            return Err((tr!("Có file đang mở trên ổ này. Hãy đóng lại rồi thử bật ghi lần nữa.", "Files on this disk are open. Close them and try to turn on writing again.", "此磁盘上有文件处于打开状态。请关闭后再次尝试启用写入。"), true));
        }
        let letters = a.letters(container);
        log!("disk {disk} ({}): the user allows writing — checking the whole container first", a.label);
        for v in a.volumes.iter_mut().filter(|v| v.container == container) {
            if let VolState::Mounted(m) = &v.state {
                v.state = VolState::Switching(m.mount_point().to_owned());
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicU8::new(0));
        let c = &mut a.containers[container];
        c.container = None;
        c.reason = None;
        c.mode = Mode::Switching { token, cancel: cancel.clone(), progress: progress.clone() };
        let job = Job { disk, target: a.target.clone(), device: a.base.clone(), part: c.part.clone(), cancel, progress, letters };
        drop(m);

        let shared = shared.clone();
        std::thread::spawn(move || {
            let weak = Arc::downgrade(&shared);
            let on_remove = Box::new(move |action| {
                // Windows' own "Safely Remove": save and let go, or refuse while files are open
                action != Action::QueryRemove || weak.upgrade().is_none_or(|s| lock(&s).removal_asked(disk))
            });
            let begun = Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| writing::prepare(&job, on_remove)))
                .unwrap_or_else(|_| Err(Refusal::Because(Msg::new(|| tr!("lỗi bên trong khi kiểm tra ổ.", "internal error while checking the disk.", "检查磁盘时发生内部错误。")))));
            // Released before the container is opened again or the disk ejected
            let Job { letters, device, .. } = job;
            drop(device);
            lock(&shared).switched(disk, container, token, &letters, result, begun);
        });
        Ok(tr!("Đang kiểm tra toàn bộ ổ trước khi cho ghi. Ổ sẽ tự hiện lại trong Explorer khi xong.", "Checking the whole disk before writing is allowed. It comes back in Explorer by itself when done.", "允许写入前正在检查整个磁盘。完成后磁盘会自动重新显示在资源管理器中。"))
    }

    /// The end of [`Manager::write_on`]'s thread.
    fn switched(
        &mut self,
        disk: u32,
        container: usize,
        token: u64,
        letters: &[(usize, String)],
        result: Result<writing::Prepared, Refusal>,
        begun: Instant,
    ) {
        let waiting = self
            .attached
            .get_mut(&disk)
            .filter(|a| matches!(a.containers.get(container), Some(Container { mode: Mode::Switching { token: t, .. }, .. }) if *t == token));
        let Some(a) = waiting else {
            // Ejected, unplugged or cancelled meanwhile
            if let Ok(p) = result {
                p.writer.session.stop();
                drop(p.drives);
                p.writer.session.abandon();
            }
            return;
        };
        match result {
            Ok(p) => {
                log!("disk {disk}: writing is on (checked in {:.0} s)", begun.elapsed().as_secs_f32());
                for (index, mount) in p.drives {
                    if let Some(v) = a.volumes.iter_mut().find(|v| v.container == container && v.index == index) {
                        v.state = VolState::Mounted(mount);
                    }
                }
                a.containers[container].mode = Mode::Writable(p.writer);
            }
            Err(r) => {
                let reason = match r {
                    Refusal::Cancelled => None,
                    Refusal::Because(t) => Some(Msg::new(|| { let t = t.text(); tr!("Chưa bật ghi được: {t}", "Writing was not turned on: {t}", "未能启用写入：{t}") })),
                };
                log!("disk {disk}: writing was not turned on; back to read-only");
                a.reopen(disk, container, letters, reason);
            }
        }
    }

    /// Back to read-only: saves everything (or stops the check that is running).
    pub fn write_off(&mut self, disk: u32, container: usize, force: bool) -> Result<String, (String, bool)> {
        let a = self.attached.get_mut(&disk).ok_or_else(|| (tr!("Ổ đĩa không còn được cắm.", "The disk is no longer connected.", "磁盘已不再连接。"), false))?;
        let c = a.containers.get(container).ok_or_else(|| (tr!("Không tìm thấy phân vùng APFS.", "The APFS partition was not found.", "未找到 APFS 分区。"), false))?;
        let was_writable = match c.mode {
            Mode::ReadOnly => return Ok(tr!("Ổ này đang ở chế độ chỉ đọc.", "This disk is read-only.", "此磁盘为只读模式。")),
            Mode::Switching { .. } => false,
            Mode::Writable(_) => true,
        };
        if !force && a.container_has_open_files(container) {
            return Err((tr!("Có file đang mở hoặc đang chép trên ổ này. Hãy chờ chép xong hoặc đóng file rồi thử lại.", "Files on this disk are open or being copied. Wait for the copy to finish or close the files, then try again.", "此磁盘上有文件正在打开或复制。请等待复制完成或关闭文件后重试。"), true));
        }
        let letters = a.letters(container);
        let saved = a.stop_writing(disk, container, true);
        a.reopen(disk, container, &letters, None);
        match saved {
            Ok(()) if was_writable => Ok(tr!("Đã lưu mọi thay đổi. Ổ trở về chế độ chỉ đọc.", "All changes are saved. The disk is read-only again.", "所有更改均已保存。磁盘已恢复只读。")),
            Ok(()) => Ok(tr!("Đã dừng kiểm tra. Ổ vẫn ở chế độ chỉ đọc.", "The check was stopped. The disk is still read-only.", "已停止检查。磁盘仍为只读。")),
            Err(e) => Err((tr!("Ổ đã về chỉ đọc nhưng các thay đổi trong vài giây cuối không lưu được ({e}). Hãy kiểm tra lại file vừa chép.", "The disk is read-only again, but changes from the last few seconds could not be saved ({e}). Check the files you just copied.", "磁盘已恢复只读，但最后几秒的更改无法保存（{e}）。请检查刚复制的文件。"), false)),
        }
    }

    /// Windows asks to remove a writable disk: `true` once it is saved and released.
    fn removal_asked(&mut self, disk: u32) -> bool {
        match self.attached.get(&disk) {
            Some(a) if a.has_open_files() => {
                log!("disk {disk}: Windows asked to remove it, refused: files are open");
                false
            }
            Some(_) => {
                let _ = self.release(disk, "Windows asked to remove it", true);
                true
            }
            None => true,
        }
    }

    /// After a sleep: the disks being written are compared with what was saved before it (they may have been used on a
    /// Mac meanwhile); a changed one is a fault, handled by the next [`tick`](Self::tick).
    pub fn after_resume(&self) {
        for a in self.attached.values() {
            for c in &a.containers {
                if let Mode::Writable(w) = &c.mode {
                    w.session.recheck();
                }
            }
        }
    }

    /// What the app shows.
    pub fn status(&self) -> Vec<DiskStatus> {
        let mut out: Vec<DiskStatus> = self
            .attached
            .iter()
            .map(|(n, a)| DiskStatus {
                id: *n,
                label: a.label.clone(),
                ejected: false,
                containers: a
                    .containers
                    .iter()
                    .enumerate()
                    .map(|(index, c)| ContainerStatus {
                        index,
                        state: match c.mode {
                            Mode::ReadOnly => "read-only",
                            Mode::Switching { .. } => "switching",
                            Mode::Writable(_) => "writable",
                        }
                        .into(),
                        reason: c.reason.as_ref().map(Msg::text),
                        progress: match &c.mode {
                            Mode::Switching { progress, .. } => Some(progress.load(Ordering::Relaxed)),
                            _ => None,
                        },
                    })
                    .collect(),
                volumes: a
                    .volumes
                    .iter()
                    .map(|v| {
                        let (state, mount_point, message, busy) = match &v.state {
                            VolState::Mounted(m) => ("mounted", Some(m.mount_point().to_owned()), None, m.is_busy()),
                            VolState::Locked(h) => ("locked", None, h.clone(), false),
                            VolState::Switching(l) => ("switching", Some(l.clone()), None, false),
                            VolState::Failed(e) => ("failed", None, Some(e.text()), false),
                            VolState::Hidden(r) => ("hidden", None, Some(r.clone()), false),
                        };
                        let size = a.containers.get(v.container).filter(|_| matches!(v.state, VolState::Mounted(_)));
                        VolumeStatus {
                            container: v.container,
                            index: v.index,
                            name: v.name.clone(),
                            state: state.into(),
                            mount_point,
                            message,
                            busy,
                            total: size.map(|c| c.total),
                            free: size.map(|c| match &c.mode {
                                // In steps, so that a copy does not change the status at every look
                                Mode::Writable(w) => w.session.free_bytes() / FREE_STEP * FREE_STEP,
                                _ => c.free,
                            }),
                        }
                    })
                    .collect(),
            })
            .collect();
        out.extend(self.ejected.iter().map(|(n, label)| DiskStatus { id: *n, label: label.clone(), ejected: true, containers: Vec::new(), volumes: Vec::new() }));
        out.sort_by_key(|d| d.id);
        out
    }

    /// Unmounts everything (service stop).
    pub fn unmount_all(&mut self) {
        let numbers: Vec<u32> = self.attached.keys().copied().collect();
        self.stopping = true;
        for n in numbers {
            let _ = self.release(n, "the service stopped", true);
        }
    }
}

fn mount(disk: u32, name: &str, volume: ApfsVolume, total: u64, free: u64, letter: Option<&str>) -> VolState {
    let volume = Arc::new(volume);
    let start = |letter: Option<&str>| {
        let on_error = Box::new(move |msg: String| log!("disk {disk}: {}", apfs_core::util::names::for_log(&msg)));
        Mount::start(volume.clone(), total, free, letter, on_error)
    };
    let mounted = match letter {
        Some(l) => start(Some(l)).or_else(|_| start(None)),
        None => start(None),
    };
    match mounted {
        Ok(m) => {
            log!("  mounted {} \"{name}\" (read-only)", m.mount_point());
            VolState::Mounted(m)
        }
        Err(e) => {
            log!("  volume \"{name}\": mount failed: {e}");
            VolState::Failed(Msg::new(|| tr!("Không mount được: {e}", "Could not mount: {e}", "无法装载：{e}")))
        }
    }
}

/// Opens a container read-only and mounts its user volumes (at the drive letters `letters` had by volume index, when
/// free); the volumes are added to `volumes`.
fn open_container(
    number: u32,
    base: &Arc<dyn BlockDevice>,
    part: &ApfsPartition,
    ci: usize,
    letters: &[(usize, String)],
    volumes: &mut Vec<Volume>,
) -> apfs_core::Result<Container> {
    let device = OffsetDevice::new(base.clone(), part.offset, part.length)?;
    let container = Arc::new(ApfsContainer::open(Arc::new(device), part.overlaps_other)?);
    for w in &container.warnings {
        log!("  container warning: {w}");
    }
    let sb = container.superblock();
    let total = sb.block_count * u64::from(sb.block_size);
    let free = container.free_bytes().unwrap_or(0);
    let result = Container { part: part.clone(), container: Some(container.clone()), total, free, mode: Mode::ReadOnly, reason: None };

    // Locked volumes: the provider records the name and hint and gives no password
    let locked: RefCell<HashMap<u64, (String, Option<String>)>> = RefCell::new(HashMap::new());
    let provider = |info: &apfs_core::volume::VolumeLockInfo| {
        locked.borrow_mut().insert(info.oid, (info.name.clone(), info.hint.clone()));
        None
    };
    let opened = match container.open_volumes(Some(&provider), &[]) {
        Ok(o) => o,
        Err(e) => {
            log!("  volumes cannot be read: {e}");
            return Ok(result);
        }
    };
    for r in opened {
        let volume = match r.volume {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::Encrypted => {
                let oid = sb.fs_oids.get(r.index).copied().unwrap_or(0);
                let (name, hint) = locked.borrow().get(&oid).cloned().unwrap_or_else(|| (format!("Volume {}", r.index + 1), None));
                log!("  volume {} \"{name}\": encrypted — waiting for the password", r.index);
                volumes.push(Volume { container: ci, index: r.index, name, encrypted: true, state: VolState::Locked(hint) });
                continue;
            }
            Err(e) => {
                log!("  volume {}: cannot open: {e}", r.index);
                let name = format!("Volume {}", r.index + 1);
                volumes.push(Volume { container: ci, index: r.index, name, encrypted: false, state: VolState::Failed(Msg::new(|| e.to_string())) });
                continue;
            }
        };
        let name = volume.name.clone();
        let state = if volume.is_user_visible() {
            mount(number, &name, volume, total, free, letters.iter().find(|l| l.0 == r.index).map(|l| l.1.as_str()))
        } else {
            log!("  volume {} \"{name}\" ({}): system volume, not mounted", r.index, volume.role_name());
            VolState::Hidden(volume.role_name().to_owned())
        };
        volumes.push(Volume { container: ci, index: r.index, name, encrypted: false, state });
    }
    Ok(result)
}
