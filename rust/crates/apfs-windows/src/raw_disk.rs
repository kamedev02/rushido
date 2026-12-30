//! Physical disk (`\\.\PhysicalDriveN`). The disk is opened with GENERIC_READ ONLY: through this handle writing to the disk
//! is impossible at the kernel level. Reads are sector aligned (raw disk reads need an aligned offset, length and buffer).
//!
//! As in the C# version (`Apfs.Windows/RawDiskDevice.cs`, `OverlappedIo.cs`):
//! - the disk queries (length, sector size, model) go through a SEPARATE synchronous handle, opened only for them; the
//!   read handle carries reads and nothing else;
//! - every read is one overlapped request for the whole aligned range (up to [`MAX_CHUNK`]), and a read that hangs (a
//!   dying USB bridge) is cancelled after [`READ_TIMEOUT`] instead of blocking a thread forever;
//! - whether the disk is still there is asked by opening its path (no I/O to a busy disk).
//!
//! In addition: the read handle is closed after a pause ([`RawDiskDevice::close_if_idle`]) so that Windows can eject the
//! disk, and a read that fails drops the handle it used — a USB disk that was reset by Windows only answers on a new one.

use std::ffi::c_void;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apfs_core::io::BlockDevice;
use apfs_core::{ApfsError, ErrorCode, Result};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_DEVICE_NOT_CONNECTED, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_OPERATION_ABORTED,
    ERROR_PATH_NOT_FOUND, ERROR_TIMEOUT, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::wide;

const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const STORAGE_ACCESS_ALIGNMENT_PROPERTY: u32 = 6;

/// The largest single ReadFile (the file system's read-ahead asks for 4 MiB at a time: one request).
pub(crate) const MAX_CHUNK: usize = 4 << 20;

/// A read that takes longer is cancelled and fails (the disk stopped answering). Same as the C# version.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);
/// After a cancel: how long the kernel gets to give the buffer back.
const CANCEL_GRACE_MS: u32 = 5000;

/// Attempts of one read before the error goes to the file system: a failed attempt drops the handle, the next one opens
/// the disk again (a USB disk reset by Windows answers only on a new handle).
const READ_ATTEMPTS: u32 = 3;

/// What the storage stack says about a disk (STORAGE_DEVICE_DESCRIPTOR).
#[derive(Debug, Clone, Default)]
pub struct DeviceDescriptor {
    /// STORAGE_BUS_TYPE: 7 USB, 0xB SATA, 0x11 NVMe, 0xF VHD…
    pub bus_type: u32,
    pub removable: bool,
    /// Vendor + product id, trimmed (e.g. "Samsung Portable SSD T7").
    pub model: String,
}

/// An open handle, closed when the last user lets it go.
pub(crate) struct Handle(pub(crate) HANDLE);

// SAFETY: a kernel handle is usable from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: opened by us, closed once (the last reference).
        unsafe { CloseHandle(self.0) };
    }
}

/// The read handle: open while in use, closed after a pause so that Windows can eject the disk while nothing is read
/// from it (an open handle makes "Safely Remove" fail with "device in use"). Each request holds its own reference, so
/// dropping the handle here never closes it under a running request.
struct Slot {
    handle: Option<Arc<Handle>>,
    last_use: Instant,
}

/// See [`RawDiskDevice::presence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    /// Windows says the disk does not exist (unplugged, ejected).
    Gone,
    /// It did not answer this time.
    Unknown,
}

/// A raw physical disk opened read-only.
pub struct RawDiskDevice {
    slot: Mutex<Slot>,
    path: String,
    len: u64,
    sector: u32,
    descriptor: DeviceDescriptor,
}

/// Buffer alignment for raw disk I/O (covers every sector size and the strictest storage adapters).
const ALIGN: usize = 4096;

/// One overlapped request's OVERLAPPED and buffer. On a request that cannot be cancelled in time the kernel may still
/// write to them: they are leaked then instead of freed.
struct Request {
    ov: OVERLAPPED,
    buf: Vec<u8>,
}

/// The request's data: `len` bytes at an aligned place in `buf`.
pub(crate) struct Filled {
    buf: Vec<u8>,
    pad: usize,
    pub(crate) len: usize,
}

impl Filled {
    pub(crate) fn data(&self) -> &[u8] {
        &self.buf[self.pad..self.pad + self.len]
    }
}

/// CreateFileW on a disk path. `access` 0 opens it without I/O to the disk (a presence check).
pub(crate) fn open_path(path: &str, access: u32, flags: u32) -> Result<Handle> {
    let w = wide(path);
    // SAFETY: `w` is NUL-terminated and outlives the call.
    let handle =
        unsafe { CreateFileW(w.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut()) };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: trivial.
        let err = unsafe { GetLastError() };
        return Err(match err {
            ERROR_ACCESS_DENIED => ApfsError::new(ErrorCode::AccessDenied, format!("{path}: administrator rights are needed to read a disk")),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ApfsError::new(ErrorCode::NotFound, path.to_owned()),
            e => ApfsError::new(ErrorCode::IoError, format!("{path}: {}", std::io::Error::from_raw_os_error(e as i32))),
        });
    }
    Ok(Handle(handle))
}

/// Synchronous DeviceIoControl into `out` on a handle opened without FILE_FLAG_OVERLAPPED; the bytes returned.
fn ioctl(handle: &Handle, code: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut n = 0u32;
    // SAFETY: the buffers outlive the (synchronous) call; the sizes are theirs.
    let ok = unsafe {
        DeviceIoControl(
            handle.0,
            code,
            if input.is_empty() { std::ptr::null() } else { input.as_ptr().cast::<c_void>() },
            input.len() as u32,
            out.as_mut_ptr().cast(),
            out.len() as u32,
            &mut n,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some((n as usize).min(out.len()))
}

pub(crate) fn query_length(handle: &Handle) -> Option<u64> {
    let mut len = [0u8; 8];
    ioctl(handle, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len).filter(|&n| n >= 8).map(|_| u64::from_le_bytes(len))
}

/// Logical sector size (1.9.1): drive geometry first, then the access alignment property, else 512. Reads on a 4Kn disk
/// must be 4096-aligned.
pub(crate) fn query_sector_size(handle: &Handle) -> u32 {
    let known = |v: u32| matches!(v, 512 | 1024 | 2048 | 4096).then_some(v);
    let mut buf = [0u8; 256];
    // DISK_GEOMETRY_EX.Geometry.BytesPerSector: Cylinders(8) + MediaType(4) + TracksPerCylinder(4) + SectorsPerTrack(4)
    if let Some(n) = ioctl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut buf)
        && n >= 24
        && let Some(v) = known(u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]))
    {
        return v;
    }
    let mut query = [0u8; 12];
    query[..4].copy_from_slice(&STORAGE_ACCESS_ALIGNMENT_PROPERTY.to_le_bytes());
    // STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR.BytesPerLogicalSector at 16
    if let Some(n) = ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut buf)
        && n >= 20
        && let Some(v) = known(u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]))
    {
        return v;
    }
    512
}

/// STORAGE_DEVICE_DESCRIPTOR (StorageDeviceProperty, standard query).
fn query_descriptor(handle: &Handle) -> DeviceDescriptor {
    let mut buf = vec![0u8; 1024];
    let Some(n) = ioctl(handle, IOCTL_STORAGE_QUERY_PROPERTY, &[0u8; 12], &mut buf) else { return DeviceDescriptor::default() };
    if n < 32 {
        return DeviceDescriptor::default();
    }
    let u32_at = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    let text_at = |off: u32| -> String {
        let off = off as usize;
        if off == 0 || off >= n {
            return String::new();
        }
        let end = buf[off..n].iter().position(|&b| b == 0).map_or(n, |p| off + p);
        String::from_utf8_lossy(&buf[off..end]).trim().to_owned()
    };
    let model = [text_at(u32_at(12)), text_at(u32_at(16))].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" ");
    DeviceDescriptor { bus_type: u32_at(28), removable: buf[10] != 0, model }
}

/// The error of a request that could not even be cancelled: the kernel still holds it and may carry it out later.
pub(crate) const ERROR_ABANDONED: u32 = u32::MAX;

/// One overlapped ReadFile (or, with `write`, WriteFile of that data) of `len` bytes at `offset` through an aligned buffer
/// of its own, with the timeout. Returns the data (its `len`: the bytes transferred) or the Win32 error.
pub(crate) fn transfer(handle: &Handle, offset: u64, len: usize, write: Option<&[u8]>) -> std::result::Result<Filled, u32> {
    // SAFETY: manual-reset event, not signalled, unnamed.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        // SAFETY: trivial.
        return Err(unsafe { GetLastError() });
    }
    let mut req = Box::new(Request { ov: OVERLAPPED::default(), buf: vec![0u8; len + ALIGN] });
    let pad = (ALIGN - (req.buf.as_ptr() as usize % ALIGN)) % ALIGN;
    if let Some(d) = write {
        req.buf[pad..pad + len].copy_from_slice(d);
    }
    req.ov.Anonymous.Anonymous.Offset = offset as u32;
    req.ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    req.ov.hEvent = event;
    let ov: *mut OVERLAPPED = &mut req.ov;
    // SAFETY: `pad + len` is within the buffer.
    let buf = unsafe { req.buf.as_mut_ptr().add(pad) };
    let close_event = || {
        // SAFETY: created above.
        unsafe { CloseHandle(event) };
    };
    // SAFETY: the request's buffer of `len` bytes and its OVERLAPPED live until the request is done (waited for
    // below, or leaked).
    let started = unsafe {
        match write {
            None => ReadFile(handle.0, buf, len as u32, std::ptr::null_mut(), ov),
            Some(_) => WriteFile(handle.0, buf, len as u32, std::ptr::null_mut(), ov),
        }
    };
    if started == 0 {
        // SAFETY: trivial.
        let e = unsafe { GetLastError() };
        if e != ERROR_IO_PENDING {
            close_event();
            return Err(e);
        }
    }
    // SAFETY: valid event.
    if unsafe { WaitForSingleObject(event, READ_TIMEOUT.as_millis() as u32) } != WAIT_OBJECT_0 {
        // SAFETY: the request is ours and still pending.
        unsafe { CancelIoEx(handle.0, ov) };
        // SAFETY: valid event.
        if unsafe { WaitForSingleObject(event, CANCEL_GRACE_MS) } != WAIT_OBJECT_0 {
            // The kernel may still write into the request (and the event): never free them
            std::mem::forget(req);
            return Err(ERROR_ABANDONED);
        }
    }
    let mut n = 0u32;
    // SAFETY: the request completed (the event is signalled).
    let ok = unsafe { GetOverlappedResult(handle.0, ov, &mut n, 0) };
    // SAFETY: trivial.
    let err = if ok == 0 { unsafe { GetLastError() } } else { 0 };
    close_event();
    let Request { buf, .. } = *req;
    if ok == 0 { Err(err) } else { Ok(Filled { buf, pad, len: (n as usize).min(len) }) }
}

impl RawDiskDevice {
    /// `\\.\PhysicalDrive{n}`.
    pub fn path_of(number: u32) -> String {
        format!(r"\\.\PhysicalDrive{number}")
    }

    pub fn open_number(number: u32) -> Result<Self> {
        Self::open(&Self::path_of(number))
    }

    pub fn open(path: &str) -> Result<Self> {
        // The queries on a synchronous handle of their own, closed right after
        let (len, sector, descriptor) = {
            let q = open_path(path, GENERIC_READ, 0)?;
            let len = query_length(&q).ok_or_else(|| ApfsError::new(ErrorCode::IoError, format!("{path}: cannot query the disk length")))?;
            (len, query_sector_size(&q), query_descriptor(&q))
        };
        let handle = open_path(path, GENERIC_READ, FILE_FLAG_OVERLAPPED)?;
        let slot = Mutex::new(Slot { handle: Some(Arc::new(handle)), last_use: Instant::now() });
        Ok(Self { slot, path: path.to_owned(), len, sector, descriptor })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The read handle for one request, opened again if it was closed. A disk that is gone (or another disk now at this
    /// number: its length differs) fails.
    fn acquire(&self) -> Result<Arc<Handle>> {
        let mut s = self.lock();
        s.last_use = Instant::now();
        if let Some(h) = &s.handle {
            return Ok(h.clone());
        }
        {
            let q = open_path(&self.path, GENERIC_READ, 0)?;
            match query_length(&q) {
                Some(len) if len == self.len => {}
                Some(_) => return Err(ApfsError::new(ErrorCode::IoError, format!("{}: another disk is now at this number", self.path))),
                None => return Err(ApfsError::new(ErrorCode::IoError, format!("{}: the disk does not answer", self.path))),
            }
        }
        let h = Arc::new(open_path(&self.path, GENERIC_READ, FILE_FLAG_OVERLAPPED)?);
        s.handle = Some(h.clone());
        Ok(h)
    }

    /// After a failed read on `used`: the next request opens the disk again (requests still running on `used` keep it
    /// until they end).
    fn drop_handle(&self, used: &Arc<Handle>) {
        let mut s = self.lock();
        if s.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, used)) {
            s.handle = None;
        }
    }

    /// Closes the read handle when nothing used it for `idle` (it is opened again by the next read). Returns whether it
    /// is closed now.
    pub fn close_if_idle(&self, idle: Duration) -> bool {
        let mut s = self.lock();
        if let Some(h) = &s.handle
            && Arc::strong_count(h) == 1
            && s.last_use.elapsed() >= idle
        {
            s.handle = None;
        }
        s.handle.is_none()
    }

    /// The read handle is open (the disk is in use or was used in the last seconds).
    pub fn is_open(&self) -> bool {
        self.lock().handle.is_some()
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn descriptor(&self) -> &DeviceDescriptor {
        &self.descriptor
    }

    /// Whether the disk is still there, by opening its path without access rights: no I/O reaches the disk, so a busy
    /// disk is not disturbed. Only "not found" counts as gone.
    pub fn presence(&self) -> Presence {
        match open_path(&self.path, 0, 0) {
            Ok(_) => Presence::Present,
            Err(e) if e.code == ErrorCode::NotFound => Presence::Gone,
            Err(_) => Presence::Unknown,
        }
    }

    /// One aligned read of `len` bytes at `offset` (offset and length sector aligned), tried again on a new handle when
    /// it fails.
    fn read_aligned(&self, offset: u64, len: usize) -> Result<Filled> {
        let mut attempt = 1;
        loop {
            match self.read_aligned_once(offset, len) {
                Ok(f) => return Ok(f),
                Err(e) if attempt >= READ_ATTEMPTS || e.code == ErrorCode::NotFound => {
                    return Err(ApfsError::new(ErrorCode::IoError, format!("{} (attempt {attempt} of {READ_ATTEMPTS})", e.detail_or_code())));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(1000 * u64::from(attempt)));
                    attempt += 1;
                }
            }
        }
    }

    fn read_aligned_once(&self, offset: u64, len: usize) -> Result<Filled> {
        let handle = self.acquire()?;
        let result = transfer(&handle, offset, len, None);
        if result.as_ref().is_err_and(|&e| e != ERROR_HANDLE_EOF) {
            self.drop_handle(&handle);
        }
        drop(handle);
        self.lock().last_use = Instant::now();
        let fail = |what: String| Err(ApfsError::new(ErrorCode::IoError, format!("{}: {what}", self.path)));
        match result {
            Ok(f) if f.len == len => Ok(f),
            Ok(f) => fail(format!("short read at {offset} ({} of {len} bytes)", f.len)),
            Err(ERROR_HANDLE_EOF) => fail(format!("read past the end at {offset}")),
            Err(ERROR_TIMEOUT | ERROR_ABANDONED | ERROR_OPERATION_ABORTED) => fail(format!("the disk did not answer within {} s (read at {offset})", READ_TIMEOUT.as_secs())),
            Err(ERROR_DEVICE_NOT_CONNECTED) => fail(format!("read at {offset}: the disk disconnected (Windows reset the USB device, or it lost power)")),
            Err(e) => fail(format!("read at {offset} failed: {}", std::io::Error::from_raw_os_error(e as i32))),
        }
    }
}

impl BlockDevice for RawDiskDevice {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        if offset.checked_add(buf.len() as u64).is_none_or(|end| end > self.len) {
            return Err(ApfsError::corrupt(format!("{}: read outside the disk ({offset} + {})", self.path, buf.len())));
        }
        let sector = u64::from(self.sector);
        let start = offset / sector * sector;
        let end = (offset + buf.len() as u64).div_ceil(sector) * sector;
        let mut copied = 0usize;
        let mut pos = start;
        while pos < end {
            let n = ((end - pos) as usize).min(MAX_CHUNK);
            let filled = self.read_aligned(pos, n)?;
            let chunk = filled.data();
            let skip = offset.saturating_sub(pos) as usize;
            let take = (n - skip).min(buf.len() - copied);
            buf[copied..copied + take].copy_from_slice(&chunk[skip..skip + take]);
            copied += take;
            pos += n as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The overlapped read path on an ordinary file (a raw disk needs administrator rights): misaligned reads, chunks
    /// above 1 MiB and many threads at once.
    #[test]
    fn overlapped_reads_match_the_file() {
        let path = std::env::temp_dir().join(format!("rushido-rawtest-{}.bin", std::process::id()));
        let data: Vec<u8> = (0..3 * MAX_CHUNK + 12345).map(|i| (i * 7 + i / 4096) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let w = wide(&path.to_string_lossy());
        // SAFETY: NUL-terminated path.
        let handle = unsafe {
            CreateFileW(w.as_ptr(), GENERIC_READ, FILE_SHARE_READ, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_OVERLAPPED, std::ptr::null_mut())
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        let len = (data.len() as u64) / 512 * 512;
        let slot = Mutex::new(Slot { handle: Some(Arc::new(Handle(handle))), last_use: Instant::now() });
        let dev = std::sync::Arc::new(RawDiskDevice { slot, path: "test".into(), len, sector: 512, descriptor: DeviceDescriptor::default() });

        let cases: &[(u64, usize)] = &[(0, 1), (1, 511), (511, 2), (4096, 4096), (100, MAX_CHUNK + 1000), (777, 2 * MAX_CHUNK + 3)];
        for &(off, n) in cases {
            let mut buf = vec![0u8; n];
            dev.read(off, &mut buf).unwrap();
            assert_eq!(&buf[..], &data[off as usize..off as usize + n], "read at {off} len {n}");
        }
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let dev = dev.clone();
                let data = data.clone();
                std::thread::spawn(move || {
                    for i in 0..40u64 {
                        let off = (t * 104_729 + i * 65_537) % (len - 70_000);
                        let mut buf = vec![0u8; 65_536 + (i as usize % 3) * 1000];
                        dev.read(off, &mut buf).unwrap();
                        assert_eq!(&buf[..], &data[off as usize..off as usize + buf.len()]);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(dev.read(len - 10, &mut [0u8; 20]).is_err(), "past the end");
        drop(dev);
        let _ = std::fs::remove_file(&path);
    }
}
