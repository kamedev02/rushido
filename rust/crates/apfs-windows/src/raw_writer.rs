//! A physical disk opened for WRITING (port of `Apfs.Windows/RawDiskWriter.cs`). It can only be created with the write
//! gate's grant; the read path ([`crate::RawDiskDevice`]) keeps its read-only handle.
//!
//! Every read and write is limited in time (a hung USB bridge is cancelled); a failed write is NOT tried again here: the
//! write session treats it as a device failure and stops, and the disk keeps its last committed state (copy-on-write).

use std::collections::HashSet;
use std::os::windows::io::AsRawHandle;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use apfs_core::io::{BlockDevice, WritableBlockDevice, WriteGrant};
use apfs_core::{ApfsError, ErrorCode, Result};
use windows_sys::Win32::Foundation::{ERROR_OPERATION_ABORTED, GENERIC_READ, GENERIC_WRITE, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, FlushFileBuffers};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

use crate::raw_disk::{ERROR_ABANDONED, Handle, MAX_CHUNK, READ_TIMEOUT, RawDiskDevice, open_path, query_length, query_sector_size, transfer};

/// A disk's cache may take longer to reach the medium than one read (a hard disk behind USB after a large copy).
const FLUSH_TIMEOUT: Duration = Duration::from_secs(60);

/// Disks with a write the kernel still holds although it was cancelled. They are not opened for writing again: the old
/// write could land later on blocks a new session has given to something else.
static STALLED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn mark_stalled(path: &str) {
    STALLED.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_default().insert(path.to_owned());
}

pub struct RawDiskWriter {
    handle: Arc<Handle>,
    path: String,
    len: u64,
    sector: u32,
}

impl RawDiskWriter {
    /// Opens `\\.\PhysicalDrive{number}` for reading and writing.
    pub fn open_number(number: u32, grant: &WriteGrant) -> Result<Self> {
        Self::open(&RawDiskDevice::path_of(number), grant)
    }

    fn open(path: &str, _grant: &WriteGrant) -> Result<Self> {
        if STALLED.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|s| s.contains(path)) {
            return Err(ApfsError::new(ErrorCode::IoError, format!("{path}: an earlier write never finished; restart the service first")));
        }
        let (len, sector) = {
            let q = open_path(path, GENERIC_READ | GENERIC_WRITE, 0)?;
            let len = query_length(&q).ok_or_else(|| ApfsError::new(ErrorCode::IoError, format!("{path}: cannot query the disk length")))?;
            (len, query_sector_size(&q))
        };
        let handle = Arc::new(open_path(path, GENERIC_READ | GENERIC_WRITE, FILE_FLAG_OVERLAPPED)?);
        Ok(Self { handle, path: path.to_owned(), len, sector })
    }

    /// The handle, to be told when Windows wants to remove the disk ([`crate::devices::watch_handle`]).
    pub fn raw_handle(&self) -> isize {
        self.handle.0 as isize
    }

    fn error(&self, what: &str, offset: u64, code: u32) -> ApfsError {
        let why = match code {
            ERROR_OPERATION_ABORTED | ERROR_ABANDONED => format!("the disk did not answer within {} s", READ_TIMEOUT.as_secs()),
            c => std::io::Error::from_raw_os_error(c as i32).to_string(),
        };
        ApfsError::new(ErrorCode::IoError, format!("{}: {what} at {offset}: {why}", self.path))
    }

    fn inside(&self, offset: u64, len: usize) -> bool {
        offset.checked_add(len as u64).is_some_and(|end| end <= self.len)
    }
}

impl BlockDevice for RawDiskWriter {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.sector
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if !self.inside(offset, buf.len()) {
            return Err(ApfsError::corrupt(format!("{}: read outside the disk ({offset} + {})", self.path, buf.len())));
        }
        let sector = u64::from(self.sector);
        let end = (offset + buf.len() as u64).div_ceil(sector) * sector;
        let mut pos = offset / sector * sector;
        let mut copied = 0;
        while copied < buf.len() {
            let n = ((end - pos) as usize).min(MAX_CHUNK);
            let got = transfer(&self.handle, pos, n, None).map_err(|e| self.error("read", pos, e))?;
            if got.len != n {
                return Err(ApfsError::new(ErrorCode::IoError, format!("{}: short read at {pos}", self.path)));
            }
            let skip = offset.saturating_sub(pos) as usize;
            let take = (n - skip).min(buf.len() - copied);
            buf[copied..copied + take].copy_from_slice(&got.data()[skip..skip + take]);
            copied += take;
            pos += n as u64;
        }
        Ok(())
    }
}

impl WritableBlockDevice for RawDiskWriter {
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        if !self.inside(offset, data.len()) {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, format!("{}: write outside the disk ({offset} + {})", self.path, data.len())));
        }
        let sector = u64::from(self.sector);
        if offset % sector != 0 || data.len() as u64 % sector != 0 {
            return Err(ApfsError::internal(format!("{}: unaligned write ({offset} + {})", self.path, data.len())));
        }
        let mut pos = offset;
        for chunk in data.chunks(MAX_CHUNK) {
            match transfer(&self.handle, pos, chunk.len(), Some(chunk)) {
                Ok(done) if done.len == chunk.len() => {}
                Ok(done) => return Err(ApfsError::new(ErrorCode::IoError, format!("{}: short write at {pos} ({} of {})", self.path, done.len, chunk.len()))),
                Err(e) => {
                    if e == ERROR_ABANDONED {
                        mark_stalled(&self.path);
                    }
                    return Err(self.error("write", pos, e));
                }
            }
            pos += chunk.len() as u64;
        }
        Ok(())
    }

    /// FlushFileBuffers (the disk's own cache included). It has no overlapped form, so it runs on its own thread with the
    /// same time limit.
    fn flush(&self) -> Result<()> {
        let (tx, rx) = mpsc::channel();
        let handle = self.handle.clone();
        let worker = std::thread::Builder::new()
            .name("disk flush".into())
            .spawn(move || {
                // SAFETY: a valid handle, kept open by this thread's reference.
                let err = if unsafe { FlushFileBuffers(handle.0) } != 0 { 0 } else { unsafe { GetLastError() } };
                // The disk handle is let go before the answer: whoever waits may close the disk right after
                drop(handle);
                let _ = tx.send(err);
            })
            .map_err(|e| ApfsError::new(ErrorCode::IoError, format!("{}: flush: {e}", self.path)))?;
        match rx.recv_timeout(FLUSH_TIMEOUT) {
            Ok(0) => Ok(()),
            Ok(e) => Err(self.error("flush", 0, e)),
            Err(_) => {
                // SAFETY: the thread's handle is valid while `worker` lives.
                unsafe { CancelSynchronousIo(worker.as_raw_handle()) };
                if rx.recv_timeout(Duration::from_secs(5)).is_err() {
                    mark_stalled(&self.path);
                }
                Err(self.error("flush", 0, ERROR_OPERATION_ABORTED))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The write path on an ordinary file (a raw disk needs administrator rights).
    #[test]
    fn writes_land_and_bad_ones_are_refused() {
        let path = std::env::temp_dir().join(format!("rushido-rawwrite-{}.bin", std::process::id()));
        let len = 2 * MAX_CHUNK + 8192;
        std::fs::write(&path, vec![0x11u8; len]).unwrap();
        let p = path.to_string_lossy().into_owned();
        let handle = Arc::new(open_path(&p, GENERIC_READ | GENERIC_WRITE, FILE_FLAG_OVERLAPPED).unwrap());
        let dev = RawDiskWriter { handle, path: p, len: len as u64, sector: 512 };
        let data: Vec<u8> = (0..MAX_CHUNK + 4096).map(|i| (i * 31 + i / 4096) as u8).collect();
        dev.write(4096, &data).unwrap();
        dev.flush().unwrap();
        let mut back = vec![0u8; data.len() + 200];
        dev.read(4096 - 100, &mut back).unwrap();
        assert_eq!(&back[100..100 + data.len()], &data[..]);
        assert!(back[..100].iter().chain(&back[100 + data.len()..]).all(|&b| b == 0x11), "neighbours untouched");
        assert!(dev.write(100, &[0; 512]).is_err(), "unaligned offset");
        assert!(dev.write(0, &[0; 100]).is_err(), "unaligned length");
        assert!(dev.write(len as u64 - 512, &[0; 1024]).is_err(), "past the end");
        drop(dev);
        std::fs::remove_file(&path).unwrap();
    }
}
