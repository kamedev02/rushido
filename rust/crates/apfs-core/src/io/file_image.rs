//! Disk image files. Like a physical disk, other processes may write to the image (the service's "disk content changed"
//! check is tested with this).

use std::fs::{File, OpenOptions};
use std::path::Path;

use super::{BlockDevice, WritableBlockDevice, WriteGrant, within};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;

#[cfg(windows)]
fn read_at(f: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, offset)
}
#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, offset)
}
#[cfg(windows)]
fn write_at(f: &File, buf: &[u8], offset: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_write(f, buf, offset)
}
#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], offset: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::write_at(f, buf, offset)
}

fn read_exact_at(f: &File, len: u64, offset: u64, buf: &mut [u8]) -> Result<()> {
    if !within(offset, buf.len(), len) {
        return Err(ApfsError::corrupt(t!("Io.ReadOutsideDevice", offset, buf.len())));
    }
    let mut done = 0;
    while done < buf.len() {
        match read_at(f, &mut buf[done..], offset + done as u64) {
            Ok(0) => return Err(ApfsError::new(ErrorCode::IoError, t!("Io.UnexpectedEof"))),
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ApfsError::with_source(ErrorCode::IoError, e.to_string(), e)),
        }
    }
    Ok(())
}

fn open(path: &Path, write: bool) -> Result<File> {
    let shown = path.display().to_string();
    if path.is_dir() {
        return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Io.PathIsDirectory", &shown)));
    }
    let mut o = OpenOptions::new();
    o.read(true).write(write);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;
        const FILE_SHARE_DELETE: u32 = 4;
        let share = if write { FILE_SHARE_READ | FILE_SHARE_WRITE } else { FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE };
        o.share_mode(share);
    }
    o.open(path).map_err(|e| ApfsError::from_io(e, Some(&shown)))
}

fn file_len(f: &File) -> Result<u64> {
    f.metadata().map(|m| m.len()).map_err(|e| ApfsError::from_io(e, None))
}

/// Disk image file, opened with read permission only.
pub struct FileImageDevice {
    file: File,
    len: u64,
}

impl FileImageDevice {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let file = open(path.as_ref(), false)?;
        let len = file_len(&file)?;
        Ok(Self { file, len })
    }
}

impl BlockDevice for FileImageDevice {
    fn len(&self) -> u64 {
        self.len
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        read_exact_at(&self.file, self.len, offset, buf)
    }
}

/// Writable disk image file (development and tests).
pub struct FileImageWriter {
    file: File,
    len: u64,
}

impl FileImageWriter {
    pub fn open(path: impl AsRef<Path>, _grant: &WriteGrant) -> Result<Self> {
        let file = open(path.as_ref(), true)?;
        let len = file_len(&file)?;
        Ok(Self { file, len })
    }
}

impl BlockDevice for FileImageWriter {
    fn len(&self) -> u64 {
        self.len
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        read_exact_at(&self.file, self.len, offset, buf)
    }
}

impl WritableBlockDevice for FileImageWriter {
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        if !within(offset, data.len(), self.len) {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Io.WriteOutsideDevice", offset, data.len())));
        }
        let mut done = 0;
        while done < data.len() {
            match write_at(&self.file, &data[done..], offset + done as u64) {
                Ok(0) => return Err(ApfsError::new(ErrorCode::IoError, t!("Io.UnexpectedEof"))),
                Ok(n) => done += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ApfsError::with_source(ErrorCode::IoError, e.to_string(), e)),
            }
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.file.sync_all().map_err(|e| ApfsError::with_source(ErrorCode::IoError, e.to_string(), e))
    }
}
