//! Partition windows inside a device (for example the APFS partition of a GPT disk). Nothing outside the window can be
//! read or written through it.

use super::{BlockDevice, WritableBlockDevice, WriteGrant, within};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;

fn check_window(inner_len: u64, start: u64, length: u64) -> Result<()> {
    if start.checked_add(length).is_none_or(|end| end > inner_len) {
        return Err(ApfsError::corrupt(t!("Io.PartitionBeyondDisk")));
    }
    Ok(())
}

/// Read-only partition window.
pub struct OffsetDevice<D: BlockDevice> {
    inner: D,
    start: u64,
    len: u64,
}

impl<D: BlockDevice> OffsetDevice<D> {
    pub fn new(inner: D, start: u64, length: u64) -> Result<Self> {
        check_window(inner.len(), start, length)?;
        Ok(Self { inner, start, len: length })
    }

    pub fn inner(&self) -> &D {
        &self.inner
    }

    pub fn start(&self) -> u64 {
        self.start
    }
}

impl<D: BlockDevice> BlockDevice for OffsetDevice<D> {
    fn len(&self) -> u64 {
        self.len
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if !within(offset, buf.len(), self.len) {
            return Err(ApfsError::corrupt(t!("Io.ReadOutsidePartition", offset, buf.len())));
        }
        self.inner.read(self.start + offset, buf)
    }
}

/// Writable partition window. Writing outside the partition is impossible.
pub struct WritableOffsetDevice<D: WritableBlockDevice> {
    inner: D,
    start: u64,
    len: u64,
}

impl<D: WritableBlockDevice> WritableOffsetDevice<D> {
    pub fn new(inner: D, start: u64, length: u64, _grant: &WriteGrant) -> Result<Self> {
        check_window(inner.len(), start, length)?;
        Ok(Self { inner, start, len: length })
    }
}

impl<D: WritableBlockDevice> BlockDevice for WritableOffsetDevice<D> {
    fn len(&self) -> u64 {
        self.len
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if !within(offset, buf.len(), self.len) {
            return Err(ApfsError::corrupt(t!("Io.ReadOutsidePartition", offset, buf.len())));
        }
        self.inner.read(self.start + offset, buf)
    }
}

impl<D: WritableBlockDevice> WritableBlockDevice for WritableOffsetDevice<D> {
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        if !within(offset, data.len(), self.len) {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Io.WriteOutsidePartition", offset, data.len())));
        }
        self.inner.write(self.start + offset, data)
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}
