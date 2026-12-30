//! Block devices. Every read of the disk goes through [`BlockDevice`], which deliberately has **no write method**: writing
//! goes only through the separate [`WritableBlockDevice`], and every type implementing it can only be built with a
//! [`WriteGrant`] (a device that writes without passing the write gate cannot be created).

mod file_image;
mod offset;

pub use file_image::{FileImageDevice, FileImageWriter};
pub use offset::{OffsetDevice, WritableOffsetDevice};

use std::sync::Arc;

use uuid::Uuid;

use crate::error::Result;

/// Read-only device. Implementations are shared between threads (the file system driver serves requests in parallel).
pub trait BlockDevice: Send + Sync {
    /// Length of the device in bytes.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Physical sector size (512 or 4096).
    fn sector_size(&self) -> u32;

    /// Reads `buf.len()` bytes at `offset`. A short read is an error.
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}

/// Writable device.
pub trait WritableBlockDevice: BlockDevice {
    /// Writes at `offset`. A short write is an error.
    fn write(&self, offset: u64, data: &[u8]) -> Result<()>;

    /// Write barrier: does not return before every write so far has reached stable storage (disk cache included). The
    /// commit order depends on it: writes before the barrier become durable before the ones after it.
    fn flush(&self) -> Result<()>;
}

impl<T: BlockDevice + ?Sized> BlockDevice for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn sector_size(&self) -> u32 {
        (**self).sector_size()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        (**self).read(offset, buf)
    }
}

impl<T: WritableBlockDevice + ?Sized> WritableBlockDevice for Arc<T> {
    fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        (**self).write(offset, data)
    }
    fn flush(&self) -> Result<()> {
        (**self).flush()
    }
}

/// Permission to write: produced only by the write gate (`write::gate`) when the container passes its check. Carries the
/// container (UUID) and checkpoint (xid) it was issued for; when the write session opens, the disk must not have changed
/// since then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteGrant {
    container_uuid: Uuid,
    xid: u64,
}

impl WriteGrant {
    pub(crate) fn new(container_uuid: Uuid, xid: u64) -> Self {
        Self { container_uuid, xid }
    }

    pub fn container_uuid(&self) -> Uuid {
        self.container_uuid
    }

    pub fn xid(&self) -> u64 {
        self.xid
    }
}

/// `offset + len <= limit` without overflow.
#[inline]
pub(crate) fn within(offset: u64, len: usize, limit: u64) -> bool {
    offset.checked_add(len as u64).is_some_and(|end| end <= limit)
}
