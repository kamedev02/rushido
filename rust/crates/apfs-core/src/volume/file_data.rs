//! Random access to a file's logical content.

use std::sync::Arc;

use super::records::FileExtent;
use super::rolling::EncryptionRolling;
use crate::container::object_reader::ObjectReader;
use crate::crypto::VolumeCrypto;
use crate::crypto::xts::UNIT_SIZE;
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;

/// Random access to the logical content of a file (compressed or plain). Implementations are thread safe.
pub trait DataReader: Send + Sync {
    /// Logical (decoded) size.
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads from `offset`; shortened at the end of the file. Returns the bytes read.
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize>;

    /// The length the extents cover, for readers over extents (the most bytes that can be read).
    fn covered_length(&self) -> Option<u64> {
        None
    }
}

/// A reader over bytes in memory (embedded xattrs, decoded inline data).
pub struct MemoryReader(pub Vec<u8>);

impl DataReader for MemoryReader {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.0.len() as u64 {
            return Ok(0);
        }
        let o = offset as usize;
        let n = buf.len().min(self.0.len() - o);
        buf[..n].copy_from_slice(&self.0[o..o + n]);
        Ok(n)
    }
}

/// What a data stream reader needs from its volume.
#[derive(Clone)]
pub struct VolumeData {
    pub reader: Arc<ObjectReader>,
    pub crypto: Option<Arc<VolumeCrypto>>,
    pub rolling: Option<Arc<EncryptionRolling>>,
}

/// Reads a data stream through its extent list. Thread safe (keeps no state). Gaps between extents and extents with
/// phys_block = 0 are sparse and read as zeros. Nothing beyond the last extent can be read (Corrupt), sparse streams
/// included: macOS and our writer write a sparse file's holes (the trailing one too) as extents; a size larger than what
/// is allocated means a corrupt file.
pub struct FileDataReader {
    vol: VolumeData,
    extents: Arc<[FileExtent]>,
    stream_id: u64,
    len: u64,
    covered: u64,
}

impl FileDataReader {
    /// `extents`: sorted by logical offset (may be shared with the cache). `stream_id`: the data stream's id (object id in
    /// the extent keys); identifies the stream an ongoing encryption change stopped in.
    pub fn new(vol: VolumeData, extents: Arc<[FileExtent]>, size: u64, stream_id: u64) -> Result<Self> {
        let mut prev_end = 0u64;
        for e in extents.iter() {
            if e.logical_offset < prev_end {
                return Err(ApfsError::corrupt(t!("Volume.ExtentsOverlap")));
            }
            prev_end = e
                .logical_offset
                .checked_add(e.length)
                .ok_or_else(|| ApfsError::corrupt(t!("Volume.ExtentSizeOverflow")))?;
        }
        Ok(Self { vol, extents, stream_id, len: size, covered: prev_end })
    }

    /// Index of the first extent containing `offset` or after it (binary search).
    fn find_extent(&self, offset: u64) -> usize {
        self.extents.partition_point(|e| e.logical_offset + e.length <= offset)
    }

    /// An extent with a crypto_id. While the volume's encryption change is in progress: in the stream being converted, the
    /// part of the extent containing the progress offset beyond the offset is still plain on disk (read without decryption);
    /// an extent with a crypto_id that starts after the offset in that stream has an unknown state; when the state was not
    /// understood no encrypted extent is read (an error instead of wrong content).
    fn read_crypted(&self, crypto: &VolumeCrypto, ext: &FileExtent, mut within: u64, mut dest: &mut [u8]) -> Result<()> {
        let Some(er) = self.vol.rolling.as_deref() else {
            return self.read_encrypted(crypto, ext, within, dest);
        };
        if let Some(p) = &er.problem {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Volume.EncryptionChangeUnreadable", p)));
        }
        if self.stream_id != er.file_id || ext.logical_offset + ext.length <= er.file_offset {
            return self.read_encrypted(crypto, ext, within, dest);
        }
        if ext.logical_offset >= er.file_offset {
            return Err(ApfsError::new(
                ErrorCode::Unsupported,
                t!("Volume.EncryptionChangeUnreadable", t!("Er.ExtentAhead", ext.logical_offset, er.file_offset)),
            ));
        }
        // The extent containing the progress offset: [0, split) encrypted, [split, …) still plain
        let split = er.file_offset - ext.logical_offset;
        if within < split {
            let enc = (dest.len() as u64).min(split - within) as usize;
            let (head, tail) = dest.split_at_mut(enc);
            self.read_encrypted(crypto, ext, within, head)?;
            within += enc as u64;
            dest = tail;
        }
        if !dest.is_empty() {
            let bs = u64::from(self.vol.reader.block_size());
            self.vol.reader.read_blocks(ext.phys_block + within / bs, within % bs, dest)?;
        }
        Ok(())
    }

    /// Encrypted extent: the read is widened to 512-byte XTS units, each unit is decrypted with tweak = crypto_id ×
    /// (block/512) + unit index, and the requested part is copied.
    fn read_encrypted(&self, crypto: &VolumeCrypto, ext: &FileExtent, within: u64, dest: &mut [u8]) -> Result<()> {
        const UNIT: u64 = UNIT_SIZE as u64;
        const CHUNK_UNITS: u64 = 2048; // in 1 MiB pieces
        let first_unit = within / UNIT;
        let end = within + dest.len() as u64;
        let last_unit_end = end.div_ceil(UNIT) * UNIT;
        let mut buf = zeroize::Zeroizing::new(vec![0u8; (last_unit_end - first_unit * UNIT).min(CHUNK_UNITS * UNIT) as usize]);
        let bs = u64::from(self.vol.reader.block_size());
        let mut u = first_unit;
        while u * UNIT < end {
            let start = u * UNIT;
            let len = (buf.len() as u64).min(last_unit_end - start) as usize;
            let span = &mut buf[..len];
            self.vol.reader.read_blocks(ext.phys_block + start / bs, start % bs, span)?;
            crypto.decrypt_data(span, ext.crypto_id, u)?;
            let copy_from = start.max(within);
            let copy_to = (start + len as u64).min(end);
            dest[(copy_from - within) as usize..(copy_to - within) as usize]
                .copy_from_slice(&span[(copy_from - start) as usize..(copy_to - start) as usize]);
            u += CHUNK_UNITS;
        }
        Ok(())
    }
}

impl DataReader for FileDataReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn covered_length(&self) -> Option<u64> {
        Some(self.covered)
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(self.len - offset) as usize;
        if offset + to_read as u64 > self.covered {
            return Err(ApfsError::corrupt(t!("Volume.DataBeyondAllocation", self.len, self.covered)));
        }
        let buf = &mut buf[..to_read];
        let reader = &self.vol.reader;
        let bs = u64::from(reader.block_size());

        let mut done = 0usize;
        let mut idx = self.find_extent(offset);
        let ex = &self.extents;
        while done < to_read {
            let pos = offset + done as u64;
            // idx: the first extent containing pos or after it
            while idx < ex.len() && ex[idx].logical_offset + ex[idx].length <= pos {
                idx += 1;
            }

            if idx >= ex.len() || ex[idx].logical_offset > pos {
                // Sparse gap: zeros up to the next extent
                let hole_end = if idx < ex.len() { ex[idx].logical_offset } else { u64::MAX };
                let n = ((to_read - done) as u64).min(hole_end - pos) as usize;
                buf[done..done + n].fill(0);
                done += n;
                continue;
            }

            let ext = ex[idx];
            let within = pos - ext.logical_offset;
            let count = ((to_read - done) as u64).min(ext.length - within) as usize;
            let dest = &mut buf[done..done + count];
            if ext.phys_block == 0 {
                dest.fill(0);
            } else {
                let last_block = ext.phys_block.wrapping_add(ext.length.wrapping_sub(1) / bs);
                if last_block >= reader.block_count() || last_block < ext.phys_block {
                    return Err(ApfsError::corrupt(t!("Volume.ExtentOutsideDisk")));
                }
                match self.vol.crypto.as_deref() {
                    Some(c) if ext.crypto_id != 0 => self.read_crypted(c, &ext, within, dest)?,
                    _ => reader.read_blocks(ext.phys_block + within / bs, within % bs, dest)?,
                }
            }
            done += count;
        }
        Ok(to_read)
    }
}
