//! macOS file system compression (decmpfs). A compressed file's data is in the "com.apple.decmpfs" attribute: a 16-byte
//! header ('cmpf', type, decoded size) and, for small files, the compressed data itself. For large files the data is in
//! the "com.apple.ResourceFork" attribute, in blocks that each decode to 64 KiB.
//! Types: 1 and 9 uncompressed, 3/4 zlib, 7/8 LZVN, 10 uncompressed (resource fork), 11/12 LZFSE. Odd types (and 1) are
//! stored in the attribute, even ones in the resource fork.

use std::sync::Arc;

use super::{lzfse, lzvn};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::lru::LruCache;
use crate::volume::file_data::{DataReader, MemoryReader};
use crate::volume::{ApfsVolume, Inode};

pub const ATTR_NAME: &str = "com.apple.decmpfs";
pub const RESOURCE_FORK_NAME: &str = "com.apple.ResourceFork";
pub const MAGIC: u32 = 0x636D_7066; // 'cmpf' (stored little-endian)
pub const HEADER_SIZE: usize = 16;
pub const BLOCK_SIZE: usize = 65536;

/// Upper bound of inline data decoded fully into memory.
const MAX_INLINE_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub ty: u32,
    pub uncompressed_size: u64,
}

fn corrupt(detail: String) -> ApfsError {
    ApfsError::new(ErrorCode::Corrupt, detail)
}

pub fn parse_header(attr: &[u8]) -> Result<Header> {
    if attr.len() < HEADER_SIZE || u32::from_le_bytes(attr[..4].try_into().expect("4")) != MAGIC {
        return Err(corrupt(t!("Decmpfs.InvalidHeader")));
    }
    Ok(Header {
        ty: u32::from_le_bytes(attr[4..8].try_into().expect("4")),
        uncompressed_size: u64::from_le_bytes(attr[8..16].try_into().expect("8")),
    })
}

pub fn type_name(ty: u32) -> String {
    match ty {
        1 | 9 | 10 => t!("Decmpfs.TypeUncompressed"),
        3 | 4 => "zlib".into(),
        7 | 8 => "LZVN".into(),
        11 | 12 => "LZFSE".into(),
        5 => t!("Decmpfs.TypeDeduplicated"),
        13 | 14 => "LZBITMAP".into(),
        _ => t!("Decmpfs.TypeOther", ty),
    }
}

pub fn is_supported(ty: u32) -> bool {
    matches!(ty, 1 | 3 | 4 | 7 | 8 | 9 | 10 | 11 | 12)
}

pub fn is_inline(ty: u32) -> bool {
    matches!(ty, 1 | 3 | 7 | 9 | 11)
}

pub fn unsupported(ty: u32) -> ApfsError {
    ApfsError::new(ErrorCode::Unsupported, t!("Decmpfs.UnsupportedType", type_name(ty)))
}

/// Opens the reader of a compressed file.
pub fn open(volume: &ApfsVolume, inode: &Inode) -> Result<Box<dyn DataReader>> {
    let attr = volume.read_xattr(inode.id, ATTR_NAME, 64 * 1024 * 1024)?.ok_or_else(|| corrupt(t!("Decmpfs.NoCompressionInfo")))?;
    let h = parse_header(&attr)?;
    // How older macOS versions marked a cloud-only file (now SF_DATALESS)
    if matches!(h.ty, 0x8000_0001 | 0x8000_0002) {
        return Err(ApfsError::content_not_on_disk());
    }
    if !is_supported(h.ty) {
        return Err(unsupported(h.ty));
    }
    // One size source: the shown size (file_size) takes the inode's; the reader works with the header's. If they differ, a
    // copy would silently be short or padded with zeros → the contradiction is corruption.
    if inode.has_uncompressed_size() && inode.uncompressed_size != h.uncompressed_size {
        return Err(corrupt(t!("Decmpfs.SizeMismatch", inode.uncompressed_size, h.uncompressed_size)));
    }
    if is_inline(h.ty) {
        return Ok(Box::new(MemoryReader(decode_inline(h, &attr)?)));
    }
    let fork = volume
        .open_xattr_stream(inode.id, RESOURCE_FORK_NAME)?
        .ok_or_else(|| corrupt(t!("Decmpfs.ResourceForkMissing")))?;
    Ok(Box::new(ResourceForkReader::new(h, fork)?))
}

/// Decodes inline data. The header's size is checked against the data BEFORE allocating: larger than the most bytes the
/// data can decode to means corrupt (a few hundred bytes of attribute must not allocate 64 MiB).
pub fn decode_inline(h: Header, attr: &[u8]) -> Result<Vec<u8>> {
    let src = &attr[HEADER_SIZE..];
    if h.uncompressed_size > inline_capacity(h.ty, src, h.uncompressed_size) {
        return Err(corrupt(t!("Decmpfs.InlineSizeExceedsData", h.uncompressed_size, src.len())));
    }
    if h.uncompressed_size > MAX_INLINE_SIZE {
        return Err(ApfsError::new(ErrorCode::Unsupported, t!("Decmpfs.InlineTooLarge", h.uncompressed_size)));
    }
    let mut data = vec![0u8; h.uncompressed_size as usize];
    decode_chunk(h.ty, src, &mut data)?;
    Ok(data)
}

/// The most bytes `src` can decode to with [`decode_chunk`] (only an upper bound; decoding still needs the full size).
/// Data marked uncompressed: its own size; deflate at most 1032:1 (258 bytes per 2 bits); LZVN at most 271 bytes per 2-byte
/// op; LZFSE block headers tell their decoded sizes (summed without decoding).
pub fn inline_capacity(ty: u32, src: &[u8], size: u64) -> u64 {
    let n = src.len() as u64;
    if n == 0 {
        return 0;
    }
    match ty {
        1 | 9 => n,
        3 => {
            if src[0] & 0x0F == 0x0F {
                n - 1
            } else {
                n * 1032
            }
        }
        7 => {
            if src[0] == 0x06 {
                n - 1
            } else {
                n * 136
            }
        }
        11 => {
            if n - 1 == size && src[0] != b'b' {
                n - 1
            } else {
                lzfse::declared_size(src)
            }
        }
        _ => 0,
    }
}

/// Decodes one piece (inline data or a resource fork block) to exactly `output.len()` bytes. Uncompressed markers: low
/// nibble 0xF of the first byte for zlib, 0x06 for LZVN, 0xCC for copy.
pub fn decode_chunk(ty: u32, src: &[u8], output: &mut [u8]) -> Result<()> {
    if output.is_empty() {
        return Ok(());
    }
    if src.is_empty() {
        return Err(corrupt(t!("Decmpfs.Empty")));
    }
    match ty {
        1 => copy_exact(src, output),
        9 | 10 => copy_exact(if src[0] == 0xCC && src.len() == output.len() + 1 { &src[1..] } else { src }, output),
        3 | 4 => {
            if src[0] & 0x0F == 0x0F {
                copy_exact(&src[1..], output)
            } else {
                inflate(src, output)
            }
        }
        7 | 8 => {
            if src[0] == 0x06 {
                return copy_exact(&src[1..], output);
            }
            if lzvn::decode(src, output)? != output.len() {
                return Err(corrupt(t!("Decmpfs.LzvnShort")));
            }
            Ok(())
        }
        11 | 12 => {
            if src.len() == output.len() + 1 && src[0] != b'b' {
                return copy_exact(&src[1..], output);
            }
            if lzfse::decode(src, output)? != output.len() {
                return Err(corrupt(t!("Decmpfs.LzfseShort")));
            }
            Ok(())
        }
        _ => Err(unsupported(ty)),
    }
}

fn copy_exact(src: &[u8], output: &mut [u8]) -> Result<()> {
    if src.len() < output.len() {
        return Err(corrupt(t!("Decmpfs.UncompressedShort")));
    }
    output.copy_from_slice(&src[..output.len()]);
    Ok(())
}

/// Decodes a zlib stream. The header is checked and skipped and the raw deflate decoded; the Adler-32 checksum is not
/// required (known to be missing in some Apple files). Decoding stops when the output is full.
fn inflate(src: &[u8], output: &mut [u8]) -> Result<()> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};
    if src.len() < 2 || src[0] & 0x0F != 8 || ((u32::from(src[0]) << 8) | u32::from(src[1])) % 31 != 0 {
        return Err(corrupt(t!("Zlib.InvalidHeader")));
    }
    let mut r = Box::<DecompressorOxide>::default();
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, _, done) = decompress(&mut r, &src[2..], output, 0, flags);
    match status {
        TINFLStatus::Done | TINFLStatus::HasMoreOutput | TINFLStatus::NeedsMoreInput | TINFLStatus::FailedCannotMakeProgress => {}
        bad => return Err(corrupt(t!("Zlib.Corrupt", format!("{bad:?}")))),
    }
    if done != output.len() {
        return Err(corrupt(t!("Zlib.Short")));
    }
    Ok(())
}

/// Decodes the resource fork's 64 KiB blocks on demand. The block table is read and checked on open; the last few
/// decoded blocks are cached (in a sequential read every block is decoded once).
struct ResourceForkReader {
    ty: u32,
    fork: Box<dyn DataReader>,
    blocks: Vec<(u64, u32)>,
    cache: LruCache<usize, Arc<Vec<u8>>>,
    available: u64,
    len: u64,
}

impl ResourceForkReader {
    fn new(h: Header, fork: Box<dyn DataReader>) -> Result<Self> {
        let bs = BLOCK_SIZE as u64;
        // Overflow-free round-up
        let num_blocks = h.uncompressed_size / bs + u64::from(h.uncompressed_size % bs != 0);
        if num_blocks > 1 << 26 {
            return Err(corrupt(t!("Decmpfs.InvalidFileSize")));
        }
        // The fork's really allocated part: the table and blocks must lie inside it (no large allocation from a size on disk)
        let available = match fork.covered_length() {
            Some(c) => fork.len().min(c),
            None => fork.len(),
        };
        let n = num_blocks as usize;
        let blocks = if h.ty == 4 { read_zlib_table(&*fork, n, available)? } else { read_offset_table(&*fork, n, available)? };
        Ok(Self { ty: h.ty, fork, blocks, cache: LruCache::new(8), available, len: h.uncompressed_size })
    }

    fn block(&self, index: usize) -> Result<Arc<Vec<u8>>> {
        self.cache.get_or_add(index, |&i| {
            let (off, size) = self.blocks[i];
            let out_len = (BLOCK_SIZE as u64).min(self.len - i as u64 * BLOCK_SIZE as u64) as usize;
            let mut output = vec![0u8; out_len];
            decode_chunk(self.ty, &read_fork(&*self.fork, off, size as usize, self.available)?, &mut output)?;
            Ok(Arc::new(output))
        })
    }
}

/// zlib resource fork: the classic resource fork header (big-endian), the block table at 0x100.
fn read_zlib_table(fork: &dyn DataReader, num_blocks: usize, available: u64) -> Result<Vec<(u64, u32)>> {
    let head = read_fork(fork, 0, 0x108, available)?;
    let data_offset = u32::from_be_bytes(head[..4].try_into().expect("4"));
    if data_offset != 0x100 {
        return Err(corrupt(t!("Zlib.InvalidForkHeader")));
    }
    let count = u32::from_le_bytes(head[0x104..0x108].try_into().expect("4"));
    if count as usize != num_blocks {
        return Err(corrupt(t!("Zlib.BlockCountMismatch")));
    }
    let table = read_fork(fork, 0x108, num_blocks * 8, available)?;
    (0..num_blocks)
        .map(|i| {
            let off = u32::from_le_bytes(table[i * 8..i * 8 + 4].try_into().expect("4"));
            let size = u32::from_le_bytes(table[i * 8 + 4..i * 8 + 8].try_into().expect("4"));
            validate(available, 0x104 + u64::from(off), size)
        })
        .collect()
}

/// LZVN/LZFSE/copy resource fork: (block count + 1) u32 offsets, the last one is the end of the fork.
fn read_offset_table(fork: &dyn DataReader, num_blocks: usize, available: u64) -> Result<Vec<(u64, u32)>> {
    let table = read_fork(fork, 0, (num_blocks + 1) * 4, available)?;
    let at = |i: usize| u32::from_le_bytes(table[i * 4..i * 4 + 4].try_into().expect("4"));
    let mut prev = at(0);
    if u64::from(prev) != (num_blocks as u64 + 1) * 4 {
        return Err(corrupt(t!("Decmpfs.InvalidBlockTable")));
    }
    let mut out = Vec::with_capacity(num_blocks);
    for i in 0..num_blocks {
        let next = at(i + 1);
        if next < prev {
            return Err(corrupt(t!("Decmpfs.BlockTableUnordered")));
        }
        out.push(validate(available, u64::from(prev), next - prev)?);
        prev = next;
    }
    Ok(out)
}

fn validate(available: u64, offset: u64, size: u32) -> Result<(u64, u32)> {
    if size == 0 || size as usize > BLOCK_SIZE * 2 || offset + u64::from(size) > available {
        return Err(corrupt(t!("Decmpfs.BlockOutsideFork")));
    }
    Ok((offset, size))
}

fn read_fork(fork: &dyn DataReader, offset: u64, length: usize, available: u64) -> Result<Vec<u8>> {
    // A corrupt table size must not allocate much memory (64 MiB ≈ 16 million blocks ≈ a 1 TB file; and the fork's
    // allocated part)
    if length > 64 * 1024 * 1024 || offset + length as u64 > available {
        return Err(corrupt(t!("Decmpfs.ForkShort")));
    }
    let mut buf = vec![0u8; length];
    if fork.read(offset, &mut buf)? != length {
        return Err(corrupt(t!("Decmpfs.ForkUnreadable")));
    }
    Ok(buf)
}

impl DataReader for ResourceForkReader {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let to_read = (buf.len() as u64).min(self.len - offset) as usize;
        let mut done = 0;
        while done < to_read {
            let pos = offset + done as u64;
            let index = (pos / BLOCK_SIZE as u64) as usize;
            let within = (pos % BLOCK_SIZE as u64) as usize;
            let block = self.block(index)?;
            if within >= block.len() {
                return Err(corrupt(t!("Decmpfs.ForkShort")));
            }
            let n = (block.len() - within).min(to_read - done);
            buf[done..done + n].copy_from_slice(&block[within..within + n]);
            done += n;
        }
        Ok(to_read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_types() {
        let mut out = [0u8; 3];
        decode_chunk(3, &[0xFF, b'a', b'b', b'c'], &mut out).unwrap();
        assert_eq!(&out, b"abc");
        decode_chunk(7, &[0x06, b'x', b'y', b'z'], &mut out).unwrap();
        assert_eq!(&out, b"xyz");
        // zlib of "hello" (python: zlib.compress(b"hello"))
        let z = [0x78, 0x9C, 0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00, 0x06, 0x2C, 0x02, 0x15];
        let mut h = [0u8; 5];
        decode_chunk(3, &z, &mut h).unwrap();
        assert_eq!(&h, b"hello");
        let mut long = [0u8; 6];
        assert!(decode_chunk(3, &z, &mut long).is_err());
        assert!(decode_chunk(5, &z, &mut h).is_err());
    }

    #[test]
    fn header_and_capacity() {
        let mut a = Vec::new();
        a.extend_from_slice(&MAGIC.to_le_bytes());
        a.extend_from_slice(&3u32.to_le_bytes());
        a.extend_from_slice(&1_000_000u64.to_le_bytes());
        a.extend_from_slice(&[0xFF, 1, 2]);
        let h = parse_header(&a).unwrap();
        assert_eq!(h.ty, 3);
        assert!(decode_inline(h, &a).is_err()); // 1 MB from 2 stored bytes
    }
}
