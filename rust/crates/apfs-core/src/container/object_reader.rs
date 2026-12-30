//! Block and object reader. Every metadata object is checked for checksum, type and bounds. Validated objects are kept in
//! a bounded cache (objects never change: the disk is opened read-only).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use super::constants::{MAX_BLOCK_SIZE, MIN_BLOCK_SIZE, OBJECT_TYPE_MASK};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::io::BlockDevice;
use crate::t;
use crate::util::lru::LruCache;
use crate::util::{bin, fletcher64};

/// A block of a validated object, shared between the cache and its readers.
pub type Block = Arc<[u8]>;

/// Decrypts a metadata block in place (an encrypted volume's tree nodes). Implemented by the volume's crypto.
pub trait DecryptBlock: Send + Sync {
    fn decrypt_block(&self, block: &mut [u8], paddr: u64) -> Result<()>;
}

struct Ahead {
    block: Box<[u8]>,
    /// The next read is the last one: it takes the block out.
    last_read: bool,
}

pub struct ObjectReader {
    device: Arc<dyn BlockDevice>,
    block_size: u32,
    block_count: u64,
    cache: LruCache<u64, Block>,
    /// Raw blocks read ahead in bulk ([`prefetch`](Self::prefetch)), until [`end_prefetch`](Self::end_prefetch).
    ahead: RwLock<HashMap<u64, Ahead>>,
}

/// Longest gap (bytes) read along between two wanted blocks: on a hard disk that costs less than another jump.
const PREFETCH_GAP: u64 = 256 << 10;
const PREFETCH_RUN: u64 = 4 << 20;
/// Failed runs after which a prefetch gives up (one bad place may lie in a gap nobody needs).
const PREFETCH_FAILURES: u32 = 2;

impl ObjectReader {
    pub const DEFAULT_CACHE_BLOCKS: u64 = 4096;

    pub fn new(device: Arc<dyn BlockDevice>, block_size: u32) -> Result<Self> {
        Self::with_cache(device, block_size, Self::DEFAULT_CACHE_BLOCKS)
    }

    pub fn with_cache(device: Arc<dyn BlockDevice>, block_size: u32, cache_blocks: u64) -> Result<Self> {
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
            return Err(ApfsError::corrupt(t!("Object.InvalidBlockSize", block_size)));
        }
        let block_count = device.len() / u64::from(block_size);
        Ok(Self { device, block_size, block_count, cache: LruCache::new(cache_blocks), ahead: RwLock::default() })
    }

    pub fn device(&self) -> &Arc<dyn BlockDevice> {
        &self.device
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn block_count(&self) -> u64 {
        self.block_count
    }

    /// Reads a raw block (no checksum check). For file data and scans.
    pub fn read_block(&self, paddr: u64) -> Result<Vec<u8>> {
        if paddr >= self.block_count {
            return Err(ApfsError::corrupt(t!("Object.BlockOutsideDisk", paddr)));
        }
        let last_read = match self.ahead.read().unwrap_or_else(|e| e.into_inner()).get(&paddr) {
            Some(a) if !a.last_read => return Ok(a.block.to_vec()),
            Some(_) => true,
            None => false,
        };
        if last_read && let Some(a) = self.ahead.write().unwrap_or_else(|e| e.into_inner()).remove(&paddr) {
            return Ok(a.block.into_vec());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        self.device.read(paddr * u64::from(self.block_size), &mut buf)?;
        Ok(buf)
    }

    /// Reads these blocks in the order of the disk, neighbours together, and keeps them in memory for the reads to come (at
    /// most `max_blocks` in all): a full check visits its blocks in tree order, one jump of the disk's head each, which
    /// takes hours on a hard disk. Nothing is validated here; addresses outside the disk and unreadable places are left to
    /// the real read. `progress` gets the share done (0–1).
    pub fn prefetch(&self, mut wanted: Vec<u64>, max_blocks: usize, progress: &mut dyn FnMut(f32)) -> Result<()> {
        let bs = u64::from(self.block_size);
        wanted.sort_unstable();
        wanted.dedup();
        {
            let have = self.ahead.read().unwrap_or_else(|e| e.into_inner());
            wanted.retain(|b| *b < self.block_count && !have.contains_key(b));
            wanted.truncate(max_blocks.saturating_sub(have.len()));
        }
        let mut buf = Vec::new();
        let (mut i, mut failures) = (0, 0);
        while i < wanted.len() {
            let first = wanted[i];
            let mut end = i + 1;
            while end < wanted.len()
                && (wanted[end] - wanted[end - 1] - 1) * bs <= PREFETCH_GAP
                && (wanted[end] - first + 1) * bs <= PREFETCH_RUN
            {
                end += 1;
            }
            buf.resize(((wanted[end - 1] - first + 1) * bs) as usize, 0);
            match self.device.read(first * bs, &mut buf) {
                Ok(()) => {
                    let mut have = self.ahead.write().unwrap_or_else(|e| e.into_inner());
                    for &b in &wanted[i..end] {
                        let at = ((b - first) * bs) as usize;
                        have.insert(b, Ahead { block: buf[at..at + bs as usize].into(), last_read: false });
                    }
                }
                Err(e) => {
                    failures += 1;
                    if failures >= PREFETCH_FAILURES {
                        return Err(e);
                    }
                }
            }
            i = end;
            progress(i as f32 / wanted.len() as f32);
        }
        Ok(())
    }

    /// These blocks of [`prefetch`](Self::prefetch) will be read once more: each is freed as that happens.
    pub fn free_ahead_as_read(&self, blocks: impl Iterator<Item = u64>) {
        let mut have = self.ahead.write().unwrap_or_else(|e| e.into_inner());
        for b in blocks {
            if let Some(a) = have.get_mut(&b) {
                a.last_read = true;
            }
        }
    }

    /// Frees what [`prefetch`](Self::prefetch) holds.
    pub fn end_prefetch(&self) {
        *self.ahead.write().unwrap_or_else(|e| e.into_inner()) = HashMap::new();
    }

    /// Reads consecutive blocks (for file data).
    pub fn read_blocks(&self, paddr: u64, byte_offset_in_block: u64, buf: &mut [u8]) -> Result<()> {
        if paddr >= self.block_count {
            return Err(ApfsError::corrupt(t!("Object.BlockOutsideDisk", paddr)));
        }
        self.device.read(paddr * u64::from(self.block_size) + byte_offset_in_block, buf)
    }

    /// Reads and validates an object. When `expected_type` is non-zero the object type must match; when `expected_oid` is
    /// non-zero the oid must match.
    pub fn read_object(
        &self,
        paddr: u64,
        expected_type: u32,
        expected_oid: u64,
        decrypt: Option<&dyn DecryptBlock>,
    ) -> Result<Block> {
        if let Some(cached) = self.cache.get(&paddr) {
            validate(&cached, paddr, expected_type, expected_oid, false)?;
            return Ok(cached);
        }
        let mut block = self.read_block(paddr)?;
        // Encrypted node: the checksum is computed over the plain text, so decrypt FIRST, THEN validate.
        if let Some(d) = decrypt {
            d.decrypt_block(&mut block, paddr)?;
        }
        validate(&block, paddr, expected_type, expected_oid, true)?;
        let block: Block = block.into();
        self.cache.add(paddr, block.clone());
        Ok(block)
    }

    /// Validated read that bypasses the cache (one-off work such as the checkpoint scan). `None` when the block does not
    /// verify or has another type.
    pub fn try_read_valid_object(&self, paddr: u64, expected_type: u32) -> Result<Option<Vec<u8>>> {
        let block = self.read_block(paddr)?;
        if !fletcher64::verify(&block) {
            return Ok(None);
        }
        if expected_type != 0 && bin::u32(&block, 24)? & OBJECT_TYPE_MASK != expected_type {
            return Ok(None);
        }
        Ok(Some(block))
    }

    /// Drops a cached block (the write session's view after it rewrites a block in place).
    pub fn forget(&self, paddr: u64) {
        self.cache.remove(&paddr);
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }
}

fn validate(block: &[u8], paddr: u64, expected_type: u32, expected_oid: u64, checksum: bool) -> Result<()> {
    if checksum && !fletcher64::verify(block) {
        return Err(ApfsError::new(ErrorCode::ChecksumMismatch, t!("Object.Block", paddr)));
    }
    let ty = bin::u32(block, 24)? & OBJECT_TYPE_MASK;
    if expected_type != 0 && ty != expected_type {
        return Err(ApfsError::corrupt(t!("Object.TypeMismatch", paddr, expected_type, ty)));
    }
    if expected_oid != 0 && bin::u64(block, 8)? != expected_oid {
        return Err(ApfsError::corrupt(t!("Object.OidMismatch", paddr)));
    }
    Ok(())
}
