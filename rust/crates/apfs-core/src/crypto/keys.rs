//! The key chain of APFS software encryption (Apple File System Reference, "Encryption"): the container keybag
//! (nx_keylocker; AES-XTS with the container UUID) → the volume's VEK record and where its keybag is; the volume keybag
//! (AES-XTS with the volume UUID) → user/recovery key KEK records and the password hint.
//! Password → PBKDF2-HMAC-SHA256 → unwraps the KEK (RFC 3394) → the KEK unwraps the VEK → the VEK decrypts the volume
//! (AES-XTS-128).

use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::aes_key_unwrap;
use super::der::Der;
use super::xts::{AesXts, UNIT_SIZE, released};
use crate::container::ApfsContainer;
use crate::container::object_reader::DecryptBlock;
use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;
use crate::util::{bin, fletcher64};

pub const TAG_VOLUME_KEY: u16 = 2;
pub const TAG_VOLUME_UNLOCK_RECORDS: u16 = 3;
pub const TAG_PASSPHRASE_HINT: u16 = 4;

const CONTAINER_KEYBAG_TYPE: u32 = 0x6B65_7973; // 'keys'
const VOLUME_KEYBAG_TYPE: u32 = 0x7265_6373; // 'recs'
const MAX_KEYBAG_BLOCKS: u64 = 16;

/// The most unlock (KEK) records accepted in a volume's keybag. In practice 1–2 (user + recovery key; Mac measurement:
/// FileVault data volume 2, external disk volumes 1); 16 = ×8 headroom.
pub const MAX_UNLOCK_RECORDS: usize = 16;

/// Upper bound of the total PBKDF2 iterations of all KEK records in one unlock (= two full records at the per-record
/// bound). 10^8 ≈ 10 s here → worst case ≈ 20 s: fits the tray's 60 s unlock request together with the service's retry
/// wait. Real Mac volumes: 1 record, 100 000 iterations.
pub const MAX_TOTAL_ITERATIONS: u64 = 200_000_000;

const MAX_ITERATIONS: u64 = 100_000_000;

/// A keybag entry (keybag_entry_t).
#[derive(Debug, Clone)]
pub struct KeybagEntry {
    pub uuid: Uuid,
    pub tag: u16,
    pub data: Vec<u8>,
}

fn find(bag: &[KeybagEntry], tag: u16, uuid: Uuid) -> Option<&KeybagEntry> {
    bag.iter().find(|e| e.tag == tag && e.uuid == uuid)
}

/// The volume's password hint; `None` when there is none or it cannot be read.
pub fn password_hint(container: &ApfsContainer, volume_uuid: Uuid) -> Option<String> {
    let recs = load_volume_keybag(container, volume_uuid).ok()?;
    find(&recs, TAG_PASSPHRASE_HINT, volume_uuid).map(|h| bin::utf8z(&h.data))
}

/// Unwraps the volume's VEK (32 bytes: XTS key1 + key2) with the password. WrongPassword error on a wrong password.
/// `cancelled` is checked between records (the disk was removed): IoError when it says so.
pub fn unlock(container: &ApfsContainer, volume_uuid: Uuid, password: &str, cancelled: &dyn Fn() -> bool) -> Result<Zeroizing<Vec<u8>>> {
    let bag = load_container_keybag(container)?;
    let vek = find(&bag, TAG_VOLUME_KEY, volume_uuid)
        .ok_or_else(|| ApfsError::new(ErrorCode::Unsupported, t!("Crypto.VolumeKeyNotInContainer")))?;
    let recs = load_volume_keybag(container, volume_uuid)?;
    unlock_records(&recs, &vek.data, volume_uuid, password, cancelled)
}

/// Unwraps the VEK from the volume keybag's records (bounds: [`MAX_UNLOCK_RECORDS`], [`MAX_TOTAL_ITERATIONS`]).
pub fn unlock_records(
    recs: &[KeybagEntry],
    vek_blob: &[u8],
    volume_uuid: Uuid,
    password: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<Zeroizing<Vec<u8>>> {
    // Before the expensive PBKDF2: record count and total iterations (a corrupt or hostile keybag must not run for hours).
    // An unreadable record fails when its turn comes (an earlier record that opens the password still succeeds).
    let mut keks: Vec<Result<KekRecord>> = Vec::new();
    let mut total: u64 = 0;
    for rec in recs.iter().filter(|r| r.tag == TAG_VOLUME_UNLOCK_RECORDS) {
        if keks.len() == MAX_UNLOCK_RECORDS {
            let n = recs.iter().filter(|e| e.tag == TAG_VOLUME_UNLOCK_RECORDS).count();
            return Err(ApfsError::corrupt(t!("Crypto.TooManyUnlockRecords", n, MAX_UNLOCK_RECORDS)));
        }
        match parse_kek(&rec.data) {
            Ok(k) => {
                total += k.iterations;
                keks.push(Ok(k));
            }
            Err(e) if e.code == ErrorCode::IoError => return Err(e),
            Err(e) => keks.push(Err(e)),
        }
    }
    if total > MAX_TOTAL_ITERATIONS {
        return Err(ApfsError::corrupt(t!("Crypto.IterationBudget", total, MAX_TOTAL_ITERATIONS)));
    }

    let pw = Zeroizing::new(password.as_bytes().to_vec());
    for rec in keks {
        if cancelled() {
            return Err(ApfsError::new(ErrorCode::IoError, t!("Crypto.UnlockCancelled")));
        }
        let rec = rec?;
        let Some(kek) = try_unwrap_kek(&rec, &pw) else { continue };
        if let Some(vek) = unwrap_vek(vek_blob, &kek)? {
            return Ok(vek);
        }
    }
    let hint = find(recs, TAG_PASSPHRASE_HINT, volume_uuid).map(|h| bin::utf8z(&h.data));
    Err(ApfsError::new(ErrorCode::WrongPassword, hint.map(|h| t!("Crypto.PasswordHint", h))))
}

// ---- Keybags ----

pub fn load_container_keybag(container: &ApfsContainer) -> Result<Vec<KeybagEntry>> {
    let sb = container.superblock();
    if sb.keylocker_start == 0 || sb.keylocker_block_count == 0 {
        return Err(ApfsError::new(ErrorCode::Unsupported, t!("Crypto.NoKeybag")));
    }
    load_keybag(container, sb.keylocker_start, sb.keylocker_block_count, sb.uuid, CONTAINER_KEYBAG_TYPE)
}

pub fn load_volume_keybag(container: &ApfsContainer, volume_uuid: Uuid) -> Result<Vec<KeybagEntry>> {
    let bag = load_container_keybag(container)?;
    let loc = find(&bag, TAG_VOLUME_UNLOCK_RECORDS, volume_uuid)
        .filter(|e| e.data.len() >= 16)
        .ok_or_else(|| ApfsError::new(ErrorCode::Unsupported, t!("Crypto.NoUnlockRecords")))?;
    load_keybag(container, bin::u64(&loc.data, 0)?, bin::u64(&loc.data, 8)?, volume_uuid, VOLUME_KEYBAG_TYPE)
}

/// Reads the keybag blocks; when encrypted, decrypts them with AES-XTS keyed (uuid, uuid), then checks checksum and type.
fn load_keybag(container: &ApfsContainer, start: u64, count: u64, uuid: Uuid, ty: u32) -> Result<Vec<KeybagEntry>> {
    let reader = container.reader();
    let bc = reader.block_count();
    if count == 0 || count > MAX_KEYBAG_BLOCKS || start >= bc || start + count > bc {
        return Err(ApfsError::corrupt(t!("Crypto.KeybagLocationInvalid")));
    }
    let bs = container.block_size() as usize;
    let mut data = Zeroizing::new(vec![0u8; count as usize * bs]);
    for i in 0..count as usize {
        data[i * bs..(i + 1) * bs].copy_from_slice(&reader.read_block(start + i as u64)?);
    }

    if bin::u32(&data, 24)? != ty {
        let key = uuid.as_bytes();
        let xts = AesXts::new(key, key)?;
        xts.decrypt_units(&mut data, start * (bs / UNIT_SIZE) as u64)?;
    }
    for i in 0..count as usize {
        if !fletcher64::verify(&data[i * bs..(i + 1) * bs]) {
            return Err(ApfsError::new(ErrorCode::ChecksumMismatch, t!("Crypto.KeybagCorrupt")));
        }
    }
    if bin::u32(&data, 24)? != ty {
        return Err(ApfsError::corrupt(t!("Crypto.KeybagUnexpectedType")));
    }

    // kb_locker_t: version, entry count, byte count, 8 bytes padding; entries aligned to 16 bytes
    let nkeys = bin::u16(&data, 34)?;
    let mut entries = Vec::with_capacity(usize::from(nkeys));
    let mut pos = 48usize;
    for _ in 0..nkeys {
        let id = bin::uuid(&data, pos)?;
        let tag = bin::u16(&data, pos + 16)?;
        let len = usize::from(bin::u16(&data, pos + 18)?);
        entries.push(KeybagEntry { uuid: id, tag, data: bin::slice(&data, pos + 24, len)?.to_vec() });
        pos += (24 + len + 15) & !15;
    }
    Ok(entries)
}

// ---- KEK / VEK records (DER) ----

/// Common header: SEQUENCE { [0] version, [1] HMAC, [2] salt, [3] { [0], [1] uuid, [2] info(flags), ... } }.
fn parse_header<'a>(inner: &mut Der<'a>) -> Result<(&'a [u8], u32)> {
    inner.read(0x80)?;
    let uuid = inner.read(0x81)?;
    let info = inner.read(0x82)?;
    let flags = if info.len() >= 4 { u32::from_le_bytes(info[..4].try_into().expect("4")) } else { 0 };
    Ok((uuid, flags))
}

fn open_blob(blob: &[u8]) -> Result<&[u8]> {
    let mut outer = Der::new(blob);
    let mut seq = Der::new(outer.read(0x30)?);
    seq.read(0x80)?;
    seq.read(0x81)?; // HMAC (not verified: known not to match in some Apple records; RFC 3394 checks key integrity)
    seq.read(0x82)?;
    seq.read(0xA3)
}

pub struct KekRecord {
    pub wrapped: Vec<u8>,
    pub iterations: u64,
    pub salt: Vec<u8>,
    pub aes128: bool,
}

pub fn parse_kek(blob: &[u8]) -> Result<KekRecord> {
    let mut inner = Der::new(open_blob(blob)?);
    let (_, flags) = parse_header(&mut inner)?;
    let wrapped = inner.read(0x83)?.to_vec();
    let iterations = Der::to_uint(inner.read(0x84)?)?;
    let salt = inner.read(0x85)?.to_vec();
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(ApfsError::corrupt(t!("Crypto.KekIterationsInvalid")));
    }
    Ok(KekRecord { wrapped, iterations, salt, aes128: flags & 2 != 0 })
}

fn try_unwrap_kek(rec: &KekRecord, password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut dk = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password, &rec.salt, rec.iterations as u32, &mut *dk);
    let r = if rec.aes128 {
        aes_key_unwrap(&dk[..16], &rec.wrapped[..rec.wrapped.len().min(24)])
    } else {
        aes_key_unwrap(&*dk, &rec.wrapped)
    };
    r.map(Zeroizing::new)
}

fn unwrap_vek(blob: &[u8], kek: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let mut inner = Der::new(open_blob(blob)?);
    let (uuid, flags) = parse_header(&mut inner)?;
    let wrapped = inner.read(0x83)?;
    if flags & 2 != 0 {
        // 128-bit VEK: the second half is the first 16 bytes of SHA256(VEK || the record's uuid)
        let Some(vek16) = aes_key_unwrap(kek, &wrapped[..wrapped.len().min(24)]).map(Zeroizing::new) else {
            return Ok(None);
        };
        if vek16.len() != 16 {
            return Err(vek_length(vek16.len(), 16));
        }
        let mut full = Zeroizing::new(vec![0u8; 32]);
        full[..16].copy_from_slice(&vek16);
        let mut h = Sha256::new();
        h.update(&*vek16);
        h.update(uuid);
        let mut hash = h.finalize();
        full[16..].copy_from_slice(&hash[..16]);
        hash.as_mut_slice().zeroize();
        return Ok(Some(full));
    }
    match aes_key_unwrap(kek, wrapped).map(Zeroizing::new) {
        Some(v) if v.len() != 32 => Err(vek_length(v.len(), 32)),
        other => Ok(other),
    }
}

/// The password is right but the volume key has an unexpected length: an unsupported key type (not a misleading message).
fn vek_length(length: usize, expected: usize) -> ApfsError {
    ApfsError::new(ErrorCode::Unsupported, t!("Crypto.VekLengthUnsupported", length, expected))
}

// ---- VolumeKey / VolumeCrypto ----

static LIVE_KEYS: AtomicIsize = AtomicIsize::new(0);
static LIVE_CRYPTO: AtomicIsize = AtomicIsize::new(0);

/// An unlocked volume's key (VEK). The copy kept in memory to reopen the volume without asking for the password again
/// (after enabling/disabling writing); dropping it zeroes the bytes. Never written to the log or to disk.
pub struct VolumeKey {
    volume_uuid: Uuid,
    vek: Zeroizing<Vec<u8>>,
}

impl VolumeKey {
    fn from_vek(volume_uuid: Uuid, vek: Zeroizing<Vec<u8>>) -> Result<Self> {
        if vek.len() != 32 {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Crypto.VekLength")));
        }
        LIVE_KEYS.fetch_add(1, Ordering::SeqCst);
        Ok(Self { volume_uuid, vek })
    }

    /// Diagnostics: keys created in this process and not yet dropped. The service's development mode logs it after the
    /// unlock ↔ eject race: no key may remain in memory.
    pub fn live_count() -> isize {
        LIVE_KEYS.load(Ordering::SeqCst)
    }

    pub fn volume_uuid(&self) -> Uuid {
        self.volume_uuid
    }

    /// Unwraps the volume's key with the password (WrongPassword error with the hint when wrong). `cancelled`: stop
    /// between records when the disk is released (IoError).
    pub fn unlock(container: &ApfsContainer, volume_uuid: Uuid, password: &str, cancelled: &dyn Fn() -> bool) -> Result<Self> {
        Self::from_vek(volume_uuid, unlock(container, volume_uuid, password, cancelled)?)
    }

    /// For tests and tools: a key with a copy of the given VEK bytes.
    pub fn from_bytes(volume_uuid: Uuid, vek: &[u8]) -> Result<Self> {
        Self::from_vek(volume_uuid, Zeroizing::new(vek.to_vec()))
    }

    /// A crypto object for this key (it takes its own copy of the VEK).
    pub fn create_crypto(&self, block_size: u32) -> Result<VolumeCrypto> {
        VolumeCrypto::new(&self.vek, block_size)
    }
}

impl Clone for VolumeKey {
    /// An independent copy (dropped separately).
    fn clone(&self) -> Self {
        LIVE_KEYS.fetch_add(1, Ordering::SeqCst);
        Self { volume_uuid: self.volume_uuid, vek: self.vek.clone() }
    }
}

impl Drop for VolumeKey {
    fn drop(&mut self) {
        LIVE_KEYS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl std::fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeKey").field("volume_uuid", &self.volume_uuid).finish_non_exhaustive()
    }
}

/// An unlocked volume's decryptor (AES-XTS-128 with the VEK); its encryptor in a write session. [`release`](Self::release)
/// drops the AES keys derived from the VEK (1.9.1): after it, encrypted nodes and data can no longer be read.
pub struct VolumeCrypto {
    xts: RwLock<Option<AesXts>>,
    units_per_block: u64,
    released: AtomicBool,
}

impl VolumeCrypto {
    pub fn new(vek: &[u8], block_size: u32) -> Result<Self> {
        if vek.len() != 32 {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Crypto.VekLength")));
        }
        let xts = AesXts::new(&vek[..16], &vek[16..32])?;
        LIVE_CRYPTO.fetch_add(1, Ordering::SeqCst);
        Ok(Self { xts: RwLock::new(Some(xts)), units_per_block: u64::from(block_size) / UNIT_SIZE as u64, released: AtomicBool::new(false) })
    }

    /// Diagnostics: crypto objects created in this process and not yet released.
    pub fn live_count() -> isize {
        LIVE_CRYPTO.load(Ordering::SeqCst)
    }

    fn with(&self, f: impl FnOnce(&AesXts) -> Result<()>) -> Result<()> {
        let g = self.xts.read().unwrap_or_else(|e| e.into_inner());
        match g.as_ref() {
            Some(x) => f(x),
            None => Err(released()),
        }
    }

    /// Metadata block (fs-tree node): tweak = physical block × (block / 512) + unit.
    pub fn decrypt_block(&self, block: &mut [u8], paddr: u64) -> Result<()> {
        self.with(|x| x.decrypt_units(block, paddr * self.units_per_block))
    }

    /// File data: tweak = crypto_id × (block / 512) + 512-byte unit index from the extent start. `data` starts at unit
    /// `unit_index` of the extent and is a multiple of 512.
    pub fn decrypt_data(&self, data: &mut [u8], crypto_id: u64, unit_index: u64) -> Result<()> {
        self.with(|x| x.decrypt_units(data, crypto_id.wrapping_mul(self.units_per_block).wrapping_add(unit_index)))
    }

    /// Encrypts a metadata block (its checksum was taken over the plain text).
    pub fn encrypt_block(&self, block: &mut [u8], paddr: u64) -> Result<()> {
        self.with(|x| x.encrypt_units(block, paddr * self.units_per_block))
    }

    /// Encrypts file data (same tweak as [`decrypt_data`](Self::decrypt_data)).
    pub fn encrypt_data(&self, data: &mut [u8], crypto_id: u64, unit_index: u64) -> Result<()> {
        self.with(|x| x.encrypt_units(data, crypto_id.wrapping_mul(self.units_per_block).wrapping_add(unit_index)))
    }

    /// Drops the AES keys. Several calls are harmless.
    pub fn release(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.xts.write().unwrap_or_else(|e| e.into_inner()) = None;
        LIVE_CRYPTO.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Drop for VolumeCrypto {
    fn drop(&mut self) {
        self.release();
    }
}

impl DecryptBlock for VolumeCrypto {
    fn decrypt_block(&self, block: &mut [u8], paddr: u64) -> Result<()> {
        VolumeCrypto::decrypt_block(self, block, paddr)
    }
}
