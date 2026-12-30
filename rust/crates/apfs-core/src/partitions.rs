//! Finds the APFS partitions of a device from its GPT. Without a partition table the whole device is taken as the
//! container.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use uuid::{Uuid, uuid};

use crate::container::constants::{MIN_BLOCK_SIZE, NX_MAGIC};
use crate::error::{ApfsError, ErrorCode, Result};
use crate::io::BlockDevice;
use crate::util::bin;
use crate::{t, u};

/// Where an APFS container lies on a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsPartition {
    pub offset: u64,
    pub length: u64,
    pub index: u32,
    pub description: String,
    /// Overlaps a NON-APFS entry of the GPT (1.9.1): a corrupt table. The partition is not hidden (it must not be cut off
    /// from the user's data) and opens read-only; it is never opened for writing (the writer could write into the other
    /// partition's data).
    pub overlaps_other: bool,
}

pub const APFS_PARTITION_TYPE: Uuid = uuid!("7C3457EF-0000-11AA-AA11-00306543ECAC");

const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// The largest entry table: the largest table of the previous bound (1024 entries × 4096 bytes). A valid GPT with more
/// than 1024 entries is now read (a non-APFS disk like that must not be called "unreadable"); a larger table is corrupt.
const MAX_TABLE_BYTES: u64 = 4 << 20;
const MAX_APFS_PARTITIONS: usize = 1024;

/// CRC-32 (IEEE 802.3, reflected 0xEDB88320; initial and final XOR 0xFFFFFFFF): the checksum of the GPT header and entry
/// table. Do NOT confuse with the CRC-32C (Castagnoli) of APFS's name hash.
pub fn gpt_crc32(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        t
    });
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// The first read error seen while probing; rethrown when no path works.
type ReadError = Option<ApfsError>;

pub fn find_apfs_partitions(device: &dyn BlockDevice) -> Result<Vec<ApfsPartition>> {
    // Directly an APFS container (an image without a partition table)?
    if looks_like_container(device, 0)? {
        return Ok(vec![ApfsPartition {
            offset: 0,
            length: device.len(),
            index: 0,
            description: u!("Partition.Unpartitioned"),
            overlaps_other: false,
        }]);
    }

    // The GPT header is at LBA 1; the sector size may be 512 or 4096.
    let mut protective_mbr: Option<bool> = None;
    let mut read_error: ReadError = None;
    let mut problem: Option<String> = None;
    let mut sectors = vec![device.sector_size() as u64];
    for s in [512u64, 4096] {
        if !sectors.contains(&s) {
            sectors.push(s);
        }
    }
    for sector in sectors {
        if device.len() < sector * 2 {
            continue;
        }
        let mut primary = vec![0u8; sector as usize];
        let has_primary = try_read(device, sector, &mut primary, &mut read_error)? && has_gpt_signature(&primary);
        // Without the primary signature, do not use a stale GPT backup left on disks converted to MBR.
        if !has_primary {
            let pm = match protective_mbr {
                Some(v) => v,
                None => {
                    let v = has_protective_mbr(device, &mut read_error)?;
                    protective_mbr = Some(v);
                    v
                }
            };
            if !pm {
                continue;
            }
        }
        let mut candidate_problem = None;
        let parts = parse_gpt(device, has_primary.then_some(&primary[..]), sector, &mut read_error, &mut candidate_problem)?;
        if let Some(p) = parts {
            return Ok(p);
        }
        if problem.is_none() {
            problem = candidate_problem;
        }
    }
    if let Some(e) = read_error {
        return Err(e);
    }
    if let Some(p) = problem {
        return Err(ApfsError::corrupt(p));
    }
    Ok(vec![])
}

/// Identity of the device's APFS containers: partition position/size + SHA-256 of the first 4 KiB (block 0) of each.
/// While mounted, only the write session's close writes block 0 (macOS is not attached); the service calls this after it
/// releases the disk and refreshes the identity when it mounts again. It changes when another program formats the disk or
/// writes an image over it (even a backup with the same UUID). Empty when there is no APFS.
pub fn fingerprint(device: &dyn BlockDevice) -> Result<String> {
    let mut s = String::new();
    for p in find_apfs_partitions(device)? {
        let mut head = vec![0u8; u64::from(MIN_BLOCK_SIZE).min(p.length) as usize];
        device.read(p.offset, &mut head)?;
        let hash = Sha256::digest(&head);
        let _ = write!(s, "{}+{}:", p.offset, p.length);
        for b in hash {
            let _ = write!(s, "{b:02X}");
        }
        s.push(';');
    }
    Ok(s)
}

/// Is there an NXSB superblock at this position?
pub fn looks_like_container(device: &dyn BlockDevice, offset: u64) -> Result<bool> {
    if device.len() < offset.saturating_add(u64::from(MIN_BLOCK_SIZE)) {
        return Ok(false);
    }
    let mut head = [0u8; 40];
    device.read(offset, &mut head)?;
    Ok(bin::u32(&head, 32)? == NX_MAGIC)
}

fn has_gpt_signature(header: &[u8]) -> bool {
    header.len() >= 8 && &header[..8] == GPT_SIGNATURE
}

fn has_protective_mbr(device: &dyn BlockDevice, read_error: &mut ReadError) -> Result<bool> {
    let mut mbr = [0u8; 512];
    if !try_read(device, 0, &mut mbr, read_error)? || bin::u16(&mbr, 510)? != 0xAA55 {
        return Ok(false);
    }
    for off in (446..510).step_by(16) {
        if mbr[off + 4] == 0xEE && bin::u32(&mbr, off + 8)? == 1 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads; an I/O error is recorded (the first one) and gives `false`, any other error escapes.
fn try_read(device: &dyn BlockDevice, offset: u64, buf: &mut [u8], read_error: &mut ReadError) -> Result<bool> {
    match device.read(offset, buf) {
        Ok(()) => Ok(true),
        Err(e) if e.code == ErrorCode::IoError => {
            if read_error.is_none() {
                *read_error = Some(e);
            }
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Validates the GPT like Windows/macOS: header size, header CRC, its own position, the usable range (FirstUsable ≥ 2),
/// the place of the entry table (primary: before FirstUsable; backup: between LastUsable and the backup header) and its
/// CRC. When the primary header is valid the backup is never looked at. When the primary is invalid, unreadable or
/// unsigned (in that last case only with a protective MBR; the caller checks) the backup header is used (the primary's
/// AlternateLBA when inside the disk, else the last sector); `None` if neither works. `problem` is set only when a GPT
/// signature was seen. LastUsable vs. the disk end is deliberately NOT checked (a truncated image must still open); entries
/// beyond the disk are skipped by `parse_entries`.
fn parse_gpt(
    device: &dyn BlockDevice,
    primary: Option<&[u8]>,
    sector: u64,
    read_error: &mut ReadError,
    problem: &mut Option<String>,
) -> Result<Option<Vec<ApfsPartition>>> {
    let sectors = device.len() / sector;
    if let Some(primary) = primary {
        match try_read_table(device, primary, sector, 1, read_error)? {
            Ok(table) => return parse_entries(device, primary, &table, sector).map(Some),
            Err(p) => *problem = Some(p),
        }
    }

    let alt = match primary {
        Some(p) => bin::u64(p, 32)?,
        None => 0,
    };
    let backup_lba = if alt > 1 && alt < sectors { alt } else { sectors - 1 };
    let mut lbas = vec![backup_lba];
    if sectors - 1 != backup_lba {
        lbas.push(sectors - 1);
    }
    for lba in lbas {
        if lba <= 1 {
            continue;
        }
        let mut backup = vec![0u8; sector as usize];
        if !try_read(device, lba * sector, &mut backup, read_error)? || !has_gpt_signature(&backup) {
            continue;
        }
        if let Ok(table) = try_read_table(device, &backup, sector, lba, read_error)? {
            return parse_entries(device, &backup, &table, sector).map(Some);
        }
        if problem.is_none() {
            *problem = Some(t!("Partition.GptHeaderInvalid"));
        }
    }
    Ok(None)
}

/// Validates the header and reads the entry table; `Ok(Err(reason))` when it is invalid.
fn try_read_table(
    device: &dyn BlockDevice,
    header: &[u8],
    sector: u64,
    expected_lba: u64,
    read_error: &mut ReadError,
) -> Result<std::result::Result<Vec<u8>, String>> {
    let invalid = || Ok(Err(t!("Partition.GptHeaderInvalid")));
    let sectors = device.len() / sector;
    let header_size = bin::u32(header, 12)?;
    if header_size < 92 || u64::from(header_size) > sector {
        return invalid();
    }
    let mut copy = header[..header_size as usize].to_vec();
    let header_crc = bin::u32(&copy, 16)?;
    copy[16..20].fill(0);
    if gpt_crc32(&copy) != header_crc {
        return invalid();
    }
    if bin::u64(header, 24)? != expected_lba {
        return invalid();
    }
    let (first_usable, last_usable) = (bin::u64(header, 40)?, bin::u64(header, 48)?);
    if first_usable < 2 || first_usable > last_usable {
        return invalid();
    }

    let entries_lba = bin::u64(header, 72)?;
    let count = bin::u32(header, 80)?;
    let entry_size = bin::u32(header, 84)?;
    if !(128..=4096).contains(&entry_size)
        || entry_size % 8 != 0
        || count == 0
        || u64::from(count) * u64::from(entry_size) > MAX_TABLE_BYTES
    {
        return invalid();
    }

    let table_len = u64::from(count) * u64::from(entry_size); // ≤ 4 MiB
    let table_sectors = table_len.div_ceil(sector);
    if entries_lba < 2 || entries_lba >= sectors || table_sectors > sectors - entries_lba {
        return Ok(Err(t!("Partition.GptOutsideDisk")));
    }
    let table_end = entries_lba + table_sectors;
    let misplaced = if expected_lba == 1 {
        table_end > first_usable
    } else {
        entries_lba <= last_usable || table_end > expected_lba
    };
    if misplaced {
        return invalid();
    }

    let mut entries = vec![0u8; table_len as usize];
    if !try_read(device, entries_lba * sector, &mut entries, read_error)? || gpt_crc32(&entries) != bin::u32(header, 88)? {
        return invalid();
    }
    Ok(Ok(entries))
}

fn parse_entries(device: &dyn BlockDevice, header: &[u8], table: &[u8], sector: u64) -> Result<Vec<ApfsPartition>> {
    let count = bin::u32(header, 80)? as usize;
    let entry_size = bin::u32(header, 84)? as usize;
    let (first_usable, last_usable) = (bin::u64(header, 40)?, bin::u64(header, 48)?);
    let sectors = device.len() / sector;
    let entry = |i: usize| &table[i * entry_size..(i + 1) * entry_size];
    let type_of = |e: &[u8]| Uuid::from_bytes_le(e[..16].try_into().expect("16 bytes"));

    let mut result = Vec::new();
    let mut taken: Vec<(u64, u64)> = Vec::new();
    // Ranges of non-APFS entries (except empty type and reversed ranges; including those outside the usable area: a
    // corrupt table)
    let mut others: Vec<(u64, u64)> = Vec::new();
    for i in 0..count {
        let e = entry(i);
        let ty = type_of(e);
        if ty.is_nil() || ty == APFS_PARTITION_TYPE {
            continue;
        }
        let (f, l) = (bin::u64(e, 32)?, bin::u64(e, 40)?);
        if f <= l {
            others.push((f, l));
        }
    }
    // At most 1024 APFS partitions: a table with many entries must not blow up the overlap check (n²) or the service's
    // per-partition work; real disks have a few APFS partitions
    for i in 0..count {
        if result.len() >= MAX_APFS_PARTITIONS {
            break;
        }
        let e = entry(i);
        if type_of(e) != APFS_PARTITION_TYPE {
            continue;
        }
        let (first, last) = (bin::u64(e, 32)?, bin::u64(e, 40)?);
        // Overflow-free: compared with the usable range and sector count first, multiplied after (outside the range,
        // beyond the disk or reversed: skip; the writer must not overwrite GPT structures)
        if first < first_usable || last < first || last > last_usable || last >= sectors {
            continue;
        }
        // An entry overlapping an earlier APFS entry (a copy or partly on top) is skipped, only the first is taken: the same
        // container must not become two partitions allocating from one space manager in two write sessions (1.8.1)
        if taken.iter().any(|t| first <= t.1 && t.0 <= last) {
            continue;
        }
        taken.push((first, last));
        let units: Vec<u16> = e[56..128].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let name = String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned();
        let overlaps = others.iter().any(|o| first <= o.1 && o.0 <= last);
        result.push(ApfsPartition {
            offset: first * sector,
            length: (last - first + 1) * sector,
            index: (i + 1) as u32,
            description: if name.is_empty() { u!("Partition.Numbered", i + 1) } else { name },
            overlaps_other: overlaps,
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_value() {
        assert_eq!(gpt_crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn partition_type_bytes() {
        // On disk the GUID is mixed-endian: the first three fields little-endian.
        let disk = [0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC];
        assert_eq!(Uuid::from_bytes_le(disk), APFS_PARTITION_TYPE);
    }
}
