//! The physical disks of the machine: `\\.\PhysicalDrive0` … `\\.\PhysicalDrive{MAX_DISKS-1}`.

use apfs_core::io::BlockDevice;
use apfs_core::{ErrorCode, Result};

use crate::raw_disk::RawDiskDevice;

/// Disk numbers tried. Windows numbers disks densely from 0; 64 covers any real machine.
pub const MAX_DISKS: u32 = 64;

#[derive(Debug, Clone)]
pub struct DiskInfo {
    pub number: u32,
    pub path: String,
    pub length: u64,
    pub sector_size: u32,
    pub bus_type: u32,
    pub removable: bool,
    pub model: String,
}

impl DiskInfo {
    /// A readable bus name.
    pub fn bus_name(&self) -> &'static str {
        match self.bus_type {
            7 => "USB",
            0xB => "SATA",
            0x11 => "NVMe",
            0xF => "VHD",
            0xC => "SD",
            0xD => "MMC",
            0xA => "SAS",
            0x8 => "RAID",
            _ => "other",
        }
    }
}

/// One look at the disks of the machine.
pub struct DiskScan {
    /// Disks that opened, with their handle.
    pub disks: Vec<(DiskInfo, RawDiskDevice)>,
    /// Disk numbers that exist but did not answer this time (busy, a query failed…). They are NOT gone: a disk that is
    /// unplugged is "not found". The caller keeps what it knows about them until they answer again.
    pub unanswered: Vec<u32>,
}

/// Every physical disk that opens. Disks that do not exist are skipped; other errors (access denied…) are returned so the
/// caller can tell the user (reading disks needs administrator rights).
pub fn list_disks() -> Result<Vec<(DiskInfo, RawDiskDevice)>> {
    scan_disks(&|_| false).map(|s| s.disks)
}

/// Like [`list_disks`], also telling which disks exist but did not answer. Disk numbers for which `skip` is true are not
/// opened at all (disks in use: opening them again would only disturb a copy or an eject).
pub fn scan_disks(skip: &dyn Fn(u32) -> bool) -> Result<DiskScan> {
    let mut out = Vec::new();
    let mut unanswered = Vec::new();
    let mut denied = None;
    for number in 0..MAX_DISKS {
        if skip(number) {
            continue;
        }
        match RawDiskDevice::open_number(number) {
            Ok(d) => {
                let desc = d.descriptor().clone();
                out.push((
                    DiskInfo {
                        number,
                        path: d.path().to_owned(),
                        length: d.len(),
                        sector_size: d.sector_size(),
                        bus_type: desc.bus_type,
                        removable: desc.removable,
                        model: desc.model,
                    },
                    d,
                ));
            }
            Err(e) if e.code == ErrorCode::NotFound => {}
            Err(e) if e.code == ErrorCode::AccessDenied => {
                unanswered.push(number);
                denied = Some(e);
            }
            Err(_) => unanswered.push(number), // a disk that does not answer is skipped this round
        }
    }
    match denied {
        Some(e) if out.is_empty() => Err(e),
        _ => Ok(DiskScan { disks: out, unanswered }),
    }
}
