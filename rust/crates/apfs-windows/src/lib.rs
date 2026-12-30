//! Windows-only pieces of RuShido (port of `Apfs.Windows`): physical disk access and disk enumeration.
//!
//! This crate talks to Win32 directly, so `unsafe` is allowed here (the core crate forbids it). Every unsafe block is a
//! single Win32 call with buffers owned by the caller.

#![cfg(windows)]

pub mod devices;
pub mod disks;
pub mod raw_disk;
pub mod raw_writer;

pub use disks::{DiskInfo, DiskScan, list_disks, scan_disks};
pub use raw_disk::{Presence, RawDiskDevice};
pub use raw_writer::RawDiskWriter;

/// A string as a NUL-terminated UTF-16 buffer for Win32.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The machine's physical memory, bytes (0 when Windows does not tell).
pub fn physical_memory() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: a plain structure for which all zeros is valid.
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: valid pointer, `dwLength` set as required.
    if unsafe { GlobalMemoryStatusEx(&mut m) } != 0 { m.ullTotalPhys } else { 0 }
}

/// The display language of Windows, when RuShido speaks it.
pub fn display_language() -> Option<apfs_core::lang::Lang> {
    use apfs_core::lang::Lang;
    // SAFETY: no arguments.
    let id = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
    match id & 0x3FF {
        0x2A => Some(Lang::Vi),
        0x09 => Some(Lang::En),
        0x04 => Some(Lang::Zh),
        _ => None,
    }
}
