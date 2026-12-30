//! Mounting APFS volumes as Windows drives through WinFsp (port of `Apfs.Mount`): read-only
//! ([`Mount::start`]) or, on a write session, writable ([`Mount::start_writable`]).

#![cfg(windows)]

mod fs;
mod readahead;
mod rw;
pub mod session;
pub mod winfsp;

use std::sync::Arc;

use apfs_core::volume::ApfsVolume;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;

pub use fs::{ReadOnlyFs, to_filetime};
pub use rw::ReadWriteFs;
pub use session::SharedSession;
use winfsp::*;

/// Read and execute for everyone, owner Administrators; nobody gets write access.
const SECURITY_SDDL: &str = "O:BAG:BAD:P(A;;0x1200A9;;;WD)";

/// The writable drive: full access for SYSTEM, administrators and logged-on users only — network sessions and service
/// accounts cannot write.
const SECURITY_SDDL_WRITABLE: &str = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;IU)";

/// A string as a NUL-terminated UTF-16 buffer for Win32.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Drive letters tried when none is given: T down to F, then U–Z as a last resort. The service runs as LocalSystem and does
/// not see the user's network drives; WinFsp's own choice (Z downwards) collided with network drives mapped later.
pub const LETTER_ORDER: &str = "TSRQPONMLKJIHGFUVWXYZ";

/// The first free letter ("T:") outside `used_mask` (bit 0 = A:, GetLogicalDrives format).
pub fn pick_letter(used_mask: u32) -> Option<String> {
    LETTER_ORDER.chars().find(|c| used_mask & (1 << (*c as u32 - 'A' as u32)) == 0).map(|c| format!("{c}:"))
}

fn security_descriptor(sddl: &str) -> Result<Vec<u8>, String> {
    let w = wide(sddl);
    let mut psd: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut size = 0u32;
    // SAFETY: NUL-terminated SDDL; the returned buffer is freed with LocalFree below.
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut psd, &mut size) };
    if ok == 0 || psd.is_null() {
        return Err(format!("security descriptor: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `psd` is valid for `size` bytes until LocalFree.
    let bytes = unsafe { std::slice::from_raw_parts(psd.cast::<u8>(), size as usize).to_vec() };
    // SAFETY: allocated by the call above.
    unsafe { LocalFree(psd) };
    Ok(bytes)
}

/// The object behind the callbacks (WinFsp's UserContext), owned by the `Mount`.
enum State {
    ReadOnly(*mut ReadOnlyFs),
    Writable(*mut ReadWriteFs),
}

/// A mounted volume. Dropping it unmounts the drive.
pub struct Mount {
    /// Null until WinFsp created the file system.
    fs: *mut FspFileSystem,
    state: State,
    mount_point: String,
}

// SAFETY: the WinFsp file system object is thread-safe; `state` is only freed in Drop after the dispatcher stopped.
unsafe impl Send for Mount {}
unsafe impl Sync for Mount {}

impl Mount {
    /// Mounts `volume` read-only at `mount_point` ("X:") or, when `None`, at the first free letter (up to 3 tries if a
    /// letter is taken in between). `total`/`free`: what Explorer shows (APFS volumes share the container's space).
    pub fn start(
        volume: Arc<ApfsVolume>,
        total: u64,
        free: u64,
        mount_point: Option<&str>,
        on_error: Box<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self, String> {
        let state = Box::into_raw(Box::new(ReadOnlyFs::new(volume.clone(), total, free, security_descriptor(SECURITY_SDDL)?, on_error)));
        let mut params = common_params(&volume);
        // The content never changes: the kernel may cache file, folder and volume information (and the Windows cache
        // manager is used, so repeated reads do not reach the disk)
        params.file_info_timeout = u32::MAX;
        params.flags = VP_CASE_PRESERVED_NAMES
            | VP_UNICODE_ON_DISK
            | VP_PERSISTENT_ACLS
            | VP_READ_ONLY_VOLUME
            | VP_PASS_QUERY_DIRECTORY_FILE_NAME
            // One context per open handle (`Node`, freed in `close`). Without this flag WinFsp passes the context of the
            // file's FIRST open to every handle and to every Close: a file opened twice at once (Explorer copying) was
            // freed twice — heap corruption that killed the service.
            | VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2
            | if volume.is_case_insensitive() { 0 } else { VP_CASE_SENSITIVE_SEARCH };
        params.flags2 = VP2_VOLUME_INFO_TIMEOUT_VALID | VP2_DIR_INFO_TIMEOUT_VALID | VP2_SECURITY_TIMEOUT_VALID;
        params.volume_info_timeout = 60_000;
        params.dir_info_timeout = 60_000;
        params.security_timeout = 60_000;
        Self::attach(State::ReadOnly(state), &params, fs::interface(), mount_point)
    }

    /// Mounts the volume `oid` of a write session, writable. The volume's writer must have been opened
    /// ([`SharedSession::open`] opens them all). The session outlives the mount: whoever owns it saves or abandons it
    /// after dropping the mounts.
    pub fn start_writable(
        session: Arc<SharedSession>,
        oid: u64,
        mount_point: Option<&str>,
        on_error: Box<dyn Fn(String) + Send + Sync>,
    ) -> Result<Self, String> {
        let volume = session.view(oid)?;
        let state = Box::into_raw(Box::new(ReadWriteFs::new(session, oid, security_descriptor(SECURITY_SDDL_WRITABLE)?, on_error)));
        let mut params = common_params(&volume);
        // The Windows cache is OFF (WinFsp uses it only with an infinite timeout): every write arrives here directly, none
        // after the file is closed, and a slow disk cannot lock Explorer up in the cache's throttling
        params.file_info_timeout = 1_000;
        params.flags = VP_CASE_PRESERVED_NAMES
            | VP_UNICODE_ON_DISK
            | VP_PERSISTENT_ACLS
            | VP_PASS_QUERY_DIRECTORY_FILE_NAME
            | VP_FLUSH_AND_PURGE_ON_CLEANUP
            | VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2
            | if volume.is_case_insensitive() { 0 } else { VP_CASE_SENSITIVE_SEARCH };
        params.flags2 = VP2_VOLUME_INFO_TIMEOUT_VALID | VP2_DIR_INFO_TIMEOUT_VALID | VP2_SECURITY_TIMEOUT_VALID;
        params.volume_info_timeout = 1_000;
        params.dir_info_timeout = 1_000;
        params.security_timeout = 60_000;
        drop(volume);
        Self::attach(State::Writable(state), &params, rw::interface(), mount_point)
    }

    fn attach(state: State, params: &VolumeParams, interface: &'static Interface, mount_point: Option<&str>) -> Result<Self, String> {
        let user_context = match &state {
            State::ReadOnly(p) => p.cast(),
            State::Writable(p) => p.cast(),
        };
        // From here on dropping `mount` frees the state (and the file system once there is one)
        let mut mount = Self { fs: std::ptr::null_mut(), state, mount_point: String::new() };
        let api = api()?;
        let device = wide("WinFsp.Disk");
        let mut fs: *mut FspFileSystem = std::ptr::null_mut();
        // SAFETY: valid parameters and a 'static interface table.
        let st = unsafe { (api.create)(device.as_ptr(), params, interface, &mut fs) };
        if st != STATUS_SUCCESS || fs.is_null() {
            return Err(format!("WinFsp could not create the file system (NTSTATUS {st:#010x})"));
        }
        // SAFETY: `fs` is valid; UserContext is ours to set.
        unsafe { (*fs).user_context = user_context };
        mount.fs = fs;

        let candidates: Vec<String> = match mount_point {
            Some(m) => vec![m.to_owned()],
            None => {
                let mut tried = 0u32;
                let mut v = Vec::new();
                for _ in 0..3 {
                    // SAFETY: trivial.
                    let used = unsafe { GetLogicalDrives() } | tried;
                    match pick_letter(used) {
                        Some(l) => {
                            tried |= 1 << (l.as_bytes()[0] - b'A');
                            v.push(l);
                        }
                        None => break,
                    }
                }
                v
            }
        };
        if candidates.is_empty() {
            return Err("no free drive letter".into());
        }
        let mut last = 0;
        for mp in candidates {
            let w = wide(&mp);
            // SAFETY: valid file system and NUL-terminated mount point.
            last = unsafe { (api.set_mount_point)(fs, w.as_ptr()) };
            if last == STATUS_SUCCESS {
                mount.mount_point = mp;
                break;
            }
        }
        if mount.mount_point.is_empty() {
            return Err(format!("the drive letter could not be set (NTSTATUS {last:#010x})"));
        }
        // SAFETY: valid file system; 0 = default thread count.
        let st = unsafe { (api.start_dispatcher)(fs, 0) };
        if st != STATUS_SUCCESS {
            return Err(format!("WinFsp dispatcher did not start (NTSTATUS {st:#010x})"));
        }
        Ok(mount)
    }

    pub fn mount_point(&self) -> &str {
        &self.mount_point
    }

    /// A program has a file of the drive open (a copy in progress…).
    pub fn has_open_files(&self) -> bool {
        // SAFETY: the state lives until Drop.
        unsafe {
            match self.state {
                State::ReadOnly(p) => (*p).has_open_files(),
                State::Writable(p) => (*p).has_open_files(),
            }
        }
    }

    /// The volume is in use: an open file or a read in the last seconds.
    pub fn is_busy(&self) -> bool {
        // SAFETY: the state lives until Drop.
        unsafe {
            match self.state {
                State::ReadOnly(p) => (*p).is_busy(),
                State::Writable(p) => (*p).is_busy(),
            }
        }
    }
}

fn common_params(volume: &ApfsVolume) -> VolumeParams {
    let mut params = unsafe_zeroed();
    params.version = std::mem::size_of::<VolumeParams>() as u16;
    params.sector_size = 4096;
    params.sectors_per_allocation_unit = 1;
    params.max_component_length = fs::MAX_COMPONENT as u16;
    params.volume_creation_time = to_filetime(volume.last_mod_time_ns);
    params.volume_serial_number = u32::from_le_bytes(volume.uuid.as_bytes()[..4].try_into().expect("4 bytes"));
    for (i, c) in "APFS".encode_utf16().enumerate() {
        params.file_system_name[i] = c;
    }
    params
}

/// An all-zero `VolumeParams` (plain integers and arrays).
fn unsafe_zeroed() -> VolumeParams {
    // SAFETY: every field is an integer or an integer array; zero is valid.
    unsafe { std::mem::zeroed() }
}

impl Drop for Mount {
    fn drop(&mut self) {
        if !self.fs.is_null()
            && let Ok(api) = api()
        {
            // SAFETY: `fs` was created by us; stop the dispatcher first so no callback runs while `state` is freed.
            unsafe {
                (api.stop_dispatcher)(self.fs);
                (api.delete)(self.fs);
            }
        }
        // SAFETY: created with Box::into_raw in `start`/`start_writable`; no callback can run any more.
        unsafe {
            match self.state {
                State::ReadOnly(p) => drop(Box::from_raw(p)),
                State::Writable(p) => drop(Box::from_raw(p)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters() {
        assert_eq!(pick_letter(0).as_deref(), Some("T:"));
        assert_eq!(pick_letter(1 << 19).as_deref(), Some("S:"));
        let all_f_to_t: u32 = (5..=19).map(|i| 1u32 << i).sum();
        assert_eq!(pick_letter(all_f_to_t).as_deref(), Some("U:"));
        assert_eq!(pick_letter(u32::MAX), None);
    }

    #[test]
    fn sddl_converts() {
        assert!(security_descriptor(SECURITY_SDDL).is_ok_and(|sd| sd.len() > 20));
        assert!(security_descriptor(SECURITY_SDDL_WRITABLE).is_ok_and(|sd| sd.len() > 20));
    }
}
