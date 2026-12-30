//! Minimal hand-written binding of the WinFsp user-mode API (winfsp/winfsp.h, winfsp/fsctl.h, WinFsp 2.x).
//!
//! The DLL is loaded at run time from WinFsp's install folder (registry `HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir`), like
//! winfsp.net does: the program starts (and can tell the user to install WinFsp) even where WinFsp is missing.

use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};

pub type NtStatus = i32;

pub const STATUS_SUCCESS: NtStatus = 0;
pub const STATUS_BUFFER_OVERFLOW: NtStatus = 0x8000_0005_u32 as i32;
pub const STATUS_END_OF_FILE: NtStatus = 0xC000_0011_u32 as i32;
pub const STATUS_INVALID_PARAMETER: NtStatus = 0xC000_000D_u32 as i32;
pub const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022_u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: NtStatus = 0xC000_0034_u32 as i32;
pub const STATUS_OBJECT_NAME_INVALID: NtStatus = 0xC000_0033_u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: NtStatus = 0xC000_0035_u32 as i32;
pub const STATUS_DISK_FULL: NtStatus = 0xC000_007F_u32 as i32;
pub const STATUS_DIRECTORY_NOT_EMPTY: NtStatus = 0xC000_0101_u32 as i32;
pub const STATUS_NAME_TOO_LONG: NtStatus = 0xC000_0106_u32 as i32;
pub const STATUS_OBJECT_PATH_NOT_FOUND: NtStatus = 0xC000_003A_u32 as i32;
pub const STATUS_DEVICE_NOT_CONNECTED: NtStatus = 0xC000_009D_u32 as i32;
pub const STATUS_MEDIA_WRITE_PROTECTED: NtStatus = 0xC000_00A2_u32 as i32;
pub const STATUS_NOT_SUPPORTED: NtStatus = 0xC000_00BB_u32 as i32;
pub const STATUS_UNEXPECTED_IO_ERROR: NtStatus = 0xC000_00E9_u32 as i32;
pub const STATUS_FILE_CORRUPT_ERROR: NtStatus = 0xC000_0102_u32 as i32;
pub const STATUS_NOT_A_DIRECTORY: NtStatus = 0xC000_0103_u32 as i32;

/// FSP_FSCTL_VOLUME_PARAMS (V1, 504 bytes).
#[repr(C)]
pub struct VolumeParams {
    pub version: u16,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub volume_creation_time: u64,
    pub volume_serial_number: u32,
    pub transact_timeout: u32,
    pub irp_timeout: u32,
    pub irp_capacity: u32,
    pub file_info_timeout: u32,
    /// Bit fields, see `VP_*`.
    pub flags: u32,
    pub prefix: [u16; 192],
    pub file_system_name: [u16; 16],
    /// Bit fields, see `VP2_*`.
    pub flags2: u32,
    pub volume_info_timeout: u32,
    pub dir_info_timeout: u32,
    pub security_timeout: u32,
    pub stream_info_timeout: u32,
    pub ea_timeout: u32,
    pub fsext_control_code: u32,
    pub reserved32: [u32; 1],
    pub reserved64: [u64; 2],
}
const _: () = assert!(std::mem::size_of::<VolumeParams>() == 504);

pub const VP_CASE_SENSITIVE_SEARCH: u32 = 1 << 0;
pub const VP_CASE_PRESERVED_NAMES: u32 = 1 << 1;
pub const VP_UNICODE_ON_DISK: u32 = 1 << 2;
pub const VP_PERSISTENT_ACLS: u32 = 1 << 3;
pub const VP_READ_ONLY_VOLUME: u32 = 1 << 9;
pub const VP_PASS_QUERY_DIRECTORY_FILE_NAME: u32 = 1 << 13;
/// No data of a closed file stays cached in the kernel.
pub const VP_FLUSH_AND_PURGE_ON_CLEANUP: u32 = 1 << 14;
/// The FileContext of the callbacks is per open handle (the kernel's UserContext2, one Close each). Without it, it is per
/// FILE (UserContext): two handles on one file share the context of the first open and both get a Close with it.
pub const VP_UM_FILE_CONTEXT_IS_USER_CONTEXT2: u32 = 1 << 16;
pub const VP2_VOLUME_INFO_TIMEOUT_VALID: u32 = 1 << 0;
pub const VP2_DIR_INFO_TIMEOUT_VALID: u32 = 1 << 1;
pub const VP2_SECURITY_TIMEOUT_VALID: u32 = 1 << 2;

/// FSP_FSCTL_VOLUME_INFO (88 bytes).
#[repr(C)]
pub struct VolumeInfo {
    pub total_size: u64,
    pub free_size: u64,
    pub volume_label_length: u16,
    pub volume_label: [u16; 32],
}
const _: () = assert!(std::mem::size_of::<VolumeInfo>() == 88);

/// FSP_FSCTL_FILE_INFO (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FileInfo {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
    /// Unimplemented by WinFsp: must be 0.
    pub hard_links: u32,
    pub ea_size: u32,
}
const _: () = assert!(std::mem::size_of::<FileInfo>() == 72);

/// The longest name a DirInfo carries here (UTF-16 units).
pub const MAX_NAME: usize = 512;

/// FSP_FSCTL_DIR_INFO (104 bytes + name).
#[repr(C)]
pub struct DirInfo {
    pub size: u16,
    pub file_info: FileInfo,
    pub padding: [u8; 24],
    pub name: [u16; MAX_NAME],
}
pub const DIR_INFO_HEADER: usize = 104;
const _: () = assert!(std::mem::offset_of!(DirInfo, name) == DIR_INFO_HEADER);

/// FSP_FILE_SYSTEM (opaque except UserContext at offset 8).
#[repr(C)]
pub struct FspFileSystem {
    pub version: u16,
    pub user_context: *mut c_void,
}

/// FSP_FILE_SYSTEM_INTERFACE: 64 function pointer slots; unused ones are null.
#[repr(C)]
pub struct Interface(pub [*const c_void; 64]);
// SAFETY: a table of function pointers, never written after construction.
unsafe impl Sync for Interface {}
unsafe impl Send for Interface {}

pub mod slot {
    pub const GET_VOLUME_INFO: usize = 0;
    pub const SET_VOLUME_LABEL: usize = 1;
    pub const GET_SECURITY_BY_NAME: usize = 2;
    pub const CREATE: usize = 3;
    pub const OPEN: usize = 4;
    pub const OVERWRITE: usize = 5;
    pub const CLEANUP: usize = 6;
    pub const CLOSE: usize = 7;
    pub const READ: usize = 8;
    pub const WRITE: usize = 9;
    pub const FLUSH: usize = 10;
    pub const GET_FILE_INFO: usize = 11;
    pub const SET_BASIC_INFO: usize = 12;
    pub const SET_FILE_SIZE: usize = 13;
    pub const CAN_DELETE: usize = 14;
    pub const RENAME: usize = 15;
    pub const GET_SECURITY: usize = 16;
    pub const SET_SECURITY: usize = 17;
    pub const READ_DIRECTORY: usize = 18;
    pub const GET_DIR_INFO_BY_NAME: usize = 24;
    pub const SET_DELETE: usize = 26;
}

type CreateFn = unsafe extern "C" fn(*const u16, *const VolumeParams, *const Interface, *mut *mut FspFileSystem) -> NtStatus;
type FsFn = unsafe extern "C" fn(*mut FspFileSystem);
type SetMountPointFn = unsafe extern "C" fn(*mut FspFileSystem, *const u16) -> NtStatus;
type StartDispatcherFn = unsafe extern "C" fn(*mut FspFileSystem, u32) -> NtStatus;
type GetOperationContextFn = unsafe extern "C" fn() -> *mut OperationContext;
type AddDirInfoFn = unsafe extern "C" fn(*mut DirInfo, *mut c_void, u32, *mut u32) -> u8;

/// FSP_FSCTL_OPEN_FILE_INFO: what the FileInfo of Create and Open really points to.
#[repr(C)]
pub struct OpenFileInfo {
    pub file_info: FileInfo,
    /// Where the opened name can be given back in its true case; without it the driver of a case-insensitive drive keeps
    /// the name in UPPER case (and takes a rename that only changes the case for "same name, nothing to do").
    pub normalized_name: *mut u16,
    /// In: the buffer's size in bytes; out: the name's.
    pub normalized_name_size: u16,
}
const _: () = assert!(std::mem::size_of::<FileInfo>() == 72);

/// Whether Windows takes the two names for the same apart from the case.
pub fn equal_ignoring_case(a: &[u16], b: &[u16]) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(a: *const u16, a_len: i32, b: *const u16, b_len: i32, ignore_case: i32) -> i32;
    }
    const CSTR_EQUAL: i32 = 2;
    // SAFETY: the lengths are the slices' own.
    a.len() == b.len() && (a.is_empty() || unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) } == CSTR_EQUAL)
}

/// FSP_FILE_SYSTEM_OPERATION_CONTEXT: the request being served on this thread.
#[repr(C)]
pub struct OperationContext {
    pub request: *const u8,
    pub response: *mut u8,
}

/// The WinFsp functions this program uses.
pub struct Api {
    pub create: CreateFn,
    pub delete: FsFn,
    pub set_mount_point: SetMountPointFn,
    pub start_dispatcher: StartDispatcherFn,
    pub stop_dispatcher: FsFn,
    pub add_dir_info: AddDirInfoFn,
    pub get_operation_context: GetOperationContextFn,
}

static API: OnceLock<std::result::Result<Api, String>> = OnceLock::new();

/// WinFsp's install folder from the registry (`None` when WinFsp is not installed).
pub fn install_dir() -> Option<String> {
    let key = crate::wide(r"SOFTWARE\WOW6432Node\WinFsp");
    let value = crate::wide("InstallDir");
    let mut buf = [0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: the strings are NUL-terminated; `buf` is valid for `size` bytes.
    let err = unsafe {
        RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size)
    };
    if err != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

/// Loads the WinFsp DLL once. The error text is meant for the user.
pub fn api() -> std::result::Result<&'static Api, String> {
    API.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn load() -> std::result::Result<Api, String> {
    let dir = install_dir().ok_or_else(|| "WinFsp is not installed. Install it from https://winfsp.dev/rel/ and try again.".to_owned())?;
    let dll = format!("{}\\bin\\winfsp-x64.dll", dir.trim_end_matches('\\'));
    let w = crate::wide(&dll);
    // SAFETY: NUL-terminated path.
    let module: HMODULE = unsafe { LoadLibraryW(w.as_ptr()) };
    if module.is_null() {
        return Err(format!("WinFsp could not be loaded from {dll}: {}", std::io::Error::last_os_error()));
    }
    let get = |name: &str| -> std::result::Result<unsafe extern "system" fn() -> isize, String> {
        let c = std::ffi::CString::new(name).expect("no NUL");
        // SAFETY: valid module and NUL-terminated name.
        unsafe { GetProcAddress(module, c.as_ptr().cast()) }.ok_or_else(|| format!("WinFsp is too old: {name} is missing"))
    };
    // SAFETY: the signatures match winfsp.h (x64: one calling convention).
    unsafe {
        Ok(Api {
            create: std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateFn>(get("FspFileSystemCreate")?),
            delete: std::mem::transmute::<unsafe extern "system" fn() -> isize, FsFn>(get("FspFileSystemDelete")?),
            set_mount_point: std::mem::transmute::<unsafe extern "system" fn() -> isize, SetMountPointFn>(get("FspFileSystemSetMountPoint")?),
            start_dispatcher: std::mem::transmute::<unsafe extern "system" fn() -> isize, StartDispatcherFn>(get("FspFileSystemStartDispatcher")?),
            stop_dispatcher: std::mem::transmute::<unsafe extern "system" fn() -> isize, FsFn>(get("FspFileSystemStopDispatcher")?),
            add_dir_info: std::mem::transmute::<unsafe extern "system" fn() -> isize, AddDirInfoFn>(get("FspFileSystemAddDirInfo")?),
            get_operation_context: std::mem::transmute::<unsafe extern "system" fn() -> isize, GetOperationContextFn>(get("FspFileSystemGetOperationContext")?),
        })
    }
}
