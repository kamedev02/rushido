//! Device notifications and ejecting a disk (port of `Apfs.Service/DeviceNotifications.cs` and
//! `Apfs.Windows/DiskEjector.cs`).
//!
//! - [`watch_disk_interfaces`]: a disk arrived or left (the service scans then instead of polling the disks).
//! - [`watch_handle`]: Windows asks whether the disk behind an open handle may be removed ("Safely Remove Hardware",
//!   Explorer's Eject). The callback answers: release the handle and allow, or refuse (files are open).
//! - [`eject`]: "Safely remove" of the disk's removable device (the USB storage device), after the drives were removed.

use std::ffi::c_void;

use apfs_core::tr;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::core::GUID;

use crate::wide;

/// GUID_DEVINTERFACE_DISK.
const DISK_INTERFACE: GUID = GUID::from_u128(0x53F56307_B6BF_11D0_94F2_00A0C91EFB8B);

/// What happened (CM_NOTIFY_ACTION).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Arrival,
    Removal,
    QueryRemove,
    QueryRemoveFailed,
    RemovePending,
    RemoveComplete,
    Other(u32),
}

impl Action {
    fn from_raw(v: u32) -> Self {
        match v {
            0 => Self::Arrival,
            1 => Self::Removal,
            2 => Self::QueryRemove,
            3 => Self::QueryRemoveFailed,
            4 => Self::RemovePending,
            5 => Self::RemoveComplete,
            o => Self::Other(o),
        }
    }
}

/// The callback's answer: `true` allows (or just acknowledges); `false` to a QueryRemove refuses the removal.
pub type Handler = Box<dyn Fn(Action) -> bool + Send + Sync>;

#[repr(C, align(8))]
struct Filter {
    cb_size: u32,
    flags: u32,
    filter_type: u32,
    reserved: u32,
    /// Union: a GUID (device interface), a HANDLE (device handle) or an instance id.
    u: [u8; 400],
}
const _: () = assert!(std::mem::size_of::<Filter>() == 416);

const FILTER_DEVICE_INTERFACE: u32 = 0;
const FILTER_DEVICE_HANDLE: u32 = 1;
const CR_SUCCESS: u32 = 0;
const CR_BUFFER_SMALL: u32 = 0x1A;
const ERROR_CANCELLED: u32 = 1223;

type Callback = unsafe extern "system" fn(*mut c_void, *const c_void, u32, *const c_void, u32) -> u32;

#[repr(C)]
struct DevPropKey {
    fmtid: GUID,
    pid: u32,
}

#[link(name = "cfgmgr32")]
unsafe extern "system" {
    fn CM_Register_Notification(filter: *const Filter, context: *const c_void, callback: Callback, handle: *mut *mut c_void) -> u32;
    fn CM_Unregister_Notification(handle: *mut c_void) -> u32;
    fn CM_Locate_DevNodeW(dev: *mut u32, id: *const u16, flags: u32) -> u32;
    fn CM_Get_Parent(parent: *mut u32, dev: u32, flags: u32) -> u32;
    fn CM_Get_Device_IDW(dev: u32, buf: *mut u16, len: u32, flags: u32) -> u32;
    fn CM_Get_DevNode_Registry_PropertyW(dev: u32, prop: u32, ty: *mut u32, buf: *mut c_void, len: *mut u32, flags: u32) -> u32;
    fn CM_Request_Device_EjectW(dev: u32, veto_type: *mut i32, veto_name: *mut u16, name_len: u32, flags: u32) -> u32;
    fn CM_Get_Device_Interface_List_SizeW(len: *mut u32, class: *const GUID, id: *const u16, flags: u32) -> u32;
    fn CM_Get_Device_Interface_ListW(class: *const GUID, id: *const u16, buf: *mut u16, len: u32, flags: u32) -> u32;
    fn CM_Get_Device_Interface_PropertyW(iface: *const u16, key: *const DevPropKey, ty: *mut u32, buf: *mut u8, size: *mut u32, flags: u32) -> u32;
}

unsafe extern "system" fn trampoline(_h: *mut c_void, context: *const c_void, action: u32, _data: *const c_void, _size: u32) -> u32 {
    // SAFETY: `context` is the Handler box registered with this notification; it lives until the registration is gone.
    let handler = unsafe { &*(context as *const Handler) };
    let action = Action::from_raw(action);
    let allow = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(action))).unwrap_or(true);
    if !allow && action == Action::QueryRemove { ERROR_CANCELLED } else { 0 }
}

/// A registered notification; dropping it unregisters (on another thread: unregistering from inside a callback, which a
/// handler may cause, would deadlock).
pub struct Watch {
    handle: *mut c_void,
    context: *mut Handler,
}

// SAFETY: the registration handle and the boxed handler (Send + Sync) are usable from any thread.
unsafe impl Send for Watch {}
unsafe impl Sync for Watch {}

impl Drop for Watch {
    fn drop(&mut self) {
        struct Parts(*mut c_void, *mut Handler);
        // SAFETY: plain values moved to the unregistering thread.
        unsafe impl Send for Parts {}
        let parts = Parts(self.handle, self.context);
        std::thread::spawn(move || {
            let p = parts;
            // SAFETY: registered by us, unregistered once; afterwards no callback runs and the handler can be freed.
            unsafe {
                CM_Unregister_Notification(p.0);
                drop(Box::from_raw(p.1));
            }
        });
    }
}

fn register(mut filter: Filter, handler: Handler) -> Option<Watch> {
    filter.cb_size = std::mem::size_of::<Filter>() as u32;
    let context = Box::into_raw(Box::new(handler));
    let mut handle = std::ptr::null_mut();
    // SAFETY: valid filter; the context lives until the Watch is dropped.
    let cr = unsafe { CM_Register_Notification(&filter, context as *const c_void, trampoline, &mut handle) };
    if cr != CR_SUCCESS {
        // SAFETY: never registered.
        drop(unsafe { Box::from_raw(context) });
        return None;
    }
    Some(Watch { handle, context })
}

/// Disks arriving and leaving (any disk).
pub fn watch_disk_interfaces(handler: Handler) -> Option<Watch> {
    let mut f = Filter { cb_size: 0, flags: 0, filter_type: FILTER_DEVICE_INTERFACE, reserved: 0, u: [0; 400] };
    // SAFETY: GUID is plain data of 16 bytes.
    let g: [u8; 16] = unsafe { std::mem::transmute(DISK_INTERFACE) };
    f.u[..16].copy_from_slice(&g);
    register(f, handler)
}

/// Removal requests for the device behind `handle` (an open disk handle; see `RawDiskDevice::raw_handle`).
pub fn watch_handle(handle: isize, handler: Handler) -> Option<Watch> {
    let mut f = Filter { cb_size: 0, flags: 0, filter_type: FILTER_DEVICE_HANDLE, reserved: 0, u: [0; 400] };
    f.u[..8].copy_from_slice(&handle.to_le_bytes());
    register(f, handler)
}

/// The device to eject for a disk: the disk itself or its removable ancestor (the USB storage device).
pub struct EjectTarget {
    instance_id: String,
}

const CM_DRP_CAPABILITIES: u32 = 0x10;
const CM_DEVCAP_REMOVABLE: u32 = 0x4;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
const FILE_DEVICE_DISK: u32 = 7;

fn instance_id(node: u32) -> Option<String> {
    let mut buf = [0u16; 400];
    // SAFETY: valid buffer.
    (unsafe { CM_Get_Device_IDW(node, buf.as_mut_ptr(), buf.len() as u32, 0) } == CR_SUCCESS).then(|| {
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..n])
    })
}

fn is_removable(node: u32) -> bool {
    let mut caps = 0u32;
    let mut size = 4u32;
    let mut ty = 0u32;
    // SAFETY: a 4-byte output.
    let cr = unsafe { CM_Get_DevNode_Registry_PropertyW(node, CM_DRP_CAPABILITIES, &mut ty, (&mut caps as *mut u32).cast(), &mut size, 0) };
    cr == CR_SUCCESS && caps & CM_DEVCAP_REMOVABLE != 0
}

/// The disk device's instance id for `\\.\PhysicalDrive{number}` (through the disk interfaces).
fn disk_instance_id(number: u32) -> Option<String> {
    let mut list: Vec<u16>;
    loop {
        let mut len = 0u32;
        // SAFETY: valid outputs.
        if unsafe { CM_Get_Device_Interface_List_SizeW(&mut len, &DISK_INTERFACE, std::ptr::null(), 0) } != CR_SUCCESS {
            return None;
        }
        list = vec![0u16; len as usize];
        // SAFETY: `list` has `len` units.
        let cr = unsafe { CM_Get_Device_Interface_ListW(&DISK_INTERFACE, std::ptr::null(), list.as_mut_ptr(), len, 0) };
        if cr == CR_SUCCESS {
            break;
        }
        if cr != CR_BUFFER_SMALL {
            return None;
        }
    }
    for path in list.split(|&c| c == 0).filter(|p| !p.is_empty()) {
        let wpath: Vec<u16> = path.iter().copied().chain(std::iter::once(0)).collect();
        // SAFETY: NUL-terminated path; no access rights asked (queries only); closed below.
        let h = unsafe { CreateFileW(wpath.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            continue;
        }
        let mut sdn = [0u32; 3];
        let mut got = 0u32;
        // SAFETY: 12-byte output (STORAGE_DEVICE_NUMBER); synchronous handle.
        let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, std::ptr::null(), 0, sdn.as_mut_ptr().cast(), 12, &mut got, std::ptr::null_mut()) };
        // SAFETY: opened above.
        unsafe { CloseHandle(h) };
        if ok == 0 || sdn[0] != FILE_DEVICE_DISK || sdn[1] != number {
            continue;
        }
        // DEVPKEY_Device_InstanceId
        let key = DevPropKey { fmtid: GUID::from_u128(0x78C34FC8_104A_4ACA_9EA4_524D52996E57), pid: 256 };
        let mut buf = vec![0u8; 800];
        let mut size = buf.len() as u32;
        let mut ty = 0u32;
        // SAFETY: valid buffers.
        if unsafe { CM_Get_Device_Interface_PropertyW(wpath.as_ptr(), &key, &mut ty, buf.as_mut_ptr(), &mut size, 0) } != CR_SUCCESS {
            return None;
        }
        let units: Vec<u16> = buf[..size as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let n = units.iter().position(|&c| c == 0).unwrap_or(units.len());
        return Some(String::from_utf16_lossy(&units[..n]));
    }
    None
}

/// Finds what to eject for `\\.\PhysicalDrive{number}` (call it while the disk is still there).
pub fn eject_target(number: u32) -> Option<EjectTarget> {
    let id = disk_instance_id(number)?;
    let w = wide(&id);
    let mut node = 0u32;
    // SAFETY: NUL-terminated id.
    if unsafe { CM_Locate_DevNodeW(&mut node, w.as_ptr(), 0) } != CR_SUCCESS {
        return None;
    }
    // The disk itself is usually not "removable"; its ancestor (the USB storage device) is
    let mut n = node;
    for _ in 0..8 {
        if is_removable(n) {
            return Some(EjectTarget { instance_id: instance_id(n).unwrap_or(id) });
        }
        let mut parent = 0u32;
        // SAFETY: valid output.
        if unsafe { CM_Get_Parent(&mut parent, n, 0) } != CR_SUCCESS {
            break;
        }
        n = parent;
    }
    Some(EjectTarget { instance_id: id })
}

/// "Safely remove" the device. `Err` names who refused (another program using another partition of the disk…).
pub fn eject(target: &EjectTarget) -> Result<(), String> {
    let w = wide(&target.instance_id);
    let mut node = 0u32;
    // SAFETY: NUL-terminated id.
    if unsafe { CM_Locate_DevNodeW(&mut node, w.as_ptr(), 0) } != CR_SUCCESS {
        return Ok(()); // already gone
    }
    let mut veto_type = 0i32;
    let mut veto = [0u16; 260];
    // SAFETY: valid outputs; with a veto buffer Windows shows no window of its own (callable from a service).
    let cr = unsafe { CM_Request_Device_EjectW(node, &mut veto_type, veto.as_mut_ptr(), veto.len() as u32, 0) };
    if cr == CR_SUCCESS && veto_type == 0 {
        return Ok(());
    }
    let n = veto.iter().position(|&c| c == 0).unwrap_or(veto.len());
    let who = String::from_utf16_lossy(&veto[..n]);
    Err(match veto_type {
        3 | 4 => tr!("Windows chưa cho tháo ổ: thiết bị đang được dùng ({who}).", "Windows did not eject the disk: the device is in use ({who}).", "Windows 未能弹出磁盘：设备正在使用中（{who}）。"),
        5 | 6 => tr!("Windows chưa cho tháo ổ: còn chương trình đang mở ổ (ví dụ một phân vùng khác trên ổ).", "Windows did not eject the disk: a program is still using it (for example another partition of it).", "Windows 未能弹出磁盘：仍有程序在使用它（例如磁盘上的其他分区）。"),
        _ => tr!("Windows chưa cho tháo ổ (mã {cr}, lý do {veto_type}{}).", "Windows did not eject the disk (code {cr}, reason {veto_type}{}).", "Windows 未能弹出磁盘（代码 {cr}，原因 {veto_type}{}）。", if who.is_empty() { String::new() } else { format!(", {who}") }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Registering for disk notifications and finding the device of disk 0 work without administrator rights (nothing is
    /// ejected).
    #[test]
    fn notifications_register_and_targets_resolve() {
        let w = watch_disk_interfaces(Box::new(|_| true));
        assert!(w.is_some(), "CM_Register_Notification failed");
        drop(w);
        assert!(disk_instance_id(0).is_some(), "the system disk has an instance id");
        let t = eject_target(0).expect("a target for disk 0");
        assert!(!t.instance_id.is_empty());
        eprintln!("disk 0 → {}", t.instance_id);
    }
}
