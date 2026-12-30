//! The channel between the service and the app: the named pipe `\\.\pipe\RuShido`. One JSON line request, one JSON line
//! reply per connection (port of the idea of `Apfs.Windows/Ipc/Protocol.cs`, with a smaller protocol).
//!
//! Who may connect: SYSTEM, Administrators and interactive (logged-on) users; network clients are refused. The app only
//! talks to a server in the services session (0) or in its own session, so another user cannot pose as the service to
//! catch a password.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use apfs_core::lang::{self, Lang};
use apfs_core::tr;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeServerSessionId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::GetCurrentProcessId;

use crate::log;
use apfs_windows::devices;

use crate::manager::{Ejected, Manager, Shared, lock};

pub const PIPE_NAME: &str = r"\\.\pipe\RuShido";
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const MAX_REQUEST: u64 = 64 * 1024;
const MAX_REPLY: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VolumeStatus {
    pub container: usize,
    pub index: usize,
    pub name: String,
    /// "mounted", "locked", "failed", "hidden" or "switching" (its container is being checked before writing).
    pub state: String,
    pub mount_point: Option<String>,
    /// Locked: the password hint; failed: why; hidden: the role.
    pub message: Option<String>,
    /// Files are open on the drive.
    pub busy: bool,
    /// Mounted: size of the APFS container and its free space when the disk was opened (bytes; its volumes share them).
    /// Absent in replies of services older than this field.
    #[serde(default)]
    pub total: Option<u64>,
    #[serde(default)]
    pub free: Option<u64>,
}

/// An APFS container (partition) of a disk: writing is turned on and off for all its volumes together.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ContainerStatus {
    pub index: usize,
    /// "read-only", "switching" (being checked before writing) or "writable".
    pub state: String,
    /// Why writing could not be turned on, or stopped by itself.
    pub reason: Option<String>,
    /// Switching: percent of the check done.
    #[serde(default)]
    pub progress: Option<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DiskStatus {
    pub id: u32,
    pub label: String,
    pub ejected: bool,
    /// Absent in replies of services that cannot write.
    #[serde(default)]
    pub containers: Vec<ContainerStatus>,
    pub volumes: Vec<VolumeStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub version: String,
    pub disks: Vec<DiskStatus>,
    pub log: Vec<String>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Request {
    /// "status", "unlock", "eject", "remount", "rescan", "write-on", "write-off".
    pub op: String,
    pub disk: u32,
    pub container: usize,
    pub volume: usize,
    pub password: Option<String>,
    pub force: bool,
    /// Language of the answer (`Lang::code`); set by [`call`]. Absent from windows older than this field: Vietnamese.
    #[serde(skip_serializing)]
    pub lang: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
#[serde(default)]
pub struct Reply {
    pub ok: bool,
    pub message: String,
    /// Refused because files are open (ask the user, then again with `force`).
    pub busy: bool,
    pub status: Option<Status>,
}

impl Reply {
    fn done(r: Result<String, String>) -> Self {
        match r {
            Ok(message) => Self { ok: true, message, ..Default::default() },
            Err(message) => Self { ok: false, message, ..Default::default() },
        }
    }

    /// `Err((message, busy))`.
    fn maybe_busy(r: Result<String, (String, bool)>) -> Self {
        match r {
            Ok(message) => Self { ok: true, message, ..Default::default() },
            Err((message, busy)) => Self { ok: false, message, busy, ..Default::default() },
        }
    }
}

fn handle(manager: &Shared, mut req: Request) -> Reply {
    let reply = match req.op.as_str() {
        "status" => Reply {
            ok: true,
            status: Some(Status { version: env!("CARGO_PKG_VERSION").into(), disks: lock(manager).status(), log: log::recent() }),
            ..Default::default()
        },
        "unlock" => {
            let pw = zeroize::Zeroizing::new(req.password.take().unwrap_or_default());
            Reply::done(lock(manager).unlock(req.disk, req.container, req.volume, &pw))
        }
        "eject" => {
            // The lock is let go before Windows removes the device: its removal notifications take the lock
            let plan = lock(manager).eject(req.disk, req.force);
            let done = |Ejected { label, target, saved }| {
                let result = target.map_or(Ok(()), |t| devices::eject(&t));
                match &result {
                    Ok(()) => log!("disk {}: ejected", req.disk),
                    Err(e) => log!("disk {}: eject refused: {e}", req.disk),
                }
                if !saved {
                    return Err(tr!("Đã gỡ \"{label}\" nhưng các thay đổi trong vài giây cuối không lưu được. Hãy cắm lại và kiểm tra file vừa chép.", "\"{label}\" was ejected, but changes from the last few seconds could not be saved. Plug it in again and check the files you just copied.", "已弹出“{label}”，但最后几秒的更改无法保存。请重新插入并检查刚复制的文件。"));
                }
                match result {
                    Ok(()) => Ok(tr!("Đã gỡ \"{label}\" — có thể rút ổ ra an toàn.", "\"{label}\" is ejected — you can unplug it safely.", "已弹出“{label}”，可以安全拔出。")),
                    Err(e) => Err(tr!("Đã gỡ các ổ của \"{label}\" và lưu xong mọi thay đổi, RuShido không còn dùng ổ này. {e}", "The drives of \"{label}\" are removed and all changes are saved; RuShido no longer uses this disk. {e}", "“{label}”的驱动器已移除，所有更改均已保存，RuShido 不再使用此磁盘。{e}")),
                }
            };
            Reply::maybe_busy(plan.and_then(|e| done(e).map_err(|m| (m, false))))
        }
        "write-on" => Reply::maybe_busy(Manager::write_on(manager, req.disk, req.container, req.force)),
        "write-off" => Reply::maybe_busy(lock(manager).write_off(req.disk, req.container, req.force)),
        "remount" => Reply::done(lock(manager).remount(req.disk)),
        "rescan" => {
            lock(manager).tick(true);
            Reply::done(Ok(tr!("Đã quét lại các ổ đĩa.", "The disks were scanned again.", "已重新扫描磁盘。")))
        }
        other => Reply::done(Err(format!("unknown request: {other}"))),
    };
    if let Some(p) = req.password.as_mut() {
        zeroize::Zeroize::zeroize(p);
    }
    reply
}

/// Starts the pipe server on its own thread (the service and console mode).
pub fn serve(manager: Shared) {
    std::thread::spawn(move || {
        let sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let mut psd: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: NUL-terminated SDDL; the descriptor lives for the whole process (freed never; one allocation).
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut psd, std::ptr::null_mut()) } == 0 {
            log!("pipe: security descriptor: {}", std::io::Error::last_os_error());
            return;
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: psd, bInheritHandle: 0 };
        let name: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let mut failures = 0;
        loop {
            // SAFETY: valid name and security attributes; the handle is owned by the File below.
            let h = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                failures += 1;
                if failures == 1 {
                    log!("pipe: cannot create {PIPE_NAME}: {}", std::io::Error::last_os_error());
                }
                if failures > 20 {
                    // SAFETY: allocated above.
                    unsafe { LocalFree(psd) };
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            failures = 0;
            // SAFETY: a fresh pipe handle; the File owns it from here.
            let pipe = unsafe { File::from_raw_handle(h) };
            // SAFETY: valid handle, synchronous.
            let connected = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected {
                continue;
            }
            let m = manager.clone();
            std::thread::spawn(move || {
                let _ = serve_one(&m, &pipe);
                // SAFETY: the pipe is still open (closed when `pipe` drops after this).
                unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) };
            });
        }
    });
}

fn serve_one(manager: &Shared, pipe: &File) -> std::io::Result<()> {
    let mut line = Vec::new();
    BufReader::new(pipe.take(MAX_REQUEST)).read_until(b'\n', &mut line)?;
    let reply = match serde_json::from_slice::<Request>(&line) {
        Ok(req) => lang::with(Lang::parse(&req.lang).unwrap_or(Lang::Vi), || handle(manager, req)),
        Err(e) => Reply::done(Err(format!("bad request: {e}"))),
    };
    zeroize::Zeroize::zeroize(&mut line);
    let mut out = serde_json::to_vec(&reply).unwrap_or_default();
    out.push(b'\n');
    let mut w = pipe;
    w.write_all(&out)?;
    // FlushFileBuffers: waits until the client has read the reply (DisconnectNamedPipe throws away what is still unread;
    // File::flush does nothing)
    pipe.sync_all()
}

/// A request with the language of its answer.
#[derive(Serialize)]
struct Sent<'a> {
    #[serde(flatten)]
    req: &'a Request,
    lang: &'static str,
}

/// The app's side: sends one request and waits for the reply. `Err` when the service cannot be reached.
pub fn call(req: &Request) -> Result<Reply, String> {
    let mut tries = 0;
    let pipe = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(tr!("không kết nối được dịch vụ: {e}", "the service cannot be reached: {e}", "无法连接到服务：{e}")),
        }
    };
    // The server must be the service (session 0) or run in this user's own session (console mode)
    let mut server = u32::MAX;
    let mut mine = u32::MAX;
    // SAFETY: valid pipe handle and output pointers.
    let known = unsafe { GetNamedPipeServerSessionId(pipe.as_raw_handle(), &mut server) } != 0
        && unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut mine) } != 0;
    if !known || (server != 0 && server != mine) {
        return Err(tr!("kênh RuShido không thuộc dịch vụ (bị từ chối)", "the RuShido channel does not belong to the service (refused)", "RuShido 通道不属于该服务（已拒绝）"));
    }
    let mut out = serde_json::to_vec(&Sent { req, lang: lang::current().code() }).map_err(|e| e.to_string())?;
    out.push(b'\n');
    let mut w = &pipe;
    let written = w.write_all(&out);
    zeroize::Zeroize::zeroize(&mut out);
    written.map_err(|e| e.to_string())?;
    let mut line = Vec::new();
    BufReader::new((&pipe).take(MAX_REPLY)).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
    serde_json::from_slice(&line).map_err(|e| tr!("trả lời không hợp lệ từ dịch vụ: {e}", "invalid answer from the service: {e}", "服务返回了无效的响应：{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_carry_the_language_once() {
        let req = Request { op: "eject".into(), disk: 2, password: Some("x".into()), ..Default::default() };
        let json = serde_json::to_string(&Sent { req: &req, lang: "zh-Hans" }).unwrap();
        assert_eq!(json.matches("lang").count(), 1);
        let back: Request = serde_json::from_str(&json).unwrap();
        assert_eq!((back.op.as_str(), back.disk, back.password.as_deref(), back.lang.as_str()), ("eject", 2, Some("x"), "zh-Hans"));
        // An older window
        assert_eq!(serde_json::from_str::<Request>(r#"{"op":"status"}"#).unwrap().lang, "");
    }
}
