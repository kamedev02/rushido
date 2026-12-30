//! Installing, updating and removing the service; administrator checks and self-elevation.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use apfs_core::tr;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, INFINITE, OpenProcessToken, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

use crate::log;
use crate::service::{DESCRIPTION, DISPLAY_NAME, SERVICE_NAME};

/// The C# product's service: both would try to mount the same disks.
const CSHARP_SERVICE: &str = "APFSforWindows";
/// This program's service before it was renamed RuShido: removed on install so the two do not mount the same disks.
const OLD_SERVICE: &str = "HashidoRs";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Whether this process runs with administrator rights (elevated token).
pub fn is_elevated() -> bool {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: pseudo handle of the current process; `token` is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: `e` is the right size for TokenElevation.
    let ok = unsafe {
        GetTokenInformation(token, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len)
    };
    // SAFETY: opened above.
    unsafe { CloseHandle(token) };
    ok != 0 && e.TokenIsElevated != 0
}

/// Runs this program again with administrator rights (UAC prompt) and the given arguments, waits for it and returns its
/// exit code (`None` when the user said no). `show`: give it a visible window (console commands).
pub fn run_elevated(args: &str, show: bool) -> Option<u32> {
    let exe = std::env::current_exe().ok()?;
    let file = wide(&exe.to_string_lossy());
    let verb = wide("runas");
    let params = wide(args);
    // SAFETY: zero is a valid SHELLEXECUTEINFOW before the fields below are set.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = if show { SW_SHOWNORMAL } else { SW_HIDE };
    // SAFETY: the strings outlive the call; hProcess is closed below.
    if unsafe { ShellExecuteExW(&mut info) } == 0 || info.hProcess.is_null() {
        return None;
    }
    let mut code = 0u32;
    // SAFETY: valid process handle from ShellExecuteExW.
    unsafe {
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    Some(code)
}

/// `%ProgramFiles%\RuShido\rushido.exe`: the service runs from there, so the downloaded file can be moved or deleted.
pub fn install_path() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    base.join("RuShido").join("rushido.exe")
}

/// Whether the installed program is another build than this one. The bytes are compared: two builds may carry the same
/// version. The answer is kept until the installed file changes (the window asks every few seconds).
pub fn installed_is_another_build() -> bool {
    static LAST: Mutex<Option<(SystemTime, u64, bool)>> = Mutex::new(None);
    let target = install_path();
    let Ok(meta) = std::fs::metadata(&target) else { return false };
    let (time, len) = (meta.modified().unwrap_or(SystemTime::UNIX_EPOCH), meta.len());
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, l, other)) = *last
        && (t, l) == (time, len)
    {
        return other;
    }
    let Some(other) = std::env::current_exe().ok().and_then(|me| files_differ(&me, &target)) else { return false };
    *last = Some((time, len, other));
    other
}

/// `None` when one of them cannot be read.
fn files_differ(a: &Path, b: &Path) -> Option<bool> {
    if std::fs::metadata(a).ok()?.len() != std::fs::metadata(b).ok()?.len() {
        return Some(true);
    }
    Some(std::fs::read(a).ok()? != std::fs::read(b).ok()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatusText {
    NotInstalled,
    Running,
    Stopped,
    Other,
}

pub fn status_of(name: &str) -> ServiceStatusText {
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else { return ServiceStatusText::Other };
    let Ok(s) = m.open_service(name, ServiceAccess::QUERY_STATUS) else { return ServiceStatusText::NotInstalled };
    match s.query_status().map(|st| st.current_state) {
        Ok(ServiceState::Running) => ServiceStatusText::Running,
        Ok(ServiceState::Stopped) => ServiceStatusText::Stopped,
        _ => ServiceStatusText::Other,
    }
}

pub fn status() -> ServiceStatusText {
    status_of(SERVICE_NAME)
}

pub fn csharp_service_running() -> bool {
    status_of(CSHARP_SERVICE) == ServiceStatusText::Running
}

fn stop_and_wait(s: &windows_service::service::Service) {
    if s.query_status().is_ok_and(|st| st.current_state != ServiceState::Stopped) {
        let _ = s.stop();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(60) {
            if s.query_status().is_ok_and(|st| st.current_state == ServiceState::Stopped) {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

/// Installs (or updates) and starts the service. Needs administrator rights.
pub fn install() -> Result<(), String> {
    if apfs_mount::winfsp::install_dir().is_none() {
        return Err(tr!("WinFsp chưa được cài. Hãy cài WinFsp từ https://winfsp.dev/rel/ (bản .msi), rồi chạy lại.", "WinFsp is not installed. Install WinFsp from https://winfsp.dev/rel/ (the .msi file), then try again.", "尚未安装 WinFsp。请从 https://winfsp.dev/rel/ 安装 WinFsp（.msi 文件），然后重试。"));
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)
        .map_err(|e| tr!("không mở được Service Manager (cần quyền admin): {e}", "the Service Manager could not be opened (administrator rights are needed): {e}", "无法打开服务管理器（需要管理员权限）：{e}"))?;
    remove_old_service(&manager);
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG | ServiceAccess::DELETE;
    let existing = manager.open_service(SERVICE_NAME, access).ok();
    if let Some(s) = &existing {
        println!("{}", tr!("Đang dừng dịch vụ cũ để cập nhật…", "Stopping the installed service to update it…", "正在停止现有服务以进行更新…"));
        stop_and_wait(s);
    }

    // Copy this program to Program Files (the service runs from there)
    let target = install_path();
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let same = std::fs::canonicalize(&me).ok() == std::fs::canonicalize(&target).ok();
    if !same {
        std::fs::create_dir_all(target.parent().expect("has a parent")).map_err(|e| format!("{}: {e}", target.display()))?;
        let mut tries = 0;
        loop {
            match std::fs::copy(&me, &target) {
                Ok(_) => break,
                Err(e) if tries < 10 => {
                    tries += 1;
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(e) => return Err(tr!("không chép được vào {}: {e}", "could not copy to {}: {e}", "无法复制到 {}：{e}", target.display())),
            }
        }
    }

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: target.clone(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = match existing {
        Some(s) => {
            s.change_config(&info).map_err(|e| tr!("không cập nhật được dịch vụ: {e}", "the service could not be updated: {e}", "无法更新服务：{e}"))?;
            s
        }
        None => manager.create_service(&info, access).map_err(|e| tr!("không tạo được dịch vụ: {e}", "the service could not be created: {e}", "无法创建服务：{e}"))?,
    };
    let _ = service.set_description(DESCRIPTION);
    // Restart after a crash
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) },
        ]),
    });
    service.start::<&str>(&[]).map_err(|e| tr!("không khởi động được dịch vụ: {e}", "the service could not be started: {e}", "无法启动服务：{e}"))?;
    log!("installed {} at {} and started", SERVICE_NAME, target.display());
    Ok(())
}

/// Removes the service of the version before the rename (`HashidoRs`, `%ProgramFiles%\HashidoRs`), if present.
fn remove_old_service(manager: &ServiceManager) {
    let Ok(s) = manager.open_service(OLD_SERVICE, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) else { return };
    println!("{}", tr!("Đang gỡ dịch vụ cũ ({OLD_SERVICE}) của bản trước khi đổi tên…", "Removing the old service ({OLD_SERVICE}) from before the rename…", "正在移除改名前的旧服务（{OLD_SERVICE}）…"));
    stop_and_wait(&s);
    match s.delete() {
        Ok(()) => log!("old service {OLD_SERVICE} removed"),
        Err(e) => log!("old service {OLD_SERVICE} could not be removed: {e}"),
    }
    let old_dir = install_path().parent().and_then(|p| p.parent()).map(|p| p.join(OLD_SERVICE));
    if let Some(d) = old_dir {
        for _ in 0..10 {
            if !d.exists() || std::fs::remove_dir_all(&d).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// Stops and removes the service and its program files (the log stays).
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| tr!("không mở được Service Manager: {e}", "the Service Manager could not be opened: {e}", "无法打开服务管理器：{e}"))?;
    match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        Ok(s) => {
            stop_and_wait(&s);
            s.delete().map_err(|e| tr!("không xóa được dịch vụ: {e}", "the service could not be removed: {e}", "无法删除服务：{e}"))?;
        }
        Err(_) => println!("{}", tr!("Dịch vụ chưa được cài.", "The service is not installed.", "服务尚未安装。")),
    }
    let target = install_path();
    let me = std::env::current_exe().ok().and_then(|p| std::fs::canonicalize(p).ok());
    if me.is_some() && me == std::fs::canonicalize(&target).ok() {
        println!("{}", tr!("(File {} đang chạy nên chưa xóa được; bạn có thể xóa tay sau.)", "(The file {} is running and could not be deleted; you can delete it later.)", "（文件 {} 正在运行，无法删除；您可以稍后手动删除。）", target.display()));
    } else {
        for _ in 0..10 {
            if !target.exists() || std::fs::remove_file(&target).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        let _ = std::fs::remove_dir(target.parent().expect("has a parent"));
    }
    log!("{SERVICE_NAME} uninstalled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::files_differ;

    /// Builds of the same version and size are told apart.
    #[test]
    fn builds_are_compared_by_content() {
        let dir = std::env::temp_dir().join(format!("rushido-build-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, data: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, data).unwrap();
            p
        };
        let (a, same, other, longer) = (file("a", b"1.9.1 x"), file("b", b"1.9.1 x"), file("c", b"1.9.1 y"), file("d", b"1.9.1 xx"));
        assert_eq!(files_differ(&a, &same), Some(false));
        assert_eq!(files_differ(&a, &other), Some(true));
        assert_eq!(files_differ(&a, &longer), Some(true));
        assert_eq!(files_differ(&a, &dir.join("none")), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
