//! rushido.exe — Mac (APFS) disks in Windows Explorer (RuShido, the Rust port of Hashido). Drives are read-only until
//! the user allows writing on a disk.
//!
//! Double-click: the window (service state, install button, the Mac disks and their drives). The service scans the disks
//! every few seconds and mounts APFS volumes at free drive letters; unplugging the disk removes them.
//!
//! Commands (for scripts and debugging): `install`, `uninstall`, `status`, `disks`, `run`, `run --image F`, `service`
//! (Service Control Manager only). A GUI program has no console of its own: a command attaches to the console it was
//! started from, or opens one when it was started elevated.

#![windows_subsystem = "windows"]

mod about;
mod crash;
mod gui;
mod ipc;
mod log;
mod manager;
mod service;
mod settings;
mod setup;
mod writing;

use std::io::Write as _;
use std::sync::Arc;

use apfs_core::container::ApfsContainer;
use apfs_core::io::{BlockDevice, OffsetDevice};
use apfs_core::lang::{self, Lang};
use apfs_core::partitions::find_apfs_partitions;
use apfs_core::tr;
use settings::Settings;
use setup::ServiceStatusText;

fn main() {
    crash::install();
    apfs_core::diagnostics::full_check::set_physical_memory(apfs_windows::physical_memory());
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pause = args.iter().any(|a| a == "--pause");
    let lang = args.windows(2).find(|w| w[0] == "--lang").and_then(|w| Lang::parse(&w[1]));
    lang::set(lang.unwrap_or_else(|| Settings::load().language.lang()));
    let result_file = args.windows(2).find(|w| w[0] == "--result").map(|w| w[1].clone());
    let cmd = args
        .iter()
        .enumerate()
        .find(|(i, a)| !a.starts_with("--") && !(*i > 0 && matches!(args[i - 1].as_str(), "--result" | "--image" | "--lang")))
        .map(|(_, a)| a.as_str())
        .unwrap_or("");

    // The window and the service need no console; the other commands do
    if !matches!(cmd, "" | "service") && result_file.is_none() {
        console::attach(pause || cmd == "run");
    }

    let code = match cmd {
        "" => {
            log::init(false);
            gui::run()
        }
        "service" => match service::run_dispatcher() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("This command is started by Windows (Service Control Manager), not by hand: {e}");
                1
            }
        },
        "install" => admin_command("install", || match setup::install() {
            Ok(()) => {
                let mut msg = tr!("Đã cài và khởi động dịch vụ. Cắm ổ Mac vào là ổ sẽ hiện trong Explorer.", "The service is installed and running. Plug in a Mac disk and it appears in Explorer.", "服务已安装并启动。插入 Mac 磁盘后会显示在资源管理器中。");
                if setup::csharp_service_running() {
                    msg.push_str(&tr!(" CHÚ Ý: dịch vụ bản C# (APFSforWindows) cũng đang chạy; hai bản sẽ cùng mount một ổ — nên dừng một bản.", " NOTE: the service of the C# version (APFSforWindows) is running too; both would mount the same disk — stop one of them.", " 注意：C# 版本的服务 (APFSforWindows) 也在运行；两者会装载同一磁盘，请停止其中一个。"));
                }
                (0, msg)
            }
            Err(e) => (1, tr!("Lỗi: {e}", "Error: {e}", "错误：{e}")),
        }),
        "uninstall" => admin_command("uninstall", || match setup::uninstall() {
            Ok(()) => (0, tr!("Đã gỡ dịch vụ RuShido.", "The RuShido service was removed.", "已移除 RuShido 服务。")),
            Err(e) => (1, tr!("Lỗi: {e}", "Error: {e}", "错误：{e}")),
        }),
        "disks" => admin_command("disks", || (list_disks_command(), String::new())),
        "run" if args.iter().any(|a| a == "--image") => {
            // Disk images: no administrator rights needed (development and tests)
            let images: Vec<String> = args.windows(2).filter(|w| w[0] == "--image").map(|w| w[1].clone()).collect();
            log::init(true);
            service::run_console(&images)
        }
        "run" => admin_command("run", || {
            log::init(true);
            (service::run_console(&[]), String::new())
        }),
        "status" => {
            print_status();
            0
        }
        "-h" | "--help" | "help" => {
            println!("{}", help());
            0
        }
        other => {
            eprintln!("unknown command: {other}\n\n{}", help());
            2
        }
    };
    if pause {
        wait_enter();
    }
    std::process::exit(code);
}

fn help() -> String {
    tr!(
        "\
RuShido — ổ đĩa Mac (APFS) trong Windows Explorer (chỉ đọc cho đến khi bạn cho phép ghi trong cửa sổ)

  rushido               cửa sổ RuShido (nhấp đúp)
  rushido install       cài/cập nhật dịch vụ chạy nền và khởi động nó (cần admin)
  rushido uninstall     gỡ dịch vụ (cần admin)
  rushido status        trạng thái + log gần nhất
  rushido disks         liệt kê ổ đĩa và volume APFS (cần admin)
  rushido run           chạy quét/mount ngay trong cửa sổ console để gỡ lỗi (cần admin)
  rushido run --image F mount các volume APFS của file image F (không cần admin)

  --lang vi|en|zh       ngôn ngữ (mặc định: theo Cấu hình trong cửa sổ)
",
        "\
RuShido — Mac (APFS) disks in Windows Explorer (read-only until you allow writing in the window)

  rushido               the RuShido window (double-click)
  rushido install       install/update the background service and start it (needs admin)
  rushido uninstall     remove the service (needs admin)
  rushido status        state + latest log lines
  rushido disks         list the disks and APFS volumes (needs admin)
  rushido run           scan/mount in the console window, for debugging (needs admin)
  rushido run --image F mount the APFS volumes of the image file F (no admin needed)

  --lang vi|en|zh       language (default: as set in the window)
",
        "\
RuShido — 在 Windows 资源管理器中使用 Mac (APFS) 磁盘（在窗口中允许写入之前均为只读）

  rushido               RuShido 窗口（双击）
  rushido install       安装/更新后台服务并启动（需要管理员权限）
  rushido uninstall     移除服务（需要管理员权限）
  rushido status        状态和最近的日志
  rushido disks         列出磁盘和 APFS 宗卷（需要管理员权限）
  rushido run           在控制台窗口中扫描/装载，用于调试（需要管理员权限）
  rushido run --image F 装载镜像文件 F 中的 APFS 宗卷（不需要管理员权限）

  --lang vi|en|zh       语言（默认：窗口中的设置）
"
    )
}

mod console {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE,
        STD_OUTPUT_HANDLE, SetStdHandle,
    };

    fn valid(h: STD_HANDLE) -> bool {
        // SAFETY: trivial query.
        let h = unsafe { GetStdHandle(h) };
        !h.is_null() && h != INVALID_HANDLE_VALUE
    }

    /// Output to the console this was started from (a command prompt) or, with `own` or when there is none, to a new one.
    /// Redirected output (`> file`, a pipe) is kept as it is.
    pub fn attach(own: bool) {
        if valid(STD_OUTPUT_HANDLE) {
            return;
        }
        // SAFETY: plain console calls without pointers.
        let attached = !own && unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } != 0;
        if !attached && unsafe { AllocConsole() } == 0 {
            return;
        }
        for (name, which, access) in [
            ("CONOUT$", STD_OUTPUT_HANDLE, GENERIC_READ | GENERIC_WRITE),
            ("CONOUT$", STD_ERROR_HANDLE, GENERIC_READ | GENERIC_WRITE),
            ("CONIN$", STD_INPUT_HANDLE, GENERIC_READ | GENERIC_WRITE),
        ] {
            if valid(which) {
                continue;
            }
            let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: NUL-terminated name; the handle stays open for the life of the process as a standard handle.
            let h = unsafe {
                CreateFileW(w.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut())
            };
            if h != INVALID_HANDLE_VALUE {
                // SAFETY: a valid console handle.
                unsafe { SetStdHandle(which, h) };
            }
        }
        if attached {
            println!();
        }
    }
}

fn wait_enter() {
    print!("{}", tr!("\nBấm Enter để đóng…", "\nPress Enter to close…", "\n按 Enter 键关闭…"));
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    let _ = std::io::stdin().read_line(&mut s);
}

/// Runs `f` here when elevated; otherwise asks for administrator rights (UAC) and runs the same command in a new window.
/// With `--result FILE` (from the window) the message goes to that file instead of the console.
fn admin_command(name: &str, f: impl FnOnce() -> (i32, String)) -> i32 {
    let result_file = std::env::args().skip(1).collect::<Vec<_>>().windows(2).find(|w| w[0] == "--result").map(|w| w[1].clone());
    if setup::is_elevated() {
        log::init(false);
        let (code, msg) = f();
        match result_file {
            Some(p) => {
                let _ = std::fs::write(p, &msg);
            }
            None if !msg.is_empty() => println!("{msg}"),
            None => {}
        }
        return code;
    }
    println!("{}", tr!("Lệnh \"{name}\" cần quyền quản trị — Windows sẽ hỏi xác nhận (UAC)…", "The command \"{name}\" needs administrator rights — Windows will ask you to confirm (UAC)…", "命令“{name}”需要管理员权限，Windows 会请求确认 (UAC)…"));
    match setup::run_elevated(&format!("{name} --pause --lang {}", lang::current().code()), true) {
        Some(code) => code as i32,
        None => {
            println!("{}", tr!("Không có quyền quản trị (đã bị từ chối).", "No administrator rights (refused).", "没有管理员权限（已拒绝）。"));
            1
        }
    }
}

fn status_text(s: ServiceStatusText) -> String {
    match s {
        ServiceStatusText::NotInstalled => tr!("chưa cài", "not installed", "未安装"),
        ServiceStatusText::Running => tr!("ĐANG CHẠY", "RUNNING", "正在运行"),
        ServiceStatusText::Stopped => tr!("đã dừng", "stopped", "已停止"),
        ServiceStatusText::Other => tr!("không rõ / đang chuyển trạng thái", "unknown / changing state", "未知/正在切换状态"),
    }
}

fn print_status() {
    println!("RuShido {}", env!("CARGO_PKG_VERSION"));
    match apfs_mount::winfsp::install_dir() {
        Some(d) => println!("{}", tr!("  WinFsp:  đã cài ({d})", "  WinFsp:  installed ({d})", "  WinFsp：  已安装 ({d})")),
        None => println!("{}", tr!("  WinFsp:  CHƯA CÀI — tải tại https://winfsp.dev/rel/", "  WinFsp:  NOT INSTALLED — get it at https://winfsp.dev/rel/", "  WinFsp：  未安装，请从 https://winfsp.dev/rel/ 下载")),
    }
    println!("{}", tr!("  Dịch vụ: {}", "  Service: {}", "  服务：    {}", status_text(setup::status())));
    if setup::csharp_service_running() {
        println!("{}", tr!("  Chú ý:   dịch vụ bản C# (APFSforWindows) cũng đang chạy", "  Note:    the service of the C# version (APFSforWindows) is running too", "  注意：    C# 版本的服务 (APFSforWindows) 也在运行"));
    }
    println!("  Log:     {}", log::path().display());
    let tail = log::tail(25);
    if !tail.is_empty() {
        println!("{}", tr!("\n--- log gần nhất ---", "\n--- latest log lines ---", "\n--- 最近的日志 ---"));
        for l in tail {
            println!("{l}");
        }
    }
}

/// `rushido disks`: every physical disk, its APFS containers and volumes (diagnostics; read-only).
fn list_disks_command() -> i32 {
    let disks = match apfs_windows::list_disks() {
        Ok(d) => d,
        Err(e) => {
            println!("{}", tr!("Không liệt kê được ổ đĩa: {e}", "The disks could not be listed: {e}", "无法列出磁盘：{e}"));
            return 1;
        }
    };
    for (info, dev) in disks {
        println!(
            "\nPhysicalDrive{}: {} | {} | {:.1} GB | sector {}{}",
            info.number,
            if info.model.is_empty() { "?" } else { &info.model },
            info.bus_name(),
            info.length as f64 / 1e9,
            info.sector_size,
            if info.removable { " | removable" } else { "" }
        );
        let dev: Arc<dyn BlockDevice> = Arc::new(dev);
        let parts = match find_apfs_partitions(&*dev) {
            Ok(p) => p,
            Err(e) => {
                println!("{}", tr!("  bảng phân vùng không đọc được: {e}", "  the partition table cannot be read: {e}", "  无法读取分区表：{e}"));
                continue;
            }
        };
        if parts.is_empty() {
            println!("{}", tr!("  (không có APFS)", "  (no APFS)", "  （没有 APFS）"));
        }
        for p in parts {
            println!("  APFS container: offset {} | {:.1} GB | {}", p.offset, p.length as f64 / 1e9, p.description);
            let c = match OffsetDevice::new(dev.clone(), p.offset, p.length).and_then(|d| ApfsContainer::open(Arc::new(d), p.overlaps_other)) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    println!("{}", tr!("    không mở được: {e}", "    cannot be opened: {e}", "    无法打开：{e}"));
                    continue;
                }
            };
            for w in &c.warnings {
                println!("{}", tr!("    cảnh báo: {w}", "    warning: {w}", "    警告：{w}"));
            }
            match c.open_volumes(None, &[]) {
                Ok(vols) => {
                    for r in vols {
                        match r.volume {
                            Ok(v) => println!(
                                "    volume {}: \"{}\" | {} | {}{}",
                                r.index,
                                v.name,
                                v.role_name(),
                                tr!("{} file, {} thư mục", "{} files, {} folders", "{} 个文件，{} 个文件夹", v.num_files, v.num_directories),
                                if v.is_user_visible() { String::new() } else { tr!(" | hệ thống (không mount)", " | system (not mounted)", " | 系统（不装载）") }
                            ),
                            Err(e) => println!("    volume {}: {e}", r.index),
                        }
                    }
                }
                Err(e) => println!("{}", tr!("    không đọc được volume: {e}", "    the volumes cannot be read: {e}", "    无法读取宗卷：{e}")),
            }
        }
    }
    0
}
