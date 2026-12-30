//! The window (Slint, laid out in `ui/*.slint`). It talks to the service through the pipe (`ipc`); installing and removing the
//! service run this program again with administrator rights.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use apfs_core::{lang, tr};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::ipc::{self, DiskStatus, Reply, Request};
use crate::settings::{Language, Settings, Theme};
use crate::{about, log, setup, update};

slint::slint! {
    #[edition = "1.19"]
    export { Tr, AppWindow, DiskRow, ContainerRow, VolumeRow, LinkRow, LogRow } from "../ui/app.slint";
}

/// What the poller found (sent to the UI thread).
struct Snapshot {
    /// Version of the service that answered; empty when none did.
    service_version: String,
    service_text: String,
    service_short: String,
    service_ok: bool,
    service_installed: bool,
    /// Where WinFsp is installed.
    winfsp: Option<String>,
    reachable: bool,
    /// `None`: same disks as last time (the rows are kept, so a password being typed is not lost).
    disks: Option<Vec<DiskStatus>>,
    /// `None`: same lines as last time (the list keeps its scroll position).
    activity: Option<Vec<String>>,
    /// Drives mounted since the last answer of the service.
    new_drives: Vec<String>,
}

/// What the poller remembers between two snapshots.
#[derive(Default)]
struct Seen {
    disks: Option<Vec<DiskStatus>>,
    log: Option<Vec<String>>,
    /// Mounted drives at the last answer; `None` before the first one (drives already there are not new).
    drives: Option<HashSet<String>>,
}

impl Seen {
    /// Records the drives of an answer and returns the ones that were not there before.
    fn new_drives(&mut self, disks: &[DiskStatus]) -> Vec<String> {
        let now: Vec<String> = disks.iter().flat_map(|d| &d.volumes).filter_map(|v| v.mount_point.clone()).collect();
        let before = self.drives.replace(now.iter().cloned().collect());
        match before {
            Some(b) => now.into_iter().filter(|d| !b.contains(d)).collect(),
            None => Vec::new(),
        }
    }
}

fn take_snapshot(seen: &mut Seen) -> Snapshot {
    let winfsp = apfs_mount::winfsp::install_dir();
    let winfsp_ok = winfsp.is_some();
    let svc = setup::status();
    let installed = svc != setup::ServiceStatusText::NotInstalled;
    let reply = ipc::call(&Request { op: "status".into(), ..Default::default() });
    let (status, err) = match reply {
        Ok(r) => (r.status, None),
        Err(e) => (None, Some(e)),
    };
    let reachable = status.is_some();
    let outdated = reachable && svc == setup::ServiceStatusText::Running && setup::installed_is_another_build();
    let (service_text, service_ok) = if !winfsp_ok {
        (tr!("Chưa cài WinFsp — RuShido cần WinFsp để tạo ổ đĩa trong Explorer. Bấm “Tải WinFsp”, cài bản .msi rồi quay lại đây.", "WinFsp is not installed — RuShido needs it to create drives in Explorer. Click “Get WinFsp”, install the .msi file and come back here.", "尚未安装 WinFsp，RuShido 需要它在资源管理器中创建驱动器。请点击“下载 WinFsp”，安装 .msi 文件后返回此处。"), false)
    } else if outdated {
        (tr!("Dịch vụ đang chạy là một bản khác với chương trình bạn vừa mở. Bấm “Cài lại / khởi động” để dịch vụ dùng đúng bản này.", "The running service is a different build from the program you opened. Click “Reinstall / start” so that the service uses this one.", "正在运行的服务与您打开的程序不是同一版本。请点击“重新安装/启动”，让服务使用此版本。"), false)
    } else if reachable && svc == setup::ServiceStatusText::Running {
        (tr!("Dịch vụ đang chạy. Cắm ổ Mac vào là ổ tự hiện trong Explorer.", "The service is running. Plug in a Mac disk and it appears in Explorer by itself.", "服务正在运行。插入 Mac 磁盘后会自动显示在资源管理器中。"), true)
    } else if reachable {
        (tr!("Đang chạy ở chế độ gỡ lỗi (cửa sổ console). Đóng cửa sổ đó thì các ổ sẽ bị gỡ.", "Running in debug mode (console window). Closing that window removes the drives.", "正在以调试模式（控制台窗口）运行。关闭该窗口会移除驱动器。"), true)
    } else {
        match svc {
            setup::ServiceStatusText::NotInstalled => {
                (tr!("Dịch vụ chưa được cài. Bấm “Cài đặt dịch vụ” để RuShido tự nhận ổ Mac mỗi khi cắm vào (Windows sẽ hỏi quyền quản trị).", "The service is not installed. Click “Install service” so that RuShido finds Mac disks whenever you plug them in (Windows will ask for administrator rights).", "服务尚未安装。点击“安装服务”，RuShido 即可在插入 Mac 磁盘时自动识别（Windows 会请求管理员权限）。"), false)
            }
            setup::ServiceStatusText::Stopped => (tr!("Dịch vụ đang dừng — ổ Mac sẽ không hiện. Bấm “Cài lại / khởi động”.", "The service is stopped — Mac disks will not appear. Click “Reinstall / start”.", "服务已停止，Mac 磁盘不会显示。请点击“重新安装/启动”。"), false),
            setup::ServiceStatusText::Running => (
                tr!("Dịch vụ đang chạy nhưng không trả lời ({}). Có thể đó là bản cũ — bấm “Cài lại / khởi động” để cập nhật.", "The service is running but does not answer ({}). It may be an old version — click “Reinstall / start” to update it.", "服务正在运行但没有响应（{}）。可能是旧版本，请点击“重新安装/启动”进行更新。", err.unwrap_or_default()),
                false,
            ),
            setup::ServiceStatusText::Other => (tr!("Dịch vụ đang khởi động hoặc dừng…", "The service is starting or stopping…", "服务正在启动或停止…"), false),
        }
    };
    let service_short = match (service_ok, svc) {
        _ if !winfsp_ok => tr!("Thiếu WinFsp", "WinFsp missing", "缺少 WinFsp"),
        _ if outdated => tr!("Dịch vụ là bản khác", "Service is another build", "服务版本不同"),
        (true, _) => tr!("Dịch vụ đang chạy", "Service running", "服务正在运行"),
        (false, setup::ServiceStatusText::NotInstalled) => tr!("Chưa cài dịch vụ", "Service not installed", "服务未安装"),
        (false, setup::ServiceStatusText::Stopped) => tr!("Dịch vụ đang dừng", "Service stopped", "服务已停止"),
        (false, setup::ServiceStatusText::Running) => tr!("Dịch vụ không trả lời", "Service not answering", "服务无响应"),
        (false, setup::ServiceStatusText::Other) => tr!("Đang chuyển trạng thái", "Changing state", "正在切换状态"),
    };
    // Without an answer the known drives stay known: a missed reply must not make them "new" again
    let new_drives = status.as_ref().map(|s| seen.new_drives(&s.disks)).unwrap_or_default();
    let (service_version, disks_now, lines) = match status {
        Some(s) => (s.version, s.disks, s.log),
        None => Default::default(),
    };
    let disks = (seen.disks.as_ref() != Some(&disks_now)).then(|| disks_now.clone());
    seen.disks = Some(disks_now);
    let activity = (seen.log.as_ref() != Some(&lines)).then(|| lines.clone());
    seen.log = Some(lines);
    Snapshot {
        service_version,
        service_text,
        service_short,
        service_ok,
        service_installed: installed,
        winfsp,
        reachable,
        disks,
        activity,
        new_drives,
    }
}

/// A log line for the list: time (without the date) and text ("[2026-12-04 10:56:23] x" → "10:56:23", "x").
fn log_row(line: &str) -> LogRow {
    match line.strip_prefix('[').and_then(|r| r.split_once("] ")) {
        Some((stamp, text)) => LogRow { time: stamp.rsplit(' ').next().unwrap_or(stamp).into(), text: text.trim_start().into() },
        None => LogRow { time: SharedString::new(), text: line.into() },
    }
}

fn size_text(bytes: u64) -> String {
    let gb = bytes as f64 / 1e9;
    if gb >= 1000.0 { format!("{:.1} TB", gb / 1000.0) } else { format!("{gb:.1} GB") }
}

/// Used share (0–1) and "free of total", when the service told the sizes (older ones do not).
fn space(v: &ipc::VolumeStatus) -> (f32, String) {
    match (v.free, v.total) {
        (Some(free), Some(total)) if total > 0 && free <= total => {
            ((total - free) as f32 / total as f32, tr!("Trống {} / {}", "{} free of {}", "可用 {}，共 {}", size_text(free), size_text(total)))
        }
        _ => (0.0, String::new()),
    }
}

fn volume_detail(v: &ipc::VolumeStatus, writable: bool) -> String {
    match v.state.as_str() {
        "mounted" => {
            let mode = if writable { tr!("đọc và ghi", "read and write", "读写") } else { tr!("chỉ đọc", "read-only", "只读") };
            let mut s = tr!("Đang hiện ở ổ {} · {mode}", "Shown as drive {} · {mode}", "驱动器 {} · {mode}", v.mount_point.as_deref().unwrap_or("?"));
            if v.busy {
                s.push_str(&tr!(" · đang có file mở", " · files open", " · 有文件正在使用"));
            }
            s
        }
        "locked" => match &v.message {
            Some(h) if !h.is_empty() => tr!("Đã mã hóa — nhập mật khẩu của volume (gợi ý: {h})", "Encrypted — enter the volume's password (hint: {h})", "已加密，请输入宗卷密码（提示：{h}）"),
            _ => tr!("Đã mã hóa — nhập mật khẩu của volume", "Encrypted — enter the volume's password", "已加密，请输入宗卷密码"),
        },
        "switching" => tr!("Tạm gỡ khỏi Explorer trong lúc kiểm tra", "Out of Explorer while it is being checked", "检查期间暂时从资源管理器中移除"),
        "hidden" => tr!("Volume hệ thống của macOS ({}), không gắn", "macOS system volume ({}), not mounted", "macOS 系统宗卷（{}），不装载", v.message.as_deref().unwrap_or("?")),
        _ => v.message.clone().unwrap_or_else(|| tr!("Không mở được", "Could not be opened", "无法打开")),
    }
}

/// The lines to turn writing on and off, one per partition with a drive (none from a service that cannot write).
fn container_rows(d: &DiskStatus) -> Vec<ContainerRow> {
    let used: Vec<_> = d.containers.iter().filter(|c| d.volumes.iter().any(|v| v.container == c.index && v.state != "hidden")).collect();
    used.iter()
        .map(|c| {
            let names: Vec<&str> =
                d.volumes.iter().filter(|v| v.container == c.index && v.state != "hidden").map(|v| v.name.as_str()).collect();
            let what = if used.len() > 1 { tr!("Phân vùng của {}: ", "Partition of {}: ", "{} 所在分区：", names.join(", ")) } else { String::new() };
            let text = match c.state.as_str() {
                "writable" => tr!("đã bật ghi. Trước khi rút, luôn bấm “Gỡ ổ an toàn” để mọi thay đổi được lưu.", "writing is on. Always click “Safely eject” before unplugging, so that all changes are saved.", "已启用写入。拔出前请务必点击“安全弹出”，以保存所有更改。"),
                "switching" => tr!("đang kiểm tra toàn bộ cấu trúc trước khi cho ghi. Đừng rút ổ.", "checking the whole structure before writing is allowed. Do not unplug the disk.", "允许写入前正在检查全部结构。请勿拔出磁盘。"),
                _ => tr!("chỉ đọc, RuShido không ghi gì lên ổ.", "read-only, RuShido writes nothing to the disk.", "只读，RuShido 不会向磁盘写入任何内容。"),
            };
            let mut text = format!("{what}{text}");
            if let Some(p) = c.progress.filter(|&p| p > 0) {
                text.push_str(&tr!(" Đã xong {p}%.", " {p}% done.", " 已完成 {p}%。"));
            }
            if what.is_empty() {
                let mut chars = text.chars();
                text = chars.next().map(|f| f.to_uppercase().chain(chars).collect()).unwrap_or_default();
            }
            ContainerRow {
                disk: d.id as i32,
                index: c.index as i32,
                state: c.state.clone().into(),
                text: text.into(),
                reason: c.reason.clone().unwrap_or_default().into(),
            }
        })
        .collect()
}

fn to_rows(disks: &[DiskStatus], show_system: bool) -> ModelRc<DiskRow> {
    let rows: Vec<DiskRow> = disks
        .iter()
        .map(|d| DiskRow {
            id: d.id as i32,
            label: d.label.clone().into(),
            ejected: d.ejected,
            containers: ModelRc::new(VecModel::from(container_rows(d))),
            volumes: ModelRc::new(VecModel::from(
                d.volumes
                    .iter()
                    .filter(|v| show_system || v.state != "hidden")
                    .filter(|v| !(d.ejected && v.state == "failed"))
                    .map(|v| {
                        let (used, space) = space(v);
                        VolumeRow {
                            disk: d.id as i32,
                            container: v.container as i32,
                            index: v.index as i32,
                            name: v.name.clone().into(),
                            state: v.state.clone().into(),
                            letter: v.mount_point.clone().unwrap_or_default().into(),
                            detail: volume_detail(v, d.containers.iter().any(|c| c.index == v.container && c.state == "writable")).into(),
                            used,
                            space: space.into(),
                        }
                    })
                    .collect::<Vec<_>>(),
            )),
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn links(list: &[about::Link]) -> ModelRc<LinkRow> {
    let rows: Vec<LinkRow> = list.iter().map(|l| LinkRow { name: l.name.into(), value: l.value[lang::current() as usize].into(), url: l.url.into() }).collect();
    ModelRc::new(VecModel::from(rows))
}

/// Puts the window in the language of the settings: this process, the texts of the `.slint` files and the links.
fn fill_language(ui: &AppWindow, language: Language) {
    lang::set(language.lang());
    ui.global::<Tr>().set_lang(lang::current() as i32);
    ui.set_author_links(links(about::AUTHOR_LINKS));
    ui.set_donate(links(about::DONATE));
    ui.set_upstream(links(about::UPSTREAM));
    ui.set_credits(links(about::CREDITS));
}

/// The parts that do not come from the service: version, author, links and the saved settings.
fn fill_static(ui: &AppWindow, s: &Settings) {
    fill_language(ui, s.language);
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    ui.set_full_version(update::own_version().into());
    ui.set_log_path(log::path().display().to_string().into());
    ui.set_author(about::AUTHOR.into());
    ui.set_language(match s.language {
        Language::System => 0,
        Language::Vi => 1,
        Language::En => 2,
        Language::Zh => 3,
    });
    ui.set_theme(match s.theme {
        Theme::System => 0,
        Theme::Light => 1,
        Theme::Dark => 2,
    });
    ui.set_auto_open(s.auto_open);
    ui.set_show_system(s.show_system);
    ui.set_check_updates(s.check_updates);
    ui.set_skipped_update(s.skipped_update.as_str().into());
    ui.invoke_apply_theme();
}

fn settings_of(ui: &AppWindow) -> Settings {
    let theme = match ui.get_theme() {
        1 => Theme::Light,
        2 => Theme::Dark,
        _ => Theme::System,
    };
    let language = match ui.get_language() {
        1 => Language::Vi,
        2 => Language::En,
        3 => Language::Zh,
        _ => Language::System,
    };
    Settings {
        theme,
        language,
        auto_open: ui.get_auto_open(),
        show_system: ui.get_show_system(),
        check_updates: ui.get_check_updates(),
        skipped_update: ui.get_skipped_update().into(),
    }
}

fn apply(ui: &AppWindow, s: Snapshot) {
    ui.set_service_version(s.service_version.into());
    ui.set_service_text(s.service_text.into());
    ui.set_service_short(s.service_short.into());
    ui.set_service_ok(s.service_ok);
    ui.set_service_installed(s.service_installed);
    ui.set_winfsp_ok(s.winfsp.is_some());
    ui.set_winfsp_text(s.winfsp.map_or(tr!("Chưa cài. RuShido cần WinFsp để tạo ổ đĩa trong Explorer.", "Not installed. RuShido needs WinFsp to create drives in Explorer.", "未安装。RuShido 需要 WinFsp 在资源管理器中创建驱动器。"), |d| tr!("Đã cài: {d}", "Installed: {d}", "已安装：{d}")).into());
    ui.set_reachable(s.reachable);
    if let Some(lines) = s.activity {
        let rows: Vec<LogRow> = lines.iter().rev().map(|l| log_row(l)).collect();
        ui.set_activity(ModelRc::new(VecModel::from(rows)));
    }
    if let Some(d) = s.disks {
        ui.set_disks(to_rows(&d, ui.get_show_system()));
    }
    if ui.get_auto_open() {
        for d in &s.new_drives {
            open_drive(d);
        }
    }
}

/// What to send with a bug report.
fn diagnostics() -> String {
    let mut out = format!("RuShido {}\n", update::own_version());
    out += &format!("WinFsp: {}\n", apfs_mount::winfsp::install_dir().unwrap_or_else(|| "not installed".into()));
    out += &format!("Service: {:?}\n", setup::status());
    match ipc::call(&Request { op: "status".into(), ..Default::default() }) {
        Ok(Reply { status: Some(s), .. }) => {
            out += &format!("Service version: {}\n", s.version);
            for d in &s.disks {
                out += &format!("Disk {}: {}{}\n", d.id, d.label, if d.ejected { " (ejected)" } else { "" });
                for c in &d.containers {
                    out += &format!("  container {}: {} {}\n", c.index, c.state, c.reason.as_deref().unwrap_or_default());
                }
                for v in &d.volumes {
                    // The message of a locked volume is the password hint: left out
                    let message = v.message.as_deref().filter(|_| v.state != "locked").unwrap_or_default();
                    out += &format!("  {} [{}] {} {message}\n", v.name, v.state, v.mount_point.as_deref().unwrap_or("-"));
                }
            }
            out += &format!("\n{}\n", s.log.join("\n"));
        }
        Ok(r) => out += &format!("{}\n", r.message),
        Err(e) => out += &format!("{e}\n\n{}\n", log::tail(60).join("\n")),
    }
    out
}

fn show(weak: &slint::Weak<AppWindow>, ok: bool, msg: String) {
    let w = weak.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(ui) = w.upgrade() {
            ui.set_working(false);
            ui.set_message(SharedString::from(msg));
            ui.set_message_error(!ok);
        }
    });
}

/// Runs `job` off the UI thread with the "working" state, then shows its message and refreshes.
fn background(ui: &AppWindow, wake: &mpsc::Sender<()>, job: impl FnOnce(&slint::Weak<AppWindow>) -> (bool, String) + Send + 'static) {
    ui.set_working(true);
    ui.set_message(SharedString::new());
    let weak = ui.as_weak();
    let wake = wake.clone();
    std::thread::spawn(move || {
        let (ok, msg) = job(&weak);
        show(&weak, ok, msg);
        let _ = wake.send(());
    });
}

/// Sends a request; a password in it is wiped afterwards.
fn request(mut req: Request) -> (bool, String) {
    let r = ipc::call(&req);
    if let Some(p) = req.password.as_mut() {
        zeroize::Zeroize::zeroize(p);
    }
    match r {
        Ok(r) => (r.ok, r.message),
        Err(e) => (false, e),
    }
}

/// Runs `rushido <cmd>` with administrator rights and returns its outcome.
fn elevated(cmd: &str) -> (bool, String) {
    let result = std::env::temp_dir().join(format!("rushido-result-{}.txt", std::process::id()));
    let _ = std::fs::write(&result, "");
    let code = setup::run_elevated(&format!("{cmd} --lang {} --result \"{}\"", lang::current().code(), result.display()), false);
    let text = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_file(&result);
    match code {
        None => (false, tr!("Không có quyền quản trị (bạn đã chọn “No”).", "No administrator rights (you answered “No”).", "没有管理员权限（您选择了“否”）。")),
        Some(0) => (true, if text.trim().is_empty() { tr!("Xong.", "Done.", "完成。") } else { text.trim().to_owned() }),
        Some(c) => (false, if text.trim().is_empty() { tr!("Không thành công (mã {c}). Xem file log.", "It did not work (code {c}). See the log file.", "操作失败（代码 {c}）。请查看日志文件。") } else { text.trim().to_owned() }),
    }
}

/// Shows the bar about a newer release.
fn show_update(ui: &AppWindow, found: update::Release) {
    ui.set_update_url(found.url().into());
    ui.set_update_version(found.to_string().into());
}

/// Looks for a newer release now, once a day and when woken, as long as the setting is on. Without a network it stays silent.
fn watch_updates(weak: slint::Weak<AppWindow>, enabled: Arc<AtomicBool>, woken: mpsc::Receiver<()>) {
    loop {
        if enabled.load(Ordering::Relaxed) {
            match update::check() {
                Ok(Some(found)) => {
                    let shown = weak.upgrade_in_event_loop(move |ui| {
                        // Turned off meanwhile?
                        if ui.get_check_updates() {
                            show_update(&ui, found);
                        }
                    });
                    if shown.is_err() {
                        break;
                    }
                }
                Ok(None) => {}
                Err(e) => log!("update check: {e}"),
            }
        }
        if woken.recv_timeout(Duration::from_secs(24 * 3600)) == Err(mpsc::RecvTimeoutError::Disconnected) {
            break;
        }
    }
}

pub fn run() -> i32 {
    let ui = match AppWindow::new() {
        Ok(u) => u,
        Err(e) => {
            log!("cannot open the window: {e}");
            return 1;
        }
    };
    fill_static(&ui, &Settings::load());
    // Until the first answer: no warning banner
    ui.set_service_text(tr!("Đang kiểm tra…", "Checking…", "正在检查…").into());
    ui.set_service_short(tr!("Đang kiểm tra…", "Checking…", "正在检查…").into());
    ui.set_service_ok(true);
    ui.set_reachable(true);
    ui.set_winfsp_ok(true);

    // Poller: every 1.5 s, or at once when woken after an action
    let (wake, woken) = mpsc::channel::<()>();
    // Set to have the disk rows built again although the disks are the same
    let rebuild = Arc::new(AtomicBool::new(false));
    {
        let weak = ui.as_weak();
        let rebuild = rebuild.clone();
        std::thread::spawn(move || {
            let mut seen = Seen::default();
            loop {
                if rebuild.swap(false, Ordering::Relaxed) {
                    seen.disks = None;
                }
                let snap = take_snapshot(&mut seen);
                let w = weak.clone();
                if slint::invoke_from_event_loop(move || {
                    if let Some(ui) = w.upgrade() {
                        apply(&ui, snap);
                    }
                })
                .is_err()
                {
                    break;
                }
                match woken.recv_timeout(Duration::from_millis(1500)) {
                    Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    }

    let checking = Arc::new(AtomicBool::new(ui.get_check_updates()));
    let (wake_updates, updates_woken) = mpsc::channel::<()>();
    {
        let (weak, checking) = (ui.as_weak(), checking.clone());
        std::thread::spawn(move || watch_updates(weak, checking, updates_woken));
    }
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_find_update(move || {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, |weak| match update::check() {
                Ok(Some(found)) => {
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_skipped_update(SharedString::new());
                        show_update(&ui, found);
                    });
                    (true, String::new())
                }
                Ok(None) => (true, tr!("Bạn đang dùng bản mới nhất.", "You have the latest version.", "您使用的已是最新版本。")),
                Err(e) => (false, tr!("Không kiểm tra được bản mới ({e}). Hãy xem lại kết nối mạng.", "Could not check for a new version ({e}). Check your network connection.", "无法检查新版本（{e}）。请检查网络连接。")),
            });
        }
    });

    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_install(move || {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, |_| elevated("install"));
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_uninstall(move || {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, |_| elevated("uninstall"));
        }
    });
    ui.on_get_winfsp(|| open_url("https://winfsp.dev/rel/"));
    ui.on_open_log(|| {
        let _ = std::process::Command::new("notepad.exe").arg(log::path()).spawn();
    });
    ui.on_open_drive(|letter| open_drive(&letter));
    ui.on_open_url(|url| open_url(&url));
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_settings_changed(move || {
        if let Some(ui) = weak.upgrade() {
            let s = settings_of(&ui);
            if s.language.lang() != lang::current() {
                fill_language(&ui, s.language);
                ui.set_message(SharedString::new());
            }
            if let Err(e) = s.save() {
                ui.set_message(tr!("Không lưu được cấu hình: {e}", "The settings could not be saved: {e}", "无法保存设置：{e}").into());
                ui.set_message_error(true);
            }
            if !s.check_updates {
                ui.set_update_version(SharedString::new());
            }
            if !checking.swap(s.check_updates, Ordering::Relaxed) && s.check_updates {
                let _ = wake_updates.send(());
            }
            rebuild.store(true, Ordering::Relaxed);
            let _ = wk.send(());
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_copy_diagnostics(move || {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, |weak| {
                let text = diagnostics();
                let copied = weak.upgrade_in_event_loop(move |ui| ui.invoke_copy_text(text.into())).is_ok();
                (copied, tr!("Đã sao chép thông tin chẩn đoán.", "The diagnostic information was copied.", "已复制诊断信息。"))
            });
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_rescan(move || {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, |_| request(Request { op: "rescan".into(), ..Default::default() }));
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_eject(move |disk, force| {
        if let Some(ui) = weak.upgrade() {
            ui.set_confirm_eject(-1);
            let wk2 = wk.clone();
            background(&ui, &wk, move |weak| {
                let req = Request { op: "eject".into(), disk: disk as u32, force, ..Default::default() };
                match ipc::call(&req) {
                    Ok(r) if r.busy => {
                        let w = weak.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = w.upgrade() {
                                ui.set_confirm_eject(disk);
                            }
                        });
                        let _ = wk2.send(());
                        (false, r.message)
                    }
                    Ok(r) => (r.ok, r.message),
                    Err(e) => (false, e),
                }
            });
        }
    });
    let weak = ui.as_weak();
    ui.on_cancel_eject(move || {
        if let Some(ui) = weak.upgrade() {
            ui.set_confirm_eject(-1);
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_remount(move |disk| {
        if let Some(ui) = weak.upgrade() {
            background(&ui, &wk, move |_| request(Request { op: "remount".into(), disk: disk as u32, ..Default::default() }));
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_set_writable(move |disk, container, on| {
        if let Some(ui) = weak.upgrade() {
            ui.set_confirm_write(-1);
            let op = if on { "write-on" } else { "write-off" };
            background(&ui, &wk, move |_| {
                request(Request { op: op.into(), disk: disk as u32, container: container as usize, ..Default::default() })
            });
        }
    });
    let weak = ui.as_weak();
    let wk = wake.clone();
    ui.on_unlock(move |disk, container, index, password| {
        if let Some(ui) = weak.upgrade() {
            let pw = zeroize::Zeroizing::new(password.to_string());
            background(&ui, &wk, move |_| {
                request(Request {
                    op: "unlock".into(),
                    disk: disk as u32,
                    container: container as usize,
                    volume: index as usize,
                    password: Some(pw.to_string()),
                    ..Default::default()
                })
            });
        }
    });

    let code = match ui.run() {
        Ok(()) => 0,
        Err(e) => {
            log!("window error: {e}");
            1
        }
    };
    drop(wake);
    code
}

fn open_drive(letter: &str) {
    let _ = std::process::Command::new("explorer.exe").arg(format!("{letter}\\")).spawn();
}

fn open_url(url: &str) {
    let _ = std::process::Command::new("rundll32.exe").args(["url.dll,FileProtocolHandler", url]).spawn();
}

#[cfg(test)]
mod tests;
