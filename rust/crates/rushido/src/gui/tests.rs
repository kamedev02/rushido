use std::cell::RefCell;
use std::rc::Rc;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Clipboard, Platform, WindowAdapter};
use slint::{PhysicalSize, Rgb8Pixel};

use super::*;
use crate::ipc::{ContainerStatus, VolumeStatus};

fn volume(name: &str, state: &str, letter: Option<&str>, message: Option<&str>) -> VolumeStatus {
    VolumeStatus {
        container: 0,
        index: 0,
        name: name.into(),
        state: state.into(),
        mount_point: letter.map(Into::into),
        message: message.map(Into::into),
        busy: false,
        total: letter.map(|_| 500_000_000_000),
        free: letter.map(|_| 120_000_000_000),
    }
}

fn disk(volumes: Vec<VolumeStatus>) -> DiskStatus {
    DiskStatus { id: 2, label: "Samsung T7 (USB, 1.0 TB)".into(), ejected: false, containers: vec![container("read-only", None)], volumes }
}

fn container(state: &str, reason: Option<&str>) -> ContainerStatus {
    ContainerStatus { index: 0, state: state.into(), reason: reason.map(Into::into), progress: (state == "switching").then_some(42) }
}

#[test]
fn only_drives_mounted_later_are_new() {
    let mut seen = Seen::default();
    let one = [disk(vec![volume("A", "mounted", Some("E:"), None)])];
    let two = [disk(vec![volume("A", "mounted", Some("E:"), None), volume("B", "mounted", Some("F:"), None)])];
    assert!(seen.new_drives(&one).is_empty());
    assert!(seen.new_drives(&one).is_empty());
    assert_eq!(seen.new_drives(&two), ["F:"]);
    assert!(seen.new_drives(&[]).is_empty());
    assert_eq!(seen.new_drives(&one), ["E:"]);
}

#[test]
fn space_needs_known_sizes() {
    let mut v = volume("A", "mounted", Some("E:"), None);
    let (used, text) = lang::with(lang::Lang::Vi, || space(&v));
    assert!((used - 0.76).abs() < 1e-6);
    assert_eq!(text, "Trống 120.0 GB / 500.0 GB");
    v.total = None;
    assert_eq!(space(&v).1, "");
    // The reply of a service from before the sizes
    let old = r#"{"container":0,"index":0,"name":"A","state":"mounted","mount_point":"E:","message":null,"busy":false}"#;
    assert_eq!(serde_json::from_str::<VolumeStatus>(old).unwrap().total, None);
}

#[test]
fn log_lines_are_split() {
    let r = log_row("[2026-12-04 10:56:23]   mounted E:");
    assert_eq!((r.time.as_str(), r.text.as_str()), ("10:56:23", "mounted E:"));
    assert_eq!(log_row("plain").text, "plain");
}

struct Headless(Rc<MinimalSoftwareWindow>, Rc<RefCell<String>>);

impl Platform for Headless {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }

    fn set_clipboard_text(&self, text: &str, clipboard: Clipboard) {
        if matches!(clipboard, Clipboard::DefaultClipboard) {
            *self.1.borrow_mut() = text.into();
        }
    }
}

/// Draws every tab without a screen, with made-up disks. With `RUSHIDO_SHOTS=<folder>` the pictures are written there
/// (.ppm) to look at the design without a Mac disk.
#[test]
fn every_tab_draws() {
    const SAMPLE_DONATE: &[about::Link] = &[about::Link { name: "Kênh mẫu", value: ["0000 0000"; 3], url: "" }];
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    let clipboard = Rc::new(RefCell::new(String::new()));
    slint::platform::set_platform(Box::new(Headless(window.clone(), clipboard.clone()))).unwrap();
    let out = std::env::var_os("RUSHIDO_SHOTS").map(std::path::PathBuf::from);
    let ui = AppWindow::new().unwrap();
    ui.show().unwrap();
    ui.invoke_copy_text("dòng 1\ndòng 2".into());
    assert_eq!(*clipboard.borrow(), "dòng 1\ndòng 2");
    let mut second = disk(Vec::new());
    second.id = 3;
    second.label = "WD Elements (USB, 320.1 GB)".into();
    second.ejected = true;
    let disks = vec![
        disk(vec![
            volume("Ảnh gia đình", "mounted", Some("E:"), None),
            volume("Lưu trữ", "locked", None, Some("tên con mèo")),
            volume("Preboot", "hidden", None, Some("Preboot")),
            volume("Hỏng", "failed", None, Some("Không mount được: checksum")),
        ]),
        second,
    ];
    let writing = |id: u32, state: &str, reason: Option<&str>, volume_state: &str| {
        let mut d = disk(vec![volume("Ảnh gia đình", volume_state, Some("E:"), None)]);
        d.id = id;
        d.containers = vec![container(state, reason)];
        d
    };
    let write_disks = vec![
        writing(2, "read-only", None, "mounted"),
        writing(3, "switching", None, "switching"),
        writing(4, "writable", None, "mounted"),
        writing(5, "read-only", Some("Chưa bật ghi được: ổ có snapshot (thường do Time Machine tạo). Xóa các snapshot trên máy Mac rồi thử lại."), "mounted"),
    ];
    let lines: Vec<String> = (0..40)
        .map(|i| format!("[2026-12-29 10:{i:02}:23] disk 2: volume \"Lưu trữ\" unlocked, then a longer line that has to wrap when the window is narrow {i}"))
        .collect();
    let draw = |name: &str, w: u32, h: u32| {
        window.set_size(PhysicalSize::new(w, h));
        window.request_redraw();
        let mut px = vec![Rgb8Pixel::default(); (w * h) as usize];
        slint::platform::update_timers_and_animations();
        assert!(window.draw_if_needed(|r| {
            r.render(&mut px, w as usize);
        }));
        assert!(px.iter().any(|p| *p != px[0]), "{name} is blank");
        if let Some(dir) = &out {
            let mut data = format!("P6 {w} {h} 255\n").into_bytes();
            data.extend(px.iter().flat_map(|p| [p.r, p.g, p.b]));
            std::fs::write(dir.join(format!("{name}.ppm")), data).unwrap();
        }
    };
    let looks = [
        (Theme::Light, Language::Vi, "light"),
        (Theme::Dark, Language::Vi, "dark"),
        (Theme::Light, Language::En, "en"),
        (Theme::Light, Language::Zh, "zh"),
    ];
    for (theme, language, suffix) in looks {
        let settings = Settings { theme, language, auto_open: false, show_system: true, check_updates: true, skipped_update: "1.9.0 (build 1)".into() };
        fill_static(&ui, &settings);
        assert_eq!(settings_of(&ui), settings);
        // Another language and back while the settings are shown: the choices stay
        ui.set_page(2);
        fill_language(&ui, Language::Zh);
        draw("settings-switched", 880, 620);
        fill_language(&ui, language);
        assert_eq!(settings_of(&ui), settings);
        let snapshot = |ok: bool, disks: Vec<DiskStatus>| Snapshot {
            service_version: "1.9.0".into(),
            service_text: tr!("Dịch vụ chưa được cài.", "The service is not installed.", "服务尚未安装。"),
            service_short: tr!("Dịch vụ đang chạy", "Service running", "服务正在运行"),
            service_ok: ok,
            service_installed: ok,
            winfsp: Some(r"C:\Program Files (x86)\WinFsp\".into()),
            reachable: ok,
            disks: Some(disks),
            activity: Some(lines.clone()),
            new_drives: Vec::new(),
        };
        ui.set_page(0);
        ui.set_message(SharedString::new());
        apply(&ui, snapshot(false, Vec::new()));
        draw(&format!("empty-{suffix}"), 880, 620);
        apply(&ui, snapshot(true, disks.clone()));
        ui.set_confirm_eject(2);
        ui.set_message("Sai mật khẩu.".into());
        ui.set_message_error(true);
        draw(&format!("disks-{suffix}"), 880, 620);
        draw(&format!("disks-small-{suffix}"), 680, 460);
        ui.set_confirm_eject(-1);
        ui.set_message(SharedString::new());
        apply(&ui, snapshot(true, write_disks.clone()));
        ui.set_confirm_write(200);
        draw(&format!("write-{suffix}"), 880, 900);
        ui.set_confirm_write(-1);
        ui.set_update_version("1.9.2 (build 12)".into());
        draw(&format!("update-{suffix}"), 880, 620);
        draw(&format!("update-small-{suffix}"), 680, 460);
        ui.set_update_version(SharedString::new());
        for (page, name) in [(1, "activity"), (2, "settings"), (3, "support"), (4, "about")] {
            ui.set_page(page);
            draw(&format!("{name}-{suffix}"), 880, 620);
        }
        ui.set_page(3);
        ui.set_donate(links(SAMPLE_DONATE));
        draw(&format!("donate-{suffix}"), 680, 460);
    }
}
