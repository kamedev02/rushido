//! The Windows service (runs as LocalSystem, started automatically at boot). Drives created by a LocalSystem service are
//! global: every user sees them in Explorer.

use std::ffi::OsString;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use apfs_windows::devices::{self, Action};

use windows_service::service::{PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::manager::{Manager, Shared, lock};
use crate::{ipc, log};

pub const SERVICE_NAME: &str = "RuShido";
pub const DISPLAY_NAME: &str = "RuShido APFS";
pub const DESCRIPTION: &str = "RuShido: shows Mac (APFS) disks in Explorer as normal drives (read-only until the user allows writing).";

/// How often the disks in use are checked through their own handles.
pub const TICK: Duration = Duration::from_secs(2);
/// How often all disks are listed when no device notification came (fallback).
pub const FULL_SCAN: Duration = Duration::from_secs(60);

enum Event {
    Stop,
    /// A disk arrived or left.
    Devices,
    /// The computer woke up.
    Resumed,
}

/// The scanning loop shared by the service and the console mode: a full scan at start, when a disk arrives or leaves
/// and every [`FULL_SCAN`]; the disks in use are checked every [`TICK`]. Returns when `Stop` comes.
fn scan_loop(m: &Shared, rx: &mpsc::Receiver<Event>, tx: mpsc::Sender<Event>, scan_disks: bool) {
    let _watch = if scan_disks {
        let w = devices::watch_disk_interfaces(Box::new(move |a| {
            if matches!(a, Action::Arrival | Action::Removal) {
                let _ = tx.send(Event::Devices);
            }
            true
        }));
        if w.is_none() {
            log!("device notifications unavailable: disks are looked for every {} s", FULL_SCAN.as_secs());
        }
        lock(m).tick(true);
        w
    } else {
        None
    };
    let mut last_full = Instant::now();
    loop {
        match rx.recv_timeout(TICK) {
            Ok(Event::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(Event::Resumed) => lock(m).after_resume(),
            Ok(Event::Devices) => {
                // A plugged disk sends several notifications in a row: let them settle, then scan once
                std::thread::sleep(Duration::from_millis(800));
                let mut stop = false;
                while let Ok(e) = rx.try_recv() {
                    stop |= matches!(e, Event::Stop);
                }
                if stop {
                    break;
                }
                if scan_disks {
                    lock(m).tick(true);
                    last_full = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let full = scan_disks && last_full.elapsed() >= FULL_SCAN;
                lock(m).tick(full);
                if full {
                    last_full = Instant::now();
                }
            }
        }
    }
}

define_windows_service!(ffi_service_main, service_main);

/// Entry of `rushido.exe service` (called by the Service Control Manager only).
pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_args: Vec<OsString>) {
    log::init(false);
    if let Err(e) = run() {
        log!("service error: {e}");
    }
}

fn run() -> windows_service::Result<()> {
    let (tx, rx) = mpsc::channel();
    let stop_tx = tx.clone();
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(Event::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(PowerEventParam::Suspend) => {
            // Saved before the computer sleeps: the disk may be unplugged meanwhile
            apfs_mount::session::suspend_all();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(p) => {
            if p == PowerEventParam::ResumeAutomatic {
                let _ = stop_tx.send(Event::Resumed);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    let report = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        // Stopping saves the disks being written
        wait_hint: Duration::from_secs(60),
        process_id: None,
    };
    status.set_service_status(report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN | ServiceControlAccept::POWER_EVENT))?;
    log!("service started (version {})", env!("CARGO_PKG_VERSION"));
    match apfs_mount::winfsp::api() {
        Ok(_) => {
            let m = Manager::new();
            ipc::serve(m.clone());
            scan_loop(&m, &rx, tx, true);
            status.set_service_status(report(ServiceState::StopPending, ServiceControlAccept::empty()))?;
            lock(&m).unmount_all();
        }
        Err(e) => {
            log!("{e}");
            let _ = rx.recv();
        }
    }
    log!("service stopped");
    status.set_service_status(report(ServiceState::Stopped, ServiceControlAccept::empty()))?;
    Ok(())
}

/// Foreground mode (`rushido run`): the same scanning in this console until Enter.
pub fn run_console(images: &[String]) -> i32 {
    if let Err(e) = apfs_mount::winfsp::api() {
        log!("{e}");
        return 1;
    }
    let (tx, rx) = mpsc::channel::<Event>();
    let stop_tx = tx.clone();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
        let _ = stop_tx.send(Event::Stop);
    });
    log!("console mode — press Enter to stop and unmount");
    log!("note: drives mounted from an elevated console may only be visible to elevated programs; the installed service does not have this limit");
    let m = Manager::new();
    for img in images {
        if let Err(e) = lock(&m).attach_image(img) {
            log!("{img}: {e}");
        }
    }
    ipc::serve(m.clone());
    scan_loop(&m, &rx, tx, images.is_empty());
    lock(&m).unmount_all();
    0
}
