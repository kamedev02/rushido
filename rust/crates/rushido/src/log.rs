//! The program's log: `%ProgramData%\RuShido\rushido.log` (one line per event, local time), optionally echoed to the
//! console. Rolled over to `rushido.old.log` past 5 MB.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::System::SystemInformation::GetLocalTime;

static FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);
static ECHO: AtomicBool = AtomicBool::new(false);
/// The last lines, for the app (it may not be allowed to read the file).
static RECENT: Mutex<std::collections::VecDeque<String>> = Mutex::new(std::collections::VecDeque::new());
const RECENT_LINES: usize = 60;
const MAX_BYTES: u64 = 5 << 20;

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("RuShido")
}

pub fn path() -> PathBuf {
    data_dir().join("rushido.log")
}

/// Opens the log for appending. Without rights to the folder (a normal user) only the console echo works.
pub fn init(echo: bool) {
    ECHO.store(echo, Ordering::Relaxed);
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let p = path();
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > MAX_BYTES) {
        let _ = std::fs::rename(&p, dir.join("rushido.old.log"));
    }
    if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(&p)
        && let Ok(mut g) = FILE.lock()
    {
        *g = Some(f);
    }
}

fn stamp() -> String {
    // SAFETY: zero is a valid SYSTEMTIME; GetLocalTime fills it.
    let mut t: windows_sys::Win32::Foundation::SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: valid output pointer.
    unsafe { GetLocalTime(&mut t) };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

pub fn write(msg: &str) {
    let line = format!("[{}] {msg}", stamp());
    if ECHO.load(Ordering::Relaxed) {
        println!("{line}");
    }
    if let Ok(mut g) = FILE.lock()
        && let Some(f) = g.as_mut()
    {
        let _ = writeln!(f, "{line}");
        let _ = f.flush();
    }
    if let Ok(mut r) = RECENT.lock() {
        if r.len() == RECENT_LINES {
            r.pop_front();
        }
        r.push_back(line);
    }
}

/// The last lines written by this process.
pub fn recent() -> Vec<String> {
    RECENT.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default()
}

/// The last `n` lines of the log file.
pub fn tail(n: usize) -> Vec<String> {
    let Ok(text) = std::fs::read(path()) else { return Vec::new() };
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].iter().map(|s| s.to_string()).collect()
}

#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::log::write(&format!($($t)*)) };
}
