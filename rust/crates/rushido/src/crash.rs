//! Last words of a crashing process: a fatal exception (access violation, stack overflow, heap corruption…) or a panic is
//! written to the log with the module and offset where it happened. The service has no console, so without this a crash
//! only shows as "service started" again in the log.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{EXCEPTION_ACCESS_VIOLATION, EXCEPTION_ILLEGAL_INSTRUCTION, EXCEPTION_STACK_OVERFLOW, HMODULE};
use windows_sys::Win32::System::Diagnostics::Debug::{AddVectoredExceptionHandler, EXCEPTION_POINTERS};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameW, GetModuleHandleExW,
};

use crate::log;

const STATUS_HEAP_CORRUPTION: i32 = 0xC000_0374_u32 as i32;
const STATUS_STACK_BUFFER_OVERRUN: i32 = 0xC000_0409_u32 as i32;

static REPORTED: AtomicBool = AtomicBool::new(false);

/// Installs the panic hook and the exception handler (once, at start).
pub fn install() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        log!("PANIC on thread {:?}: {info}", std::thread::current().name().unwrap_or("?"));
        default(info);
    }));
    // SAFETY: a plain function pointer with the PVECTORED_EXCEPTION_HANDLER signature; never removed.
    unsafe { AddVectoredExceptionHandler(1, Some(on_exception)) };
}

fn module_of(addr: *const c_void) -> (String, usize) {
    let mut m: HMODULE = std::ptr::null_mut();
    // SAFETY: `addr` is only used as an address; the handle is not reference counted.
    let ok = unsafe {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, addr.cast(), &mut m)
    };
    if ok == 0 || m.is_null() {
        return ("?".into(), addr as usize);
    }
    let mut buf = [0u16; 260];
    // SAFETY: valid module and buffer.
    let n = unsafe { GetModuleFileNameW(m, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let path = String::from_utf16_lossy(&buf[..n]);
    let name = path.rsplit('\\').next().unwrap_or(&path).to_owned();
    (name, addr as usize - m as usize)
}

unsafe extern "system" fn on_exception(info: *mut EXCEPTION_POINTERS) -> i32 {
    const CONTINUE_SEARCH: i32 = 0;
    // SAFETY: the system passes valid exception pointers.
    let rec = unsafe { &*(*info).ExceptionRecord };
    let code = rec.ExceptionCode;
    let fatal = matches!(
        code,
        EXCEPTION_ACCESS_VIOLATION | EXCEPTION_STACK_OVERFLOW | EXCEPTION_ILLEGAL_INSTRUCTION | STATUS_HEAP_CORRUPTION | STATUS_STACK_BUFFER_OVERRUN
    );
    if !fatal || REPORTED.swap(true, Ordering::SeqCst) {
        return CONTINUE_SEARCH;
    }
    let (module, offset) = module_of(rec.ExceptionAddress);
    let detail = if code == EXCEPTION_ACCESS_VIOLATION && rec.NumberParameters >= 2 {
        let what = match rec.ExceptionInformation[0] {
            0 => "reading",
            1 => "writing",
            8 => "executing",
            _ => "accessing",
        };
        format!(" ({what} address {:#x})", rec.ExceptionInformation[1])
    } else {
        String::new()
    };
    // SAFETY: trivial.
    let tid = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
    log!("FATAL exception {:#010x}{detail} in {module}+{offset:#x} (thread {tid}) — please send this log to the developer", code as u32);
    CONTINUE_SEARCH
}
