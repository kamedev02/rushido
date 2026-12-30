//! A read-only APFS volume served to Windows through WinFsp (port of `Apfs.Mount/ApfsFileSystem.cs`).
//!
//! Every modifying operation answers STATUS_MEDIA_WRITE_PROTECTED; the volume is also flagged read-only to the kernel
//! (ReadOnlyVolume) and its security descriptor grants nobody write access.

use std::cmp::Ordering;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock};

use apfs_core::volume::file_data::DataReader;

use crate::readahead::ReadAhead;
use apfs_core::volume::records::Inode;
use apfs_core::volume::windows_name_map::WindowsNameMap;
use apfs_core::volume::ApfsVolume;
use apfs_core::{ApfsError, ErrorCode};

use crate::winfsp::*;

pub(crate) const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
pub(crate) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub(crate) const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

/// FILETIME of 1970-01-01 (100 ns steps since 1601).
pub(crate) const UNIX_EPOCH_FILETIME: i64 = 116_444_736_000_000_000;

/// APFS time (signed ns since 1970) → FILETIME.
pub fn to_filetime(unix_ns: i64) -> u64 {
    (unix_ns / 100 + UNIX_EPOCH_FILETIME).max(0) as u64
}

/// A folder's sorted listing: (name shown on Windows, info).
pub(crate) type Listing = Arc<Vec<(Vec<u16>, FileInfo)>>;

// WinFsp calls back from several threads at once
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<ApfsVolume>();
    shared::<Box<dyn DataReader>>();
};

/// The file system state behind one mounted volume (WinFsp's UserContext).
pub struct ReadOnlyFs {
    pub(crate) volume: Arc<ApfsVolume>,
    pub(crate) total: u64,
    pub(crate) free: u64,
    pub(crate) security: Vec<u8>,
    on_error: Box<dyn Fn(String) + Send + Sync>,
    open_files: AtomicUsize,
    last_io_ms: AtomicI64,
}

/// One open file or folder (WinFsp's FileContext).
struct Node {
    inode: Arc<Inode>,
    name: String,
    inline: Option<Vec<u8>>,
    size: u64,
    /// The file's content with read-ahead (opened at the first read).
    reader: OnceLock<ReadAhead>,
    /// Sorted folder content, built at the first ReadDirectory of this handle.
    children: Mutex<Option<Listing>>,
    /// Its handle was closed (counted out of `open_files`).
    closed: AtomicBool,
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// "." and ".." first, then ordinal UTF-16 order (the marker comparison uses the same order).
pub(crate) fn dir_order(a: &[u16], b: &[u16]) -> Ordering {
    let rank = |s: &[u16]| match s {
        [0x2E] => 0,
        [0x2E, 0x2E] => 1,
        _ => 2,
    };
    rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
}

pub(crate) fn to_ntstatus(code: ErrorCode) -> NtStatus {
    match code {
        ErrorCode::NotFound => STATUS_OBJECT_NAME_NOT_FOUND,
        ErrorCode::Corrupt | ErrorCode::ChecksumMismatch | ErrorCode::NoValidCheckpoint => STATUS_FILE_CORRUPT_ERROR,
        ErrorCode::Unsupported | ErrorCode::Encrypted => STATUS_NOT_SUPPORTED,
        ErrorCode::IoError => STATUS_DEVICE_NOT_CONNECTED,
        ErrorCode::AccessDenied => STATUS_ACCESS_DENIED,
        _ => STATUS_UNEXPECTED_IO_ERROR,
    }
}

impl ReadOnlyFs {
    pub fn new(volume: Arc<ApfsVolume>, total: u64, free: u64, security: Vec<u8>, on_error: Box<dyn Fn(String) + Send + Sync>) -> Self {
        Self { volume, total, free, security, on_error, open_files: AtomicUsize::new(0), last_io_ms: AtomicI64::new(0) }
    }

    /// A program has a file of the volume open.
    pub fn has_open_files(&self) -> bool {
        self.open_files.load(AtomicOrdering::Relaxed) > 0
    }

    /// The handle of an open file was closed (Cleanup, or Close without a Cleanup): counted once per open.
    fn handle_closed(&self, node: &Node) {
        if !node.inode.is_directory() && !node.closed.swap(true, AtomicOrdering::Relaxed) {
            self.open_files.fetch_sub(1, AtomicOrdering::Relaxed);
        }
    }

    /// An open file or a read in the last 3 seconds (copies have short gaps between files).
    pub fn is_busy(&self) -> bool {
        self.open_files.load(AtomicOrdering::Relaxed) > 0 || now_ms() - self.last_io_ms.load(AtomicOrdering::Relaxed) < 3000
    }

    fn fail(&self, e: ApfsError) -> NtStatus {
        if e.code != ErrorCode::NotFound {
            (self.on_error)(e.to_string());
        }
        to_ntstatus(e.code)
    }

    /// Resolves a Windows path ("\a\b") component by component with each folder's Windows name map ("\" may appear in
    /// APFS names, so the path is never split as a whole on the APFS side).
    fn resolve(&self, path: &str) -> apfs_core::Result<Node> {
        let mut inode = self.volume.root()?;
        let mut name = String::new();
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            if !inode.is_directory() {
                return Err(ApfsError::new(ErrorCode::NotFound, path.to_owned()));
            }
            let dir = self.volume.directory(inode.id)?;
            let (entry, _) = WindowsNameMap::find(&dir, part).ok_or_else(|| ApfsError::new(ErrorCode::NotFound, path.to_owned()))?;
            name = entry.name.clone();
            inode = self.volume.inode(entry.file_id)?;
        }
        self.make_node(inode, name)
    }

    fn make_node(&self, inode: Arc<Inode>, name: String) -> apfs_core::Result<Node> {
        let inline = if inode.is_symlink() {
            Some(self.volume.read_symlink_target(inode.id)?.unwrap_or_default().into_bytes())
        } else {
            None
        };
        let size = match &inline {
            Some(b) => b.len() as u64,
            None if inode.is_directory() => 0,
            None => self.volume.file_size(&inode)?,
        };
        Ok(Node { inode, name, inline, size, reader: OnceLock::new(), children: Mutex::new(None), closed: AtomicBool::new(false) })
    }

    fn attributes(node: &Node) -> u32 {
        let mut a = if node.inode.is_directory() { FILE_ATTRIBUTE_DIRECTORY } else { 0 };
        if node.inode.is_hidden() || (node.name.starts_with('.') && node.name != "." && node.name != "..") {
            a |= FILE_ATTRIBUTE_HIDDEN;
        }
        if a == 0 { FILE_ATTRIBUTE_NORMAL } else { a }
    }

    fn info(node: &Node) -> FileInfo {
        let i = &node.inode;
        FileInfo {
            file_attributes: Self::attributes(node),
            reparse_tag: 0,
            allocation_size: node.size.div_ceil(4096) * 4096,
            file_size: node.size,
            creation_time: to_filetime(i.create_time_ns),
            last_access_time: to_filetime(i.access_time_ns),
            last_write_time: to_filetime(i.mod_time_ns),
            change_time: to_filetime(i.change_time_ns),
            index_number: i.id,
            // WinFsp: "unimplemented: set to 0". A link count above 1 made WinFsp crash the process when a copy closed a
            // hard-linked file (backup disks are full of them).
            hard_links: 0,
            ea_size: 0,
        }
    }

    fn children(&self, node: &Node) -> apfs_core::Result<Listing> {
        let mut cached = node.children.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cached.as_ref() {
            return Ok(c.clone());
        }
        let mut list: Vec<(Vec<u16>, FileInfo)> = Vec::new();
        let own = Self::info(node);
        if node.inode.id != Inode::ROOT_DIR_ID {
            list.push((vec![0x2E], own));
            let parent = match self.volume.try_inode(node.inode.parent_id)? {
                Some(p) => Self::info(&self.make_node(p, "..".into())?),
                None => own,
            };
            list.push((vec![0x2E, 0x2E], parent));
        }
        let dir = self.volume.directory(node.inode.id)?;
        for e in dir.entries() {
            let child = match self.volume.inode(e.file_id).and_then(|i| self.make_node(i, e.name.clone())) {
                Ok(c) => c,
                Err(err) if err.code == ErrorCode::IoError => return Err(err),
                Err(err) => {
                    // A broken entry must not hide the whole folder: skip it and tell
                    (self.on_error)(format!("\"{}\" cannot be read: {err}", e.name));
                    continue;
                }
            };
            let shown = WindowsNameMap::display(&dir, &e);
            list.push((shown.encode_utf16().collect(), Self::info(&child)));
        }
        list.sort_by(|a, b| dir_order(&a.0, &b.0));
        let list = Arc::new(list);
        *cached = Some(list.clone());
        Ok(list)
    }

    fn read(&self, node: &Node, offset: u64, buf: &mut [u8]) -> apfs_core::Result<usize> {
        self.last_io_ms.store(now_ms(), AtomicOrdering::Relaxed);
        if let Some(inline) = &node.inline {
            let start = offset as usize;
            let n = buf.len().min(inline.len() - start);
            buf[..n].copy_from_slice(&inline[start..start + n]);
            return Ok(n);
        }
        if node.reader.get().is_none() {
            let r: Arc<dyn DataReader> = Arc::from(self.volume.open_file(&node.inode)?);
            let _ = node.reader.set(ReadAhead::new(r));
        }
        node.reader.get().expect("set above").read(offset, buf)
    }
}

// ---- WinFsp callbacks ----

/// # Safety
/// `fs` is a WinFsp file system whose UserContext is a live `ReadOnlyFs` (set by `Mount`).
unsafe fn state<'a>(fs: *mut FspFileSystem) -> &'a ReadOnlyFs {
    // SAFETY: see the function's contract.
    unsafe { &*((*fs).user_context as *const ReadOnlyFs) }
}

/// # Safety
/// `p` is null or a NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: NUL-terminated by contract.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

/// # Safety
/// `p` is null or a NUL-terminated UTF-16 string.
unsafe fn wide_slice<'a>(p: *const u16) -> Option<&'a [u16]> {
    if p.is_null() {
        return None;
    }
    let mut len = 0;
    // SAFETY: NUL-terminated by contract.
    unsafe {
        while *p.add(len) != 0 {
            len += 1;
        }
        Some(std::slice::from_raw_parts(p, len))
    }
}

/// The longest name component (VolumeParams.MaxComponentLength): WinFsp sizes its name buffers from it.
pub(crate) const MAX_COMPONENT: usize = 255;

/// Debugging: `RUSHIDO_TRACE=1` prints every callback to stderr.
fn tracing() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("RUSHIDO_TRACE").is_some())
}

macro_rules! trace {
    ($($t:tt)*) => {
        if tracing() {
            eprintln!("[trace {:?}] {}", std::thread::current().id(), format!($($t)*));
        }
    };
}

/// Runs a callback body; a panic becomes an I/O error instead of unwinding into WinFsp.
pub(crate) fn guard(f: impl FnOnce() -> NtStatus) -> NtStatus {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(STATUS_UNEXPECTED_IO_ERROR)
}

unsafe extern "C" fn get_volume_info(fs: *mut FspFileSystem, vi: *mut VolumeInfo) -> NtStatus {
    trace!("get_volume_info");
    guard(|| {
        // SAFETY: WinFsp passes a valid file system and output buffer.
        let (s, vi) = unsafe { (state(fs), &mut *vi) };
        vi.total_size = s.total;
        vi.free_size = s.free;
        let label: Vec<u16> = apfs_core::util::names::clamp_prefix(&s.volume.name, 32).encode_utf16().take(32).collect();
        vi.volume_label[..label.len()].copy_from_slice(&label);
        vi.volume_label_length = (label.len() * 2) as u16;
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn get_security_by_name(
    fs: *mut FspFileSystem,
    file_name: *const u16,
    p_attributes: *mut u32,
    sd: *mut c_void,
    p_sd_size: *mut usize,
) -> NtStatus {
    trace!("get_security_by_name {}", unsafe { from_pwstr(file_name) });
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, name) = unsafe { (state(fs), from_pwstr(file_name)) };
        let node = match s.resolve(&name) {
            Ok(n) => n,
            Err(e) => return s.fail(e),
        };
        if !p_attributes.is_null() {
            // SAFETY: valid output pointer.
            unsafe { *p_attributes = ReadOnlyFs::attributes(&node) };
        }
        // SAFETY: valid output pointers per the WinFsp contract.
        unsafe { copy_security(&s.security, sd, p_sd_size) }
    })
}

/// # Safety
/// `sd` is valid for `*p_size` bytes when both are non-null.
pub(crate) unsafe fn copy_security(security: &[u8], sd: *mut c_void, p_size: *mut usize) -> NtStatus {
    if p_size.is_null() {
        return STATUS_SUCCESS;
    }
    // SAFETY: by contract.
    unsafe {
        if *p_size < security.len() {
            *p_size = security.len();
            return STATUS_BUFFER_OVERFLOW;
        }
        *p_size = security.len();
        if !sd.is_null() {
            std::ptr::copy_nonoverlapping(security.as_ptr(), sd.cast::<u8>(), security.len());
        }
    }
    STATUS_SUCCESS
}

unsafe extern "C" fn open(
    fs: *mut FspFileSystem,
    file_name: *const u16,
    create_options: u32,
    granted_access: u32,
    p_context: *mut *mut c_void,
    file_info: *mut FileInfo,
) -> NtStatus {
    trace!("open {} opts={create_options:#x} access={granted_access:#x}", unsafe { from_pwstr(file_name) });
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, name) = unsafe { (state(fs), from_pwstr(file_name)) };
        let node = match s.resolve(&name) {
            Ok(n) => n,
            Err(e) => return s.fail(e),
        };
        if let Err(e) = crate::rw::require_content(&s.volume, &node.inode, &node.name, create_options, granted_access) {
            return s.fail(e);
        }
        if !node.inode.is_directory() {
            s.open_files.fetch_add(1, AtomicOrdering::Relaxed);
            s.last_io_ms.store(now_ms(), AtomicOrdering::Relaxed);
        }
        // SAFETY: valid output pointers.
        unsafe {
            *file_info = ReadOnlyFs::info(&node);
            *p_context = Box::into_raw(Box::new(node)).cast();
        }
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn close(fs: *mut FspFileSystem, context: *mut c_void) {
    trace!("close {context:?}");
    let _ = guard(|| {
        // SAFETY: `context` came from Box::into_raw in `open` and is closed once.
        let node = unsafe { Box::from_raw(context.cast::<Node>()) };
        // SAFETY: WinFsp contract.
        unsafe { state(fs) }.handle_closed(&node);
        STATUS_SUCCESS
    });
}

unsafe extern "C" fn cleanup(fs: *mut FspFileSystem, context: *mut c_void, _name: *const u16, _flags: u32) {
    trace!("cleanup {context:?} flags={_flags:#x}");
    // The program closed its handle: the file no longer counts as open (Close can come much later, when the cache
    // manager lets go of the file)
    let _ = guard(|| {
        // SAFETY: WinFsp contract: a live context of this file system.
        unsafe { state(fs).handle_closed(&*(context as *const Node)) };
        STATUS_SUCCESS
    });
}

unsafe extern "C" fn read(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    p_transferred: *mut u32,
) -> NtStatus {
    trace!("read {context:?} off={offset} len={length}");
    guard(|| {
        // SAFETY: WinFsp contract; the buffer is valid for `length` bytes.
        let (s, node) = unsafe { (state(fs), &*(context as *const Node)) };
        // SAFETY: as above.
        unsafe { *p_transferred = 0 };
        if node.inode.is_directory() {
            return STATUS_NOT_SUPPORTED;
        }
        if offset >= node.size {
            return STATUS_END_OF_FILE;
        }
        // SAFETY: as above.
        let buf = unsafe { std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length as usize) };
        match s.read(node, offset, buf) {
            Ok(n) => {
                // SAFETY: as above.
                unsafe { *p_transferred = n as u32 };
                STATUS_SUCCESS
            }
            Err(e) => s.fail(ApfsError::new(e.code, format!("\"{}\": {}", node.name, e.detail_or_code()))),
        }
    })
}

unsafe extern "C" fn get_file_info(_fs: *mut FspFileSystem, context: *mut c_void, file_info: *mut FileInfo) -> NtStatus {
    trace!("get_file_info {context:?}");
    guard(|| {
        // SAFETY: WinFsp contract.
        unsafe { *file_info = ReadOnlyFs::info(&*(context as *const Node)) };
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn flush(_fs: *mut FspFileSystem, context: *mut c_void, file_info: *mut FileInfo) -> NtStatus {
    trace!("flush {context:?}");
    guard(|| {
        if !context.is_null() {
            // SAFETY: WinFsp contract.
            unsafe { *file_info = ReadOnlyFs::info(&*(context as *const Node)) };
        }
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn get_security(fs: *mut FspFileSystem, _context: *mut c_void, sd: *mut c_void, p_size: *mut usize) -> NtStatus {
    trace!("get_security");
    // SAFETY: WinFsp contract.
    guard(|| unsafe { copy_security(&state(fs).security, sd, p_size) })
}

unsafe extern "C" fn read_directory(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    _pattern: *const u16,
    marker: *const u16,
    buffer: *mut c_void,
    length: u32,
    p_transferred: *mut u32,
) -> NtStatus {
    trace!("read_directory {context:?}");
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, node) = unsafe { (state(fs), &*(context as *const Node)) };
        let api = match api() {
            Ok(a) => a,
            Err(_) => return STATUS_UNEXPECTED_IO_ERROR,
        };
        let list = match s.children(node) {
            Ok(l) => l,
            Err(e) => return s.fail(e),
        };
        // SAFETY: WinFsp contract (see `fill_directory`).
        unsafe { fill_directory(api, &list, marker, buffer, length, p_transferred) };
        STATUS_SUCCESS
    })
}

/// Answers a ReadDirectory from a listing sorted by [`dir_order`]: the entries after `marker` (the last name WinFsp
/// got) as far as they fit.
///
/// # Safety
/// `marker` is null or NUL-terminated; `buffer` is valid for `length` bytes, `p_transferred` for a u32.
pub(crate) unsafe fn fill_directory(
    api: &Api,
    list: &[(Vec<u16>, FileInfo)],
    marker: *const u16,
    buffer: *mut c_void,
    length: u32,
    p_transferred: *mut u32,
) {
    // SAFETY: NUL-terminated or null.
    let start = match unsafe { wide_slice(marker) } {
        None => 0,
        Some(m) => list.partition_point(|(n, _)| dir_order(n, m) != Ordering::Greater),
    };
    let mut di: Box<DirInfo> = Box::new(DirInfo { size: 0, file_info: FileInfo::default(), padding: [0; 24], name: [0; MAX_NAME] });
    for (name, info) in &list[start..] {
        let n = name.len().min(MAX_NAME);
        di.size = (DIR_INFO_HEADER + n * 2) as u16;
        di.file_info = *info;
        di.padding = [0; 24];
        di.name[..n].copy_from_slice(&name[..n]);
        // SAFETY: `buffer` is valid for `length` bytes; `di` is a complete DIR_INFO of `size` bytes.
        if unsafe { (api.add_dir_info)(&mut *di, buffer, length, p_transferred) } == 0 {
            return;
        }
    }
    // SAFETY: as above; a null DirInfo marks the end of the listing.
    unsafe { (api.add_dir_info)(std::ptr::null_mut(), buffer, length, p_transferred) };
}

/// Answers a GetDirInfoByName.
///
/// # Safety
/// `dir_info` is WinFsp's DirInfo with room for a name of [`MAX_COMPONENT`] units.
pub(crate) unsafe fn fill_dir_info(dir_info: *mut DirInfo, shown: &[u16], info: FileInfo) {
    // WinFsp's buffer holds MaxComponentLength (255) characters: never more (a longer name would overflow it)
    let n = shown.len().min(MAX_COMPONENT);
    // SAFETY: by contract.
    unsafe {
        (*dir_info).size = (DIR_INFO_HEADER + n * 2) as u16;
        (*dir_info).file_info = info;
        std::ptr::copy_nonoverlapping(shown.as_ptr(), std::ptr::addr_of_mut!((*dir_info).name).cast::<u16>(), n);
    }
}

unsafe extern "C" fn get_dir_info_by_name(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    file_name: *const u16,
    dir_info: *mut DirInfo,
) -> NtStatus {
    trace!("get_dir_info_by_name {}", unsafe { from_pwstr(file_name) });
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, parent, name) = unsafe { (state(fs), &*(context as *const Node), from_pwstr(file_name)) };
        let found = (|| -> apfs_core::Result<Option<(Vec<u16>, FileInfo)>> {
            let dir = s.volume.directory(parent.inode.id)?;
            let Some((entry, _)) = WindowsNameMap::find(&dir, &name) else { return Ok(None) };
            let child = s.make_node(s.volume.inode(entry.file_id)?, entry.name.clone())?;
            Ok(Some((WindowsNameMap::display(&dir, &entry).encode_utf16().collect(), ReadOnlyFs::info(&child))))
        })();
        match found {
            Ok(Some((shown, info))) => {
                // SAFETY: WinFsp passes a DirInfo with room for a full name (FSP_FSCTL_DIR_INFO + 255 chars).
                unsafe { fill_dir_info(dir_info, &shown, info) };
                STATUS_SUCCESS
            }
            Ok(None) => STATUS_OBJECT_NAME_NOT_FOUND,
            Err(e) => s.fail(e),
        }
    })
}

unsafe extern "C" fn write_protected() -> NtStatus {
    trace!("write_protected");
    STATUS_MEDIA_WRITE_PROTECTED
}

/// The callback table (built once).
pub(crate) fn interface() -> &'static Interface {
    static IFACE: OnceLock<Interface> = OnceLock::new();
    IFACE.get_or_init(|| {
        let mut t = [std::ptr::null::<c_void>(); 64];
        t[slot::GET_VOLUME_INFO] = get_volume_info as *const c_void;
        t[slot::GET_SECURITY_BY_NAME] = get_security_by_name as *const c_void;
        t[slot::OPEN] = open as *const c_void;
        t[slot::CLEANUP] = cleanup as *const c_void;
        t[slot::CLOSE] = close as *const c_void;
        t[slot::READ] = read as *const c_void;
        t[slot::FLUSH] = flush as *const c_void;
        t[slot::GET_FILE_INFO] = get_file_info as *const c_void;
        t[slot::GET_SECURITY] = get_security as *const c_void;
        t[slot::READ_DIRECTORY] = read_directory as *const c_void;
        t[slot::GET_DIR_INFO_BY_NAME] = get_dir_info_by_name as *const c_void;
        // Modifying operations: refused. Extra arguments are ignored by the x64 calling convention.
        for s in [
            slot::SET_VOLUME_LABEL,
            slot::CREATE,
            slot::OVERWRITE,
            slot::WRITE,
            slot::SET_BASIC_INFO,
            slot::SET_FILE_SIZE,
            slot::CAN_DELETE,
            slot::RENAME,
            slot::SET_SECURITY,
            slot::SET_DELETE,
        ] {
            t[s] = write_protected as *const c_void;
        }
        Interface(t)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_puts_dots_first() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let mut v = vec![w("b"), w(".."), w("A"), w("."), w("a")];
        v.sort_by(|a, b| dir_order(a, b));
        assert_eq!(v, vec![w("."), w(".."), w("A"), w("a"), w("b")]);
    }

    #[test]
    fn filetime() {
        assert_eq!(to_filetime(0), UNIX_EPOCH_FILETIME as u64);
        assert_eq!(to_filetime(-100), UNIX_EPOCH_FILETIME as u64 - 1);
    }
}
