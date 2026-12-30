//! A volume of a write session served to Windows as a writable drive (port of `Apfs.Mount/ApfsWritableFileSystem.cs`).
//!
//! Every callback runs under the session's lock ([`SharedSession`]): the writer is not thread-safe and the drives of one
//! container share it. Handles keep only the inode number; everything else is read from the session's current state.
//! The Windows cache is off for this drive (see `Mount::start_writable`), so a write that was answered with success is in
//! the session and becomes durable with the next commit.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use apfs_core::util::names::from_windows;
use apfs_core::volume::ApfsVolume;
use apfs_core::volume::records::Inode;
use apfs_core::volume::windows_name_map::WindowsNameMap;
use apfs_core::{ApfsError, ErrorCode};

use crate::fs::*;
use crate::session::{Ctx, Fail, SharedSession};
use crate::winfsp::*;

const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_READ_DATA: u32 = 0x1;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const CLEANUP_DELETE: u32 = 0x1;

type Outcome<T> = Result<T, Fail>;

/// The state behind one writable drive (WinFsp's UserContext).
pub struct ReadWriteFs {
    session: Arc<SharedSession>,
    oid: u64,
    security: Vec<u8>,
    on_error: Box<dyn Fn(String) + Send + Sync>,
    open_files: AtomicUsize,
    last_io_ms: AtomicI64,
}

/// One open handle (WinFsp's FileContext).
struct Handle {
    id: u64,
    is_dir: bool,
    /// A clone or a file macOS compressed, opened without asking for write access: changing its content is refused.
    content_read_only: bool,
    /// Found through the name map (a Mac name that does not come back from its Windows form): neither its content nor its
    /// name, attributes or existence change — an operation by name would hit another entry.
    locked: bool,
    closed: AtomicBool,
    /// The program set the write time itself: later writes through this handle keep it (as on NTFS).
    keep_write_time: AtomicBool,
    listing: Mutex<Option<Listing>>,
}

/// Where a path leads.
struct Found {
    inode: Arc<Inode>,
    /// The last component's Mac name (empty for the root).
    name: String,
    /// Every component was found the ordinary way (none through the name map).
    canonical: bool,
    /// The path in the case of the names on the disk.
    shown: Vec<u16>,
}

/// The parent folder and Mac name of a path whose last component may not exist.
struct Place {
    parent: u64,
    name: String,
    /// The last component leads to an entry of the name map: creating or renaming to it collides.
    odd: bool,
    /// A folder on the way comes from the name map: nothing below it is changed.
    shadowed: bool,
}

fn parts(path: &str) -> Vec<&str> {
    path.split('\\').filter(|p| !p.is_empty()).collect()
}

fn not_found(path: &str) -> ApfsError {
    ApfsError::new(ErrorCode::NotFound, path.to_owned())
}

fn resolve_parts(v: &ApfsVolume, parts: &[&str], path: &str) -> apfs_core::Result<Found> {
    let mut found = Found { inode: v.root()?, name: String::new(), canonical: true, shown: Vec::new() };
    for part in parts {
        if !found.inode.is_directory() {
            return Err(not_found(path));
        }
        let dir = v.directory(found.inode.id)?;
        let (entry, canonical) = WindowsNameMap::find(&dir, part).ok_or_else(|| not_found(path))?;
        // The driver only accepts a name that differs from the one asked for in the case (not in the Unicode form)
        let asked: Vec<u16> = part.encode_utf16().collect();
        let real: Vec<u16> = WindowsNameMap::display(&dir, &entry).encode_utf16().collect();
        found.shown.push(u16::from(b'\\'));
        found.shown.extend(if equal_ignoring_case(&asked, &real) { real } else { asked });
        found.canonical &= canonical;
        found.name = entry.name.clone();
        found.inode = v.inode(entry.file_id)?;
    }
    Ok(found)
}

fn resolve(v: &ApfsVolume, path: &str) -> apfs_core::Result<Found> {
    resolve_parts(v, &parts(path), path)
}

fn resolve_parent(v: &ApfsVolume, path: &str) -> apfs_core::Result<Place> {
    let parts = parts(path);
    let Some((last, above)) = parts.split_last() else {
        return Err(ApfsError::new(ErrorCode::InvalidArgument, "the root folder".to_owned()));
    };
    let parent = resolve_parts(v, above, path)?;
    if !parent.inode.is_directory() {
        return Err(not_found(path));
    }
    let dir = v.directory(parent.inode.id)?;
    let odd = WindowsNameMap::find(&dir, last).is_some_and(|(_, canonical)| !canonical);
    Ok(Place { parent: parent.inode.id, name: from_windows(last), odd, shadowed: !parent.canonical })
}

fn info_of(v: &ApfsVolume, i: &Inode, name: &str) -> apfs_core::Result<FileInfo> {
    let size = if i.is_directory() {
        0
    } else if i.is_symlink() {
        v.read_symlink_target(i.id)?.map_or(0, |t| t.len() as u64)
    } else {
        v.file_size(i)?
    };
    let mut attributes = if i.is_directory() { FILE_ATTRIBUTE_DIRECTORY } else { 0 };
    if i.is_hidden() || (name.starts_with('.') && name != "." && name != "..") {
        attributes |= FILE_ATTRIBUTE_HIDDEN;
    }
    Ok(FileInfo {
        file_attributes: if attributes == 0 { FILE_ATTRIBUTE_NORMAL } else { attributes },
        reparse_tag: 0,
        allocation_size: size.div_ceil(4096) * 4096,
        file_size: size,
        creation_time: to_filetime(i.create_time_ns),
        last_access_time: to_filetime(i.access_time_ns),
        last_write_time: to_filetime(i.mod_time_ns),
        change_time: to_filetime(i.change_time_ns),
        index_number: i.id,
        hard_links: 0, // see fs.rs
        ea_size: 0,
    })
}

/// Fills the FileInfo of a Create or Open, with the opened name in its true case (case-insensitive volumes).
///
/// # Safety
/// `out` is the FileInfo WinFsp passed to Create or Open.
unsafe fn answer_open(v: &ApfsVolume, out: *mut FileInfo, info: FileInfo, shown: &[u16]) {
    // SAFETY: by contract `out` is the first field of an OpenFileInfo with its buffer.
    unsafe {
        *out = info;
        let full = out.cast::<OpenFileInfo>();
        if v.is_case_insensitive() && !shown.is_empty() && shown.len() * 2 <= usize::from((*full).normalized_name_size) {
            std::ptr::copy_nonoverlapping(shown.as_ptr(), (*full).normalized_name, shown.len());
            (*full).normalized_name_size = (shown.len() * 2) as u16;
        }
    }
}

fn info_by_id(c: &mut Ctx<'_>, id: u64) -> apfs_core::Result<FileInfo> {
    let v = c.view()?;
    info_of(&v, &*v.inode(id)?, "")
}

/// FILETIME → APFS time; `None` = leave it. 0, -1 and -2 all mean "do not change" (FILE_BASIC_INFO).
fn from_filetime(ft: u64) -> Option<i64> {
    let ft = i64::try_from(ft).ok().filter(|&t| t != 0)?;
    let ns = (i128::from(ft) - i128::from(UNIX_EPOCH_FILETIME)) * 100;
    Some(ns.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64)
}

fn write_status(code: ErrorCode) -> NtStatus {
    match code {
        ErrorCode::AlreadyExists => STATUS_OBJECT_NAME_COLLISION,
        ErrorCode::DirectoryNotEmpty => STATUS_DIRECTORY_NOT_EMPTY,
        ErrorCode::DiskFull => STATUS_DISK_FULL,
        ErrorCode::InvalidArgument => STATUS_INVALID_PARAMETER,
        ErrorCode::NameTooLong => STATUS_NAME_TOO_LONG,
        ErrorCode::InvalidName => STATUS_OBJECT_NAME_INVALID,
        // Files this version does not change (clones, compressed): "access denied"
        ErrorCode::Unsupported => STATUS_ACCESS_DENIED,
        c => to_ntstatus(c),
    }
}

/// GENERIC_* rights as file rights (Windows' mapping for files).
fn map_generic(access: u32) -> u32 {
    let mut r = access & 0x0FFF_FFFF;
    for (generic, rights) in [(0x8000_0000, 0x12_0089), (0x4000_0000, 0x12_0116), (0x2000_0000, 0x12_00A0), (0x1000_0000, 0x1F_01FF)] {
        if access & generic != 0 {
            r |= rights;
        }
    }
    r
}

/// The access the program ASKED for in the Open being served (WinFsp hands over only the granted one, which has every right
/// for a MAXIMUM_ALLOWED open). Read from the request (FSP_FSCTL_TRANSACT_REQ: Size u16 @2, Kind u32 @4, 1 = Create;
/// CreateOptions u32 @16, DesiredAccess u32 @48, GrantedAccess u32 @52); `None` when it does not look as expected.
fn requested_access(create_options: u32, granted: u32) -> Option<u32> {
    let api = api().ok()?;
    // SAFETY: called on the dispatcher thread that serves the request; WinFsp returns null or a valid context whose
    // request is `size` bytes long.
    unsafe {
        let ctx = (api.get_operation_context)();
        if ctx.is_null() || (*ctx).request.is_null() {
            return None;
        }
        let req = (*ctx).request;
        let u32_at = |o: usize| req.add(o).cast::<u32>().read_unaligned();
        let size = req.add(2).cast::<u16>().read_unaligned();
        if size < 64 || u32_at(4) != 1 || u32_at(16) != create_options {
            return None;
        }
        let (desired, seen) = (u32_at(48), u32_at(52));
        // MAXIMUM_ALLOWED and ACCESS_SYSTEM_SECURITY aside, what was asked must have been granted
        if (seen != 0 && seen != granted) || map_generic(desired) & !0x0300_0000 & !granted != 0 {
            return None;
        }
        Some(desired)
    }
}

/// Refuses to open for reading a file that shows no bytes but has content this disk does not hold (cloud-only) or that
/// cannot be decoded: Windows never reads an empty file, so its copy would silently be empty. One that shows a size fails at
/// the first read. Its properties and the listing are not affected.
pub(crate) fn require_content(v: &ApfsVolume, i: &Inode, name: &str, create_options: u32, granted: u32) -> apfs_core::Result<()> {
    if !(i.is_dataless() || i.is_compressed()) || !i.is_regular_file() || v.file_size(i)? != 0 {
        return Ok(());
    }
    // The right to read the program itself asked for (MAXIMUM_ALLOWED does not count)
    if requested_access(create_options, granted).map_or(granted, map_generic) & FILE_READ_DATA == 0 {
        return Ok(());
    }
    v.open_file(i).map(|_| ()).map_err(|e| ApfsError::new(e.code, format!("\"{name}\": {}", e.detail_or_code())))
}

impl ReadWriteFs {
    pub(crate) fn new(session: Arc<SharedSession>, oid: u64, security: Vec<u8>, on_error: Box<dyn Fn(String) + Send + Sync>) -> Self {
        Self { session, oid, security, on_error, open_files: AtomicUsize::new(0), last_io_ms: AtomicI64::new(0) }
    }

    pub fn has_open_files(&self) -> bool {
        self.open_files.load(Ordering::Relaxed) > 0
    }

    /// An open file, or a read or change in the last 3 seconds.
    pub fn is_busy(&self) -> bool {
        self.has_open_files() || now_ms() - self.last_io_ms.load(Ordering::Relaxed) < 3000
    }

    fn touched(&self) {
        self.last_io_ms.store(now_ms(), Ordering::Relaxed);
    }

    fn handle_closed(&self, h: &Handle) {
        if !h.is_dir && !h.closed.swap(true, Ordering::Relaxed) {
            self.open_files.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn new_handle(&self, id: u64, is_dir: bool, content_read_only: bool, locked: bool) -> *mut c_void {
        if !is_dir {
            self.open_files.fetch_add(1, Ordering::Relaxed);
        }
        Box::into_raw(Box::new(Handle {
            id,
            is_dir,
            content_read_only,
            locked,
            closed: AtomicBool::new(false),
            keep_write_time: AtomicBool::new(false),
            listing: Mutex::new(None),
        }))
        .cast()
    }

    fn status(&self, r: Outcome<()>) -> NtStatus {
        match r {
            Ok(()) => STATUS_SUCCESS,
            Err(Fail::Status(s)) => s,
            Err(Fail::Apfs(e)) => {
                // Ordinary errors the program shows itself are not logged
                if !matches!(
                    e.code,
                    ErrorCode::NotFound | ErrorCode::AlreadyExists | ErrorCode::NameTooLong | ErrorCode::InvalidName | ErrorCode::DirectoryNotEmpty
                ) {
                    (self.on_error)(e.to_string());
                }
                write_status(e.code)
            }
        }
    }

    fn read_only(&self, f: impl FnOnce(&mut Ctx<'_>) -> Outcome<()>) -> NtStatus {
        self.status(self.session.run(self.oid, false, f))
    }

    fn change(&self, f: impl FnOnce(&mut Ctx<'_>) -> Outcome<()>) -> NtStatus {
        let r = self.session.run(self.oid, true, f);
        self.touched();
        self.status(r)
    }

    fn listing(&self, v: &ApfsVolume, id: u64) -> apfs_core::Result<Listing> {
        let own = v.inode(id)?;
        let mut list: Vec<(Vec<u16>, FileInfo)> = Vec::new();
        if id != Inode::ROOT_DIR_ID {
            let info = info_of(v, &own, ".")?;
            list.push((vec![0x2E], info));
            let parent = match v.try_inode(own.parent_id)? {
                Some(p) => info_of(v, &p, "..")?,
                None => info,
            };
            list.push((vec![0x2E, 0x2E], parent));
        }
        let dir = v.directory(id)?;
        for e in dir.entries() {
            match v.inode(e.file_id).and_then(|i| info_of(v, &i, &e.name)) {
                Ok(info) => list.push((WindowsNameMap::display(&dir, &e).encode_utf16().collect(), info)),
                Err(err) if err.code == ErrorCode::IoError => return Err(err),
                Err(err) => (self.on_error)(format!("\"{}\" cannot be read: {err}", e.name)),
            }
        }
        list.sort_by(|a, b| dir_order(&a.0, &b.0));
        Ok(Arc::new(list))
    }
}

/// # Safety
/// `fs` is a WinFsp file system whose UserContext is a live `ReadWriteFs` (set by `Mount`).
unsafe fn state<'a>(fs: *mut FspFileSystem) -> &'a ReadWriteFs {
    // SAFETY: see the function's contract.
    unsafe { &*((*fs).user_context as *const ReadWriteFs) }
}

/// # Safety
/// `context` is a live handle from `open`/`create`.
unsafe fn handle<'a>(context: *mut c_void) -> &'a Handle {
    // SAFETY: see the function's contract.
    unsafe { &*(context as *const Handle) }
}

// The callbacks below: WinFsp passes a valid file system, live contexts, NUL-terminated names and valid output pointers.

unsafe extern "C" fn get_volume_info(fs: *mut FspFileSystem, vi: *mut VolumeInfo) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, vi) = unsafe { (state(fs), &mut *vi) };
        s.read_only(|c| {
            let h = c.volume()?;
            vi.total_size = h.session().total_blocks() * u64::from(h.session().block_size());
            // Less the reserve and what the commit needs, so that Explorer's "is there room" check is right
            vi.free_size = h.available_bytes();
            let label: Vec<u16> = apfs_core::util::names::clamp_prefix(&h.name(), 32).encode_utf16().take(32).collect();
            vi.volume_label[..label.len()].copy_from_slice(&label);
            vi.volume_label_length = (label.len() * 2) as u16;
            Ok(())
        })
    })
}

unsafe extern "C" fn set_volume_label(_fs: *mut FspFileSystem, _label: *const u16, _vi: *mut VolumeInfo) -> NtStatus {
    STATUS_NOT_SUPPORTED
}

unsafe extern "C" fn get_security_by_name(fs: *mut FspFileSystem, file_name: *const u16, attributes: *mut u32, sd: *mut c_void, size: *mut usize) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, path) = unsafe { (state(fs), from_pwstr(file_name)) };
        let st = s.read_only(|c| {
            let v = c.view()?;
            let f = resolve(&v, &path)?;
            if !attributes.is_null() {
                // SAFETY: valid output pointer.
                unsafe { *attributes = info_of(&v, &f.inode, &f.name)?.file_attributes };
            }
            Ok(())
        });
        // SAFETY: WinFsp contract.
        if st == STATUS_SUCCESS { unsafe { copy_security(&s.security, sd, size) } } else { st }
    })
}

unsafe extern "C" fn create(
    fs: *mut FspFileSystem,
    file_name: *const u16,
    create_options: u32,
    _granted: u32,
    attributes: u32,
    _sd: *mut c_void,
    allocation_size: u64,
    p_context: *mut *mut c_void,
    file_info: *mut FileInfo,
) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, path) = unsafe { (state(fs), from_pwstr(file_name)) };
        s.change(|c| {
            let at = resolve_parent(&*c.view()?, &path)?;
            if at.shadowed {
                return Err(Fail::Status(STATUS_ACCESS_DENIED));
            }
            if at.odd {
                return Err(Fail::Status(STATUS_OBJECT_NAME_COLLISION));
            }
            let is_dir = create_options & FILE_DIRECTORY_FILE != 0;
            if !is_dir {
                // A file that cannot fit is not created at all
                c.with_room(|h| h.ensure_new_file_room(allocation_size, None))?;
            }
            let hidden = attributes & FILE_ATTRIBUTE_HIDDEN != 0;
            let id = c.with_room(|h| {
                if is_dir { h.create_directory(at.parent, &at.name, hidden) } else { h.create_file(at.parent, &at.name, hidden) }
            })?;
            let v = c.view()?;
            let f = resolve(&v, &path)?;
            let info = info_of(&v, &f.inode, &f.name)?;
            // SAFETY: valid output pointers.
            unsafe {
                answer_open(&v, file_info, info, &f.shown);
                *p_context = s.new_handle(id, is_dir, false, false);
            }
            Ok(())
        })
    })
}

/// Whether an Open is going to overwrite the file: WinFsp passes the request's disposition in the top byte
/// (FILE_SUPERSEDE 0, FILE_OVERWRITE 4, FILE_OVERWRITE_IF 5).
fn overwrites(create_options: u32) -> bool {
    matches!(create_options >> 24, 0 | 4 | 5)
}

unsafe extern "C" fn open(
    fs: *mut FspFileSystem,
    file_name: *const u16,
    create_options: u32,
    granted: u32,
    p_context: *mut *mut c_void,
    file_info: *mut FileInfo,
) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, path) = unsafe { (state(fs), from_pwstr(file_name)) };
        s.read_only(|c| {
            let v = c.view()?;
            let f = resolve(&v, &path)?;
            let is_dir = f.inode.is_directory();
            require_content(&v, &f.inode, &f.name, create_options, granted)?;
            let writing = FILE_WRITE_DATA | FILE_APPEND_DATA;
            let mut content_read_only = !f.canonical && !is_dir;
            if !is_dir && granted & writing != 0 && (!f.canonical || c.volume()?.is_content_read_only(f.inode.id)?) {
                // Write access asked for explicitly: refused now (a later "bad file descriptor" would tell the user
                // nothing). An open that takes whatever it gets (MAXIMUM_ALLOWED) succeeds without content changes.
                if requested_access(create_options, granted).is_none_or(|d| map_generic(d) & writing != 0) {
                    return Err(Fail::Status(STATUS_ACCESS_DENIED));
                }
                content_read_only = true;
            }
            let mut info = info_of(&v, &f.inode, &f.name)?;
            if !is_dir && f.name.starts_with('.') && overwrites(create_options) {
                // The kernel refuses to overwrite a file reported as hidden when the program did not say so, before
                // `overwrite` is even called: .env or .gitignore could not be saved a second time. We are the ones who
                // show dot names as hidden; listing and other opens keep doing so.
                info.file_attributes &= !FILE_ATTRIBUTE_HIDDEN;
                if info.file_attributes == 0 {
                    info.file_attributes = FILE_ATTRIBUTE_NORMAL;
                }
            }
            // SAFETY: valid output pointers.
            unsafe {
                answer_open(&v, file_info, info, &f.shown);
                *p_context = s.new_handle(f.inode.id, is_dir, content_read_only, !f.canonical);
            }
            Ok(())
        })
    })
}

unsafe extern "C" fn overwrite(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    attributes: u32,
    replace_attributes: u8,
    allocation_size: u64,
    file_info: *mut FileInfo,
) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        if h.content_read_only {
            return STATUS_ACCESS_DENIED;
        }
        s.change(|c| {
            if c.volume()?.is_content_read_only(h.id)? {
                return Err(Fail::Status(STATUS_ACCESS_DENIED));
            }
            // The room and the attribute come BEFORE the content is cut: when they are refused the old content stays
            if allocation_size > 0 {
                c.with_room(|v| v.ensure_new_file_room(allocation_size, Some(h.id)))?;
            }
            let hidden = attributes & FILE_ATTRIBUTE_HIDDEN != 0;
            if replace_attributes != 0 || hidden {
                c.with_room(|v| v.set_hidden(h.id, hidden))?;
            }
            c.with_room(|v| v.set_size(h.id, 0, false))?;
            // SAFETY: valid output pointer.
            unsafe { *file_info = info_by_id(c, h.id)? };
            Ok(())
        })
    })
}

unsafe extern "C" fn cleanup(fs: *mut FspFileSystem, context: *mut c_void, file_name: *const u16, flags: u32) {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        s.handle_closed(h);
        if flags & CLEANUP_DELETE == 0 || file_name.is_null() || h.locked {
            return STATUS_SUCCESS;
        }
        // SAFETY: WinFsp contract.
        let path = unsafe { from_pwstr(file_name) };
        let st = s.change(|c| {
            let at = resolve_parent(&*c.view()?, &path)?;
            if at.odd || at.shadowed {
                return Ok(()); // `can_delete` refused it already
            }
            c.with_room(|v| v.delete(at.parent, &at.name))
        });
        if st != STATUS_SUCCESS {
            // WinFsp cannot report it to the program any more
            (s.on_error)(format!("\"{path}\" could not be deleted (NTSTATUS {st:#010x})"));
        }
        st
    });
}

unsafe extern "C" fn close(fs: *mut FspFileSystem, context: *mut c_void) {
    guard(|| {
        // SAFETY: `context` came from Box::into_raw in `new_handle` and is closed once.
        let h = unsafe { Box::from_raw(context.cast::<Handle>()) };
        // SAFETY: WinFsp contract.
        unsafe { state(fs) }.handle_closed(&h);
        STATUS_SUCCESS
    });
}

unsafe extern "C" fn read(fs: *mut FspFileSystem, context: *mut c_void, buffer: *mut c_void, offset: u64, length: u32, p_transferred: *mut u32) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract; the buffer is valid for `length` bytes.
        let (s, h, buf) = unsafe {
            *p_transferred = 0;
            (state(fs), handle(context), std::slice::from_raw_parts_mut(buffer.cast::<u8>(), length as usize))
        };
        if h.is_dir {
            return STATUS_NOT_SUPPORTED;
        }
        s.touched();
        s.read_only(|c| {
            let v = c.view()?;
            let inode = v.inode(h.id)?;
            let n = if inode.is_symlink() {
                let target = v.read_symlink_target(h.id)?.unwrap_or_default().into_bytes();
                let rest = usize::try_from(offset).ok().and_then(|o| target.get(o..)).filter(|r| !r.is_empty());
                let Some(rest) = rest else { return Err(Fail::Status(STATUS_END_OF_FILE)) };
                let n = rest.len().min(buf.len());
                buf[..n].copy_from_slice(&rest[..n]);
                n
            } else {
                if offset >= v.file_size(&inode)? {
                    return Err(Fail::Status(STATUS_END_OF_FILE));
                }
                v.open_file(&inode)?.read(offset, buf)?
            };
            // SAFETY: valid output pointer.
            unsafe { *p_transferred = n as u32 };
            Ok(())
        })
    })
}

#[allow(clippy::too_many_arguments)] // WinFsp's signature
unsafe extern "C" fn write(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    buffer: *const c_void,
    offset: u64,
    length: u32,
    to_end: u8,
    constrained: u8,
    p_transferred: *mut u32,
    file_info: *mut FileInfo,
) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract; the buffer is valid for `length` bytes.
        let (s, h, data) = unsafe {
            *p_transferred = 0;
            (state(fs), handle(context), std::slice::from_raw_parts(buffer.cast::<u8>(), length as usize))
        };
        if h.content_read_only || h.is_dir {
            return STATUS_ACCESS_DENIED;
        }
        s.change(|c| {
            let size = c.volume()?.get_size(h.id)?;
            let at = if to_end != 0 { size } else { offset };
            // Constrained (a memory-mapped page): never beyond the end of the file
            let data = if constrained != 0 { &data[..size.saturating_sub(at).min(data.len() as u64) as usize] } else { data };
            if !data.is_empty() {
                c.with_room(|v| v.write(h.id, at, data, h.keep_write_time.load(Ordering::Relaxed)))?;
            }
            let info = info_by_id(c, h.id)?;
            // SAFETY: valid output pointers.
            unsafe {
                *p_transferred = data.len() as u32;
                *file_info = info;
            }
            Ok(())
        })
    })
}

unsafe extern "C" fn flush(fs: *mut FspFileSystem, context: *mut c_void, file_info: *mut FileInfo) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let s = unsafe { state(fs) };
        let st = s.session.commit_if_dirty();
        if st != STATUS_SUCCESS || context.is_null() {
            return st;
        }
        // SAFETY: a live handle.
        let h = unsafe { handle(context) };
        s.read_only(|c| {
            // SAFETY: valid output pointer.
            unsafe { *file_info = info_by_id(c, h.id)? };
            Ok(())
        })
    })
}

unsafe extern "C" fn get_file_info(fs: *mut FspFileSystem, context: *mut c_void, file_info: *mut FileInfo) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        s.read_only(|c| {
            // SAFETY: valid output pointer.
            unsafe { *file_info = info_by_id(c, h.id)? };
            Ok(())
        })
    })
}

unsafe extern "C" fn set_basic_info(
    fs: *mut FspFileSystem,
    context: *mut c_void,
    attributes: u32,
    creation: u64,
    last_access: u64,
    last_write: u64,
    change: u64,
    file_info: *mut FileInfo,
) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        if h.locked {
            return STATUS_ACCESS_DENIED;
        }
        s.change(|c| {
            if attributes != u32::MAX {
                c.with_room(|v| v.set_hidden(h.id, attributes & FILE_ATTRIBUTE_HIDDEN != 0))?;
            }
            let times = [creation, last_write, change, last_access].map(from_filetime);
            if times.iter().any(Option::is_some) {
                c.with_room(|v| v.set_times(h.id, times[0], times[1], times[2], times[3]))?;
            }
            if times[1].is_some() {
                h.keep_write_time.store(true, Ordering::Relaxed);
            }
            // SAFETY: valid output pointer.
            unsafe { *file_info = info_by_id(c, h.id)? };
            Ok(())
        })
    })
}

unsafe extern "C" fn set_file_size(fs: *mut FspFileSystem, context: *mut c_void, new_size: u64, allocation: u8, file_info: *mut FileInfo) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        if h.content_read_only || h.is_dir {
            return STATUS_ACCESS_DENIED;
        }
        s.change(|c| {
            let size = c.volume()?.get_size(h.id)?;
            // Growing asks for the room now ("disk full" before the copy starts, not half way); nothing is preallocated on
            // APFS. An allocation size only matters when it is below the file size: the file is cut.
            if new_size > size {
                c.with_room(|v| v.ensure_allocation_room(h.id, new_size))?;
            }
            if allocation == 0 || new_size < size {
                c.with_room(|v| v.set_size(h.id, new_size, h.keep_write_time.load(Ordering::Relaxed)))?;
            }
            // SAFETY: valid output pointer.
            unsafe { *file_info = info_by_id(c, h.id)? };
            Ok(())
        })
    })
}

unsafe extern "C" fn can_delete(fs: *mut FspFileSystem, context: *mut c_void, file_name: *const u16) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h, path) = unsafe { (state(fs), handle(context), from_pwstr(file_name)) };
        if h.locked {
            return STATUS_ACCESS_DENIED;
        }
        s.change(|c| {
            let v = c.view()?;
            let at = resolve_parent(&v, &path)?;
            if at.odd || at.shadowed {
                return Err(Fail::Status(STATUS_ACCESS_DENIED));
            }
            if h.is_dir && v.directory(h.id)?.count() > 0 {
                return Err(Fail::Status(STATUS_DIRECTORY_NOT_EMPTY));
            }
            Ok(())
        })
    })
}

unsafe extern "C" fn rename(fs: *mut FspFileSystem, context: *mut c_void, file_name: *const u16, new_name: *const u16, replace: u8) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h, from, to) = unsafe { (state(fs), handle(context), from_pwstr(file_name), from_pwstr(new_name)) };
        s.change(|c| {
            let v = c.view()?;
            let src = resolve_parent(&v, &from)?;
            if src.odd || src.shadowed || h.locked {
                return Err(Fail::Status(STATUS_ACCESS_DENIED));
            }
            let dst = resolve_parent(&v, &to)?;
            if dst.shadowed {
                return Err(Fail::Status(STATUS_ACCESS_DENIED));
            }
            if dst.odd {
                return Err(Fail::Status(STATUS_OBJECT_NAME_COLLISION));
            }
            c.with_room(|v| v.rename(src.parent, &src.name, dst.parent, &dst.name, replace != 0))
        })
    })
}

unsafe extern "C" fn get_security(fs: *mut FspFileSystem, _context: *mut c_void, sd: *mut c_void, size: *mut usize) -> NtStatus {
    // SAFETY: WinFsp contract.
    guard(|| unsafe { copy_security(&state(fs).security, sd, size) })
}

/// APFS keeps no Windows access lists: accepted and ignored, so that copies do not fail.
unsafe extern "C" fn set_security(_fs: *mut FspFileSystem, _context: *mut c_void, _which: u32, _sd: *mut c_void) -> NtStatus {
    STATUS_SUCCESS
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
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h) = unsafe { (state(fs), handle(context)) };
        let Ok(api) = api() else { return STATUS_UNEXPECTED_IO_ERROR };
        // Without a marker a scan starts over and sees the current content; with one it goes on in the same listing
        let mut cached = h.listing.lock().unwrap_or_else(|e| e.into_inner());
        if marker.is_null() || cached.is_none() {
            let st = s.read_only(|c| {
                *cached = Some(s.listing(&*c.view()?, h.id)?);
                Ok(())
            });
            if st != STATUS_SUCCESS {
                return st;
            }
        }
        let list = cached.as_ref().expect("built above");
        // SAFETY: WinFsp contract.
        unsafe { fill_directory(api, list, marker, buffer, length, p_transferred) };
        STATUS_SUCCESS
    })
}

unsafe extern "C" fn get_dir_info_by_name(fs: *mut FspFileSystem, context: *mut c_void, file_name: *const u16, dir_info: *mut DirInfo) -> NtStatus {
    guard(|| {
        // SAFETY: WinFsp contract.
        let (s, h, name) = unsafe { (state(fs), handle(context), from_pwstr(file_name)) };
        s.read_only(|c| {
            let v = c.view()?;
            let dir = v.directory(h.id)?;
            let (entry, _) = WindowsNameMap::find(&dir, &name).ok_or_else(|| not_found(&name))?;
            let info = info_of(&v, &*v.inode(entry.file_id)?, &entry.name)?;
            let shown: Vec<u16> = WindowsNameMap::display(&dir, &entry).encode_utf16().collect();
            // SAFETY: WinFsp passes a DirInfo with room for a full name.
            unsafe { fill_dir_info(dir_info, &shown, info) };
            Ok(())
        })
    })
}

/// The callback table (built once).
pub(crate) fn interface() -> &'static Interface {
    static IFACE: OnceLock<Interface> = OnceLock::new();
    IFACE.get_or_init(|| {
        let mut t = [std::ptr::null::<c_void>(); 64];
        t[slot::GET_VOLUME_INFO] = get_volume_info as *const c_void;
        t[slot::SET_VOLUME_LABEL] = set_volume_label as *const c_void;
        t[slot::GET_SECURITY_BY_NAME] = get_security_by_name as *const c_void;
        t[slot::CREATE] = create as *const c_void;
        t[slot::OPEN] = open as *const c_void;
        t[slot::OVERWRITE] = overwrite as *const c_void;
        t[slot::CLEANUP] = cleanup as *const c_void;
        t[slot::CLOSE] = close as *const c_void;
        t[slot::READ] = read as *const c_void;
        t[slot::WRITE] = write as *const c_void;
        t[slot::FLUSH] = flush as *const c_void;
        t[slot::GET_FILE_INFO] = get_file_info as *const c_void;
        t[slot::SET_BASIC_INFO] = set_basic_info as *const c_void;
        t[slot::SET_FILE_SIZE] = set_file_size as *const c_void;
        t[slot::CAN_DELETE] = can_delete as *const c_void;
        t[slot::RENAME] = rename as *const c_void;
        t[slot::GET_SECURITY] = get_security as *const c_void;
        t[slot::SET_SECURITY] = set_security as *const c_void;
        t[slot::READ_DIRECTORY] = read_directory as *const c_void;
        t[slot::GET_DIR_INFO_BY_NAME] = get_dir_info_by_name as *const c_void;
        Interface(t)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_convert_and_special_values_are_ignored() {
        assert_eq!(from_filetime(0), None);
        assert_eq!(from_filetime(u64::MAX), None); // -1
        assert_eq!(from_filetime(u64::MAX - 1), None); // -2
        assert_eq!(from_filetime(UNIX_EPOCH_FILETIME as u64), Some(0));
        let ns = 1_798_513_714_123_456_700;
        assert_eq!(from_filetime(to_filetime(ns)), Some(ns));
        assert_eq!(from_filetime(i64::MAX as u64), Some(i64::MAX));
    }

    #[test]
    fn generic_rights_map() {
        assert_eq!(map_generic(0x4000_0000) & FILE_WRITE_DATA, FILE_WRITE_DATA);
        assert_eq!(map_generic(0x8000_0000) & (FILE_WRITE_DATA | FILE_APPEND_DATA), 0);
        assert_eq!(map_generic(0x0200_0000) & FILE_WRITE_DATA, 0);
    }
}
