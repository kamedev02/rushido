//! rushido-tool: test tool for RuShido, the Rust port of Hashido. Works on APFS disk images (raw .img/.bin, with or without a GPT).
//!
//! Double-click the .exe (or drop an image file on it) for an interactive menu that writes a log file next to the .exe.
//!
//! Commands (`rushido-tool --help`):
//!   info, ls, extract, verify, check, gate, dump, records, write-test
//!
//! Nothing here ever writes to the image you name, except `write-test`, which first copies it and writes only to the copy.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use apfs_core::container::ApfsContainer;
use apfs_core::crypto::keys::VolumeKey;
use apfs_core::diagnostics::full_check::{self, CheckReport};
use apfs_core::diagnostics::{dump, record_dump};
use apfs_core::io::{BlockDevice, FileImageDevice, FileImageWriter, OffsetDevice, WritableBlockDevice, WritableOffsetDevice};
use apfs_core::lang::{self, Lang};
use apfs_core::partitions::{ApfsPartition, find_apfs_partitions};
use apfs_core::volume::records::Inode;
use apfs_core::volume::{ApfsVolume, VolumeLockInfo};
use apfs_core::write::gate;
use apfs_core::write::session::WriteSession;
use apfs_core::tr;
use sha2::{Digest, Sha256};

/// Every line of output also goes to the log file (when one is open: interactive mode).
static LOG: Mutex<Option<std::fs::File>> = Mutex::new(None);

fn log_line(s: &str) {
    if let Ok(mut g) = LOG.lock()
        && let Some(f) = g.as_mut()
    {
        let _ = writeln!(f, "{s}");
        let _ = f.flush();
    }
}

macro_rules! out {
    ($($t:tt)*) => {{
        let s = format!($($t)*);
        println!("{s}");
        log_line(&s);
    }};
}

macro_rules! err {
    ($($t:tt)*) => {{
        let s = format!($($t)*);
        eprintln!("{s}");
        log_line(&s);
    }};
}

type AnyResult<T> = Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "\
rushido-tool — test tool for RuShido, the Rust port of Hashido (APFS)

USAGE
  rushido-tool <command> <image> [args] [options]

COMMANDS
  info       <image>                      container and volume summary
  ls         <image> [path]               list a folder (or show a file's size and SHA-256)
  extract    <image> <path> <out-dir>     copy a file or folder tree out of the volume
  verify     <image>                      read EVERY file of the volume(s), report errors and totals
  check      <image>                      full structural check (like `apfs check --full`)
  gate       <image>                      would the write gate allow writing? (runs the full check)
  dump       <image>                      dump container structures
  records    <image> <path>               dump the file system records of one path
  write-test <image> <copy>               copy the image to <copy>, write test files INTO THE COPY,
                                          commit, read back and re-check. The original is never written.

OPTIONS
  --volume N       volume index (default: first user-visible volume; `verify` without it: all volumes)
  --partition N    which APFS partition of the image (default 0)
  --password P     password of encrypted volumes (or set the APFS_PASSWORD environment variable)
  --size MB        write-test: size of the big test file (default 8)
  --force          write-test: overwrite <copy> if it exists
  --hide-names     check/gate: replace quoted names with \"…\" in the output
  --lang L         language of messages (en, tr, …; default en)

Exit code: 0 ok, 1 problem found / operation failed, 2 usage error.
Tip: save the output for the developer with   rushido-tool check disk.img > check-log.txt 2>&1
";

struct Opts {
    command: String,
    pos: Vec<String>,
    volume: Option<usize>,
    partition: usize,
    password: Option<String>,
    size_mb: u64,
    force: bool,
    hide_names: bool,
}

impl Opts {
    fn parse(args: Vec<String>) -> AnyResult<Option<Self>> {
        let mut args = args.into_iter();
        let Some(command) = args.next() else { return Ok(None) };
        if matches!(command.as_str(), "-h" | "--help" | "help") {
            return Ok(None);
        }
        let mut o = Opts {
            command,
            pos: Vec::new(),
            volume: None,
            partition: 0,
            password: std::env::var("APFS_PASSWORD").ok(),
            size_mb: 8,
            force: false,
            hide_names: false,
        };
        while let Some(a) = args.next() {
            let mut value = |name: &str| args.next().ok_or_else(|| format!("{name} needs a value"));
            match a.as_str() {
                "--volume" => o.volume = Some(value("--volume")?.parse()?),
                "--partition" => o.partition = value("--partition")?.parse()?,
                "--password" => o.password = Some(value("--password")?),
                "--size" => o.size_mb = value("--size")?.parse()?,
                "--lang" => apfs_core::text::set_ui_language(&value("--lang")?),
                "--force" => o.force = true,
                "--hide-names" => o.hide_names = true,
                s if s.starts_with("--") => return Err(format!("unknown option {s}").into()),
                _ => o.pos.push(a),
            }
        }
        Ok(Some(o))
    }

    fn arg(&self, i: usize, what: &str) -> AnyResult<&str> {
        self.pos.get(i).map(String::as_str).ok_or_else(|| format!("missing argument: {what}").into())
    }

    fn show(&self, s: &str) -> String {
        if self.hide_names { CheckReport::hide_names(s) } else { s.to_owned() }
    }
}

struct Usage(String);
impl std::fmt::Debug for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Usage {}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Double-click (no arguments) or an image dropped on the .exe: interactive mode, so the window does not just flash
    let menu = args.is_empty() || (args.len() == 1 && Path::new(&args[0]).is_file());
    let code = if menu { interactive(args.into_iter().next()) } else { run_args(args) };
    std::process::exit(code);
}

fn run_args(args: Vec<String>) -> i32 {
    match std::panic::catch_unwind(|| run(args)) {
        Ok(Ok(code)) => code,
        Ok(Err(e)) if e.is::<Usage>() => {
            err!("error: {e}

{HELP}");
            2
        }
        Ok(Err(e)) => {
            err!("error: {e}");
            1
        }
        Err(_) => {
            err!("error: the program crashed (panic); see the message above");
            3
        }
    }
}

fn run(args: Vec<String>) -> AnyResult<i32> {
    let o = match Opts::parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            out!("{HELP}");
            return Ok(0);
        }
        Err(e) => return Err(Box::new(Usage(e.to_string()))),
    };
    out!("rushido-tool {} ({} {})", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH);
    match o.command.as_str() {
        "info" => info(&o),
        "ls" => ls(&o),
        "extract" => extract(&o),
        "verify" => verify(&o),
        "check" => check(&o),
        "gate" => gate_cmd(&o),
        "dump" => dump_cmd(&o),
        "records" => records(&o),
        "write-test" => write_test(&o),
        c => Err(Box::new(Usage(format!("unknown command {c}")))),
    }
}

// ---- opening ----

struct Source {
    part: ApfsPartition,
    container: Arc<ApfsContainer>,
}

fn open_source(o: &Opts, image: &str) -> AnyResult<Source> {
    let disk: Arc<dyn BlockDevice> = Arc::new(FileImageDevice::open(image)?);
    let parts = find_apfs_partitions(&*disk)?;
    if parts.is_empty() {
        return Err("no APFS container found in the image".into());
    }
    let part = parts
        .get(o.partition)
        .cloned()
        .ok_or_else(|| format!("partition {} not found ({} APFS partition(s))", o.partition, parts.len()))?;
    let dev: Arc<dyn BlockDevice> = Arc::new(OffsetDevice::new(disk, part.offset, part.length)?);
    let container = Arc::new(ApfsContainer::open(dev, part.overlaps_other)?);
    Ok(Source { part, container })
}

fn password_provider(o: &Opts) -> impl Fn(&VolumeLockInfo) -> Option<String> + '_ {
    move |info: &VolumeLockInfo| {
        if o.password.is_none() {
            err!("  volume \"{}\" is encrypted; pass --password (hint: {})", info.name, info.hint.as_deref().unwrap_or("-"));
        }
        o.password.clone()
    }
}

/// Opens every volume; returns (index, volume) of the ones that opened, printing the failures.
fn open_volumes(o: &Opts, c: &Arc<ApfsContainer>) -> AnyResult<Vec<(usize, ApfsVolume)>> {
    let provider = password_provider(o);
    let mut out = Vec::new();
    for r in c.open_volumes(Some(&provider), &[])? {
        match r.volume {
            Ok(v) => out.push((r.index, v)),
            Err(e) => out!("  volume {}: cannot open: {e}", r.index),
        }
    }
    Ok(out)
}

fn pick_volume(o: &Opts, vols: Vec<(usize, ApfsVolume)>) -> AnyResult<(usize, ApfsVolume)> {
    let found = match o.volume {
        Some(n) => vols.into_iter().find(|(i, _)| *i == n),
        None => vols.into_iter().find(|(_, v)| v.is_user_visible()),
    };
    found.ok_or_else(|| "no volume to use (try --volume N; see `info`)".into())
}

fn volume_line(i: usize, v: &ApfsVolume) -> String {
    format!(
        "volume {i}: \"{}\" role {} | files {} dirs {} symlinks {} | {}{}{}",
        v.name,
        v.role_name(),
        v.num_files,
        v.num_directories,
        v.num_symlinks,
        if v.is_case_insensitive() { "case-insensitive" } else { "case-sensitive" },
        if v.is_encrypted() { ", encrypted" } else { "" },
        if v.is_sealed() { ", sealed" } else { "" },
    )
}

fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{bytes} B") } else { format!("{v:.2} {}", UNITS[u]) }
}

// ---- commands ----

fn info(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let c = &s.container;
    let sb = c.superblock();
    out!("partition #{} \"{}\" at byte {} ({})", s.part.index, s.part.description, s.part.offset, size_text(s.part.length));
    if s.part.overlaps_other {
        out!("  WARNING: the partition overlaps another GPT entry");
    }
    out!("container {}", sb.uuid);
    out!("  block size {} | blocks {} ({})", sb.block_size, sb.block_count, size_text(sb.block_count * u64::from(sb.block_size)));
    out!("  checkpoint xid {} at block {}", sb.xid, sb.paddr);
    let free = c.free_bytes()?;
    out!(
        "  used {} | free {} (from {})",
        size_text((sb.block_count * u64::from(sb.block_size)).saturating_sub(free)),
        size_text(free),
        c.free_space_source()?
    );
    for w in &c.warnings {
        out!("  warning: {w}");
    }
    let vols = open_volumes(o, c)?;
    for (i, v) in &vols {
        out!("  {}", volume_line(*i, v));
        v.release_key();
    }
    Ok(0)
}

fn ls(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let path = o.pos.get(1).map(String::as_str).unwrap_or("/");
    let (i, v) = pick_volume(o, open_volumes(o, &s.container)?)?;
    out!("{}", volume_line(i, &v));
    out!("--- {path}");
    let inode = v.lookup(path)?;
    if inode.is_directory() {
        let entries = v.list_directory(inode.id)?;
        for e in &entries {
            match v.inode(e.file_id) {
                Ok(ino) => {
                    let size = if ino.is_directory() {
                        "<dir>".to_owned()
                    } else if ino.is_symlink() {
                        "<link>".to_owned()
                    } else {
                        v.file_size(&ino)?.to_string()
                    };
                    let note = if ino.is_compressed() { "  (compressed)" } else { "" };
                    out!("{size:>15}  {}{note}", e.name);
                }
                Err(err) => out!("{:>15}  {}  (error: {err})", "?", e.name),
            }
        }
        out!("{} entries", entries.len());
    } else if inode.is_symlink() {
        out!("-> {}", v.read_symlink_target(inode.id)?.unwrap_or_default());
    } else {
        let (n, hash) = read_all(&v, &inode, None)?;
        out!("{n} bytes, sha256 {hash}");
    }
    v.release_key();
    Ok(0)
}

/// Reads a whole file; optionally writes it out. Returns (bytes, sha256 hex).
fn read_all(v: &ApfsVolume, inode: &Inode, mut out: Option<&mut dyn std::io::Write>) -> AnyResult<(u64, String)> {
    let reader = v.open_file(inode)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    let mut sha = Sha256::new();
    loop {
        let n = reader.read(off, &mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        if let Some(w) = out.as_deref_mut() {
            w.write_all(&buf[..n])?;
        }
        off += n as u64;
    }
    if off != reader.len() {
        return Err(format!("read {off} bytes but the file is {} bytes", reader.len()).into());
    }
    Ok((off, hex(&sha.finalize())))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Windows cannot hold some APFS names (':' '*' '?' …); map them for extraction.
fn windows_safe(name: &str) -> String {
    let mapped: String = name.chars().map(|c| if "<>:\"/\\|?*".contains(c) || (c as u32) < 32 { '_' } else { c }).collect();
    let trimmed = mapped.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() { "_".to_owned() } else { trimmed.to_owned() }
}

#[derive(Default)]
struct Walk {
    files: u64,
    dirs: u64,
    links: u64,
    bytes: u64,
    errors: Vec<String>,
}

impl Walk {
    fn error(&mut self, path: &str, e: impl std::fmt::Display) {
        self.errors.push(format!("{path}: {e}"));
    }
}

/// Depth-first walk; `on_file` reads (and maybe writes) a file.
fn walk(
    v: &ApfsVolume,
    dir_id: u64,
    path: &str,
    out: Option<&Path>,
    w: &mut Walk,
    progress: &mut Instant,
) -> AnyResult<()> {
    let entries = match v.list_directory(dir_id) {
        Ok(e) => e,
        Err(e) => {
            w.error(path, e);
            return Ok(());
        }
    };
    for e in entries {
        let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
        let ino = match v.inode(e.file_id) {
            Ok(i) => i,
            Err(err) => {
                w.error(&child, err);
                continue;
            }
        };
        let target = out.map(|p| p.join(windows_safe(&e.name)));
        if ino.is_directory() {
            w.dirs += 1;
            if let Some(t) = &target
                && let Err(err) = std::fs::create_dir_all(t)
            {
                w.error(&child, err);
                continue;
            }
            walk(v, ino.id, &child, target.as_deref(), w, progress)?;
        } else if ino.is_symlink() {
            w.links += 1;
            if let Err(err) = v.read_symlink_target(ino.id) {
                w.error(&child, err);
            }
        } else {
            w.files += 1;
            let mut file = match &target {
                Some(t) => match std::fs::File::create(t) {
                    Ok(f) => Some(std::io::BufWriter::new(f)),
                    Err(err) => {
                        w.error(&child, err);
                        continue;
                    }
                },
                None => None,
            };
            match read_all(v, &ino, file.as_mut().map(|f| f as &mut dyn std::io::Write)) {
                Ok((n, _)) => w.bytes += n,
                Err(err) => w.error(&child, err),
            }
        }
        if progress.elapsed().as_secs() >= 5 {
            *progress = Instant::now();
            err!("  … {} files, {} folders, {} read, {} errors", w.files, w.dirs, size_text(w.bytes), w.errors.len());
        }
    }
    Ok(())
}

fn print_walk(w: &Walk, started: Instant) {
    let secs = started.elapsed().as_secs_f64();
    out!(
        "{} files, {} folders, {} symlinks, {} read in {secs:.1} s ({}/s), {} errors",
        w.files,
        w.dirs,
        w.links,
        size_text(w.bytes),
        size_text((w.bytes as f64 / secs.max(0.001)) as u64),
        w.errors.len()
    );
    for e in w.errors.iter().take(50) {
        out!("  ERROR {e}");
    }
    if w.errors.len() > 50 {
        out!("  … and {} more errors", w.errors.len() - 50);
    }
}

fn extract(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let path = o.arg(1, "path in the volume")?;
    let out = PathBuf::from(o.arg(2, "output folder")?);
    let (i, v) = pick_volume(o, open_volumes(o, &s.container)?)?;
    out!("{}", volume_line(i, &v));
    let inode = v.lookup(path)?;
    std::fs::create_dir_all(&out)?;
    let started = Instant::now();
    let mut w = Walk::default();
    if inode.is_directory() {
        walk(&v, inode.id, path, Some(&out), &mut w, &mut Instant::now())?;
    } else {
        let name = path.rsplit('/').find(|p| !p.is_empty()).unwrap_or("file");
        let mut f = std::io::BufWriter::new(std::fs::File::create(out.join(windows_safe(name)))?);
        let (n, hash) = read_all(&v, &inode, Some(&mut f))?;
        f.flush()?;
        w.files = 1;
        w.bytes = n;
        out!("sha256 {hash}");
    }
    print_walk(&w, started);
    v.release_key();
    Ok(if w.errors.is_empty() { 0 } else { 1 })
}

fn verify(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let vols = open_volumes(o, &s.container)?;
    let mut failed = false;
    for (i, v) in &vols {
        if o.volume.is_some_and(|n| n != *i) {
            continue;
        }
        out!("{}", volume_line(*i, v));
        let started = Instant::now();
        let mut w = Walk::default();
        walk(v, Inode::ROOT_DIR_ID, "/", None, &mut w, &mut Instant::now())?;
        print_walk(&w, started);
        failed |= !w.errors.is_empty();
        v.release_key();
    }
    Ok(i32::from(failed))
}

fn unlock_keys(o: &Opts, c: &Arc<ApfsContainer>) -> Vec<VolumeKey> {
    let Some(pw) = &o.password else { return Vec::new() };
    let mut keys = Vec::new();
    for &oid in &c.superblock().fs_oids {
        if let Ok(uuid) = c.volume_uuid(oid)
            && let Ok(k) = VolumeKey::unlock(c, uuid, pw, &|| false)
        {
            keys.push(k);
        }
    }
    keys
}

fn print_report(o: &Opts, r: &CheckReport) {
    for e in &r.errors {
        out!("  ERROR   {}", o.show(e));
    }
    if r.suppressed_errors > 0 {
        out!("  … {} more errors not shown", r.suppressed_errors);
    }
    for w in &r.warnings {
        out!("  warning {}", o.show(w));
    }
    for b in &r.write_blockers {
        out!("  blocker {}", o.show(b));
    }
    for i in &r.info {
        out!("  info    {}", o.show(i));
    }
    out!(
        "result: {} ({} errors, {} warnings, {} write blockers{})",
        if r.is_clean() { "CLEAN" } else { "ERRORS FOUND" },
        r.errors.len() + r.suppressed_errors,
        r.warnings.len(),
        r.write_blockers.len(),
        if r.ownership_incomplete { ", ownership check incomplete" } else { "" }
    );
}

fn check(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let (needed, budget) = full_check::memory_estimate(&s.container)?;
    out!("memory estimate {} (budget {})", size_text(needed), size_text(budget));
    let started = Instant::now();
    let provider = password_provider(o);
    let r = full_check::run(&s.container, Some(&provider), &[])?;
    print_report(o, &r);
    out!("took {:.1} s", started.elapsed().as_secs_f64());
    Ok(if r.is_clean() { 0 } else { 1 })
}

fn gate_cmd(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let keys = unlock_keys(o, &s.container);
    let started = Instant::now();
    let g = gate::evaluate(&s.container, &keys)?;
    if let Some(r) = &g.report {
        print_report(o, r);
    }
    print_gate(o, &g);
    out!("took {:.1} s", started.elapsed().as_secs_f64());
    Ok(if g.allowed { 0 } else { 1 })
}

fn print_gate(o: &Opts, g: &gate::GateResult) {
    if g.allowed {
        out!("write gate: ALLOWED");
        for l in &g.locked_volumes {
            out!("  stays locked (no key): volume {} \"{}\"", l.index, o.show(&l.name));
        }
    } else {
        out!("write gate: REFUSED");
        for (text, key) in g.reasons.iter().zip(&g.reason_keys) {
            out!("  - {} [{key}]", o.show(text));
        }
    }
}

fn dump_cmd(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    dump::lines(&s.container, &mut |line| out!("{line}"))?;
    Ok(0)
}

fn records(o: &Opts) -> AnyResult<i32> {
    let s = open_source(o, o.arg(0, "image")?)?;
    let path = o.arg(1, "path in the volume")?;
    let (i, v) = pick_volume(o, open_volumes(o, &s.container)?)?;
    out!("{}", volume_line(i, &v));
    for line in record_dump::lines(&v, path)? {
        out!("{line}");
    }
    v.release_key();
    Ok(0)
}

// ---- write self-test ----

/// Deterministic test data (xorshift64*), so the read-back can be compared.
fn pattern(seed: u64, offset: u64, buf: &mut [u8]) {
    for (k, chunk) in buf.chunks_mut(8).enumerate() {
        let mut x = seed ^ (offset / 8 + k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

fn write_test(o: &Opts) -> AnyResult<i32> {
    let original = o.arg(0, "image")?;
    let copy = o.arg(1, "copy path")?;
    let (a, b) = (std::fs::canonicalize(original)?, std::fs::canonicalize(copy).ok());
    if b.as_ref() == Some(&a) {
        return Err("the copy must be a different file than the image".into());
    }
    if Path::new(copy).exists() && !o.force {
        return Err(format!("{copy} already exists (use --force to overwrite it)").into());
    }
    out!("[1/6] copying {original} -> {copy}");
    let started = Instant::now();
    std::fs::copy(original, copy)?;
    out!("      done in {:.1} s", started.elapsed().as_secs_f64());

    // Everything below works on the copy only
    let s = open_source(o, copy)?;
    let keys = unlock_keys(o, &s.container);
    let (index, vol_uuid) = {
        let (i, v) = pick_volume(o, open_volumes(o, &s.container)?)?;
        out!("      target {}", volume_line(i, &v));
        let u = v.uuid;
        v.release_key();
        (i, u)
    };

    out!("[2/6] write gate (full check)…");
    let g = gate::evaluate(&s.container, &keys)?;
    if let Some(r) = &g.report
        && !r.is_clean()
    {
        print_report(o, r);
    }
    print_gate(o, &g);
    let Some(grant) = g.grant.clone() else { return Ok(1) };
    if g.locked_volumes.iter().any(|l| l.index == index) {
        return Err("the target volume is encrypted and locked: pass --password".into());
    }

    out!("[3/6] writing test files");
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    let dir_name = format!("rushido-tool-test-{stamp}");
    let big_len = o.size_mb * 1024 * 1024;
    let seed = stamp | 1;
    let file: Arc<dyn WritableBlockDevice> = Arc::new(FileImageWriter::open(copy, &grant)?);
    let dev: Arc<dyn WritableBlockDevice> = Arc::new(WritableOffsetDevice::new(file, s.part.offset, s.part.length, &grant)?);
    drop(s);
    let mut session = WriteSession::open(dev, &grant)?;
    let key = keys.iter().find(|k| k.volume_uuid() == vol_uuid);
    {
        let mut h = session.volume(index, key)?;
        let dir = h.create_directory(Inode::ROOT_DIR_ID, &dir_name, false)?;
        // A big file written in 1 MiB pieces
        let big = h.create_file(dir, "big.bin", false)?;
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0;
        while off < big_len {
            let n = (big_len - off).min(buf.len() as u64) as usize;
            pattern(seed, off, &mut buf[..n]);
            h.write(big, off, &buf[..n], false)?;
            off += n as u64;
        }
        // Small files, overwrite in the middle, truncate, rename, delete
        let small = h.create_file(dir, "hello.txt", false)?;
        h.write(small, 0, b"Hello from rushido-tool!\r\n", false)?;
        h.rename(dir, "hello.txt", dir, "hello-renamed.txt", false)?;
        let tmp = h.create_file(dir, "to-delete.tmp", false)?;
        h.write(tmp, 0, &[0x55; 10_000], false)?;
        h.delete(dir, "to-delete.tmp")?;
        let cut = h.create_file(dir, "truncated.bin", false)?;
        h.write(cut, 0, &[0xAA; 100_000], false)?;
        h.set_size(cut, 4_096 + 17, false)?;
        h.write(cut, 4_096 + 17, &[0xBB; 3], false)?;
        let sub = h.create_directory(dir, "sub folder", false)?;
        let nested = h.create_file(sub, "nested.txt", false)?;
        h.write(nested, 0, "Tiếng Việt có dấu ✓\n".as_bytes(), false)?;
    }
    out!("[4/6] commit");
    session.commit()?;
    session.close()?;
    drop(session);

    out!("[5/6] reading back from a fresh open");
    let s = open_source(o, copy)?;
    let (i, v) = pick_volume(o, open_volumes(o, &s.container)?)?;
    out!("      {}", volume_line(i, &v));
    let mut ok = true;
    let mut expect = |path: &str, want: &dyn Fn(&mut Vec<u8>)| -> AnyResult<()> {
        let full = format!("/{dir_name}/{path}");
        let inode = v.lookup(&full)?;
        let mut data = Vec::new();
        read_all(&v, &inode, Some(&mut data))?;
        let mut wanted = Vec::new();
        want(&mut wanted);
        let good = data == wanted;
        ok &= good;
        out!("      {} {full} ({} bytes)", if good { "OK      " } else { "MISMATCH" }, data.len());
        Ok(())
    };
    expect("big.bin", &|w| {
        w.resize(big_len as usize, 0);
        pattern(seed, 0, w);
    })?;
    expect("hello-renamed.txt", &|w| w.extend_from_slice(b"Hello from rushido-tool!\r\n"))?;
    expect("truncated.bin", &|w| {
        w.extend(std::iter::repeat_n(0xAA, 4_096 + 17));
        w.extend([0xBB; 3]);
    })?;
    expect("sub folder/nested.txt", &|w| w.extend_from_slice("Tiếng Việt có dấu ✓\n".as_bytes()))?;
    for gone in ["hello.txt", "to-delete.tmp"] {
        let missing = v.lookup(&format!("/{dir_name}/{gone}")).is_err();
        ok &= missing;
        out!("      {} /{dir_name}/{gone} is gone", if missing { "OK      " } else { "STILL THERE" });
    }
    v.release_key();

    out!("[6/6] full check of the written copy");
    let r = full_check::run(&s.container, Some(&password_provider(o)), &[])?;
    print_report(o, &r);
    let pass = ok && r.is_clean();
    out!("\nWRITE TEST: {}", if pass { "PASSED" } else { "FAILED" });
    out!("The written copy is kept at {copy}; you can also check it on a Mac (diskutil verifyVolume / fsck_apfs).");
    Ok(if pass { 0 } else { 1 })
}

// ---- interactive mode (double-click) ----

/// Reads one line from the console; `None` at end of input.
fn ask(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_owned()),
    }
}

/// A path typed or dropped into the console (Explorer adds quotes around paths with spaces).
fn clean_path(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').trim().to_owned()
}

/// Opens the log file next to the .exe (or in the temp folder when that folder is read-only).
fn open_log() -> Option<PathBuf> {
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let name = format!("rushido-tool-log-{stamp}.txt");
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    for dir in exe_dir.into_iter().chain([std::env::temp_dir()]) {
        let path = dir.join(&name);
        if let Ok(f) = std::fs::File::create(&path) {
            if let Ok(mut g) = LOG.lock() {
                *g = Some(f);
            }
            return Some(path);
        }
    }
    None
}

fn interactive(dropped: Option<String>) -> i32 {
    lang::set(match ask("1) Tiếng Việt   2) English   3) 简体中文  [2]: ").as_deref() {
        Some("1") => Lang::Vi,
        Some("3") => Lang::Zh,
        _ => Lang::En,
    });
    let log = open_log();
    std::panic::set_hook(Box::new(|info| err!("PANIC: {info}")));
    out!("{}", tr!("rushido-tool {} ({} {}) — chế độ tương tác", "rushido-tool {} ({} {}) — interactive mode", "rushido-tool {} ({} {}) — 交互模式", env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH));
    match &log {
        Some(p) => out!("{}", tr!("Log được ghi vào: {}", "The log is written to: {}", "日志写入：{}", p.display())),
        None => out!("{}", tr!("(Không tạo được file log; hãy chép nội dung cửa sổ này.)", "(The log file could not be created; copy the contents of this window instead.)", "（无法创建日志文件，请复制此窗口的内容。）")),
    }
    out!("{}", tr!("Image gốc KHÔNG bao giờ bị ghi; bài test ghi chỉ ghi vào một bản sao.\n", "The original image is NEVER written; the write test writes only to a copy.\n", "绝不会写入原始镜像；写入测试只写入副本。\n"));

    let mut image = dropped.map(|s| clean_path(&s));
    let mut last = 0;
    loop {
        let img = match image.take() {
            Some(i) => i,
            None => match ask(&tr!("Kéo-thả file image APFS vào cửa sổ này (hoặc gõ đường dẫn), rồi bấm Enter [Enter trống = thoát]: ", "Drop an APFS image file on this window (or type its path), then press Enter [empty = quit]: ", "将 APFS 镜像文件拖到此窗口（或输入路径），然后按 Enter [留空 = 退出]：")) {
                Some(s) if !s.is_empty() => clean_path(&s),
                _ => break,
            },
        };
        if !Path::new(&img).is_file() {
            out!("{}", tr!("Không tìm thấy file: {img}\n", "File not found: {img}\n", "未找到文件：{img}\n"));
            continue;
        }
        log_line(&format!("> image: {img}"));
        let password = ask(&tr!("Mật khẩu volume mã hóa (Enter để bỏ qua): ", "Password of the encrypted volume (Enter to skip): ", "加密宗卷的密码（按 Enter 跳过）：")).unwrap_or_default();
        loop {
            out!("\nImage: {img}");
            out!("{}", tr!("  1) info        — thông tin container/volume", "  1) info        — container and volume information", "  1) info        — 容器/宗卷信息"));
            out!("{}", tr!("  2) verify      — đọc TOÀN BỘ file, đếm lỗi", "  2) verify      — read EVERY file, count errors", "  2) verify      — 读取所有文件并统计错误"));
            out!("{}", tr!("  3) check       — kiểm tra toàn vẹn đầy đủ", "  3) check       — full integrity check", "  3) check       — 完整性全面检查"));
            out!("{}", tr!("  4) gate        — cổng ghi có cho phép không", "  4) gate        — would writing be allowed", "  4) gate        — 是否允许写入"));
            out!("{}", tr!("  5) write-test  — sao chép image rồi ghi thử vào BẢN SAO", "  5) write-test  — copy the image, then test writing on THE COPY", "  5) write-test  — 复制镜像，然后在副本上测试写入"));
            out!("{}", tr!("  6) chạy 1 → 4 lần lượt", "  6) run 1 → 4 in turn", "  6) 依次运行 1 → 4"));
            out!("{}", tr!("  7) chọn image khác", "  7) choose another image", "  7) 选择其他镜像"));
            out!("{}", tr!("  0) thoát", "  0) quit", "  0) 退出"));
            let Some(choice) = ask(&tr!("Chọn: ", "Choice: ", "选择：")) else { return finish(&log, last) };
            log_line(&format!("> choice: {choice}"));
            let commands: Vec<&str> = match choice.as_str() {
                "1" => vec!["info"],
                "2" => vec!["verify"],
                "3" => vec!["check"],
                "4" => vec!["gate"],
                "5" => vec!["write-test"],
                "6" => vec!["info", "verify", "check", "gate"],
                "7" => break,
                "0" | "" => return finish(&log, last),
                _ => continue,
            };
            for cmd in commands {
                let mut args = vec![cmd.to_owned(), img.clone()];
                if cmd == "write-test" {
                    let p = Path::new(&img);
                    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "image".into());
                    let ext = p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
                    let default = p.with_file_name(format!("{stem}-rs-copy{ext}"));
                    out!("{}", tr!("Bản sao sẽ cần thêm dung lượng bằng kích thước image.", "The copy needs as much space as the image.", "副本需要与镜像相同大小的空间。"));
                    let copy = match ask(&tr!("Đường dẫn bản sao [Enter = {}]: ", "Path of the copy [Enter = {}]: ", "副本路径 [Enter = {}]：", default.display())) {
                        Some(s) if !s.is_empty() => PathBuf::from(clean_path(&s)),
                        Some(_) => default,
                        None => return finish(&log, last),
                    };
                    if copy.exists() {
                        let yes = ask(&tr!("{} đã tồn tại. Ghi đè? (y/N): ", "{} already exists. Overwrite it? (y/N): ", "{} 已存在。是否覆盖？(y/N)：", copy.display())).unwrap_or_default();
                        if !yes.eq_ignore_ascii_case("y") {
                            continue;
                        }
                        args.push("--force".into());
                    }
                    args.insert(2, copy.display().to_string());
                }
                if !password.is_empty() {
                    args.push("--password".into());
                    args.push(password.clone());
                }
                out!("\n===== {cmd} =====");
                last = run_args(args);
                out!("{}", tr!("===== {cmd}: mã thoát {last} ({}) =====", "===== {cmd}: exit code {last} ({}) =====", "===== {cmd}：退出代码 {last} ({}) =====", if last == 0 { "OK".to_owned() } else { tr!("có lỗi / vấn đề", "errors / problems", "有错误/问题") }));
            }
            if let Some(p) = &log {
                out!("Log: {}", p.display());
            }
        }
    }
    finish(&log, last)
}

fn finish(log: &Option<PathBuf>, code: i32) -> i32 {
    if let Some(p) = log {
        println!("{}", tr!("\nLog đã lưu tại: {}", "\nThe log is saved at: {}", "\n日志已保存到：{}", p.display()));
        println!("{}", tr!("Gửi file log này cho nhà phát triển.", "Send this log file to the developer.", "请将此日志文件发送给开发者。"));
    }
    let _ = ask(&tr!("Bấm Enter để đóng cửa sổ…", "Press Enter to close the window…", "按 Enter 键关闭窗口…"));
    code
}
