//! Turning writing on for a container: the full check ([`gate`]), the writer on the disk or image, the write session and
//! its drives. This runs WITHOUT the manager's lock (the check of a big disk takes minutes); the manager publishes the
//! result if the disk is still waiting for it.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use apfs_core::lang::Msg;
use apfs_core::tr;
use apfs_core::container::ApfsContainer;
use apfs_core::diagnostics::facts::ContainerFacts;
use apfs_core::diagnostics::full_check::CheckReport;
use apfs_core::io::{BlockDevice, FileImageWriter, OffsetDevice, WritableBlockDevice, WritableOffsetDevice};
use apfs_core::partitions::ApfsPartition;
use apfs_core::write::gate;
use apfs_core::{ApfsError, ErrorCode, Result};
use apfs_mount::{Mount, SharedSession};
use apfs_windows::{RawDiskWriter, devices};

use crate::log;

/// Where a disk's bytes are written.
#[derive(Clone)]
pub enum Target {
    /// `\\.\PhysicalDrive{n}`.
    Disk(u32),
    /// An image file (development).
    Image(String),
}

/// What [`prepare`] needs, taken from the manager.
pub struct Job {
    pub disk: u32,
    pub target: Target,
    pub device: Arc<dyn BlockDevice>,
    pub part: ApfsPartition,
    /// Set to stop the check.
    pub cancel: Arc<AtomicBool>,
    /// Percent of the check done, for the status.
    pub progress: Arc<AtomicU8>,
    /// The drive letters the volumes had (by volume index), used again when still free.
    pub letters: Vec<(usize, String)>,
}

/// A container that can be written. Its drives are dropped before the session is saved or abandoned.
pub struct Writer {
    pub session: Arc<SharedSession>,
    /// Told when Windows wants to remove the disk (physical disks); registered while this lives.
    _watch: Option<devices::Watch>,
}

pub struct Prepared {
    pub writer: Writer,
    pub drives: Vec<(usize, Mount)>,
}

pub enum Refusal {
    Cancelled,
    /// Why, for the user.
    Because(Msg),
}

/// The device during the check: every read fails once it is cancelled.
struct Cancellable {
    inner: Arc<dyn BlockDevice>,
    cancel: Arc<AtomicBool>,
}

impl BlockDevice for Cancellable {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(ApfsError::new(ErrorCode::IoError, "cancelled".to_owned()));
        }
        self.inner.read(offset, buf)
    }
}

/// The refusal reasons of the gate, in the current language.
fn reason_text(key: &str) -> String {
    match key {
        "Gate.Fusion" => tr!("ổ Fusion Drive chưa được hỗ trợ ghi.", "writing to a Fusion Drive is not supported yet.", "尚不支持写入 Fusion Drive。"),
        "Gate.BlockSize" => tr!("kích thước khối của ổ chưa được hỗ trợ ghi.", "writing is not supported for the block size of this disk.", "尚不支持写入此块大小的磁盘。"),
        "Gate.OpenWarnings" | "Gate.CheckpointArea" => {
            tr!("ổ có dấu hiệu chưa được tháo đúng cách hoặc có điểm bất thường. Hãy cắm vào máy Mac, chạy Disk Utility → First Aid, đẩy ổ ra rồi thử lại.", "the disk seems not to have been ejected properly, or something about it is unusual. Connect it to a Mac, run Disk Utility → First Aid, eject it and try again.", "磁盘似乎未正确弹出，或存在异常。请将其连接到 Mac，运行“磁盘工具”→“急救”，弹出后重试。")
        }
        "Gate.Inconsistent" | "Gate.VolumeUnreadable" | "Gate.OmapUnreadable" => {
            tr!("kiểm tra thấy cấu trúc trên ổ có điểm không khớp (chi tiết ở trang Hoạt động). Hãy sao lưu dữ liệu, rồi sửa trên máy Mac bằng Disk Utility → First Aid.", "the check found inconsistencies in the structure of the disk (details under Activity). Back up your data, then repair the disk on a Mac with Disk Utility → First Aid.", "检查发现磁盘结构不一致（详情见“活动”）。请先备份数据，然后在 Mac 上使用“磁盘工具”→“急救”进行修复。")
        }
        "Gate.Locked" | "Gate.UnsupportedEncryption" | "Gate.EncRolled" | "Gate.EncryptionInProgress" => encrypted(),
        "Gate.Snapshots" => tr!("ổ có snapshot (thường do Time Machine tạo). Xóa các snapshot trên máy Mac rồi thử lại.", "the disk has snapshots (usually made by Time Machine). Delete them on a Mac and try again.", "磁盘包含快照（通常由时间机器创建）。请在 Mac 上删除快照后重试。"),
        "Gate.SystemVolume" | "Gate.Sealed" => tr!("phân vùng này chứa volume hệ thống của macOS.", "this partition contains a macOS system volume.", "此分区包含 macOS 系统宗卷。"),
        "Gate.ReserveQuota" => tr!("volume có đặt hạn mức hoặc dung lượng dành riêng, chưa được hỗ trợ ghi.", "a volume has a quota or reserved space; writing to it is not supported yet.", "宗卷设置了配额或预留空间，尚不支持写入。"),
        "Gate.TooManyFiles" => tr!("ổ có quá nhiều file, máy không đủ bộ nhớ để kiểm tra an toàn trước khi ghi.", "the disk has too many files for this computer's memory to check it safely before writing.", "磁盘上的文件过多，本机内存不足，无法在写入前进行安全检查。"),
        _ => tr!("ổ dùng tính năng APFS mà RuShido chưa hỗ trợ ghi.", "the disk uses APFS features that RuShido cannot write yet.", "磁盘使用了 RuShido 尚不支持写入的 APFS 功能。"),
    }
}

/// Every reason once.
fn refusal_text(keys: &[String]) -> Msg {
    Msg::new(|| {
        let mut texts: Vec<String> = Vec::new();
        for t in keys.iter().map(|k| reason_text(k)) {
            if !texts.contains(&t) {
                texts.push(t);
            }
        }
        texts.join(" ")
    })
}

pub fn encrypted() -> String {
    tr!("phân vùng có volume mã hóa, bản này chưa hỗ trợ ghi lên ổ mã hóa.", "the partition has an encrypted volume; this version cannot write to encrypted disks.", "分区包含加密宗卷，此版本尚不支持写入加密磁盘。")
}

/// What the full check found, for the log: who wrote the volumes last, then each kind of error (the same text but for its
/// numbers and names) with its count and first examples. File names are left out: people send their logs to others.
fn report_lines(report: &CheckReport, facts: &ContainerFacts) -> Vec<String> {
    const EXAMPLES: usize = 3;
    const MAX_CHARS: usize = 500;
    let clean = |s: &str| -> String { apfs_core::util::names::for_log(&CheckReport::hide_names(s)).chars().take(MAX_CHARS).collect() };
    let mut lines = Vec::new();
    for v in &facts.volumes {
        let writer = v.last_writer.as_deref().unwrap_or("unknown");
        lines.push(format!("volume role {}: last written by {writer}, {} files, features {:#x}/{:#x}", v.role, v.file_count, v.features, v.incompatible));
    }
    lines.push(format!("full check: {} error(s), {} warning(s)", report.errors.len() + report.suppressed_errors, report.warnings.len()));
    for (what, list) in [("error", &report.errors), ("warning", &report.warnings), ("blocker", &report.write_blockers)] {
        let mut kinds: Vec<(String, usize, Vec<String>)> = Vec::new();
        for text in list {
            let text = clean(text);
            let mut kind = String::new();
            for c in text.chars() {
                if !c.is_ascii_digit() {
                    kind.push(c);
                } else if !kind.ends_with('#') {
                    kind.push('#');
                }
            }
            let i = kinds.iter().position(|k| k.0 == kind).unwrap_or_else(|| {
                kinds.push((kind, 0, Vec::new()));
                kinds.len() - 1
            });
            kinds[i].1 += 1;
            if kinds[i].2.len() < EXAMPLES {
                kinds[i].2.push(text);
            }
        }
        for (_, count, examples) in kinds {
            let more = count - examples.len();
            lines.extend(examples.into_iter().map(|e| format!("{what}: {e}")));
            if more > 0 {
                lines.push(format!("{what}: … {more} more like this"));
            }
        }
    }
    if report.suppressed_errors > 0 {
        lines.push(format!("… {} more error(s) not listed", report.suppressed_errors));
    }
    lines
}

fn because(e: ApfsError, cancel: &AtomicBool) -> Refusal {
    if cancel.load(Ordering::Relaxed) { Refusal::Cancelled } else { Refusal::Because(Msg::new(|| tr!("lỗi khi chuẩn bị ghi: {e}", "error while preparing to write: {e}", "准备写入时出错：{e}"))) }
}

/// Checks the whole container and, when it is safe to write, opens the write session and mounts its volumes writable.
/// Nothing is written to the disk here. `on_remove` answers Windows' removal requests.
pub fn prepare(job: &Job, on_remove: devices::Handler) -> std::result::Result<Prepared, Refusal> {
    let Job { disk, part, cancel, .. } = job;
    let err = |e| because(e, cancel);
    let device = Cancellable { inner: job.device.clone(), cancel: cancel.clone() };
    let container = OffsetDevice::new(device, part.offset, part.length)
        .and_then(|d| ApfsContainer::open(Arc::new(d), part.overlaps_other))
        .map_err(err)?;
    let container = Arc::new(container);
    let result = gate::evaluate_with_progress(&container, &[], &|p| job.progress.store((p * 100.0) as u8, Ordering::Relaxed)).map_err(err)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(Refusal::Cancelled);
    }
    let Some(grant) = result.grant else {
        for (key, reason) in result.reason_keys.iter().zip(&result.reasons) {
            log!("disk {disk}: writing refused: {key}: {}", apfs_core::util::names::for_log(reason));
        }
        if let Some(report) = &result.report {
            for line in report_lines(report, &ContainerFacts::of(&container)) {
                log!("disk {disk}:   {line}");
            }
        }
        return Err(Refusal::Because(refusal_text(&result.reason_keys)));
    };
    if let Some(report) = result.report.as_ref().filter(|r| !r.warnings.is_empty()) {
        for line in report_lines(report, &ContainerFacts::of(&container)) {
            log!("disk {disk}:   {line}");
        }
    }
    if !result.locked_volumes.is_empty() {
        return Err(Refusal::Because(Msg::new(encrypted)));
    }
    let mut wanted = Vec::new();
    for r in container.open_volumes(None, &[]).map_err(err)? {
        let v = r.volume.map_err(err)?;
        if v.is_user_visible() {
            wanted.push((r.index, container.superblock().fs_oids[r.index], v.name.clone()));
        }
    }
    drop(container);

    let mut watch = None;
    let device: Arc<dyn WritableBlockDevice> = match &job.target {
        Target::Disk(n) => {
            let w = Arc::new(RawDiskWriter::open_number(*n, &grant).map_err(err)?);
            watch = devices::watch_handle(w.raw_handle(), on_remove);
            if watch.is_none() {
                log!("disk {disk}: no removal notifications (Windows' own \"Safely Remove\" will say the disk is in use)");
            }
            Arc::new(WritableOffsetDevice::new(w, part.offset, part.length, &grant).map_err(err)?)
        }
        Target::Image(path) => {
            let w = FileImageWriter::open(path, &grant).map_err(err)?;
            Arc::new(WritableOffsetDevice::new(w, part.offset, part.length, &grant).map_err(err)?)
        }
    };
    let indexes: Vec<usize> = wanted.iter().map(|w| w.0).collect();
    let n = *disk;
    let warn = Box::new(move |m: &str| log!("disk {n}: write session: {}", apfs_core::util::names::for_log(m)));
    let session = SharedSession::open(device, &grant, &indexes, warn).map_err(err)?;
    let mut drives = Vec::new();
    for (index, oid, name) in wanted {
        let start = |letter: Option<&str>| {
            let on_error = Box::new(move |m: String| log!("disk {n}: {}", apfs_core::util::names::for_log(&m)));
            Mount::start_writable(session.clone(), oid, letter, on_error)
        };
        let old = job.letters.iter().find(|l| l.0 == index).map(|l| l.1.as_str());
        let mounted = match old {
            Some(l) => start(Some(l)).or_else(|_| start(None)),
            None => start(None),
        };
        match mounted {
            Ok(m) => {
                log!("  mounted {} \"{name}\" (WRITABLE)", m.mount_point());
                drives.push((index, m));
            }
            Err(e) => {
                drives.clear();
                session.abandon();
                return Err(Refusal::Because(Msg::new(|| tr!("không gắn được ổ \"{name}\": {e}", "the drive \"{name}\" could not be mounted: {e}", "无法装载驱动器“{name}”：{e}"))));
            }
        }
    }
    Ok(Prepared { writer: Writer { session, _watch: watch }, drives })
}

#[cfg(test)]
mod tests {
    use apfs_core::lang;

    use super::*;

    /// The log names each kind of error once with a few examples, and no file name.
    #[test]
    fn a_refusal_says_what_was_found() {
        let mut report = CheckReport::default();
        report.errors.extend((0..10).map(|i| format!("volume \"BAK\": entry \"secret{i}.txt\": inode {i} missing")));
        report.errors.push("checkpoint: other".into());
        let facts = ContainerFacts {
            block_size: 4096, byte_size: 0, features: 0, incompatible: 0, read_only_compatible: 0, software_crypto: false,
            volumes: Vec::new(), unreadable_volumes: 0,
        };
        let lines = report_lines(&report, &facts);
        assert_eq!(lines.len(), 1 + 3 + 1 + 1, "{lines:?}");
        assert!(lines[4].contains("7 more") && lines[5].ends_with("checkpoint: other"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("secret") || l.contains("BAK")));
    }

    /// Every reason key of the gate has a text of its own kind: none may fall into the general one by a typo.
    #[test]
    fn gate_reasons_have_texts() {
        for lang in lang::ALL {
            lang::with(lang, every_key);
        }
    }

    fn every_key() {
        let general = reason_text("");
        for key in [
            "Gate.Fusion", "Gate.BlockSize", "Gate.CheckpointArea", "Gate.OpenWarnings", "Gate.Inconsistent", "Gate.VolumeUnreadable",
            "Gate.UnsupportedEncryption", "Gate.EncRolled", "Gate.EncryptionInProgress", "Gate.OmapUnreadable", "Gate.ReserveQuota",
            "Gate.Snapshots", "Gate.SystemVolume", "Gate.Sealed", "Gate.Locked", "Gate.TooManyFiles",
        ] {
            assert_ne!(reason_text(key), general, "{key}");
        }
    }
}
