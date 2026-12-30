//! Development tool: list a folder or dump a file of an APFS image.
//!
//! ```text
//! cargo run -p apfs-core --example ls -- <image> [path-in-volume] [--volume N] [--out FILE]
//! ```
//! Encrypted volumes read the password from the APFS_PASSWORD environment variable.

use std::io::Write;
use std::sync::Arc;

use apfs_core::container::ApfsContainer;
use apfs_core::io::{BlockDevice, FileImageDevice, OffsetDevice};
use apfs_core::partitions::find_apfs_partitions;
use apfs_core::volume::{ApfsVolume, VolumeLockInfo};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let image = args.first().ok_or("usage: ls <image> [path] [--volume N] [--out FILE]")?;
    let mut path = "/".to_string();
    let mut want_volume: Option<usize> = None;
    let mut out_file: Option<String> = None;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--volume" => want_volume = Some(it.next().ok_or("--volume N")?.parse()?),
            "--out" => out_file = Some(it.next().ok_or("--out FILE")?.clone()),
            p => path = p.to_string(),
        }
    }

    let disk: Arc<dyn BlockDevice> = Arc::new(FileImageDevice::open(image)?);
    let parts = find_apfs_partitions(&*disk)?;
    let part = parts.first().ok_or("no APFS partition")?;
    println!("partition #{} {} @{} ({} bytes)", part.index, part.description, part.offset, part.length);
    let dev: Arc<dyn BlockDevice> = Arc::new(OffsetDevice::new(disk.clone(), part.offset, part.length)?);
    let container = Arc::new(ApfsContainer::open(dev, part.overlaps_other)?);
    let sb = container.superblock();
    println!(
        "container {} xid {} block {} free {} bytes ({})",
        sb.uuid,
        sb.xid,
        sb.block_size,
        container.free_bytes()?,
        container.free_space_source()?
    );
    for w in &container.warnings {
        println!("  warning: {w}");
    }

    let password = std::env::var("APFS_PASSWORD").ok();
    let provider = |info: &VolumeLockInfo| {
        eprintln!("volume '{}' is encrypted (hint: {:?})", info.name, info.hint);
        password.clone()
    };
    let results = container.open_volumes(Some(&provider), &[])?;
    let mut chosen: Option<ApfsVolume> = None;
    for r in results {
        match r.volume {
            Ok(v) => {
                println!(
                    "  volume {}: '{}' role '{}' files {} dirs {} {}{}",
                    r.index,
                    v.name,
                    v.role_name(),
                    v.num_files,
                    v.num_directories,
                    if v.is_case_insensitive() { "case-insensitive" } else { "case-sensitive" },
                    if v.is_encrypted() { ", encrypted" } else { "" }
                );
                let pick = match want_volume {
                    Some(n) => n == r.index,
                    None => chosen.is_none() && v.is_user_visible(),
                };
                if pick {
                    chosen = Some(v);
                }
            }
            Err(e) => println!("  volume {}: {e}", r.index),
        }
    }
    let vol = chosen.ok_or("no volume to show")?;
    println!("--- {}:{path}", vol.name);
    let inode = vol.lookup(&path)?;
    if inode.is_directory() {
        for e in vol.list_directory(inode.id)? {
            match vol.inode(e.file_id) {
                Ok(ino) => {
                    let size = if ino.is_directory() { "<dir>".into() } else { vol.file_size(&ino)?.to_string() };
                    let kind = if ino.is_compressed() { " (compressed)" } else { "" };
                    println!("{size:>14}  {}{kind}", e.name);
                }
                Err(err) => println!("{:>14}  {} ({err})", "?", e.name),
            }
        }
    } else if inode.is_symlink() {
        println!("-> {}", vol.read_symlink_target(inode.id)?.unwrap_or_default());
    } else {
        let reader = vol.open_file(&inode)?;
        let mut out: Box<dyn Write> = match &out_file {
            Some(f) => Box::new(std::fs::File::create(f)?),
            None => Box::new(std::io::sink()),
        };
        let mut buf = vec![0u8; 1 << 20];
        let (mut off, mut hash) = (0u64, 0xcbf2_9ce4_8422_2325u64); // FNV-1a over the content
        loop {
            let n = reader.read(off, &mut buf)?;
            if n == 0 {
                break;
            }
            for &b in &buf[..n] {
                hash = (hash ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01B3);
            }
            out.write_all(&buf[..n])?;
            off += n as u64;
        }
        println!("{off} bytes read, fnv1a {hash:016x}");
    }
    vol.release_key();
    Ok(())
}
