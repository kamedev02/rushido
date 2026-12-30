# RuShido

**English** | [Tiếng Việt](README.vi.md) | [简体中文](README.zh-CN.md)

Opens Mac disks (APFS) in Windows Explorer like any other drive. RuShido is a rewrite in Rust of
[Hashido](https://github.com/ErsinZorba/Hashido) by Ersin Zorba.

> [!WARNING]
> Writing is experimental. Back up important data first, and always click **Safely eject** before unplugging the disk.

## Features
- **Automatic:** a background service finds APFS disks when you plug them in and gives each volume a drive letter. macOS system volumes
  are not mounted.
- **Read-only by default.** You turn on writing for each disk. RuShido first checks the whole structure of the disk and refuses to
  write if it finds errors.
- **Encrypted volumes** open read-only with their password.
- **Files compressed by macOS** (zlib, LZVN, LZFSE) are read as normal files.
- **Languages:** English, Vietnamese and Simplified Chinese (**Settings › Language**; follows Windows by default).
- **Update notice:** the window tells you when a new release is out. It asks GitHub once a day; you can turn this off in **Settings**.

### Not supported yet
Writing to encrypted volumes, Fusion Drives and disks with snapshots; HFS+; Time Machine backups; disk images in the window. Files that
exist only in iCloud cannot be opened: download them on the Mac first.

## Install
You need 64-bit Windows 10 or 11 and [WinFsp](https://winfsp.dev/rel/).

1. Install WinFsp (the `.msi` file).
2. Download the `.zip` from [Releases](../../releases/latest), unpack it and open `rushido.exe`. (Or [build](#build) it.)
3. Click **Install service**. Windows asks for administrator rights.
4. Plug in the Mac disk. It appears in Explorer after a few seconds.

`rushido --help` lists the commands for the command line.

## Build
You need [Rust](https://rustup.rs) 1.96 or later and the Visual Studio C++ build tools with the Windows SDK.

```
cd rust
cargo build --release -p rushido
cargo test --workspace
```

The program is `rust/target/release/rushido.exe`.

| Crate | What it does |
|---|---|
| `apfs-core` | Reads, checks and writes APFS |
| `apfs-windows` | Physical disks, plugging in and ejecting |
| `apfs-mount` | Drives in Explorer, through WinFsp |
| `rushido` | The window and the background service |
| `rushido-tool` | Command line tool to examine disk images |

Every push to `main` is tested, built and published as a release (`.github/workflows/release.yml`).

Texts are written side by side in the three languages: `tr!("tiếng Việt", "English", "中文")` in Rust and `Tr.t(…)` in the `.slint` files.

## Support

RuShido takes no donations. If it helps you, please [support Ersin Zorba](https://github.com/sponsors/ErsinZorba), the author of Hashido.

## License
GNU General Public License version 3 only, see [LICENSE](LICENSE). Hashido is Copyright (C) 2026 Ersin Zorba. Other components are listed
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

RuShido uses WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, <https://github.com/winfsp/winfsp>.
