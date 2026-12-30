# RuShido

[English](README.md) | [Tiếng Việt](README.vi.md) | **简体中文**

在 Windows 资源管理器中像普通磁盘一样打开 Mac 磁盘 (APFS)。RuShido 是 Ersin Zorba 的
[Hashido](https://github.com/ErsinZorba/Hashido) 的 Rust 重写版。

> [!WARNING]
> 写入是实验性功能。请先备份重要数据，拔出磁盘前务必点击**安全弹出**。

## 功能
- **自动装载：** 后台服务会识别插入的 APFS 磁盘，并为每个宗卷分配驱动器号。不会装载 macOS 系统宗卷。
- **默认只读。** 需要为每个磁盘单独启用写入。RuShido 会先检查磁盘的全部结构，发现错误则拒绝写入。
- **加密宗卷**可凭密码以只读方式打开。
- **由 macOS 压缩的文件**（zlib、LZVN、LZFSE）可像普通文件一样读取。
- **语言：** 简体中文、英语、越南语（**设置 › 语言**；默认跟随 Windows）。
- **更新提示：** 有新版本时窗口会提示。每天向 GitHub 查询一次，可在**设置**中关闭。

### 尚不支持
写入加密宗卷、Fusion Drive 和包含快照的磁盘；HFS+；时间机器备份；在窗口中打开磁盘镜像。仅存在于 iCloud 的文件无法打开，请先在 Mac 上下载。

## 安装
需要 64 位 Windows 10 或 11 以及 [WinFsp](https://winfsp.dev/rel/)。

1. 安装 WinFsp（`.msi` 文件）。
2. 从 [Releases](../../releases/latest) 下载 `.zip`，解压后打开 `rushido.exe`。（也可以自行[编译](#编译)。）
3. 点击**安装服务**。Windows 会请求管理员权限。
4. 插入 Mac 磁盘。几秒后它会显示在资源管理器中。

`rushido --help` 会列出命令行命令。

## 编译
需要 [Rust](https://rustup.rs) 1.96 或更高版本，以及包含 Windows SDK 的 Visual Studio C++ 生成工具。

```
cd rust
cargo build --release -p rushido
cargo test --workspace
```

程序位于 `rust/target/release/rushido.exe`。

## 支持

RuShido 不接受捐款。如果它对您有帮助，请[支持 Hashido 的作者 Ersin Zorba](https://github.com/sponsors/ErsinZorba)。

## 许可
仅限 GNU 通用公共许可证第 3 版，见 [LICENSE](LICENSE)。Hashido：Copyright (C) 2026 Ersin Zorba。其他组件见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

RuShido 使用 WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, <https://github.com/winfsp/winfsp>。
