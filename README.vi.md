# RuShido

[English](README.md) | **Tiếng Việt** | [简体中文](README.zh-CN.md)

Mở ổ đĩa Mac (APFS) trong Windows Explorer như ổ thường. RuShido là bản viết lại bằng Rust của
[Hashido](https://github.com/ErsinZorba/Hashido), tác giả Ersin Zorba.

> [!WARNING]
> Ghi lên ổ là tính năng thử nghiệm. Hãy sao lưu dữ liệu quan trọng trước, và luôn bấm **Gỡ ổ an toàn** trước khi rút ổ.

## Tính năng
- **Tự động:** dịch vụ chạy nền nhận ổ APFS khi bạn cắm vào và gán ký tự ổ cho từng volume. Volume hệ thống của macOS không được gắn.
- **Mặc định chỉ đọc.** Bạn bật ghi cho từng ổ. RuShido kiểm tra toàn bộ cấu trúc ổ trước và từ chối ghi nếu thấy lỗi.
- **Volume mã hóa** mở được ở chế độ chỉ đọc bằng mật khẩu.
- **File do macOS nén** (zlib, LZVN, LZFSE) đọc được như file thường.
- **Ngôn ngữ:** tiếng Việt, tiếng Anh, tiếng Trung giản thể (**Cấu hình › Ngôn ngữ**; mặc định theo Windows).
- **Báo bản mới:** cửa sổ báo khi có bản phát hành mới. RuShido hỏi GitHub mỗi ngày một lần, có thể tắt trong **Cấu hình**.

### Chưa hỗ trợ
Ghi lên volume mã hóa, Fusion Drive và ổ có snapshot; HFS+; bản sao lưu Time Machine; mở ảnh đĩa trong cửa sổ. File chỉ nằm trên iCloud
không mở được: hãy tải về trên máy Mac trước.

## Cài đặt
Cần Windows 10 hoặc 11 64-bit và [WinFsp](https://winfsp.dev/rel/).

1. Cài WinFsp (file `.msi`).
2. Tải file `.zip` ở trang [Releases](../../releases/latest), giải nén rồi mở `rushido.exe`. (Hoặc tự [biên dịch](#biên-dịch).)
3. Bấm **Cài đặt dịch vụ**. Windows sẽ hỏi quyền quản trị.
4. Cắm ổ Mac vào. Sau vài giây ổ sẽ hiện trong Explorer.

`rushido --help` liệt kê các lệnh dùng trong cửa sổ dòng lệnh.

## Biên dịch
Cần [Rust](https://rustup.rs) 1.96 trở lên và Visual Studio C++ build tools kèm Windows SDK.

```
cd rust
cargo build --release -p rushido
cargo test --workspace
```

Chương trình nằm ở `rust/target/release/rushido.exe`.

## Ủng hộ

RuShido không nhận tiền ủng hộ. Nếu thấy hữu ích, hãy [ủng hộ Ersin Zorba](https://github.com/sponsors/ErsinZorba), tác giả của Hashido.

## Giấy phép
GNU General Public License, chỉ phiên bản 3, xem [LICENSE](LICENSE). Hashido: Copyright (C) 2026 Ersin Zorba. Các thành phần khác ở
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

RuShido dùng WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos, <https://github.com/winfsp/winfsp>.
