# RuShido — ghi chú bàn giao (cho phiên Claude tiếp theo)

Cập nhật: 2026-12-30. Người dùng giao tiếp bằng **tiếng Việt**.

## Dự án
- Viết lại 100% Hashido (đọc/ghi APFS trên Windows, C# .NET 10) sang Rust, tên mới **RuShido**, workspace `rust/`.
- Mục tiêu sản phẩm: cắm ổ USB APFS → tự nhận, hiện trong Explorer như ổ thường; copy mượt, eject được; sau đó là **ghi**.
- Code C# (bản tham chiếu) đã chuyển ra ngoài repo ngày 2026-12-30, ở thư mục `Hashido-csharp` cạnh thư mục repo, giữ nguyên; các đường dẫn `src/Apfs.*` dưới đây và trong comment là tính từ đó. Hiện là bản 1.9.9 (commit `6b35824` của https://github.com/ErsinZorba/Hashido, lấy về 2026-12-29; trước đó là 1.9.2). Rust được viết theo 1.9.1. **Không bao giờ commit code C#.**

## Crates (`rust/crates/`)
- `apfs-core`: toàn bộ Apfs.Core đã port (đọc, nén, mã hoá, ghi, FullCheck). Đã kiểm trên image mẫu (dissect.apfs). Không dùng `unsafe`.
- `apfs-windows`: đọc ổ vật lý `\\.\PhysicalDriveN` (`raw_disk.rs`), ghi ổ vật lý (`raw_writer.rs`, chỉ tạo được khi có `WriteGrant`), liệt kê ổ (`disks.rs`), thông báo cắm/rút ổ và eject (`devices.rs`, CM_Register_Notification, CM_Request_Device_EjectW).
- `apfs-mount`: WinFsp qua FFI viết tay, nạp DLL lúc chạy (`winfsp.rs`), hệ thống file chỉ đọc (`fs.rs`), hệ thống file ghi được (`rw.rs`) trên phiên ghi dùng chung (`session.rs`), đọc trước (`readahead.rs`).
- `rushido`: một exe duy nhất gồm cửa sổ Slint (giao diện ở `ui/*.slint`, phần nối với dịch vụ ở `gui.rs`), dịch vụ Windows `RuShido` chạy LocalSystem (`service.rs`, `manager.rs`), pipe `\\.\pipe\RuShido` (`ipc.rs`), ghi log lỗi nghiêm trọng (`crash.rs`). Các lệnh: `install`, `uninstall`, `status`, `disks`, `run`, `run --image F`.
- `rushido-tool`: CLI để chẩn đoán.
- Build: `cargo build --release -p rushido`, rồi copy `target/release/rushido.exe` vào `dist/`. Log của dịch vụ: `%ProgramData%\RuShido\rushido.log`. Đặt `RUSHIDO_TRACE=1` để in vết các callback WinFsp.

## Cửa sổ (từ 2026-12-29)
- 5 tab: Ổ đĩa, Hoạt động, Cấu hình, Ủng hộ, Giới thiệu. Icon là glyph của font "Segoe MDL2 Assets".
- Tên tác giả, link và kênh ủng hộ nằm hết trong `src/about.rs`; mục ủng hộ chỉ dành cho tác giả gốc (Ersin Zorba), RuShido không nhận tiền; danh sách rỗng thì mục đó tự ẩn. Dòng WinFsp ở tab Giới thiệu là điều kiện của giấy phép WinFsp, không được bỏ.
- Cấu hình lưu theo người dùng ở `%LOCALAPPDATA%\RuShido\settings.json` (`settings.rs`).
- `VolumeStatus` có thêm `total`/`free`: dịch vụ bản cũ không gửi, khi đó thanh dung lượng ẩn.
- Xem giao diện không cần ổ Mac: đặt `RUSHIDO_SHOTS=<thư mục có sẵn>` rồi chạy `cargo test -p rushido`, test `every_tab_draws` ghi ảnh `.ppm` của mọi tab.

## Release (từ 2026-12-30)
- Mỗi lần push hoặc merge vào `main` (trừ khi chỉ đổi `site/`, file `.md` hoặc `pages.yml`; cần thì chạy tay ở tab Actions), `.github/workflows/release.yml` chạy clippy, test, build rồi tạo release `v<version>-build.<số lần chạy>`. Phiên bản lấy từ `rust/Cargo.toml`.
- Báo bản mới: `update.rs` so tag mới nhất trên GitHub với phiên bản + `RUSHIDO_BUILD` (số lần chạy workflow, đặt lúc build). Bản build tay không có số này nên chỉ báo khi phiên bản cao hơn. Đổi dạng tag trong `release.yml` thì phải sửa `Release::from_tag`. Test thật với GitHub: `cargo test -p rushido github_answers -- --ignored`.
- Trang web: `site/` (`template.html`, chữ ba ngôn ngữ trong `texts.json`), `python site/build.py [owner/repo]` tạo `_site/`; `.github/workflows/pages.yml` đưa lên GitHub Pages khi `site/` thay đổi trên `main`. Repo phải bật Settings → Pages → Source: GitHub Actions.
- Comment trong code: ngắn, chỉ ghi điều code không tự nói được; không ghi lịch sử phiên bản.

## Ngôn ngữ (từ 2026-12-30)
- Tiếng Việt, Anh, Trung giản thể, viết cạnh nhau: `tr!("vi", "en", "zh", …)` trong Rust (`apfs-core/src/lang.rs`), `Tr.t("vi", "en", "zh")` trong `.slint`. Câu mới phải có đủ ba bản.
- Cửa sổ đặt ngôn ngữ cho tiến trình của nó và gửi kèm trong mỗi yêu cầu (`Request.lang`); dịch vụ trả lời theo ngôn ngữ đó (`lang::with`). Câu phải lưu lại để hiện sau thì dùng `Msg` (giữ cả ba bản).
- Mặc định theo Windows, không phải Việt/Trung thì dùng tiếng Anh. Dòng lệnh: `--lang vi|en|zh`. Log luôn bằng tiếng Anh. Lỗi từ `apfs-core` chưa có bản tiếng Việt nên hiện tiếng Anh.

## Ghi (từ 2026-12-29)
- Ổ luôn mở chỉ đọc. Người dùng bật ghi theo từng container (op `write-on`/`write-off`). `writing.rs` chạy gate và FullCheck ngoài khóa của manager, rồi mở phiên ghi và mount lại.
- Phiên ghi commit mỗi 5 giây, khi chương trình flush, khi về chỉ đọc, khi gỡ ổ và khi dừng dịch vụ. Lỗi ghi là dứt khoát: bỏ phiên, mở lại chỉ đọc, báo lý do; ổ giữ nguyên lần commit cuối.
- Sau hơn 20 giây không ghi, hoặc sau khi máy ngủ dậy, `verify_unchanged` đọc lại checkpoint để không ghi đè lên ổ vừa được dùng trên máy Mac.
- Khác bản C#: container có volume vai trò "Update" (macOS tự tạo, ổ thật của người dùng có) vẫn được ghi; volume đó không bao giờ bị ghi (gate + `WriteSession::volume`). Vai trò hệ thống khác vẫn bị từ chối. Test: `RUSHIDO_TEST_IMAGE=<large.bin> cargo test -p apfs-core -- --ignored`.
- FullCheck đọc trước metadata theo lô, sắp theo địa chỉ (`ObjectReader::prefetch`): đọc từng node theo thứ tự cây quá chậm trên HDD. Tiến độ (%) đi qua `ContainerStatus.progress`. Test: `the_full_check_is_quick_on_a_hard_disk`.
- Khác bản C#: xfield của inode có `used` sai, cờ dstream lạ hoặc dưới 8 byte thừa ở cuối (khi `used` đúng) chỉ là cảnh báo (ổ thật có 3 inode như vậy trong 1,45 triệu file); layout phải đúng hoàn toàn. Khi từ chối, log ghi từng loại lỗi (`report_lines`), tên file bị ẩn.
- Cửa sổ so nội dung exe với bản đã cài (`installed_is_another_build`) và nhắc cài lại dịch vụ khi khác.
- Đã đưa từ 1.9.9 sang: xóa/ghi file không có dstream nhưng `private_id` trùng luồng của file khác (`may_share_stream_id`; trước đó làm mất dữ liệu file kia), đổi tên hard link trùng tên link kia trong cùng thư mục, ghi đè file tên bắt đầu bằng dấu chấm, chờ flush 60 giây. Test: `RUSHIDO_TEST_IMAGE=<case_insensitive.bin> cargo test -p apfs-core -- --ignored leaves_`.
- File chỉ nằm trên iCloud (`Inode::is_dataless`, decmpfs loại 0x80000001/2): không đọc ra rỗng hay số 0, không cho sửa; xóa và đổi tên được. File cỡ 0 thì từ chối ngay lúc mở để đọc (`require_content` trong `rw.rs`, dùng cho cả hai loại ổ). Chưa thử với file iCloud thật; FullCheck (giống C#) báo lỗi nếu inode có dstream cỡ lớn hơn phần cấp phát, chưa rõ macOS có ghi như vậy cho file iCloud không.
- Bộ nhớ khi ghi: `trim_nodes` bỏ node sạch của cây nào quá 8192 node, sau mỗi commit và mỗi 5 giây khi chỉ duyệt; không làm khi sắp ngủ hoặc khi commit cuối chưa đọc lại được. Tạo 300.000 file: đỉnh 491 → 307 MB.
- Bộ nhớ FullCheck: bảng phẳng (`diagnostics/fs_tables.rs`), khối đọc trước được thả ngay ở lần đọc cuối (`free_ahead_as_read`). 300.000 file: 395 → 188 MB; 60.000 file có dữ liệu: 127 → 71 MB. Ước lượng 384 byte/đối tượng; hạn mức = 1/4 RAM, trong khoảng 1–8 GiB. Báo cáo giống hệt bản cũ trên 600 image bị sửa ngẫu nhiên.
- Volume mã hóa: bản này từ chối ghi (chưa có image mã hóa ghi được để thử).
- Đã thử trên bản sao image qua WinFsp: tạo, chép, sửa, đổi tên, xóa, đầy ổ, mmap, tắt nóng 6 lần, ổ bị đổi từ bên ngoài. Image sau đó sạch theo cả `rushido-tool check` và `apfs check --full` của bản C#.
- **Chưa thử**: `Safely Remove` của Windows khi đang bật ghi, ngủ/thức, mở ổ đã ghi trên máy Mac.

## Bài học đã trả giá
- Volume không phân biệt hoa/thường: Create/Open phải trả `NormalizedName`, không thì driver WinFsp giữ tên VIẾT HOA và bỏ qua lệnh đổi tên chỉ đổi hoa/thường.
- WinFsp **phải** bật cờ `UmFileContextIsUserContext2` (bit 16): mỗi handle một context riêng. Không có cờ này thì bị free hai lần và hỏng heap, dịch vụ crash khi copy.
- `FileInfo.hard_links = 0`.
- Pipe: gọi `FlushFileBuffers` trước `DisconnectNamedPipe`, không thì mất câu trả lời.
- Eject: handle đọc ổ tự đóng sau 2 giây rảnh (`close_if_idle`) để Windows gỡ được ổ; khi cần đọc lại thì mở lại.

## Đang làm dở: copy file lớn từ ổ USB HDD thật bị lỗi
- Ổ của người dùng: "TO Exter nal USB 3.0", HDD 320 GB qua cầu USB.
- Triệu chứng: file nhỏ copy được. File ISO 4,53 GB thì Explorer báo 0x8007048F. Log ghi `ReadFile` lỗi 1167 (device not connected) ở offset khoảng 12,47 GB, lặp lại, cuối log là các offset cách nhau 4 KB.
- Đã sửa cho giống C# (`src/Apfs.Windows/RawDiskDevice.cs`, `OverlappedIo.cs`):
  - các IOCTL dùng handle đồng bộ riêng;
  - kiểm tra ổ còn cắm bằng cách mở đường dẫn với quyền truy cập 0, không có I/O tới ổ;
  - bỏ luồng đọc trước chạy nền: đọc trước giờ chạy đồng bộ, mỗi lần 4 MiB;
  - mỗi lần đọc là một lệnh, tối đa 4 MiB;
  - thời gian chờ 30 giây;
  - đọc lỗi thì bỏ handle (handle bọc trong `Arc`) và thử lại trên handle mới, tối đa 3 lần.
- **Chưa xác nhận trên ổ thật.** Việc tiếp theo: người dùng thử copy lại file ISO và gửi log. Nếu vẫn 1167 thì nghi do phần cứng (thiếu nguồn USB): thử cổng/cáp khác, hub có nguồn, hoặc so với bản C#.

## Việc tiếp theo
1. Ổn định đường đọc trên ổ thật (mục trên).
2. Ghi: đã chạy trên ổ thật (2026-12-29, HDD USB 320 GB, 1,45 triệu file): chép hơn 3 GB, 42 file khớp SHA-256, gỡ ổ, cắm lại, FullCheck 0 lỗi. Còn thiếu: First Aid trên máy Mac; sửa/xóa file cũ do macOS tạo. Sau đó mới làm ghi cho volume mã hóa.
3. Đưa tiếp từ C# 1.9.2–1.9.9 sang, theo thứ tự đề nghị:
   1. FullCheck hiểu mục "purgeable" (`Check.LabelPurgeable`) và padding khác 0 của xfield.
   2. Cửa sổ extent cho file rất phân mảnh khi ghi (`LoadExtentWindow`).
   3. Tên dài tới 255 ký tự UTF-16; tên bị Windows cấm (CON, aux.txt) hiện thêm "_".
   4. Sửa được file clone và file macOS nén (`VolumeWriter.OwnContent.cs`); Thùng rác; alternate data stream.
   5. Ổ lớn: bitmap IP nhiều block (trên ~1,45 TB), CAB (trên ~8 TB).
   6. WinFsp 2.2.26323 (bản vá bảo mật); gỡ ổ chắc hơn (handle chỉ đọc đang rảnh không chặn).
   7. Tính năng mới: HFS+ chỉ đọc, snapshot Time Machine, ảnh đĩa (.dmg, .sparseimage, .sparsebundle), cứu dữ liệu từ ổ hỏng, LZBITMAP.
4. Icon ở khay hệ thống và tự khởi động.

## Ghi chú máy cũ
- Ổ C: gần đầy (~1,4 GB trống), nên tránh giải nén image lớn.
- Cargo nằm ở `%USERPROFILE%\.cargo\bin`. Trong Git Bash cần `MSYS_NO_PATHCONV=1` khi truyền đường dẫn kiểu `\\.\…`.
