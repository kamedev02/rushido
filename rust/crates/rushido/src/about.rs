//! Who made this and how to support it: the texts and links of the "Ủng hộ" and "Giới thiệu" tabs.
//! Edit here; an empty list hides its section.

/// The same text in Vietnamese, English and Chinese.
pub type Text = [&'static str; 3];

/// A text that is not translated (a name, an address, a number).
const fn same(s: &'static str) -> Text {
    [s; 3]
}

/// A line with a button: `url` is opened; when it is empty, `value` is copied (e.g. a bank account number).
pub struct Link {
    pub name: &'static str,
    pub value: Text,
    pub url: &'static str,
}

pub const AUTHOR: &str = "KameDev";

/// The author's pages, e.g. `Link { name: "GitHub", value: same("github.com/…"), url: "https://github.com/…" }`.
pub const AUTHOR_LINKS: &[Link] = &[];

/// Ways to donate, e.g. `Link { name: "Ngân hàng … — CHỦ TÀI KHOẢN", value: same("số tài khoản"), url: "" }`.
pub const DONATE: &[Link] = &[];

pub const UPSTREAM: &[Link] = &[
    Link { name: "Hashido", value: ["Dự án gốc của Ersin Zorba mà RuShido dựa trên.", "The original project by Ersin Zorba that RuShido is based on.", "RuShido 所基于的原项目，作者 Ersin Zorba。"], url: HASHIDO_URL },
    Link { name: "WinFsp", value: ["Driver tạo ổ đĩa trong Explorer, của Bill Zissimopoulos.", "The driver that creates drives in Explorer, by Bill Zissimopoulos.", "在资源管理器中创建驱动器的驱动程序，作者 Bill Zissimopoulos。"], url: WINFSP_URL },
];

/// The WinFsp line (copyright and repository link in the interface) is a condition of WinFsp's FLOSS exception.
pub const CREDITS: &[Link] = &[
    Link {
        name: "GNU General Public License v3",
        value: ["Phần mềm tự do, KHÔNG có bảo hành. Bạn được dùng, sửa và chia sẻ lại theo giấy phép này.", "Free software with NO WARRANTY. You may use, change and share it under this license.", "自由软件，不提供任何担保。您可以依据此许可使用、修改和分享。"],
        url: "https://www.gnu.org/licenses/gpl-3.0.html",
    },
    Link { name: "Hashido", value: same("Copyright (C) 2026 Ersin Zorba. GPL-3.0-only."), url: HASHIDO_URL },
    Link { name: "WinFsp - Windows File System Proxy", value: same("Copyright (C) Bill Zissimopoulos. GPLv3 + FLOSS exception."), url: WINFSP_URL },
    Link { name: "Slint", value: ["Thư viện giao diện, của SixtyFPS GmbH. GPLv3.", "The user interface library, by SixtyFPS GmbH. GPLv3.", "界面库，作者 SixtyFPS GmbH。GPLv3。"], url: "https://slint.dev" },
    Link { name: "lzfse", value: same("Copyright (c) 2015-2016, Apple Inc. BSD-3-Clause."), url: "https://github.com/lzfse/lzfse" },
];

const HASHIDO_URL: &str = "https://github.com/ErsinZorba/Hashido";
const WINFSP_URL: &str = "https://github.com/winfsp/winfsp";
