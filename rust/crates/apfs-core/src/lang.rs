//! The languages of RuShido's own texts: Vietnamese, English and Simplified Chinese, written side by side with
//! [`tr!`](crate::tr) so that none can be missing. (The texts of the core, ported from Hashido, are in [`crate::text`].)
//!
//! The window sets the language of its process. The service answers windows of several users: it takes the language from
//! each request ([`with`]) and keeps what it has to say later in all of them ([`Msg`]).

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Lang {
    Vi,
    En,
    Zh,
}

pub const ALL: [Lang; 3] = [Lang::Vi, Lang::En, Lang::Zh];

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Vi => "vi",
            Lang::En => "en",
            Lang::Zh => "zh-Hans",
        }
    }

    /// "vi", "en-US", "zh-Hans"…; `None` for another language.
    pub fn parse(name: &str) -> Option<Self> {
        match name.split('-').next().unwrap_or("").to_ascii_lowercase().as_str() {
            "vi" => Some(Lang::Vi),
            "en" => Some(Lang::En),
            "zh" => Some(Lang::Zh),
            _ => None,
        }
    }
}

static PROCESS: AtomicU8 = AtomicU8::new(Lang::En as u8);

thread_local! {
    static THREAD: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Sets the language of the process.
pub fn set(lang: Lang) {
    PROCESS.store(lang as u8, Ordering::Relaxed);
}

/// The language set by [`with`] on this thread, if any.
pub(crate) fn of_thread() -> Option<Lang> {
    THREAD.get()
}

pub fn current() -> Lang {
    of_thread().unwrap_or_else(|| ALL[usize::from(PROCESS.load(Ordering::Relaxed))])
}

/// Runs `f` with another language on this thread.
pub fn with<T>(lang: Lang, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            THREAD.set(self.0);
        }
    }
    let _restore = Restore(THREAD.replace(Some(lang)));
    f()
}

/// A text kept in every language, to be shown later to someone whose language is not known yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg([String; ALL.len()]);

impl Msg {
    /// `text` is called once for each language.
    pub fn new(text: impl Fn() -> String) -> Self {
        Self(ALL.map(|l| with(l, &text)))
    }

    /// The text in the current language.
    pub fn text(&self) -> String {
        self.0[current() as usize].clone()
    }
}

/// `tr!("tiếng Việt {x}", "English {x}", "中文 {x}", args…)`: `format!` with the text of the current language.
#[macro_export]
macro_rules! tr {
    ($vi:literal, $en:literal, $zh:literal $(, $arg:expr)* $(,)?) => {
        match $crate::lang::current() {
            $crate::lang::Lang::Vi => format!($vi $(, $arg)*),
            $crate::lang::Lang::En => format!($en $(, $arg)*),
            $crate::lang::Lang::Zh => format!($zh $(, $arg)*),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApfsError, ErrorCode};

    #[test]
    fn a_message_is_kept_in_every_language() {
        let n = 3;
        let e = ApfsError::code_only(ErrorCode::WrongPassword);
        let m = Msg::new(|| tr!("{n} ổ: {}", "{n} disks: {}", "{n} 个磁盘：{}", e));
        assert_eq!(with(Lang::En, || m.text()), "3 disks: Wrong password.");
        assert!(with(Lang::Vi, || m.text()).starts_with("3 ổ: "));
        let zh = with(Lang::Zh, || m.text());
        assert!(zh.starts_with("3 个磁盘：") && !zh.contains("Wrong"), "{zh}");
        assert_eq!(of_thread(), None);
    }

    #[test]
    fn codes_are_parsed() {
        for l in ALL {
            assert_eq!(Lang::parse(l.code()), Some(l));
        }
        assert_eq!(Lang::parse("zh-CN"), Some(Lang::Zh));
        assert_eq!(Lang::parse("EN-us"), Some(Lang::En));
        assert_eq!(Lang::parse(""), None);
        assert_eq!(Lang::parse("fr"), None);
    }
}
