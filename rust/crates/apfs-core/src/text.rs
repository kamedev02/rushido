//! Localised texts (port of `CoreText` + `Languages`).
//!
//! `user` texts are shown to people and exist in every interface language; `tech` texts (log details, command line, check
//! output) exist only in English and Turkish. Values use the .NET composite format (`{0}`, `{1:x8}`, `{0,-11}`, `{2:N1}`…),
//! so the translated resources could be moved over unchanged. Lookup never fails: a key missing in the current language
//! falls back to English, then to the key itself; a malformed format string yields the raw text and the arguments.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{OnceLock, RwLock};

/// Supported interface languages: culture name and the language's own name (for the language menu).
pub const SUPPORTED: &[(&str, &str)] = &[
    ("en", "English"),
    ("tr", "Türkçe"),
    ("de", "Deutsch"),
    ("fr", "Français"),
    ("es", "Español"),
    ("pt-BR", "Português (Brasil)"),
    ("it", "Italiano"),
    ("ja", "日本語"),
    ("zh-Hans", "简体中文"),
    ("ko", "한국어"),
];

/// A format argument. Built with `Arg::from` (the `t!`/`u!` macros do this for every argument).
#[derive(Debug, Clone)]
pub enum Arg {
    U(u64),
    I(i64),
    F(f64),
    S(String),
}

macro_rules! arg_from {
    ($variant:ident as $target:ty: $($t:ty),*) => {
        $(impl From<$t> for Arg { fn from(v: $t) -> Self { Arg::$variant(v as $target) } })*
    };
}
arg_from!(U as u64: u8, u16, u32, u64, usize);
arg_from!(I as i64: i8, i16, i32, i64, isize);
arg_from!(F as f64: f32, f64);
impl From<&str> for Arg {
    fn from(v: &str) -> Self {
        Arg::S(v.to_owned())
    }
}
impl From<String> for Arg {
    fn from(v: String) -> Self {
        Arg::S(v)
    }
}
impl From<&String> for Arg {
    fn from(v: &String) -> Self {
        Arg::S(v.clone())
    }
}
impl From<uuid::Uuid> for Arg {
    fn from(v: uuid::Uuid) -> Self {
        Arg::S(v.to_string())
    }
}
impl From<char> for Arg {
    fn from(v: char) -> Self {
        Arg::S(v.to_string())
    }
}
impl From<bool> for Arg {
    fn from(v: bool) -> Self {
        // .NET's bool.ToString()
        Arg::S(if v { "True" } else { "False" }.to_owned())
    }
}

impl std::fmt::Display for Arg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arg::U(v) => write!(f, "{v}"),
            Arg::I(v) => write!(f, "{v}"),
            Arg::F(v) => write!(f, "{v}"),
            Arg::S(v) => f.write_str(v),
        }
    }
}

/// Technical text (English or Turkish). `t!("Key", arg, …)`.
#[macro_export]
macro_rules! t {
    ($key:expr $(, $arg:expr)* $(,)?) => {
        $crate::text::tech($key, &[$($crate::text::Arg::from($arg)),*])
    };
}

/// User-facing text (every interface language). `u!("Key", arg, …)`.
#[macro_export]
macro_rules! u {
    ($key:expr $(, $arg:expr)* $(,)?) => {
        $crate::text::user($key, &[$($crate::text::Arg::from($arg)),*])
    };
}

type Table = HashMap<String, String>;

struct Resources {
    /// language → key → text
    user: HashMap<&'static str, Table>,
    tech: HashMap<&'static str, Table>,
}

fn parse(json: &str) -> Table {
    serde_json::from_str(json).expect("embedded locale file is valid JSON")
}

fn resources() -> &'static Resources {
    static RES: OnceLock<Resources> = OnceLock::new();
    RES.get_or_init(|| {
        let mut user = HashMap::new();
        user.insert("en", parse(include_str!("../locales/User.en.json")));
        user.insert("tr", parse(include_str!("../locales/User.tr.json")));
        user.insert("de", parse(include_str!("../locales/User.de.json")));
        user.insert("fr", parse(include_str!("../locales/User.fr.json")));
        user.insert("es", parse(include_str!("../locales/User.es.json")));
        user.insert("pt-BR", parse(include_str!("../locales/User.pt-BR.json")));
        user.insert("it", parse(include_str!("../locales/User.it.json")));
        user.insert("ja", parse(include_str!("../locales/User.ja.json")));
        user.insert("zh-Hans", parse(include_str!("../locales/User.zh-Hans.json")));
        user.insert("ko", parse(include_str!("../locales/User.ko.json")));
        let mut tech = HashMap::new();
        tech.insert("en", parse(include_str!("../locales/Tech.en.json")));
        tech.insert("tr", parse(include_str!("../locales/Tech.tr.json")));
        Resources { user, tech }
    })
}

static UI_LANGUAGE: RwLock<&'static str> = RwLock::new("en");
static FORMAT_CULTURE: RwLock<&'static str> = RwLock::new("en");

/// Current interface language (one of [`SUPPORTED`]).
pub fn ui_language() -> &'static str {
    *UI_LANGUAGE.read().unwrap_or_else(|e| e.into_inner())
}

/// Sets the interface language; an unsupported name selects English. Also sets the number format culture.
pub fn set_ui_language(name: &str) {
    let lang = resolve(name).unwrap_or("en");
    *UI_LANGUAGE.write().unwrap_or_else(|e| e.into_inner()) = lang;
    *FORMAT_CULTURE.write().unwrap_or_else(|e| e.into_inner()) = lang;
}

/// Sets only the number format culture (regional setting); unknown names leave it unchanged.
pub fn set_format_culture(name: &str) {
    if let Some(lang) = resolve_format(name) {
        *FORMAT_CULTURE.write().unwrap_or_else(|e| e.into_inner()) = lang;
    }
}

fn valid_culture_name(name: &str) -> bool {
    // ^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,3}$
    if name.is_empty() || name.len() > 35 {
        return false;
    }
    let mut parts = name.split('-');
    let first = parts.next().unwrap_or("");
    if !(2..=8).contains(&first.len()) || !first.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let mut n = 0;
    for p in parts {
        n += 1;
        if n > 3 || !(1..=8).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return false;
        }
    }
    true
}

/// Maps a culture name to a supported language: "de-AT" → de, "zh-CN" → zh-Hans, "pt-BR" → pt-BR. `None` if it is not
/// supported, invalid or empty. Safe for values from outside (pipe requests, registry).
pub fn resolve(name: &str) -> Option<&'static str> {
    if !valid_culture_name(name) {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('-').collect();
    // .NET's parent chain: zh-CN/zh-SG → zh-Hans; zh-TW/zh-HK/zh-MO → zh-Hant (unsupported); pt-PT → pt (unsupported).
    match parts[0] {
        "zh" => {
            let hans = parts.get(1).is_some_and(|r| matches!(*r, "hans" | "cn" | "sg"));
            hans.then_some("zh-Hans")
        }
        "pt" => (parts.get(1) == Some(&"br")).then_some("pt-BR"),
        p => SUPPORTED.iter().map(|(n, _)| *n).find(|n| n.eq_ignore_ascii_case(p)),
    }
}

/// Culture for number formatting. Only the separators matter here; any valid name maps to the closest known style.
fn resolve_format(name: &str) -> Option<&'static str> {
    if !valid_culture_name(name) {
        return None;
    }
    resolve(name).or_else(|| {
        let p = name.split('-').next().unwrap_or("").to_ascii_lowercase();
        Some(match p.as_str() {
            "pt" => "pt-BR",
            "zh" => "zh-Hans",
            "nl" | "id" | "da" | "el" => "de",
            "ru" | "uk" | "pl" | "cs" | "sv" | "nb" | "fi" | "hu" | "sk" => "fr",
            _ => "en",
        })
    })
}

/// (group separator, decimal separator) of a culture.
fn separators(culture: &str) -> (&'static str, char) {
    match culture {
        "tr" | "de" | "es" | "it" | "pt-BR" => (".", ','),
        "fr" => ("\u{202F}", ','),
        _ => (",", '.'),
    }
}

/// User-facing text in the current interface language.
pub fn user(key: &str, args: &[Arg]) -> String {
    lookup(&resources().user, key, args)
}

/// Technical text in the current interface language (Turkish) or English.
pub fn tech(key: &str, args: &[Arg]) -> String {
    lookup(&resources().tech, key, args)
}

/// User-facing text in an explicit language (for messages composed for another session).
pub fn user_in(lang: &str, key: &str, args: &[Arg]) -> String {
    let res = &resources().user;
    let text = res.get(lang).and_then(|t| t.get(key)).or_else(|| res.get("en").and_then(|t| t.get(key)));
    finish(text.map(String::as_str), key, args, lang)
}

fn lookup(res: &HashMap<&'static str, Table>, key: &str, args: &[Arg]) -> String {
    let lang = ui_language();
    let text = res.get(lang).and_then(|t| t.get(key)).or_else(|| res.get("en").and_then(|t| t.get(key)));
    let culture = *FORMAT_CULTURE.read().unwrap_or_else(|e| e.into_inner());
    finish(text.map(String::as_str), key, args, culture)
}

fn join(args: &[Arg]) -> String {
    args.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn finish(text: Option<&str>, key: &str, args: &[Arg], culture: &str) -> String {
    match text {
        None if args.is_empty() => key.to_owned(),
        None => format!("{key}: {}", join(args)),
        Some(text) => match format_net(text, args, culture) {
            Some(s) => s,
            None if args.is_empty() => text.to_owned(),
            None => format!("{text} ({})", join(args)),
        },
    }
}

/// .NET `string.Format` subset: `{i}`, `{i,align}`, `{i:fmt}`, `{i,align:fmt}`, `{{`, `}}`. `None` on a malformed format.
pub fn format_net(text: &str, args: &[Arg], culture: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len() + 16);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '}' => return None,
            '{' => {
                let mut spec = String::new();
                loop {
                    match chars.next()? {
                        '}' => break,
                        ch => spec.push(ch),
                    }
                }
                let (head, fmt) = match spec.split_once(':') {
                    Some((h, f)) => (h, Some(f)),
                    None => (spec.as_str(), None),
                };
                let (index, align) = match head.split_once(',') {
                    Some((i, a)) => (i.trim(), Some(a.trim().parse::<i32>().ok()?)),
                    None => (head.trim(), None),
                };
                let arg = args.get(index.parse::<usize>().ok()?)?;
                let s = format_arg(arg, fmt, culture)?;
                match align {
                    Some(w) => {
                        let len = s.chars().count();
                        let pad = (w.unsigned_abs() as usize).saturating_sub(len);
                        if w < 0 {
                            out.push_str(&s);
                            out.extend(std::iter::repeat_n(' ', pad));
                        } else {
                            out.extend(std::iter::repeat_n(' ', pad));
                            out.push_str(&s);
                        }
                    }
                    None => out.push_str(&s),
                }
            }
            c => out.push(c),
        }
    }
    Some(out)
}

fn as_f64(arg: &Arg) -> Option<f64> {
    match *arg {
        Arg::U(v) => Some(v as f64),
        Arg::I(v) => Some(v as f64),
        Arg::F(v) => Some(v),
        Arg::S(_) => None,
    }
}

fn format_arg(arg: &Arg, fmt: Option<&str>, culture: &str) -> Option<String> {
    let (group, dec) = separators(culture);
    let Some(fmt) = fmt.filter(|f| !f.is_empty()) else {
        return Some(match arg {
            Arg::F(v) => {
                let s = format!("{v}");
                if dec == '.' { s } else { s.replace('.', &dec.to_string()) }
            }
            Arg::I(v) if *v < 0 => format!("-{}", v.unsigned_abs()),
            a => a.to_string(),
        });
    };
    let (kind, rest) = fmt.split_at(1);
    let digits: Option<usize> = if rest.is_empty() { None } else { rest.parse().ok() };
    match kind {
        "x" | "X" if rest.is_empty() || digits.is_some() => {
            let v = match *arg {
                Arg::U(v) => v,
                Arg::I(v) => v as u64,
                _ => return Some(arg.to_string()),
            };
            let w = digits.unwrap_or(0);
            Some(if kind == "x" { format!("{v:0w$x}") } else { format!("{v:0w$X}") })
        }
        "N" | "n" if rest.is_empty() || digits.is_some() => {
            let v = as_f64(arg)?;
            Some(group_number(v, digits.unwrap_or(2), group, dec))
        }
        _ if fmt.chars().all(|c| matches!(c, '0' | '#' | '.')) => {
            // custom numeric format such as "0.#": minimum integer digits, then up to n optional decimals
            let v = as_f64(arg)?;
            let (int_part, frac_part) = fmt.split_once('.').unwrap_or((fmt, ""));
            let min_frac = frac_part.chars().filter(|&c| c == '0').count();
            let max_frac = frac_part.len();
            let mut s = format!("{:.*}", max_frac, v);
            if let Some(p) = s.find('.') {
                let keep = p + 1 + min_frac;
                while s.len() > keep && s.ends_with('0') {
                    s.pop();
                }
                if s.ends_with('.') {
                    s.pop();
                }
            }
            let int_min = int_part.chars().filter(|&c| c == '0').count();
            let int_len = s.find('.').unwrap_or(s.len()) - usize::from(s.starts_with('-'));
            if int_len < int_min {
                let at = usize::from(s.starts_with('-'));
                s.insert_str(at, &"0".repeat(int_min - int_len));
            }
            Some(if dec == '.' { s } else { s.replace('.', &dec.to_string()) })
        }
        _ => Some(arg.to_string()),
    }
}

fn group_number(v: f64, decimals: usize, group: &str, dec: char) -> String {
    let s = format!("{:.*}", decimals, v.abs());
    let (int_part, frac) = s.split_once('.').unwrap_or((&s, ""));
    let mut out = String::new();
    if v < 0.0 && s.chars().any(|c| c.is_ascii_digit() && c != '0') {
        out.push('-');
    }
    let n = int_part.len();
    for (i, c) in int_part.chars().enumerate() {
        if i > 0 && (n - i) % 3 == 0 {
            out.push_str(group);
        }
        out.push(c);
    }
    if !frac.is_empty() {
        let _ = write!(out, "{dec}{frac}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_like_dotnet() {
        let a = |v: u64| Arg::U(v);
        assert_eq!(format_net("{0:x8}", &[a(255)], "en").unwrap(), "000000ff");
        assert_eq!(format_net("{0:X}", &[a(255)], "en").unwrap(), "FF");
        assert_eq!(format_net("{0:N0}", &[a(1234567)], "en").unwrap(), "1,234,567");
        assert_eq!(format_net("{0:N0}", &[a(1234567)], "tr").unwrap(), "1.234.567");
        assert_eq!(format_net("{0:N1}", &[Arg::F(1234.56)], "de").unwrap(), "1.234,6");
        assert_eq!(format_net("[{0,-5}]", &[Arg::from("ab")], "en").unwrap(), "[ab   ]");
        assert_eq!(format_net("[{1,9:N0}]", &[a(0), a(1000)], "en").unwrap(), "[    1,000]");
        assert_eq!(format_net("{0:0.#}", &[Arg::F(2.0)], "en").unwrap(), "2");
        assert_eq!(format_net("{0:0.#}", &[Arg::F(2.25)], "en").unwrap(), "2.2");
        assert_eq!(format_net("{{x}} {0}", &[a(1)], "en").unwrap(), "{x} 1");
        assert!(format_net("{1}", &[a(1)], "en").is_none());
        assert!(format_net("{0", &[a(1)], "en").is_none());
    }

    #[test]
    fn resolves_cultures() {
        assert_eq!(resolve("de-AT"), Some("de"));
        assert_eq!(resolve("zh-CN"), Some("zh-Hans"));
        assert_eq!(resolve("zh-TW"), None);
        assert_eq!(resolve("pt-BR"), Some("pt-BR"));
        assert_eq!(resolve("pt-PT"), None);
        assert_eq!(resolve("../x"), None);
        assert_eq!(resolve(""), None);
    }

    #[test]
    fn missing_key_falls_back_to_key() {
        assert_eq!(tech("No.Such.Key", &[]), "No.Such.Key");
        assert_eq!(tech("No.Such.Key", &[Arg::U(1), Arg::from("a")]), "No.Such.Key: 1, a");
    }

    #[test]
    fn every_language_has_every_user_key() {
        let res = resources();
        let en = &res.user["en"];
        for (lang, table) in &res.user {
            for key in en.keys() {
                assert!(table.contains_key(key), "{lang} lacks {key}");
            }
        }
        for key in res.tech["en"].keys() {
            assert!(res.tech["tr"].contains_key(key), "tr lacks {key}");
        }
    }
}
