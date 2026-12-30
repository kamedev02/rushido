//! Name handling: APFS comparison keys (`ApfsNames`), Unicode full case folding (`CaseFolding`), the SFM mapping of
//! Windows-forbidden characters (`WindowsNames`), safe display/log text (`TextSafety`) and UTF-16-aware clamping
//! (`TextClamp`).
//!
//! .NET strings are UTF-16; lengths that Windows sees (component length, clamps) are therefore counted in UTF-16 units here
//! too, and ordinal ordering is UTF-16 code unit order.

use std::cmp::Ordering;

use unicode_normalization::{UnicodeNormalization, is_nfd_quick};

use super::case_folding_table::TABLE;

// ---------------------------------------------------------------------------------------------------------------- folding

/// Unicode full case folding (CaseFolding.txt, C + F; Turkish-only T excluded). Fully culture independent: "I" → "i",
/// "ı" unchanged, "İ" → "i̇". (`to_lowercase` is deliberately not used: it differs from APFS.)
pub fn case_fold(s: &str) -> String {
    let mut out: Option<String> = None;
    for (i, c) in s.char_indices() {
        match TABLE.binary_search_by_key(&(c as u32), |e| e.0) {
            Ok(idx) => {
                let o = out.get_or_insert_with(|| {
                    let mut o = String::with_capacity(s.len() + 8);
                    o.push_str(&s[..i]);
                    o
                });
                o.extend(TABLE[idx].1.iter().filter_map(|&cp| char::from_u32(cp)));
            }
            Err(_) => {
                if let Some(o) = out.as_mut() {
                    o.push(c);
                }
            }
        }
    }
    out.unwrap_or_else(|| s.to_owned())
}

// ------------------------------------------------------------------------------------------------------------ APFS names

fn nfd(s: &str) -> String {
    if is_nfd_quick(s.chars()) == unicode_normalization::IsNormalized::Yes { s.to_owned() } else { s.nfd().collect() }
}

/// Normalisation key: NFD. (APFS stores UTF-8 and compares by NFD on normalisation-insensitive volumes; Windows mostly sends
/// NFC, so letters like "ş" may arrive as two different byte sequences — the keys remove that difference.)
pub fn normalization_key(name: &str) -> String {
    nfd(name)
}

/// Case- and normalisation-insensitive key: NFD → full case folding → NFD.
pub fn fold_key(name: &str) -> String {
    nfd(&case_fold(&nfd(name)))
}

/// Directory entry name hash (j_drec_hashed_key_t): (folded when insensitive) NFD name → UTF-32LE → CRC32C (initial
/// 0xFFFFFFFF, no final inversion) → low 22 bits. The reader does NOT use it for lookups; only `apfs check` and the writer.
pub fn name_hash(name: &str, case_insensitive: bool) -> u32 {
    let n = if case_insensitive { fold_key(name) } else { normalization_key(name) };
    let mut crc: u32 = 0xFFFF_FFFF;
    for c in n.chars() {
        for b in (c as u32).to_le_bytes() {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 { 0x82F6_3B78 ^ (crc >> 1) } else { crc >> 1 };
            }
        }
    }
    crc & 0x3F_FFFF
}

/// Ordinal comparison in UTF-16 code unit order (`string.CompareOrdinal`).
pub fn compare_ordinal(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Length in UTF-16 code units (`string.Length`).
pub fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// The longest prefix of at most `max_units` UTF-16 units that does not split a surrogate pair.
pub fn utf16_prefix(s: &str, max_units: usize) -> &str {
    let mut units = 0;
    for (i, c) in s.char_indices() {
        if units + c.len_utf16() > max_units {
            return &s[..i];
        }
        units += c.len_utf16();
    }
    s
}

// --------------------------------------------------------------------------------------------------------- Windows names

/// Characters forbidden on Windows, mapped in order to U+F020 … U+F027.
const FORBIDDEN: [char; 8] = ['"', '*', ':', '<', '>', '?', '\\', '|'];
const TRAILING_SPACE: char = '\u{F028}';
const TRAILING_PERIOD: char = '\u{F029}';

/// Maps characters valid on macOS but forbidden on Windows to the Unicode private use area (SFM, the "Services for Mac"
/// mapping that Windows' and macOS's SMB shares use for Mac file names). Example: "a:b" → "a\u{F022}b". The files then show
/// up in Explorer, open and copy to NTFS.
pub fn to_windows(name: &str) -> String {
    if !needs_mapping(name) {
        return name.to_owned();
    }
    let mut chars: Vec<char> = name
        .chars()
        .map(|c| match c {
            '\u{01}'..='\u{1F}' => char::from_u32(0xF000 + c as u32).expect("PUA"),
            _ => match FORBIDDEN.iter().position(|&f| f == c) {
                Some(k) => char::from_u32(0xF020 + k as u32).expect("PUA"),
                None => c,
            },
        })
        .collect();
    // Windows drops trailing spaces and periods, so trailing ones are mapped too.
    for c in chars.iter_mut().rev() {
        match *c {
            ' ' => *c = TRAILING_SPACE,
            '.' => *c = TRAILING_PERIOD,
            _ => break,
        }
    }
    chars.into_iter().collect()
}

/// Maps a name from Windows back to the APFS name.
pub fn from_windows(name: &str) -> String {
    if !name.chars().any(|c| ('\u{F001}'..='\u{F029}').contains(&c)) {
        return name.to_owned();
    }
    name.chars()
        .map(|c| match c {
            '\u{F001}'..='\u{F01F}' => char::from_u32(c as u32 - 0xF000).expect("C0"),
            '\u{F020}'..='\u{F027}' => FORBIDDEN[(c as u32 - 0xF020) as usize],
            TRAILING_SPACE => ' ',
            TRAILING_PERIOD => '.',
            _ => c,
        })
        .collect()
}

fn needs_mapping(name: &str) -> bool {
    match name.chars().last() {
        None => false,
        Some(' ' | '.') => name != "." && name != "..",
        Some(_) => name.chars().any(|c| c < ' ' || FORBIDDEN.contains(&c)),
    }
}

// ------------------------------------------------------------------------------------------------------------ text safety

/// Is the character escaped/replaced: controls (C0, DEL, C1) and bidi formatting characters (U+061C, U+200E/F,
/// U+202A–202E, U+2066–2069). A volume name with a line break could otherwise add a fake line to the log; U+202E could
/// show a notification reversed (1.9.1).
pub fn is_unsafe(c: char) -> bool {
    c.is_control()
        || c == '\u{061C}'
        || matches!(c, '\u{200E}' | '\u{200F}')
        || ('\u{202A}'..='\u{202E}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
}

/// For the log: unsafe characters are written as `\uXXXX` (the line stays one line, nothing is lost).
pub fn for_log(text: &str) -> String {
    if !text.chars().any(is_unsafe) {
        return text.to_owned();
    }
    let mut s = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if is_unsafe(c) {
            s.push_str(&format!("\\u{:04X}", c as u32));
        } else {
            s.push(c);
        }
    }
    s
}

/// For display: unsafe characters become U+FFFD.
pub fn for_display(text: &str) -> String {
    text.chars().map(|c| if is_unsafe(c) { '\u{FFFD}' } else { c }).collect()
}

// ------------------------------------------------------------------------------------------------------------- text clamp

/// At most `max_units` UTF-16 units of the start (a surrogate pair at the boundary stays out whole).
pub fn clamp_prefix(text: &str, max_units: usize) -> &str {
    utf16_prefix(text, max_units)
}

/// The start + `ellipsis` when it does not fit; the total is at most `max_total` units (ellipsis included).
pub fn clamp_with_ellipsis(text: &str, max_total: usize, ellipsis: &str) -> String {
    if utf16_len(text) <= max_total {
        return text.to_owned();
    }
    let mut s = utf16_prefix(text, max_total.saturating_sub(utf16_len(ellipsis))).to_owned();
    s.push_str(ellipsis);
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding() {
        assert_eq!(case_fold("ABC"), "abc");
        assert_eq!(case_fold("ı"), "ı");
        assert_eq!(case_fold("İ"), "i\u{307}");
        assert_eq!(case_fold("ß"), "ss");
        assert_eq!(fold_key("Ş"), fold_key("s\u{327}"));
        assert_eq!(normalization_key("ş"), "s\u{327}");
    }

    #[test]
    fn windows_mapping_round_trips() {
        for n in ["a:b", "x?.", "trail ", "ok", "..", ".", "a\u{1}b", "a|b\\c"] {
            assert_eq!(from_windows(&to_windows(n)), n, "{n}");
        }
        assert_eq!(to_windows("a:b"), "a\u{F022}b");
        assert_eq!(to_windows("x. "), "x\u{F029}\u{F028}");
        assert_eq!(to_windows(".."), "..");
    }

    #[test]
    fn safety_and_clamp() {
        assert_eq!(for_log("a\nb"), "a\\u000Ab");
        assert_eq!(for_display("a\u{202E}b"), "a\u{FFFD}b");
        assert_eq!(clamp_prefix("ab😀c", 3), "ab");
        assert_eq!(clamp_prefix("ab😀c", 4), "ab😀");
        assert_eq!(clamp_with_ellipsis("abcdef", 4, "…"), "abc…");
    }

    #[test]
    fn hash_known() {
        // Same input, different case: equal on insensitive volumes only.
        assert_eq!(name_hash("Foo", true), name_hash("foo", true));
        assert_ne!(name_hash("Foo", false), name_hash("foo", false));
        assert!(name_hash("foo", false) <= 0x3F_FFFF);
    }
}
