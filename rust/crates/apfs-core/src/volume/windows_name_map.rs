//! Makes a folder's names unique and reversible on Windows. `names::to_windows` maps forbidden characters to U+F001–U+F029; a
//! Mac name that already carries characters of this range, or of the one for invalid UTF-8 (U+F680–U+F6FF), is "odd" and may
//! clash with another name.
//!
//! A Windows name is first looked up in the ordinary way, which never finds odd entries, then in this map. An odd entry shows
//! its own Windows name when that is free, else with `~2`, `~3`… before the extension. Entries found through the map are not
//! changed on the writable drive. The map is built on first need and again when a write session changes the index.

use std::collections::HashMap;
use std::sync::Arc;

use super::directory_index::{DirectoryIndex, EntryRef};
use crate::util::bin::{NAME_ESCAPE_FIRST, NAME_ESCAPE_LAST};
use crate::util::names::{compare_ordinal, fold_key, from_windows, to_windows, utf16_len, utf16_prefix};

/// The longest name component on Windows (the drivers' MaxComponentLength), in UTF-16 units.
const MAX_COMPONENT_LENGTH: usize = 255;

/// Does the name carry a character of the SFM range (U+F001–U+F029; such a name does not come back from the mapping) or
/// of the invalid UTF-8 escape range (U+F680–U+F6FF; may have a twin)?
pub fn is_odd(apfs_name: &str) -> bool {
    apfs_name.chars().any(|c| ('\u{F001}'..='\u{F029}').contains(&c) || (NAME_ESCAPE_FIRST..=NAME_ESCAPE_LAST).contains(&c))
}

fn ptr(e: &EntryRef) -> usize {
    Arc::as_ptr(e) as usize
}

pub struct WindowsNameMap {
    /// shown name (as a key by the volume's case rule) → odd entry
    by_windows: HashMap<String, EntryRef>,
    /// odd entry (identity) → shown name (twins may share the same name)
    display: HashMap<usize, String>,
    has_odd: bool,
    /// Entries shown with a suffix (for the log).
    pub suffixed_count: usize,
    /// The shown name of the first suffixed entry (for the log).
    pub first_suffixed: Option<String>,
}

impl WindowsNameMap {
    /// Does the folder have odd names (otherwise the map is empty and stays empty when ordinary names come and go)?
    pub fn has_odd(&self) -> bool {
        self.has_odd
    }

    /// The folder's map (built on the first call; building it twice at the same time is harmless).
    pub fn of(dir: &DirectoryIndex) -> Arc<WindowsNameMap> {
        if let Some(m) = dir.windows_map_slot().lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return m.clone();
        }
        let m = Arc::new(build(dir));
        let mut slot = dir.windows_map_slot().lock().unwrap_or_else(|e| e.into_inner());
        slot.get_or_insert(m).clone()
    }

    /// The entry of a Windows name; the flag says it was found the ordinary way (the Mac name mapped back: operations by
    /// name target this entry). `false`: from the map (odd name; not touched on the writable drive).
    pub fn find(dir: &DirectoryIndex, windows_name: &str) -> Option<(EntryRef, bool)> {
        if let Some(e) = dir.find(&from_windows(windows_name))
            && !is_odd(&e.name)
        {
            return Some((e, true));
        }
        let map = Self::of(dir);
        map.by_windows.get(&key(dir.case_insensitive(), windows_name)).map(|e| (e.clone(), false))
    }

    /// The entry's name as shown on Windows.
    pub fn display(dir: &DirectoryIndex, e: &EntryRef) -> String {
        if is_odd(&e.name)
            && let Some(shown) = Self::of(dir).display.get(&ptr(e))
        {
            return shown.clone();
        }
        to_windows(&e.name)
    }
}

/// On a case-insensitive volume Windows names compare by the volume's rule: NFD + full Unicode folding.
fn key(case_insensitive: bool, s: &str) -> String {
    if case_insensitive { fold_key(s) } else { s.to_owned() }
}

fn build(dir: &DirectoryIndex) -> WindowsNameMap {
    let mut odd: Vec<EntryRef> = dir.entries().into_iter().filter(|e| is_odd(&e.name)).collect();
    if odd.is_empty() {
        return WindowsNameMap { by_windows: HashMap::new(), display: HashMap::new(), has_odd: false, suffixed_count: 0, first_suffixed: None };
    }
    odd.sort_by(|a, b| compare_ordinal(&a.name, &b.name));
    let ci = dir.case_insensitive();
    let mut by_windows: HashMap<String, EntryRef> = HashMap::new();
    let mut display: HashMap<usize, String> = HashMap::new();
    let mut shadowed: Vec<(EntryRef, String)> = Vec::new();
    for e in odd {
        let w = to_windows(&e.name);
        // When the name's ordinary lookup finds no other entry (an escape-range name finds itself; of twins only the first
        // in the index)
        let same = dir.find(&from_windows(&w));
        let k = key(ci, &w);
        if same.as_ref().is_none_or(|s| Arc::ptr_eq(s, &e)) && !by_windows.contains_key(&k) {
            by_windows.insert(k, e.clone());
            display.insert(ptr(&e), w);
        } else {
            shadowed.push((e, w));
        }
    }
    let mut next: HashMap<String, u32> = HashMap::new();
    for (e, w) in &shadowed {
        let wk = key(ci, w);
        let mut k = next.get(&wk).copied().unwrap_or(2);
        let candidate = loop {
            let c = with_suffix(w, k);
            k += 1;
            if !by_windows.contains_key(&key(ci, &c)) && dir.find(&from_windows(&c)).is_none() {
                break c;
            }
        };
        next.insert(wk, k);
        by_windows.insert(key(ci, &candidate), e.clone());
        display.insert(ptr(e), candidate);
    }
    let first = shadowed.first().map(|(e, _)| display[&ptr(e)].clone());
    WindowsNameMap { by_windows, display, has_odd: true, suffixed_count: shadowed.len(), first_suffixed: first }
}

/// Inserts `~k` before the extension of `windows_name` (extension: after the last period, a leading period does not
/// count); when the result exceeds 255 units the stem is shortened (a surrogate pair is never split).
pub fn with_suffix(windows_name: &str, k: u32) -> String {
    let suffix = format!("~{k}");
    let dot = windows_name.rfind('.');
    let has_ext = dot.is_some_and(|d| d > 0 && d < windows_name.len() - 1);
    let (mut stem, mut ext) = match dot {
        Some(d) if has_ext => (&windows_name[..d], &windows_name[d..]),
        _ => (windows_name, ""),
    };
    if utf16_len(ext) + suffix.len() >= MAX_COMPONENT_LENGTH {
        stem = windows_name;
        ext = "";
    }
    let room = MAX_COMPONENT_LENGTH - utf16_len(ext) - suffix.len();
    if utf16_len(stem) > room {
        stem = utf16_prefix(stem, room);
    }
    format!("{stem}{suffix}{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::records::{DirEntry, DirEntryType};

    fn e(name: &str, id: u64) -> DirEntry {
        DirEntry { name: name.into(), file_id: id, ty: DirEntryType::REGULAR, date_added_ns: 0 }
    }

    #[test]
    fn odd_name_gets_suffix() {
        let dir = DirectoryIndex::new(vec![e("a:b", 1), e("a\u{F022}b", 2)], false);
        let (x, canon) = WindowsNameMap::find(&dir, "a\u{F022}b").unwrap();
        assert_eq!((x.file_id, canon), (1, true));
        let odd = dir.find("a\u{F022}b").unwrap();
        let shown = WindowsNameMap::display(&dir, &odd);
        assert_eq!(shown, "a\u{F022}b~2");
        let (y, canon) = WindowsNameMap::find(&dir, &shown).unwrap();
        assert_eq!((y.file_id, canon), (2, false));
        assert_eq!(WindowsNameMap::of(&dir).suffixed_count, 1);
    }

    #[test]
    fn suffix_placement() {
        assert_eq!(with_suffix("photo.jpg", 2), "photo~2.jpg");
        assert_eq!(with_suffix(".hidden", 3), ".hidden~3");
        assert_eq!(with_suffix("trail.", 2), "trail.~2");
        let long = "x".repeat(300);
        assert_eq!(utf16_len(&with_suffix(&long, 2)), 255);
    }
}
