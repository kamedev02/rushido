//! In-memory index of a folder. Lookup order:
//! 1. The exact name (always first; picks the right one when several names fall on the same key).
//! 2. On a case-insensitive volume: the folded key (NFD + full Unicode folding). On a sensitive volume: the NFD key; when
//!    that misses and there is exactly ONE candidate, the folded key (Windows applications may ask with another letter case;
//!    with several candidates nothing is guessed).
//!
//! Lookup does not rely on the name hash in the B-tree: a possible Unicode version difference in the hash does not make a
//! file "not found". In a write session's view the index is updated in place (`session_add`/`session_remove`).
//!
//! A folder with [`COMPACT_THRESHOLD`] or more entries uses a COMPACT index: no key strings or candidate lists, only hash +
//! chain arrays per key kind (~40 bytes per entry); results and order are the same.
//!
//! The session's removals mark entries in place with TOMBSTONES (`None`): positions and order do not change, removal is
//! O(1)/O(candidates); when tombstones exceed a quarter of the live entries, or when `entries` is asked for, the list is
//! compacted (order kept; the compact index rebuilds its chains).

use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, RwLock};

use super::records::DirEntry;
use super::windows_name_map::{WindowsNameMap, is_odd};
use crate::util::names::{fold_key, normalization_key};

/// Folders with this many entries or more use the compact index: it is also the total bound of the volume's folder cache
/// (500,000 entries; weight = entries + 1, so such a folder never fits in the cache).
pub const COMPACT_THRESHOLD: usize = 500_000;

pub type EntryRef = Arc<DirEntry>;

fn ptr(e: &EntryRef) -> usize {
    Arc::as_ptr(e) as usize
}

#[derive(Clone, Copy)]
enum KeyKind {
    Exact,
    Normalized,
    Folded,
}

impl KeyKind {
    fn key<'a>(self, name: &'a str) -> Cow<'a, str> {
        match self {
            KeyKind::Exact => Cow::Borrowed(name),
            KeyKind::Normalized => Cow::Owned(normalization_key(name)),
            KeyKind::Folded => Cow::Owned(fold_key(name)),
        }
    }
}

fn hash_of(key: &str) -> u32 {
    let mut h = DefaultHasher::new();
    key.hash(&mut h);
    h.finish() as u32
}

/// The compact index of one key kind: bucket heads and chains hold the entry's list position (+1; 0 = none), plus each
/// entry's key hash. A chain ascends in position order: the first match is the first candidate of the map index. Key
/// strings are not stored; a candidate whose hash matches has its key recomputed.
struct KeyChain {
    kind: KeyKind,
    buckets: Vec<u32>,
    next: Vec<u32>,
    hash: Vec<u32>,
    count: usize,
}

impl KeyChain {
    fn new(kind: KeyKind) -> Self {
        Self { kind, buckets: vec![], next: vec![], hash: vec![], count: 0 }
    }

    fn build(&mut self, entries: &[Option<EntryRef>]) {
        let n = entries.len();
        let mut size = 16usize;
        while size < n + n / 2 {
            size <<= 1; // load ≤ 2/3
        }
        self.buckets = vec![0; size];
        let cap = 16.max(n + n / 8);
        self.next = vec![0; cap];
        self.hash = vec![0; cap];
        self.count = n;
        // From the end backwards, prepending: every chain stays in ascending position order
        for i in (0..n).rev() {
            let Some(e) = &entries[i] else {
                self.next[i] = 0;
                continue;
            };
            let h = hash_of(&self.kind.key(&e.name));
            let b = h as usize & (size - 1);
            self.hash[i] = h;
            self.next[i] = self.buckets[b];
            self.buckets[b] = (i + 1) as u32;
        }
    }

    /// Appends the list's last entry at the end of its chain; `false` when there is no room (the caller rebuilds).
    fn append(&mut self, entries: &[Option<EntryRef>]) -> bool {
        let i = entries.len() - 1;
        if i != self.count || i >= self.next.len() || (i + 1) * 3 > self.buckets.len() * 2 {
            return false;
        }
        let Some(e) = &entries[i] else { return false };
        let h = hash_of(&self.kind.key(&e.name));
        let b = h as usize & (self.buckets.len() - 1);
        self.hash[i] = h;
        self.next[i] = 0;
        if self.buckets[b] == 0 {
            self.buckets[b] = (i + 1) as u32;
        } else {
            let mut j = self.buckets[b] as usize - 1;
            while self.next[j] != 0 {
                j = self.next[j] as usize - 1;
            }
            self.next[j] = (i + 1) as u32;
        }
        self.count += 1;
        true
    }

    fn matching<'e>(&self, entries: &'e [Option<EntryRef>], key: &str) -> impl Iterator<Item = (usize, &'e EntryRef)> + use<'_, 'e> {
        let h = hash_of(key);
        let key = key.to_owned();
        let kind = self.kind;
        let mut j = if self.buckets.is_empty() { 0 } else { self.buckets[h as usize & (self.buckets.len() - 1)] };
        std::iter::from_fn(move || {
            while j != 0 {
                let i = j as usize - 1;
                j = self.next[i];
                if self.hash[i] == h
                    && let Some(e) = &entries[i]
                    && kind.key(&e.name) == key.as_str()
                {
                    return Some((i, e));
                }
            }
            None
        })
    }

    /// The first entry holding the key.
    fn first(&self, entries: &[Option<EntryRef>], key: &str) -> Option<EntryRef> {
        self.matching(entries, key).next().map(|(_, e)| e.clone())
    }

    /// The entry holding the key if it is the ONLY one (stops at the second match).
    fn single(&self, entries: &[Option<EntryRef>], key: &str) -> Option<EntryRef> {
        let mut it = self.matching(entries, key);
        let first = it.next()?;
        if it.next().is_some() { None } else { Some(first.1.clone()) }
    }

    /// Positions of every entry holding the key (ascending).
    fn positions(&self, entries: &[Option<EntryRef>], key: &str) -> Vec<usize> {
        self.matching(entries, key).map(|(i, _)| i).collect()
    }
}

struct Maps {
    exact: HashMap<String, EntryRef>,
    normalized: HashMap<String, Vec<EntryRef>>,
    folded: HashMap<String, Vec<EntryRef>>,
    /// The entry's list position (by identity).
    pos: HashMap<usize, usize>,
}

struct Chains {
    exact: KeyChain,
    normalized: KeyChain,
    folded: KeyChain,
}

enum Kind {
    Maps(Maps),
    Compact(Chains),
}

struct Inner {
    entries: Vec<Option<EntryRef>>, // tombstone: None (only from a session removal)
    dead: usize,
    kind: Kind,
}

pub struct DirectoryIndex {
    case_insensitive: bool,
    inner: RwLock<Inner>,
    /// The Windows name map (built on first need, dropped when the index changes).
    windows_map: Mutex<Option<Arc<WindowsNameMap>>>,
}

impl Inner {
    fn index(&mut self, e: EntryRef, position: usize) {
        let Kind::Maps(m) = &mut self.kind else { return };
        m.exact.entry(e.name.clone()).or_insert_with(|| e.clone());
        m.normalized.entry(normalization_key(&e.name)).or_default().push(e.clone());
        m.folded.entry(fold_key(&e.name)).or_default().push(e.clone());
        m.pos.insert(ptr(&e), position);
    }

    /// The compact index's chains (tombstones dropped first).
    fn rebuild(&mut self) {
        if self.dead > 0 {
            self.entries.retain(Option::is_some);
            self.dead = 0;
        }
        if let Kind::Compact(c) = &mut self.kind {
            c.exact.build(&self.entries);
            c.normalized.build(&self.entries);
            c.folded.build(&self.entries);
        }
    }

    /// Drops tombstones (order kept): chains are rebuilt in the compact index, positions in the map index.
    fn compact(&mut self) {
        if matches!(self.kind, Kind::Compact(_)) {
            self.rebuild();
            return;
        }
        self.entries.retain(Option::is_some);
        self.dead = 0;
        if let Kind::Maps(m) = &mut self.kind {
            m.pos.clear();
            for (i, e) in self.entries.iter().enumerate() {
                if let Some(e) = e {
                    m.pos.insert(ptr(e), i);
                }
            }
        }
    }

    fn exists(&self, name: &str) -> bool {
        match &self.kind {
            Kind::Compact(c) => c.exact.first(&self.entries, name).is_some(),
            Kind::Maps(m) => m.exact.contains_key(name),
        }
    }
}

impl DirectoryIndex {
    pub fn new(entries: Vec<DirEntry>, case_insensitive: bool) -> Self {
        let compact = entries.len() >= COMPACT_THRESHOLD;
        Self::with_mode(entries, case_insensitive, compact)
    }

    pub fn with_mode(entries: Vec<DirEntry>, case_insensitive: bool, compact: bool) -> Self {
        let entries: Vec<Option<EntryRef>> = entries.into_iter().map(|e| Some(Arc::new(e))).collect();
        let n = entries.len();
        let kind = if compact {
            Kind::Compact(Chains {
                exact: KeyChain::new(KeyKind::Exact),
                normalized: KeyChain::new(KeyKind::Normalized),
                folded: KeyChain::new(KeyKind::Folded),
            })
        } else {
            Kind::Maps(Maps {
                exact: HashMap::with_capacity(n),
                normalized: HashMap::with_capacity(n),
                folded: HashMap::with_capacity(n),
                pos: HashMap::with_capacity(n),
            })
        };
        let mut inner = Inner { entries, dead: 0, kind };
        if compact {
            inner.rebuild();
        } else {
            for i in 0..n {
                let e = inner.entries[i].clone().expect("no tombstones yet");
                inner.index(e, i);
            }
        }
        Self { case_insensitive, inner: RwLock::new(inner), windows_map: Mutex::new(None) }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// The entries (the session's removals are compacted first; order kept).
    pub fn entries(&self) -> Vec<EntryRef> {
        {
            let g = self.read();
            if g.dead == 0 {
                return g.entries.iter().flatten().cloned().collect();
            }
        }
        let mut g = self.write();
        if g.dead > 0 {
            g.compact();
        }
        g.entries.iter().flatten().cloned().collect()
    }

    /// Live entry count (without compacting).
    pub fn count(&self) -> usize {
        let g = self.read();
        g.entries.len() - g.dead
    }

    /// Tombstones in the list (tests).
    pub fn tombstones(&self) -> usize {
        self.read().dead
    }

    /// Case-insensitive volume (Windows names compare that way too; `WindowsNameMap`).
    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub fn is_compact(&self) -> bool {
        matches!(self.read().kind, Kind::Compact(_))
    }

    pub(crate) fn windows_map_slot(&self) -> &Mutex<Option<Arc<WindowsNameMap>>> {
        &self.windows_map
    }

    fn reset_windows_map_if(&self, cond: impl FnOnce(&WindowsNameMap) -> bool) {
        let mut g = self.windows_map.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_deref().is_some_and(cond) {
            *g = None;
        }
    }

    pub fn find(&self, name: &str) -> Option<EntryRef> {
        let g = self.read();
        match &g.kind {
            Kind::Compact(c) => {
                if let Some(x) = c.exact.first(&g.entries, name) {
                    return Some(x);
                }
                if self.case_insensitive {
                    return c.folded.first(&g.entries, &fold_key(name));
                }
                c.normalized.single(&g.entries, &normalization_key(name)).or_else(|| c.folded.single(&g.entries, &fold_key(name)))
            }
            Kind::Maps(m) => {
                if let Some(e) = m.exact.get(name) {
                    return Some(e.clone());
                }
                if self.case_insensitive {
                    // no collision is possible on a valid volume
                    return m.folded.get(&fold_key(name)).map(|f| f[0].clone());
                }
                if let Some(n) = m.normalized.get(&normalization_key(name)).filter(|n| n.len() == 1) {
                    return Some(n[0].clone());
                }
                m.folded.get(&fold_key(name)).filter(|h| h.len() == 1).map(|h| h[0].clone()) // none among several
            }
        }
    }

    /// The entry colliding by the volume's STRICT rule: folded name on a case-insensitive volume, NFD on a
    /// normalisation-insensitive one, byte for byte on a fully sensitive one (no lookup convenience).
    pub fn find_collision(&self, name: &str, normalization_insensitive: bool) -> Option<EntryRef> {
        let g = self.read();
        match &g.kind {
            Kind::Compact(c) => {
                if self.case_insensitive {
                    c.folded.first(&g.entries, &fold_key(name))
                } else if normalization_insensitive {
                    c.normalized.first(&g.entries, &normalization_key(name))
                } else {
                    c.exact.first(&g.entries, name)
                }
            }
            Kind::Maps(m) => {
                if self.case_insensitive {
                    m.folded.get(&fold_key(name)).map(|f| f[0].clone())
                } else if normalization_insensitive {
                    m.normalized.get(&normalization_key(name)).map(|n| n[0].clone())
                } else {
                    m.exact.get(name).cloned()
                }
            }
        }
    }

    /// Write session: an entry was added (an entry with the same name is dropped first; the new entry goes last).
    pub fn session_add(&self, e: DirEntry) {
        // No removal when the name is absent (it used to scan the whole list on every add)
        if self.read().exists(&e.name) {
            self.session_remove(&e.name);
        }
        // The map changes only when there is an odd name or one is added: copying ordinary files into a large folder must
        // not rescan it on every add
        let odd = is_odd(&e.name);
        self.reset_windows_map_if(|m| odd || m.has_odd());
        let e = Arc::new(e);
        let mut g = self.write();
        g.entries.push(Some(e.clone()));
        let pos = g.entries.len() - 1;
        let compact = matches!(g.kind, Kind::Compact(_));
        if !compact {
            g.index(e, pos);
            return;
        }
        // An entry appended to the list goes to the end of its chains too
        let inner = &mut *g;
        let ok = match &mut inner.kind {
            Kind::Compact(c) => {
                c.exact.append(&inner.entries) && c.normalized.append(&inner.entries) && c.folded.append(&inner.entries)
            }
            Kind::Maps(_) => true,
        };
        if !ok {
            inner.rebuild();
        }
    }

    /// Write session: an entry was removed (by its real name on disk; every entry with that name). Entries become
    /// tombstones in place: found from the candidates in the map index, from the name chain in the compact one; the list is
    /// not scanned.
    pub fn session_remove(&self, name: &str) {
        let mut g = self.write();
        let inner = &mut *g;
        let mut removed = 0;
        match &mut inner.kind {
            Kind::Compact(c) => {
                for i in c.exact.positions(&inner.entries, name) {
                    inner.entries[i] = None;
                    removed += 1;
                }
            }
            Kind::Maps(m) => {
                if let Some(cands) = m.normalized.get(&normalization_key(name)) {
                    for x in cands {
                        if x.name == name
                            && let Some(i) = m.pos.remove(&ptr(x))
                        {
                            inner.entries[i] = None;
                            removed += 1;
                        }
                    }
                }
            }
        }
        if removed == 0 {
            return;
        }
        inner.dead += removed;
        if let Kind::Maps(m) = &mut inner.kind {
            m.exact.remove(name);
            remove_candidate(&mut m.normalized, &normalization_key(name), name);
            remove_candidate(&mut m.folded, &fold_key(name), name);
        }
        // Compact when tombstones exceed a quarter of the live entries (total cost linear in removals)
        let live = inner.entries.len() - inner.dead;
        if inner.dead > 64.max(live / 4) {
            inner.compact();
        }
        drop(g);
        // a folder without odd names stays that way after a removal
        self.reset_windows_map_if(WindowsNameMap::has_odd);
    }
}

fn remove_candidate(map: &mut HashMap<String, Vec<EntryRef>>, key: &str, name: &str) {
    if let Some(list) = map.get_mut(key) {
        list.retain(|x| x.name != name);
        if list.is_empty() {
            map.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::volume::records::DirEntryType;

    fn e(name: &str, id: u64) -> DirEntry {
        DirEntry { name: name.into(), file_id: id, ty: DirEntryType::REGULAR, date_added_ns: 0 }
    }

    fn both(entries: Vec<DirEntry>, ci: bool) -> [DirectoryIndex; 2] {
        [DirectoryIndex::with_mode(entries.clone(), ci, false), DirectoryIndex::with_mode(entries, ci, true)]
    }

    #[test]
    fn lookup_rules() {
        for d in both(vec![e("Foo", 1), e("s\u{327}a", 2)], false) {
            assert_eq!(d.find("Foo").unwrap().file_id, 1);
            assert_eq!(d.find("foo").unwrap().file_id, 1); // single folded candidate
            assert_eq!(d.find("şa").unwrap().file_id, 2); // NFC → NFD
            assert!(d.find("bar").is_none());
        }
        for d in both(vec![e("Foo", 1), e("foo", 2)], false) {
            assert_eq!(d.find("foo").unwrap().file_id, 2);
            assert!(d.find("FOO").is_none()); // two candidates: no guess
        }
        for d in both(vec![e("Foo", 1)], true) {
            assert_eq!(d.find("FOO").unwrap().file_id, 1);
            assert!(d.find_collision("fOO", false).is_some());
        }
    }

    #[test]
    fn session_changes() {
        for d in both((0..200).map(|i| e(&format!("n{i}"), i)).collect(), true) {
            d.session_add(e("new", 999));
            assert_eq!(d.find("NEW").unwrap().file_id, 999);
            d.session_add(e("n5", 555)); // replaces
            assert_eq!(d.find("n5").unwrap().file_id, 555);
            assert_eq!(d.count(), 201);
            for i in 0..100 {
                d.session_remove(&format!("n{i}"));
            }
            assert!(d.find("n50").is_none());
            assert_eq!(d.count(), 101);
            let names: Vec<String> = d.entries().iter().map(|x| x.name.clone()).collect();
            assert_eq!(names.first().map(String::as_str), Some("n100"));
            assert_eq!(names.last().map(String::as_str), Some("new")); // n5 (re-added) was removed again above
            assert_eq!(d.tombstones(), 0);
        }
    }
}
