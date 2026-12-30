//! What the full check keeps of a volume's file system: flat tables sorted by id instead of maps of objects. A disk with
//! millions of files needs a few hundred bytes per file this way.
//!
//! The records come in key order, so ids normally arrive sorted and a table is filled by appending. On a damaged tree they
//! may not: [`FsTables::sort`] puts them in order once the scan is over, as a map would have.

use crate::volume::records::Inode;

/// A list that grows by whole chunks: nothing is copied while it grows and at most one chunk is unused.
pub struct Chunks<T> {
    chunks: Vec<Vec<T>>,
    len: usize,
}

const SHIFT: usize = 12;
const SIZE: usize = 1 << SHIFT;

impl<T> Default for Chunks<T> {
    fn default() -> Self {
        Self { chunks: Vec::new(), len: 0 }
    }
}

impl<T: Copy> Chunks<T> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn push(&mut self, v: T) {
        if self.len & (SIZE - 1) == 0 {
            self.chunks.push(Vec::with_capacity(SIZE));
        }
        self.chunks[self.len >> SHIFT].push(v);
        self.len += 1;
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.chunks.iter().flatten()
    }

    fn last_mut(&mut self) -> Option<&mut T> {
        self.chunks.last_mut()?.last_mut()
    }
}

impl<T> std::ops::Index<usize> for Chunks<T> {
    type Output = T;
    fn index(&self, i: usize) -> &T {
        &self.chunks[i >> SHIFT][i & (SIZE - 1)]
    }
}

impl<T> std::ops::IndexMut<usize> for Chunks<T> {
    fn index_mut(&mut self, i: usize) -> &mut T {
        &mut self.chunks[i >> SHIFT][i & (SIZE - 1)]
    }
}

impl<T: Copy> FromIterator<T> for Chunks<T> {
    fn from_iter<I: IntoIterator<Item = T>>(it: I) -> Self {
        let mut c = Self::default();
        it.into_iter().for_each(|v| c.push(v));
        c
    }
}

/// The names of entries and inodes in one place.
#[derive(Default)]
struct Names {
    chunks: Vec<String>,
}

#[derive(Clone, Copy)]
pub struct Name {
    chunk: u32,
    at: u32,
    len: u32,
}

impl Names {
    const SIZE: usize = 1 << 16;

    fn add(&mut self, s: &str) -> Name {
        if self.chunks.last().is_none_or(|c| c.capacity() - c.len() < s.len()) {
            self.chunks.push(String::with_capacity(Self::SIZE.max(s.len())));
        }
        let chunk = self.chunks.len() - 1;
        let at = self.chunks[chunk].len();
        self.chunks[chunk].push_str(s);
        Name { chunk: chunk as u32, at: at as u32, len: s.len() as u32 }
    }

    fn get(&self, n: Name) -> &str {
        &self.chunks[n.chunk as usize][n.at as usize..(n.at + n.len) as usize]
    }
}

/// No directory entry.
const NONE: u32 = u32::MAX;

/// The fields of an inode the rules use.
#[derive(Clone, Copy)]
pub struct InodeRec {
    pub id: u64,
    pub parent_id: u64,
    pub private_id: u64,
    pub data_size: u64,
    pub allocated_size: u64,
    name: Name,
    pub children_or_links: i32,
    /// Directory entries that point at it.
    pub drecs: u32,
    /// Entries in it.
    pub children: u32,
    /// The first directory entry in key order (an entry in the purgeable folder does not count).
    first_drec: u32,
    pub mode: u16,
    pub has_data_stream: bool,
    has_name: bool,
}

impl InodeRec {
    fn is_type(&self, ty: u16) -> bool {
        self.mode & Inode::MODE_TYPE_MASK == ty
    }
    pub fn is_directory(&self) -> bool {
        self.is_type(Inode::MODE_DIR)
    }
    pub fn is_regular_file(&self) -> bool {
        self.is_type(Inode::MODE_REGULAR)
    }
    pub fn is_symlink(&self) -> bool {
        self.is_type(Inode::MODE_SYMLINK)
    }
    pub fn first_drec(&self) -> Option<usize> {
        (self.first_drec != NONE).then_some(self.first_drec as usize)
    }
    pub fn set_first_drec(&mut self, i: usize) {
        self.first_drec = i as u32;
    }
}

#[derive(Clone, Copy)]
pub struct DrecRec {
    pub parent: u64,
    pub file_id: u64,
    name: Name,
    pub ty: u8,
}

/// (logical offset, length, physical block)
pub type Extent = (u64, u64, u64);

/// The extents of one data stream: `count` from `start` on.
#[derive(Clone, Copy)]
struct StreamRec {
    id: u64,
    start: u32,
    count: u32,
}

#[derive(Default)]
pub struct FsTables {
    pub inodes: Chunks<InodeRec>,
    pub drecs: Chunks<DrecRec>,
    names: Names,
    streams: Chunks<StreamRec>,
    extents: Chunks<Extent>,
    /// Data stream id → reference count on disk.
    pub dstream_refs: Chunks<(u64, u32)>,
}

/// Index of `id` in a table sorted by id.
fn find<T: Copy>(t: &Chunks<T>, id: u64, key: impl Fn(&T) -> u64) -> Option<usize> {
    let (mut lo, mut hi) = (0, t.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if key(&t[mid]) < id { lo = mid + 1 } else { hi = mid }
    }
    (lo < t.len() && key(&t[lo]) == id).then_some(lo)
}

fn is_sorted<T: Copy>(t: &Chunks<T>, key: impl Fn(&T) -> u64) -> bool {
    t.iter().zip(t.iter().skip(1)).all(|(a, b)| key(a) < key(b))
}

/// In id order, the last record of an id only.
fn sort_unique<T: Copy>(t: &mut Chunks<T>, key: impl Fn(&T) -> u64) {
    if is_sorted(t, &key) {
        return;
    }
    let mut v: Vec<T> = t.iter().copied().collect();
    v.sort_by_key(&key);
    *t = (0..v.len()).filter(|&i| i + 1 == v.len() || key(&v[i]) != key(&v[i + 1])).map(|i| v[i]).collect();
}

impl FsTables {
    pub fn add_inode(&mut self, i: &Inode) {
        let name = self.names.add(i.name.as_deref().unwrap_or(""));
        self.inodes.push(InodeRec {
            id: i.id,
            parent_id: i.parent_id,
            private_id: i.private_id,
            data_size: i.data_size,
            allocated_size: i.allocated_size,
            name,
            children_or_links: i.children_or_links,
            drecs: 0,
            children: 0,
            first_drec: NONE,
            mode: i.mode,
            has_data_stream: i.has_data_stream,
            has_name: i.name.is_some(),
        });
    }

    /// Adds a directory entry; returns its index.
    pub fn add_drec(&mut self, parent: u64, name: &str, file_id: u64, ty: u8) -> usize {
        let name = self.names.add(name);
        self.drecs.push(DrecRec { parent, file_id, name, ty });
        self.drecs.len() - 1
    }

    pub fn add_extent(&mut self, stream: u64, x: Extent) {
        let start = self.extents.len() as u32;
        self.extents.push(x);
        match self.streams.last_mut() {
            Some(s) if s.id == stream => s.count += 1,
            _ => self.streams.push(StreamRec { id: stream, start, count: 1 }),
        }
    }

    /// After the scan, before any lookup.
    pub fn sort(&mut self) {
        sort_unique(&mut self.inodes, |i| i.id);
        sort_unique(&mut self.dstream_refs, |d| d.0);
        if !is_sorted(&self.streams, |s| s.id) {
            // The parts of a stream found apart are joined in the order they came
            let mut parts: Vec<StreamRec> = self.streams.iter().copied().collect();
            parts.sort_by_key(|s| s.id);
            let old = std::mem::take(&mut self.extents);
            self.streams = Chunks::default();
            for p in parts {
                for i in 0..p.count {
                    self.add_extent(p.id, old[(p.start + i) as usize]);
                }
            }
        }
    }

    pub fn inode(&self, id: u64) -> Option<&InodeRec> {
        find(&self.inodes, id, |i| i.id).map(|i| &self.inodes[i])
    }

    pub fn inode_mut(&mut self, id: u64) -> Option<&mut InodeRec> {
        find(&self.inodes, id, |i| i.id).map(|i| &mut self.inodes[i])
    }

    pub fn inode_name(&self, i: &InodeRec) -> Option<&str> {
        i.has_name.then(|| self.names.get(i.name))
    }

    pub fn drec_name(&self, d: &DrecRec) -> &str {
        self.names.get(d.name)
    }

    pub fn dstream_ref(&self, stream: u64) -> Option<u32> {
        find(&self.dstream_refs, stream, |d| d.0).map(|i| self.dstream_refs[i].1)
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    pub fn stream_ids(&self) -> impl Iterator<Item = u64> {
        self.streams.iter().map(|s| s.id)
    }

    pub fn has_extents(&self, stream: u64) -> bool {
        find(&self.streams, stream, |s| s.id).is_some()
    }

    /// The stream's extents by logical offset.
    pub fn stream(&self, stream: u64) -> Vec<Extent> {
        let Some(i) = find(&self.streams, stream, |s| s.id) else { return Vec::new() };
        let s = self.streams[i];
        let mut v: Vec<Extent> = (s.start..s.start + s.count).map(|i| self.extents[i as usize]).collect();
        v.sort_by_key(|x| x.0);
        v
    }

    /// Only the extents are needed any more.
    pub fn into_extents(self) -> Chunks<Extent> {
        self.extents
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_out_of_order_end_up_as_in_a_map() {
        let mut t = FsTables::default();
        let long = "n".repeat(100_000);
        for (id, name) in [(5, "five"), (2, "two"), (9, long.as_str()), (2, "two again")] {
            let mut v = vec![0u8; 92];
            v[80..82].copy_from_slice(&Inode::MODE_REGULAR.to_le_bytes());
            let mut i = Inode::parse(id, &v).unwrap();
            i.name = Some(name.into());
            t.add_inode(&i);
            t.dstream_refs.push((id, name.len() as u32));
        }
        // Stream 7 comes in two parts; 3 twice in a row
        for (s, x) in [(7, (0, 1, 70)), (3, (4, 4, 31)), (3, (0, 4, 30)), (7, (1, 1, 71))] {
            t.add_extent(s, x);
        }
        t.sort();
        assert_eq!(t.inodes.iter().map(|i| (i.id, t.inode_name(i).unwrap())).collect::<Vec<_>>(), [(2, "two again"), (5, "five"), (9, long.as_str())]);
        assert_eq!((t.dstream_ref(2), t.dstream_ref(4)), (Some(9), None));
        assert!(t.inode(4).is_none() && t.inode(10).is_none() && t.inode_mut(9).is_some());
        assert_eq!(t.stream_ids().collect::<Vec<_>>(), [3, 7]);
        assert_eq!(t.stream(3), [(0, 4, 30), (4, 4, 31)]);
        assert_eq!(t.stream(7), [(0, 1, 70), (1, 1, 71)]);
        assert!(t.stream(4).is_empty() && !t.has_extents(4));

        let many: Chunks<usize> = (0..10_000).collect();
        assert!(many.iter().copied().eq(0..10_000) && (0..10_000).all(|i| many[i] == i));
    }
}
