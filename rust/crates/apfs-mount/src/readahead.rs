//! Read-ahead for files read from start to end (a copy).
//!
//! Windows asks for a copied file in 256 KiB pieces, one after the other, and each piece crosses kernel → WinFsp → here →
//! disk and back. Here, from the second piece read in order, the file is read in [`CHUNK`]-sized pieces: one disk request
//! for sixteen of Windows' pieces, the other fifteen are served from memory.
//!
//! Everything happens in the caller's thread, one request at a time (no reads in the background, as in the C# version):
//! a USB hard disk behind a cheap bridge can drop off the bus when it gets several requests at once.
//!
//! Reads out of order (a thumbnail, a media player seeking) go straight to the disk.

use std::sync::{Arc, Mutex};

use apfs_core::Result;
use apfs_core::volume::file_data::DataReader;

/// Size of one read-ahead piece.
pub const CHUNK: usize = 4 << 20;

struct State {
    /// Bytes [offset, offset + len) in memory.
    current: Option<(u64, Vec<u8>)>,
    /// Where the last request ended: the next one starting there is read in order.
    last_end: Option<u64>,
}

pub struct ReadAhead {
    reader: Arc<dyn DataReader>,
    len: u64,
    state: Mutex<State>,
}

/// Reads until `buf` is full or the data ends; the bytes read.
fn read_full(reader: &dyn DataReader, offset: u64, buf: &mut [u8]) -> Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        let n = reader.read(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    Ok(done)
}

impl ReadAhead {
    pub fn new(reader: Arc<dyn DataReader>) -> Self {
        let len = reader.len();
        Self { reader, len, state: Mutex::new(State { current: None, last_end: None }) }
    }

    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        let buf = &mut buf[..want];
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let in_cache = |st: &State, pos: u64| st.current.as_ref().is_some_and(|(o, d)| pos >= *o && pos < o + d.len() as u64);
        let in_order = st.last_end == Some(offset) || in_cache(&st, offset);
        st.last_end = Some(offset + want as u64);
        if !in_order {
            // Out of order: straight to the disk
            drop(st);
            return read_full(&*self.reader, offset, buf);
        }

        let mut done = 0usize;
        while done < want {
            let pos = offset + done as u64;
            if let Some((o, d)) = &st.current
                && pos >= *o
                && pos < o + d.len() as u64
            {
                let start = (pos - o) as usize;
                let n = (d.len() - start).min(want - done);
                buf[done..done + n].copy_from_slice(&d[start..start + n]);
                done += n;
                continue;
            }
            // Not in memory: read a chunk from here (at least what is asked), reusing the old chunk's memory
            let n = CHUNK.max(want - done).min((self.len - pos) as usize);
            let mut data = st.current.take().map(|(_, d)| d).unwrap_or_default();
            data.resize(n, 0);
            let got = read_full(&*self.reader, pos, &mut data)?;
            if got == 0 {
                break;
            }
            data.truncate(got);
            st.current = Some((pos, data));
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfs_core::volume::file_data::MemoryReader;

    #[test]
    fn reads_match_in_order_and_out_of_order() {
        let data: Vec<u8> = (0..(3 * CHUNK + 12_345)).map(|i| (i * 31 + i / 977) as u8).collect();
        let ra = ReadAhead::new(Arc::new(MemoryReader(data.clone())));
        // A copy: 256 KiB pieces in order
        let mut off = 0u64;
        while (off as usize) < data.len() {
            let mut buf = vec![0u8; 256 * 1024];
            let n = ra.read(off, &mut buf).unwrap();
            assert_eq!(&buf[..n], &data[off as usize..off as usize + n]);
            off += n as u64;
        }
        // Seeks, a read across chunks, and past the end
        for &(o, n) in &[(5u64, 100usize), (CHUNK as u64 - 10, 50), (100, 2 * CHUNK), (data.len() as u64 - 3, 10)] {
            let mut buf = vec![0u8; n];
            let got = ra.read(o, &mut buf).unwrap();
            let end = (o as usize + n).min(data.len());
            assert_eq!(&buf[..got], &data[o as usize..end]);
        }
        assert_eq!(ra.read(data.len() as u64, &mut [0u8; 4]).unwrap(), 0);
    }
}
