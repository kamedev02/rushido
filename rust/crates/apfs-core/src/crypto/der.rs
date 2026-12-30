//! The smallest bounds-checked parser needed for the DER structures of APFS key records (KEK/VEK).

use crate::error::{ApfsError, ErrorCode, Result};
use crate::t;

pub(crate) struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

fn corrupt(detail: String) -> ApfsError {
    ApfsError::new(ErrorCode::Corrupt, t!("Der.KeyRecordPrefix", detail))
}

impl<'a> Der<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[allow(dead_code)]
    pub fn at_end(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Reads the next element; corrupt-data error when its tag is not `tag`.
    pub fn read(&mut self, tag: u8) -> Result<&'a [u8]> {
        let d = self.data;
        if self.pos + 2 > d.len() {
            return Err(corrupt(t!("Der.MissingElement")));
        }
        let t = d[self.pos];
        self.pos += 1;
        if t != tag {
            return Err(corrupt(t!("Der.TagMismatch", tag, t)));
        }
        let mut len = usize::from(d[self.pos]);
        self.pos += 1;
        if len >= 0x80 {
            let bytes = len & 0x7F;
            if bytes == 0 || bytes > 3 || self.pos + bytes > d.len() {
                return Err(corrupt(t!("Der.InvalidLength")));
            }
            len = 0;
            for _ in 0..bytes {
                len = (len << 8) | usize::from(d[self.pos]);
                self.pos += 1;
            }
        }
        if self.pos + len > d.len() {
            return Err(corrupt(t!("Der.ElementOutOfBounds")));
        }
        let v = &d[self.pos..self.pos + len];
        self.pos += len;
        Ok(v)
    }

    /// Reads when the tag matches, otherwise `None` (optional fields).
    #[allow(dead_code)]
    pub fn try_read(&mut self, tag: u8) -> Result<Option<&'a [u8]>> {
        if self.pos < self.data.len() && self.data[self.pos] == tag { self.read(tag).map(Some) } else { Ok(None) }
    }

    /// Big-endian unsigned integer.
    pub fn to_uint(v: &[u8]) -> Result<u64> {
        if v.len() > 9 || (v.len() == 9 && v[0] != 0) {
            return Err(corrupt(t!("Der.IntegerTooLarge")));
        }
        Ok(v.iter().fold(0u64, |x, &b| (x << 8) | u64::from(b)))
    }
}
