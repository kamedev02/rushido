//! Bounds-checked little-endian reads. Reading past the end means corrupt data.

use uuid::Uuid;

use crate::error::{ApfsError, Result};
use crate::t;

#[inline]
pub fn slice(s: &[u8], off: usize, len: usize) -> Result<&[u8]> {
    match off.checked_add(len) {
        Some(end) if end <= s.len() => Ok(&s[off..end]),
        _ => Err(ApfsError::corrupt(t!("Bin.RecordBoundsExceeded", off, len, s.len()))),
    }
}

#[inline]
pub fn u8_at(s: &[u8], off: usize) -> Result<u8> {
    Ok(slice(s, off, 1)?[0])
}

#[inline]
pub fn u16(s: &[u8], off: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(slice(s, off, 2)?.try_into().expect("length 2")))
}

#[inline]
pub fn u32(s: &[u8], off: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(slice(s, off, 4)?.try_into().expect("length 4")))
}

#[inline]
pub fn u64(s: &[u8], off: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(slice(s, off, 8)?.try_into().expect("length 8")))
}

#[inline]
pub fn i32(s: &[u8], off: usize) -> Result<i32> {
    Ok(i32::from_le_bytes(slice(s, off, 4)?.try_into().expect("length 4")))
}

#[inline]
pub fn i64(s: &[u8], off: usize) -> Result<i64> {
    Ok(i64::from_le_bytes(slice(s, off, 8)?.try_into().expect("length 8")))
}

/// APFS uuid_t (RFC 4122 byte order).
pub fn uuid(s: &[u8], off: usize) -> Result<Uuid> {
    Ok(Uuid::from_bytes(slice(s, off, 16)?.try_into().expect("length 16")))
}

/// Little-endian writes into a buffer the caller sized correctly (writer side; out of bounds is a bug, so it panics).
pub fn put_u16(s: &mut [u8], off: usize, v: u16) {
    s[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u32(s: &mut [u8], off: usize, v: u32) {
    s[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
pub fn put_u64(s: &mut [u8], off: usize, v: u64) {
    s[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn until_nul(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// A UTF-8 string that may or may not end in NUL. Invalid sequences become U+FFFD.
pub fn utf8z(s: &[u8]) -> String {
    String::from_utf8_lossy(until_nul(s)).into_owned()
}

/// First and last character of the escape range for bytes of invalid UTF-8 (byte 0x80 → U+F680 … 0xFF → U+F6FF; outside
/// SFM's U+F001–U+F029).
pub const NAME_ESCAPE_FIRST: char = '\u{F680}';
pub const NAME_ESCAPE_LAST: char = '\u{F6FF}';

/// A file name (UTF-8, NUL-terminated or not). Valid UTF-8 is the same as [`utf8z`]; every byte of an invalid sequence
/// (always ≥ 0x80) becomes U+F600 + byte, so two different invalid names in one folder never collapse to the same name.
/// A valid Mac name may also carry characters from this range: both can map to the same string → the range counts as an
/// "odd name" (`WindowsNameMap::is_odd`), and the full check treats invalid UTF-8 as an error (it never reaches the writer).
pub fn utf8_name_z(s: &[u8]) -> String {
    let s = until_nul(s);
    if let Ok(v) = std::str::from_utf8(s) {
        return v.to_owned();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for chunk in s.utf8_chunks() {
        out.push_str(chunk.valid());
        for &b in chunk.invalid() {
            out.push(char::from_u32(0xF600 + u32::from(b)).expect("private use range"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_bounds() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(u16(&b, 0).unwrap(), 0x0201);
        assert_eq!(u32(&b, 4).unwrap(), 0x08070605);
        assert_eq!(u64(&b, 0).unwrap(), 0x0807060504030201);
        assert!(u32(&b, 5).is_err());
        assert!(slice(&b, usize::MAX, 2).is_err());
    }

    #[test]
    fn names() {
        assert_eq!(utf8z(b"abc\0def"), "abc");
        assert_eq!(utf8_name_z("çğ\0".as_bytes()), "çğ");
        assert_eq!(utf8_name_z(b"a\xFFb"), "a\u{F6FF}b");
        assert_eq!(utf8_name_z(b"\xC3"), "\u{F6C3}");
    }
}
