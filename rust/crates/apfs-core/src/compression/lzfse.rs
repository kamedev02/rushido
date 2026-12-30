//! LZFSE decoder (bvx-, bvxn, bvx1, bvx2 blocks and the bvx$ end of stream). The format and the mandatory constant tables
//! follow lzfse_internal.h, lzfse_fse.h/.c and lzfse_decode_base.c (BSD-3) of Apple's lzfse project (see
//! THIRD_PARTY_NOTICES.md). Every read is bounds checked; corrupt data gives an error.
//!
//! Header fields are converted the way the C# port did (`(int)` of a u32: values ≥ 2^31 become negative and fail the
//! range checks), so both ports reject the same streams.

use super::lzvn;
use crate::error::{ApfsError, Result};
use crate::t;

const MAGIC_END: u32 = 0x2478_7662; // bvx$
const MAGIC_RAW: u32 = 0x2d78_7662; // bvx-
const MAGIC_V1: u32 = 0x3178_7662; // bvx1
const MAGIC_V2: u32 = 0x3278_7662; // bvx2
const MAGIC_LZVN: u32 = 0x6e78_7662; // bvxn

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LITERAL_SYMBOLS: usize = 256;
const L_STATES: i64 = 64;
const M_STATES: i64 = 64;
const D_STATES: i64 = 256;
const LITERAL_STATES: i64 = 1024;
const MATCHES_PER_BLOCK: i64 = 10000;
const LITERALS_PER_BLOCK: i64 = 4 * MATCHES_PER_BLOCK;

const L_EXTRA_BITS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const L_BASE_VALUE: [i32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60];
const M_EXTRA_BITS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];
const M_BASE_VALUE: [i32; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312];
const D_EXTRA_BITS: [u8; 64] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8, 8, 9, 9, 9, 9,
    10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14, 14, 14, 15, 15, 15, 15,
];
const D_BASE_VALUE: [i32; 64] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220, 252, 316, 380, 444, 508,
    636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092, 5116, 6140, 7164, 8188, 10236, 12284, 14332,
    16380, 20476, 24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

// Fixed (Huffman-like) coding of the frequency tables: low 5 bits → bit count / value
const FREQ_NBITS: [i8; 32] = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14];
const FREQ_VALUE: [i8; 32] = [0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1];

fn corrupt(detail: String) -> ApfsError {
    ApfsError::corrupt(detail)
}

fn u32_at(s: &[u8], off: i64) -> Result<u32> {
    if off < 0 || off + 4 > s.len() as i64 {
        return Err(corrupt(t!("Lzfse.UnexpectedEnd")));
    }
    let o = off as usize;
    Ok(u32::from_le_bytes(s[o..o + 4].try_into().expect("4")))
}

fn u64_at(s: &[u8], off: i64) -> Result<u64> {
    if off < 0 || off + 8 > s.len() as i64 {
        return Err(corrupt(t!("Lzfse.UnexpectedEnd")));
    }
    let o = off as usize;
    Ok(u64::from_le_bytes(s[o..o + 8].try_into().expect("8")))
}

/// C#'s `(int)` of a u32.
fn as_int(v: u32) -> i64 {
    i64::from(v as i32)
}

fn field(v: u64, offset: u32, bits: u32) -> u64 {
    if bits == 32 { u64::from((v >> offset) as u32) } else { (v >> offset) & ((1u64 << bits) - 1) }
}

/// Decodes a whole LZFSE stream into `dst`; returns the bytes written.
pub fn decode(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (mut s, mut d): (i64, i64) = (0, 0);
    let src_len = src.len() as i64;
    let dst_len = dst.len() as i64;
    loop {
        let magic = u32_at(src, s)?;
        match magic {
            MAGIC_END => return Ok(d as usize),
            MAGIC_RAW => {
                let n = as_int(u32_at(src, s + 4)?);
                s += 8;
                // Overflow-free bounds
                if !(n >= 0 && n <= src_len - s) {
                    return Err(corrupt(t!("Lzfse.RawBlockOutOfStream")));
                }
                if n > dst_len - d {
                    return Err(corrupt(t!("Lzfse.OutputExceedsExpected")));
                }
                dst[d as usize..(d + n) as usize].copy_from_slice(&src[s as usize..(s + n) as usize]);
                s += n;
                d += n;
            }
            MAGIC_LZVN => {
                let raw = as_int(u32_at(src, s + 4)?);
                let payload = as_int(u32_at(src, s + 8)?);
                s += 12;
                if !(raw >= 0 && payload >= 0 && payload <= src_len - s) {
                    return Err(corrupt(t!("Lzfse.LzvnBlockOutOfStream")));
                }
                if raw > dst_len - d {
                    return Err(corrupt(t!("Lzfse.OutputExceedsExpected")));
                }
                let n = lzvn::decode(&src[s as usize..(s + payload) as usize], &mut dst[d as usize..(d + raw) as usize])?;
                if n as i64 != raw {
                    return Err(corrupt(t!("Lzfse.LzvnBlockShort")));
                }
                s += payload;
                d += raw;
            }
            MAGIC_V1 | MAGIC_V2 => {
                d += decode_compressed_block(src, &mut s, dst, d, magic)?;
            }
            _ => return Err(corrupt(t!("Lzfse.UnknownBlockMagic", magic))),
        }
    }
}

/// Sum of the decoded sizes the block headers declare (without decoding; only for an upper bound). For a malformed stream
/// returns what was read so far — decoding rejects it anyway.
pub fn declared_size(src: &[u8]) -> u64 {
    let mut total: u64 = 0;
    let mut s: i64 = 0;
    let len = src.len() as i64;
    while s + 4 <= len {
        let at = s;
        let magic = u32::from_le_bytes(src[at as usize..at as usize + 4].try_into().expect("4"));
        let r = (|| -> Result<Option<(i64, i64)>> {
            Ok(Some(match magic {
                MAGIC_RAW if at + 8 <= len => (8, i64::from(u32_at(src, at + 4)?)),
                MAGIC_LZVN if at + 12 <= len => (12, i64::from(u32_at(src, at + 8)?)),
                MAGIC_V1 if at + 772 <= len => (772, i64::from(u32_at(src, at + 20)?) + i64::from(u32_at(src, at + 24)?)),
                MAGIC_V2 if at + 32 <= len => {
                    let header = field(u64_at(src, at + 24)?, 0, 32) as i64;
                    if header < 32 {
                        return Ok(None); // a stream that does not advance
                    }
                    let payload = field(u64_at(src, at + 8)?, 20, 20) as i64 + field(u64_at(src, at + 16)?, 40, 20) as i64;
                    (header, payload)
                }
                _ => return Ok(None), // bvx$ or malformed
            }))
        })();
        let Ok(Some((header, payload))) = r else { return total };
        total += u64::from(u32_at(src, at + 4).unwrap_or(0));
        s += header + payload;
    }
    total
}

#[derive(Default)]
struct Header {
    raw_bytes: i64,
    literals: i64,
    matches: i64,
    literal_payload: i64,
    lmd_payload: i64,
    literal_bits: i64,
    lmd_bits: i64,
    literal_state: [i64; 4],
    l_state: i64,
    m_state: i64,
    d_state: i64,
    l_freq: [u16; L_SYMBOLS],
    m_freq: [u16; M_SYMBOLS],
    d_freq: Vec<u16>,
    literal_freq: Vec<u16>,
}

fn decode_compressed_block(src: &[u8], s: &mut i64, dst: &mut [u8], dst_start: i64, magic: u32) -> Result<i64> {
    let mut h = Header { d_freq: vec![0; D_SYMBOLS], literal_freq: vec![0; LITERAL_SYMBOLS], ..Default::default() };
    let src_len = src.len() as i64;
    let header_size: i64;
    if magic == MAGIC_V2 {
        if *s + 32 > src_len {
            return Err(corrupt(t!("Lzfse.V2HeaderOutOfStream")));
        }
        h.raw_bytes = as_int(u32_at(src, *s + 4)?);
        let (v0, v1, v2) = (u64_at(src, *s + 8)?, u64_at(src, *s + 16)?, u64_at(src, *s + 24)?);
        h.literals = field(v0, 0, 20) as i64;
        h.literal_payload = field(v0, 20, 20) as i64;
        h.matches = field(v0, 40, 20) as i64;
        h.literal_bits = field(v0, 60, 3) as i64 - 7;
        for (i, st) in h.literal_state.iter_mut().enumerate() {
            *st = field(v1, i as u32 * 10, 10) as i64;
        }
        h.lmd_payload = field(v1, 40, 20) as i64;
        h.lmd_bits = field(v1, 60, 3) as i64 - 7;
        header_size = as_int(field(v2, 0, 32) as u32);
        h.l_state = field(v2, 32, 10) as i64;
        h.m_state = field(v2, 42, 10) as i64;
        h.d_state = field(v2, 52, 10) as i64;
        if !(header_size >= 32 && header_size <= src_len - *s) {
            return Err(corrupt(t!("Lzfse.V2HeaderSizeInvalid")));
        }
        decode_freq_tables(&src[(*s + 32) as usize..(*s + header_size) as usize], &mut h)?;
    } else {
        // v1: uncompressed header (fixed layout; sizeof of the C struct with 4-byte alignment, 770 → 772)
        header_size = 772;
        if *s + header_size > src_len {
            return Err(corrupt(t!("Lzfse.V1HeaderOutOfStream")));
        }
        let p = &src[*s as usize..(*s + header_size) as usize];
        let u16_at = |o: usize| u16::from_le_bytes([p[o], p[o + 1]]);
        let u32p = |o: usize| u32::from_le_bytes(p[o..o + 4].try_into().expect("4"));
        h.raw_bytes = as_int(u32p(4));
        h.literals = as_int(u32p(12));
        h.matches = as_int(u32p(16));
        h.literal_payload = as_int(u32p(20));
        h.lmd_payload = as_int(u32p(24));
        h.literal_bits = as_int(u32p(28));
        for (i, st) in h.literal_state.iter_mut().enumerate() {
            *st = i64::from(u16_at(32 + 2 * i));
        }
        h.lmd_bits = as_int(u32p(40));
        h.l_state = i64::from(u16_at(44));
        h.m_state = i64::from(u16_at(46));
        h.d_state = i64::from(u16_at(48));
        let mut o = 50;
        for arr in [&mut h.l_freq[..], &mut h.m_freq[..], &mut h.d_freq[..], &mut h.literal_freq[..]] {
            for x in arr.iter_mut() {
                *x = u16_at(o);
                o += 2;
            }
        }
    }

    // Header validation (the same bounds as the reference's lzfse_check_block_header_v1)
    if !((0..=LITERALS_PER_BLOCK).contains(&h.literals) && (0..=MATCHES_PER_BLOCK).contains(&h.matches) && h.literals % 4 == 0) {
        return Err(corrupt(t!("Lzfse.BlockCountsInvalid")));
    }
    if !(h.literal_state.iter().all(|x| (0..LITERAL_STATES).contains(x))
        && (0..L_STATES).contains(&h.l_state)
        && (0..M_STATES).contains(&h.m_state)
        && (0..D_STATES).contains(&h.d_state))
    {
        return Err(corrupt(t!("Lzfse.InitialStatesInvalid")));
    }
    if !((-7..=0).contains(&h.literal_bits) && (-7..=0).contains(&h.lmd_bits)) {
        return Err(corrupt(t!("Lzfse.BitCountsInvalid")));
    }
    if !(h.literal_payload >= 0 && h.lmd_payload >= 0 && h.raw_bytes >= 0) {
        return Err(corrupt(t!("Lzfse.SizesInvalid")));
    }
    if *s + header_size + h.literal_payload + h.lmd_payload > src_len {
        return Err(corrupt(t!("Lzfse.BlockOutOfStream")));
    }
    if dst_start + h.raw_bytes > dst.len() as i64 {
        return Err(corrupt(t!("Lzfse.OutputExceedsExpected")));
    }

    let literal_table = build_decoder_table(LITERAL_STATES as usize, &h.literal_freq)?;
    let l_table = build_value_table(L_STATES as usize, &h.l_freq, &L_EXTRA_BITS, &L_BASE_VALUE)?;
    let m_table = build_value_table(M_STATES as usize, &h.m_freq, &M_EXTRA_BITS, &M_BASE_VALUE)?;
    let d_table = build_value_table(D_STATES as usize, &h.d_freq, &D_EXTRA_BITS, &D_BASE_VALUE)?;

    *s += header_size;
    let stream_start = 0; // like the reference, the literal read may go back to the start of the stream

    // Literals: 4 interleaved FSE streams, read BACKWARDS from the END of the payload
    let mut literals = vec![0u8; h.literals as usize + 64];
    {
        let mut bits = BitReader::new(src, stream_start, *s + h.literal_payload, h.literal_bits)?;
        let mut st = h.literal_state;
        let mut i = 0;
        while i < h.literals as usize {
            bits.flush()?;
            for k in 0..4 {
                literals[i + k] = decode_symbol(&mut st[k], &literal_table, &mut bits)?;
            }
            i += 4;
        }
    }
    *s += h.literal_payload;

    // L/M/D sequence
    let lmd_start = *s;
    let mut lmd = BitReader::new(src, lmd_start, *s + h.lmd_payload, h.lmd_bits)?;
    let (mut l_state, mut m_state, mut d_state) = (h.l_state, h.m_state, h.d_state);
    let mut lit_pos: i64 = 0;
    let mut d = dst_start;
    let mut dist: i64 = -1;
    let end = dst_start + h.raw_bytes;
    for _ in 0..h.matches {
        lmd.flush()?;
        let l = decode_value(&mut l_state, &l_table, &mut lmd)?;
        let m = decode_value(&mut m_state, &m_table, &mut lmd)?;
        let new_d = decode_value(&mut d_state, &d_table, &mut lmd)?;
        if new_d != 0 {
            dist = new_d;
        }

        if lit_pos + l > h.literals {
            return Err(corrupt(t!("Lzfse.LiteralCountExceeded")));
        }
        if d + l + m > end {
            return Err(corrupt(t!("Lzfse.OutputExceedsBlock")));
        }
        // The distance cannot exceed the total output so far (literals included)
        if !(m == 0 || (dist > 0 && dist <= d + l)) {
            return Err(corrupt(t!("Lzfse.InvalidMatchDistance", dist)));
        }
        let (du, lu) = (d as usize, l as usize);
        dst[du..du + lu].copy_from_slice(&literals[lit_pos as usize..lit_pos as usize + lu]);
        d += l;
        lit_pos += l;
        let (du, du_dist) = (d as usize, dist as usize);
        for i in 0..m as usize {
            dst[du + i] = dst[du + i - du_dist];
        }
        d += m;
    }
    if d != end {
        return Err(corrupt(t!("Lzfse.BlockSizeMismatch")));
    }
    *s += h.lmd_payload;
    Ok(h.raw_bytes)
}

fn decode_freq_tables(p: &[u8], h: &mut Header) -> Result<()> {
    if p.is_empty() {
        return Ok(()); // tables omitted (all zero)
    }
    let mut accum: u32 = 0;
    let mut accum_bits: i32 = 0;
    let mut pos = 0usize;
    for arr in [&mut h.l_freq[..], &mut h.m_freq[..], &mut h.d_freq[..], &mut h.literal_freq[..]] {
        for x in arr.iter_mut() {
            while pos < p.len() && accum_bits + 8 <= 32 {
                accum |= u32::from(p[pos]) << accum_bits;
                pos += 1;
                accum_bits += 8;
            }
            let b = (accum & 31) as usize;
            let n = i32::from(FREQ_NBITS[b]);
            let value = match n {
                8 => 8 + ((accum >> 4) & 0xF) as i32,
                14 => 24 + ((accum >> 4) & 0x3FF) as i32,
                _ => i32::from(FREQ_VALUE[b]),
            };
            if n > accum_bits {
                return Err(corrupt(t!("Lzfse.FreqTableTruncated")));
            }
            *x = value as u16;
            accum >>= n;
            accum_bits -= n;
        }
    }
    if !(accum_bits < 8 && pos == p.len()) {
        return Err(corrupt(t!("Lzfse.FreqTableSizeMismatch")));
    }
    Ok(())
}

// ---- FSE tables ----

#[derive(Clone, Copy, Default)]
struct Entry {
    k: i32,
    symbol: u8,
    delta: i32,
}

#[derive(Clone, Copy, Default)]
struct ValueEntry {
    total_bits: i32,
    value_bits: i32,
    delta: i32,
    vbase: i32,
}

fn build_decoder_table(n_states: usize, freq: &[u16]) -> Result<Vec<Entry>> {
    let mut t = vec![Entry::default(); n_states];
    let n_clz = (n_states as u32).leading_zeros() as i32;
    let (mut sum, mut idx) = (0usize, 0usize);
    for (i, &f) in freq.iter().enumerate() {
        let f = i32::from(f);
        if f == 0 {
            continue;
        }
        sum += f as usize;
        if sum > n_states {
            return Err(corrupt(t!("Lzfse.FreqExceedsStates")));
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        let j0 = ((2 * n_states as i32) >> k) - f;
        for j in 0..f {
            t[idx] = if j < j0 {
                Entry { k, symbol: i as u8, delta: ((f + j) << k) - n_states as i32 }
            } else {
                Entry { k: k - 1, symbol: i as u8, delta: (j - j0) << (k - 1) }
            };
            idx += 1;
        }
    }
    Ok(t)
}

fn build_value_table(n_states: usize, freq: &[u16], vbits: &[u8], vbase: &[i32]) -> Result<Vec<ValueEntry>> {
    let mut t = vec![ValueEntry::default(); n_states];
    let n_clz = (n_states as u32).leading_zeros() as i32;
    let (mut sum, mut idx) = (0usize, 0usize);
    for (i, &f) in freq.iter().enumerate() {
        let f = i32::from(f);
        if f == 0 {
            continue;
        }
        sum += f as usize;
        if sum > n_states {
            return Err(corrupt(t!("Lzfse.FreqExceedsStates")));
        }
        let k = (f as u32).leading_zeros() as i32 - n_clz;
        let j0 = ((2 * n_states as i32) >> k) - f;
        let vb = i32::from(vbits[i]);
        for j in 0..f {
            t[idx] = if j < j0 {
                ValueEntry { total_bits: k + vb, value_bits: vb, delta: ((f + j) << k) - n_states as i32, vbase: vbase[i] }
            } else {
                ValueEntry { total_bits: k - 1 + vb, value_bits: vb, delta: (j - j0) << (k - 1), vbase: vbase[i] }
            };
            idx += 1;
        }
    }
    Ok(t)
}

fn decode_symbol(state: &mut i64, table: &[Entry], bits: &mut BitReader<'_>) -> Result<u8> {
    if *state < 0 || *state >= table.len() as i64 {
        return Err(corrupt(t!("Lzfse.StateOutOfTable")));
    }
    let e = table[*state as usize];
    *state = i64::from(e.delta) + bits.pull(e.k)? as i64;
    Ok(e.symbol)
}

fn decode_value(state: &mut i64, table: &[ValueEntry], bits: &mut BitReader<'_>) -> Result<i64> {
    if *state < 0 || *state >= table.len() as i64 {
        return Err(corrupt(t!("Lzfse.StateOutOfTable")));
    }
    let e = table[*state as usize];
    let v = bits.pull(e.total_bits)? as u32;
    *state = i64::from(e.delta) + i64::from(v >> e.value_bits);
    Ok(i64::from(e.vbase) + i64::from(v & ((1u32 << e.value_bits) - 1)))
}

/// A 64-bit bit stream read backwards (the reference's fse_in_stream64).
struct BitReader<'a> {
    src: &'a [u8],
    start: i64,
    pos: i64,
    accum: u64,
    nbits: i32,
}

impl<'a> BitReader<'a> {
    fn new(src: &'a [u8], start: i64, end: i64, n: i64) -> Result<Self> {
        let mut pos = end;
        let (accum, nbits);
        if n != 0 {
            if pos - 8 < start {
                return Err(corrupt(t!("Lzfse.BitStreamInitFailed")));
            }
            pos -= 8;
            accum = u64_at(src, pos)?;
            nbits = (n + 64) as i32;
        } else {
            if pos - 7 < start {
                return Err(corrupt(t!("Lzfse.BitStreamInitFailed")));
            }
            pos -= 7;
            if pos + 7 > src.len() as i64 {
                return Err(corrupt(t!("Lzfse.UnexpectedEnd")));
            }
            let mut tmp = [0u8; 8];
            tmp[..7].copy_from_slice(&src[pos as usize..pos as usize + 7]);
            accum = u64::from_le_bytes(tmp);
            nbits = 56;
        }
        if !((56..64).contains(&nbits) && (accum >> nbits) == 0) {
            return Err(corrupt(t!("Lzfse.BitStreamStartInvalid")));
        }
        Ok(Self { src, start, pos, accum, nbits })
    }

    fn flush(&mut self) -> Result<()> {
        let nbits = (63 - self.nbits) & !7;
        if nbits == 0 {
            return Ok(());
        }
        let new_pos = self.pos - i64::from(nbits >> 3);
        if new_pos < self.start {
            return Err(corrupt(t!("Lzfse.BitStreamUnderflow")));
        }
        self.pos = new_pos;
        let incoming = u64_at(self.src, self.pos)?;
        self.accum = (self.accum << nbits) | (incoming & ((1u64 << nbits) - 1));
        self.nbits += nbits;
        Ok(())
    }

    fn pull(&mut self, n: i32) -> Result<u64> {
        if !(n >= 0 && n <= self.nbits) {
            return Err(corrupt(t!("Lzfse.BitStreamExhausted")));
        }
        self.nbits -= n;
        let result = if self.nbits >= 64 { 0 } else { self.accum >> self.nbits };
        self.accum = if self.nbits == 0 { 0 } else { self.accum & ((1u64 << self.nbits) - 1) };
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_lzvn_blocks() {
        let mut s = Vec::new();
        s.extend_from_slice(&MAGIC_RAW.to_le_bytes());
        s.extend_from_slice(&3u32.to_le_bytes());
        s.extend_from_slice(b"xyz");
        s.extend_from_slice(&MAGIC_LZVN.to_le_bytes());
        s.extend_from_slice(&6u32.to_le_bytes());
        let payload = [0xE3, b'a', b'b', b'c', 0x00, 0x03, 0x06, 0, 0, 0, 0, 0, 0, 0];
        s.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        s.extend_from_slice(&payload);
        s.extend_from_slice(&MAGIC_END.to_le_bytes());
        let mut out = [0u8; 9];
        assert_eq!(decode(&s, &mut out).unwrap(), 9);
        assert_eq!(&out, b"xyzabcabc");
        assert_eq!(declared_size(&s), 9);
        let mut small = [0u8; 8];
        assert!(decode(&s, &mut small).is_err());
    }
}
