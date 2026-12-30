//! LZVN decoder. The format follows lzvn_decode_base.c (BSD-3) of Apple's lzfse project (see THIRD_PARTY_NOTICES.md).
//! Source and destination bounds are checked for every opcode; corrupt data gives an error, never an overflow.

use crate::error::{ApfsError, Result};
use crate::t;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    SmlD,
    MedD,
    LrgD,
    PreD,
    SmlL,
    LrgL,
    SmlM,
    LrgM,
    Nop,
    Eos,
    Udef,
}

const fn op_of(op: u8) -> Op {
    let low3 = op & 7;
    let l = op >> 6;
    let mmm = (op >> 3) & 7;
    match op {
        0xF1..=0xFF => Op::SmlM,
        0xF0 => Op::LrgM,
        0xE1..=0xEF => Op::SmlL,
        0xE0 => Op::LrgL,
        0xD0..=0xDF => Op::Udef,
        0xA0..=0xBF => Op::MedD,
        0x70..=0x7F => Op::Udef,
        _ if low3 == 7 => Op::LrgD,
        _ if low3 == 6 && l == 0 => match mmm {
            0 => Op::Eos,
            1 | 2 => Op::Nop,
            _ => Op::Udef,
        },
        _ if low3 == 6 => Op::PreD,
        _ => Op::SmlD,
    }
}

const TABLE: [Op; 256] = {
    let mut t = [Op::Udef; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = op_of(i as u8);
        i += 1;
    }
    t
};

fn corrupt(detail: String) -> ApfsError {
    ApfsError::corrupt(detail)
}

fn need(src: &[u8], s: usize, n: usize) -> Result<()> {
    if s + n > src.len() { Err(corrupt(t!("Lzvn.OpcodeOutOfStream"))) } else { Ok(()) }
}

/// Decodes `src` into `dst` until end of stream (eos) or until `dst` is full. Returns the bytes written.
pub fn decode(src: &[u8], dst: &mut [u8]) -> Result<usize> {
    let (mut s, mut d) = (0usize, 0usize);
    let mut d_prev = 0usize;
    loop {
        if d == dst.len() {
            return Ok(d); // destination full (decmpfs blocks are decoded with their exact size)
        }
        if s >= src.len() {
            return Err(corrupt(t!("Lzvn.UnexpectedEnd")));
        }
        let op = src[s];
        let (mut l, mut m, mut dist) = (0usize, 0usize, d_prev);
        let len;
        match TABLE[op as usize] {
            Op::SmlD => {
                need(src, s, 2)?;
                l = (op >> 6) as usize;
                m = ((op >> 3) & 7) as usize + 3;
                dist = (((op & 7) as usize) << 8) | src[s + 1] as usize;
                len = 2;
            }
            Op::MedD => {
                need(src, s, 3)?;
                let w = u16::from_le_bytes([src[s + 1], src[s + 2]]) as usize;
                l = ((op >> 3) & 3) as usize;
                m = ((((op & 7) as usize) << 2) | (w & 3)) + 3;
                dist = w >> 2;
                len = 3;
            }
            Op::LrgD => {
                need(src, s, 3)?;
                l = (op >> 6) as usize;
                m = ((op >> 3) & 7) as usize + 3;
                dist = u16::from_le_bytes([src[s + 1], src[s + 2]]) as usize;
                len = 3;
            }
            Op::PreD => {
                l = (op >> 6) as usize;
                m = ((op >> 3) & 7) as usize + 3;
                len = 1;
            }
            Op::SmlL => {
                l = (op & 0xF) as usize;
                len = 1;
            }
            Op::LrgL => {
                need(src, s, 2)?;
                l = src[s + 1] as usize + 16;
                len = 2;
            }
            Op::SmlM => {
                m = (op & 0xF) as usize;
                len = 1;
            }
            Op::LrgM => {
                need(src, s, 2)?;
                m = src[s + 1] as usize + 16;
                len = 2;
            }
            Op::Nop => {
                s += 1;
                continue;
            }
            Op::Eos => return Ok(d),
            Op::Udef => return Err(corrupt(t!("Lzvn.UndefinedOpcode", op))),
        }
        s += len;

        // Literal bytes
        if l > 0 {
            if s + l > src.len() {
                return Err(corrupt(t!("Lzvn.LiteralsOutOfStream")));
            }
            let n = l.min(dst.len() - d);
            dst[d..d + n].copy_from_slice(&src[s..s + n]);
            d += n;
            s += l;
            if n < l {
                return Ok(d);
            }
        }

        // Match: a copy of earlier output; source and destination may overlap
        if m > 0 {
            if dist == 0 || dist > d {
                return Err(corrupt(t!("Lzvn.InvalidMatchDistance", dist)));
            }
            let n = m.min(dst.len() - d);
            for i in 0..n {
                dst[d + i] = dst[d + i - dist];
            }
            d += n;
            d_prev = dist;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_match_and_eos() {
        // SmlL 3 "abc", then SmlD L=0 M=3 D=3 (op 0b00_000_000 | D hi 0, next byte 3) → "abcabc", then eos 0x06
        let src = [0xE3, b'a', b'b', b'c', 0x00, 0x03, 0x06, 0, 0, 0, 0, 0, 0, 0];
        let mut dst = [0u8; 16];
        let n = decode(&src, &mut dst).unwrap();
        assert_eq!(&dst[..n], b"abcabc");
        let mut small = [0u8; 4];
        assert_eq!(decode(&src, &mut small).unwrap(), 4);
        assert_eq!(&small, b"abca");
        assert!(decode(&[0x00, 0x05], &mut dst).is_err()); // match before any output
        assert!(decode(&[0x70], &mut dst).is_err());
    }
}
