//! AES-XTS-128 (IEEE 1619). APFS encrypts data in 512-byte units; each unit's tweak is its 16-byte little-endian sector
//! number. The encrypting direction is used only by a write session on an encrypted volume.

use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};

use crate::error::{ApfsError, ErrorCode, Result};
use crate::{t, u};

pub const UNIT_SIZE: usize = 512;
const BLOCKS_PER_UNIT: usize = UNIT_SIZE / 16;

/// Key schedules are zeroised on drop (`aes` crate, `zeroize` feature).
pub struct AesXts {
    data_key: Aes128,
    tweak_key: Aes128,
}

impl AesXts {
    pub fn new(key1: &[u8], key2: &[u8]) -> Result<Self> {
        if key1.len() != 16 || key2.len() != 16 {
            return Err(ApfsError::new(ErrorCode::Unsupported, t!("Crypto.OnlyAesXts128")));
        }
        Ok(Self {
            data_key: Aes128::new(GenericArray::from_slice(key1)),
            tweak_key: Aes128::new(GenericArray::from_slice(key2)),
        })
    }

    /// Decrypts consecutive 512-byte units; the first unit's sector number is `first_sector`.
    pub fn decrypt_units(&self, data: &mut [u8], first_sector: u64) -> Result<()> {
        self.process(data, first_sector, false)
    }

    /// Encrypts consecutive 512-byte units; the first unit's sector number is `first_sector`.
    pub fn encrypt_units(&self, data: &mut [u8], first_sector: u64) -> Result<()> {
        self.process(data, first_sector, true)
    }

    fn process(&self, data: &mut [u8], first_sector: u64, encrypt: bool) -> Result<()> {
        if data.len() % UNIT_SIZE != 0 {
            return Err(ApfsError::new(ErrorCode::InvalidArgument, t!("Crypto.XtsLengthNotMultiple")));
        }
        let mut blocks = [GenericArray::default(); BLOCKS_PER_UNIT];
        let mut masks = [(0u64, 0u64); BLOCKS_PER_UNIT];
        for (u, unit) in data.chunks_exact_mut(UNIT_SIZE).enumerate() {
            let mut tw = GenericArray::default();
            tw[..8].copy_from_slice(&(first_sector.wrapping_add(u as u64)).to_le_bytes());
            self.tweak_key.encrypt_block(&mut tw);
            let mut lo = u64::from_le_bytes(tw[..8].try_into().expect("8"));
            let mut hi = u64::from_le_bytes(tw[8..].try_into().expect("8"));
            // 32 masks per unit: T, T·α, T·α², … (GF(2^128), little-endian)
            for (b, m) in masks.iter_mut().enumerate() {
                *m = (lo, hi);
                let chunk = &unit[b * 16..b * 16 + 16];
                let x0 = u64::from_le_bytes(chunk[..8].try_into().expect("8")) ^ lo;
                let x1 = u64::from_le_bytes(chunk[8..].try_into().expect("8")) ^ hi;
                blocks[b][..8].copy_from_slice(&x0.to_le_bytes());
                blocks[b][8..].copy_from_slice(&x1.to_le_bytes());
                let carry = hi >> 63;
                hi = (hi << 1) | (lo >> 63);
                lo = (lo << 1) ^ (0x87 & 0u64.wrapping_sub(carry));
            }
            if encrypt {
                self.data_key.encrypt_blocks(&mut blocks);
            } else {
                self.data_key.decrypt_blocks(&mut blocks);
            }
            for (b, (lo, hi)) in masks.iter().enumerate() {
                let y0 = u64::from_le_bytes(blocks[b][..8].try_into().expect("8")) ^ lo;
                let y1 = u64::from_le_bytes(blocks[b][8..].try_into().expect("8")) ^ hi;
                unit[b * 16..b * 16 + 8].copy_from_slice(&y0.to_le_bytes());
                unit[b * 16 + 8..b * 16 + 16].copy_from_slice(&y1.to_le_bytes());
            }
        }
        // the plain text copy must not stay in memory
        for b in blocks.iter_mut() {
            b.fill(0);
        }
        Ok(())
    }
}

/// Error for a crypto object used after its key was released.
pub(crate) fn released() -> ApfsError {
    ApfsError::new(ErrorCode::Encrypted, u!("Error.Encrypted"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IEEE 1619-2007 XTS-AES-128 test vector 1 (all-zero keys, sector 0).
    #[test]
    fn ieee_vector_1() {
        let xts = AesXts::new(&[0; 16], &[0; 16]).unwrap();
        let mut data = vec![0u8; 512];
        xts.encrypt_units(&mut data, 0).unwrap();
        let expect = "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e";
        let got: String = data[..32].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, expect);
        xts.decrypt_units(&mut data, 0).unwrap();
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn round_trip_many_units() {
        let xts = AesXts::new(&[1; 16], &[2; 16]).unwrap();
        let orig: Vec<u8> = (0..4096u32).map(|i| (i * 31) as u8).collect();
        let mut d = orig.clone();
        xts.encrypt_units(&mut d, 77).unwrap();
        assert_ne!(d, orig);
        xts.decrypt_units(&mut d, 77).unwrap();
        assert_eq!(d, orig);
        assert!(xts.decrypt_units(&mut d[..100], 0).is_err());
    }
}
