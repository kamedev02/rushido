//! APFS software encryption: AES-XTS, RFC 3394 key unwrap, the minimal DER parser of key records and the key chain
//! (container keybag → volume keybag → KEK → VEK).

mod der;
pub mod keys;
pub mod xts;

pub use keys::{VolumeCrypto, VolumeKey};

use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use zeroize::Zeroize;

/// RFC 3394 AES key unwrap. `None` when the integrity value (0xA6A6A6A6A6A6A6A6) does not match: wrong password or
/// corrupt data.
pub fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    const DEFAULT_IV: u64 = 0xA6A6_A6A6_A6A6_A6A6;
    if !matches!(kek.len(), 16 | 24 | 32) || wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return None;
    }
    let n = wrapped.len() / 8 - 1;
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().ok()?);
    let mut r = wrapped[8..].to_vec();
    let mut b = GenericArray::from([0u8; 16]);
    let mut step = |cipher: &dyn Fn(&mut aes::Block)| {
        for j in (0..=5).rev() {
            for i in (1..=n).rev() {
                let t = (n * j + i) as u64;
                b[..8].copy_from_slice(&(a ^ t).to_be_bytes());
                b[8..].copy_from_slice(&r[(i - 1) * 8..i * 8]);
                cipher(&mut b);
                a = u64::from_be_bytes(b[..8].try_into().expect("8"));
                r[(i - 1) * 8..i * 8].copy_from_slice(&b[8..]);
            }
        }
    };
    match kek.len() {
        16 => {
            let c = aes::Aes128::new(GenericArray::from_slice(kek));
            step(&|blk| c.decrypt_block(blk));
        }
        24 => {
            let c = aes::Aes192::new(GenericArray::from_slice(kek));
            step(&|blk| c.decrypt_block(blk));
        }
        _ => {
            let c = aes::Aes256::new(GenericArray::from_slice(kek));
            step(&|blk| c.decrypt_block(blk));
        }
    }
    b.as_mut_slice().zeroize();
    if a != DEFAULT_IV {
        r.zeroize();
        return None;
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 3394 §4.1 and §4.6.
    #[test]
    fn rfc3394_vectors() {
        let kek = hex("000102030405060708090A0B0C0D0E0F");
        let wrapped = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        assert_eq!(aes_key_unwrap(&kek, &wrapped).unwrap(), hex("00112233445566778899AABBCCDDEEFF"));
        let kek = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let wrapped = hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21");
        assert_eq!(
            aes_key_unwrap(&kek, &wrapped).unwrap(),
            hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
        );
        let mut bad = wrapped.clone();
        bad[5] ^= 1;
        assert!(aes_key_unwrap(&kek, &bad).is_none());
    }
}
