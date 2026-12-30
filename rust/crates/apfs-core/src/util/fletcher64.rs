//! APFS object checksum (Apple File System Reference, "Checksum").

const MOD: u64 = 0xFFFF_FFFF;

/// Checksum of a block, excluding its first 8 bytes (the checksum field itself).
pub fn compute(block: &[u8]) -> u64 {
    let (mut sum1, mut sum2) = (0u64, 0u64);
    for (i, w) in block[8..].chunks_exact(4).enumerate() {
        sum1 += u64::from(u32::from_le_bytes(w.try_into().expect("chunk of 4")));
        sum2 += sum1;
        // Reduce periodically instead of every step; congruence is kept and 4096 words cannot overflow.
        if i & 0xFFF == 0xFFF {
            sum1 %= MOD;
            sum2 %= MOD;
        }
    }
    sum1 %= MOD;
    sum2 %= MOD;
    let c1 = MOD - ((sum1 + sum2) % MOD);
    let c2 = MOD - ((sum1 + c1) % MOD);
    (c2 << 32) | c1
}

pub fn verify(block: &[u8]) -> bool {
    block.len() >= 32 && u64::from_le_bytes(block[..8].try_into().expect("8 bytes")) == compute(block)
}

/// Writes the checksum into the first 8 bytes.
pub fn seal(block: &mut [u8]) {
    let c = compute(block);
    block[..8].copy_from_slice(&c.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_verify() {
        let mut b = vec![0u8; 4096];
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i * 7) as u8;
        }
        seal(&mut b);
        assert!(verify(&b));
        b[100] ^= 1;
        assert!(!verify(&b));
    }

    #[test]
    fn large_block_does_not_overflow() {
        let mut b = vec![0xFFu8; 65536];
        seal(&mut b);
        assert!(verify(&b));
    }
}
