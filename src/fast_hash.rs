// Added in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Fast deterministic non-cryptographic hasher for internal integer-keyed
//! maps and sets (zero external dependencies).
//!
//! Only use [`FastHashMap`] / [`FastHashSet`] on trusted internal keys (such
//! as IR/HIR value IDs, block IDs, variable IDs, and decoded instruction
//! addresses), never on untrusted attacker-controlled strings where HashDoS
//! resistance is required.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

/// Multiplicative integer mixer (FxHash) with zero external dependencies.
#[derive(Default, Clone, Copy)]
pub struct FxHasher {
    hash: u64,
}

impl FxHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.hash = (self.hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.hash
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            self.mix(word);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            self.mix(u64::from(word));
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes([bytes[0], bytes[1]]);
            self.mix(u64::from(word));
            bytes = &bytes[2..];
        }
        if let Some(&last) = bytes.first() {
            self.mix(u64::from(last));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.mix(i as u64);
        self.mix((i >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_i8(&mut self, i: i8) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_i16(&mut self, i: i16) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_i32(&mut self, i: i32) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_i64(&mut self, i: i64) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_i128(&mut self, i: i128) {
        self.write_u128(i as u128);
    }

    #[inline]
    fn write_isize(&mut self, i: isize) {
        self.mix(i as u64);
    }
}

pub type FastBuildHasher = BuildHasherDefault<FxHasher>;
pub type FastHashMap<K, V> = HashMap<K, V, FastBuildHasher>;
pub type FastHashSet<T> = HashSet<T, FastBuildHasher>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_hash_is_deterministic_and_handles_integers_and_bytes() {
        let mut map: FastHashMap<u64, u32> = FastHashMap::default();
        for i in 0..1024_u64 {
            assert_eq!(map.insert(0x0001_4000_0000 + i * 4, i as u32), None);
        }
        assert_eq!(map.len(), 1024);
        for i in 0..1024_u64 {
            assert_eq!(map.get(&(0x0001_4000_0000 + i * 4)), Some(&(i as u32)));
        }

        let mut set: FastHashSet<(u32, u16)> = FastHashSet::default();
        for i in 0..256_u32 {
            assert!(set.insert((i, (i & 0xff) as u16)));
        }
        assert_eq!(set.len(), 256);

        let mut h1 = FxHasher::default();
        let mut h2 = FxHasher::default();
        h1.write(b"abc1234567890");
        h2.write(b"abc1234567890");
        assert_eq!(h1.finish(), h2.finish());
        assert_ne!(h1.finish(), 0);
    }
}
