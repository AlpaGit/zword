// Added in the AlpaGit/zword fork. See "About this fork" in README.md.
//! Intel SDM volume 2, AES-NI and SHA instructions. Word zero is the
//! low dword. SHA-1 consumes its message words in the opposite order.

use crate::ir::aes_round::{S_BOXES, aes_mix_columns, aes_shift_sub};
use serde::{Deserialize, Serialize};

// Copied as a small opcode in both the IR and the HIR.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum X86Crypto {
    AesEnc,
    AesEncLast,
    AesDec,
    AesDecLast,
    AesImc,
    AesKeygenAssist,
    Sha1Msg1,
    Sha1Msg2,
    Sha1NextE,
    Sha1Rounds4,
    Sha256Msg1,
    Sha256Msg2,
    Sha256Rounds2,
}

impl X86Crypto {
    pub(super) fn widths(self) -> &'static [u16] {
        match self {
            Self::AesImc => &[128],
            Self::AesKeygenAssist => &[128, 8],
            Self::Sha1Rounds4 => &[128, 128, 8],
            Self::Sha256Rounds2 => &[128, 128, 64],
            _ => &[128, 128],
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::AesEnc => "_mm_aesenc_si128",
            Self::AesEncLast => "_mm_aesenclast_si128",
            Self::AesDec => "_mm_aesdec_si128",
            Self::AesDecLast => "_mm_aesdeclast_si128",
            Self::AesImc => "_mm_aesimc_si128",
            Self::AesKeygenAssist => "_mm_aeskeygenassist_si128",
            Self::Sha1Msg1 => "_mm_sha1msg1_epu32",
            Self::Sha1Msg2 => "_mm_sha1msg2_epu32",
            Self::Sha1NextE => "_mm_sha1nexte_epu32",
            Self::Sha1Rounds4 => "_mm_sha1rnds4_epu32",
            Self::Sha256Msg1 => "_mm_sha256msg1_epu32",
            Self::Sha256Msg2 => "_mm_sha256msg2_epu32",
            Self::Sha256Rounds2 => "_mm_sha256rnds2_epu32",
        }
    }

    pub(super) fn evaluate(self, operands: &[u128]) -> Option<u128> {
        use X86Crypto::*;
        let a = *operands.first()?;
        let b = || operands.get(1).copied();
        let x = words(a);
        let y = || b().map(words);
        Some(match self {
            AesEnc | AesEncLast | AesDec | AesDecLast => {
                let inverse = matches!(self, AesDec | AesDecLast);
                let mut bytes = aes_shift_sub(a.to_le_bytes(), inverse);
                if matches!(self, AesEnc | AesDec) {
                    bytes = aes_mix_columns(bytes, inverse);
                }
                u128::from_le_bytes(bytes) ^ b()?
            }
            AesImc => u128::from_le_bytes(aes_mix_columns(a.to_le_bytes(), true)),
            AesKeygenAssist => {
                let sub = |v: u32| {
                    u32::from_le_bytes(v.to_le_bytes().map(|byte| S_BOXES.0[usize::from(byte)]))
                };
                let (l, h) = (sub(x[1]), sub(x[3]));
                let rcon = u32::from(u8::try_from(b()?).ok()?);
                pack([l, l.rotate_right(8) ^ rcon, h, h.rotate_right(8) ^ rcon])
            }
            Sha1Msg1 => a ^ ((a << 64) | (b()? >> 64)),
            Sha1Msg2 => {
                let y = y()?;
                let w16 = (x[3] ^ y[2]).rotate_left(1);
                pack([
                    (x[0] ^ w16).rotate_left(1),
                    (x[1] ^ y[0]).rotate_left(1),
                    (x[2] ^ y[1]).rotate_left(1),
                    w16,
                ])
            }
            Sha1NextE => {
                let mut out = y()?;
                out[3] = out[3].wrapping_add(x[3].rotate_left(30));
                pack(out)
            }
            Sha1Rounds4 => sha1_rounds(x, y()?, *operands.get(2)? & 3),
            Sha256Msg1 => {
                let add = |v: u32, z: u32| {
                    v.wrapping_add(z.rotate_right(7) ^ z.rotate_right(18) ^ (z >> 3))
                };
                pack([
                    add(x[0], x[1]),
                    add(x[1], x[2]),
                    add(x[2], x[3]),
                    add(x[3], y()?[0]),
                ])
            }
            Sha256Msg2 => {
                let y = y()?;
                let add = |v: u32, z: u32| {
                    v.wrapping_add(z.rotate_right(17) ^ z.rotate_right(19) ^ (z >> 10))
                };
                let (l, h) = (add(x[0], y[2]), add(x[1], y[3]));
                pack([l, h, add(x[2], l), add(x[3], h)])
            }
            Sha256Rounds2 => sha256_rounds(x, y()?, words(*operands.get(2)?)),
        })
    }
}

fn words(value: u128) -> [u32; 4] {
    let bytes = value.to_le_bytes();
    std::array::from_fn(|i| u32::from_le_bytes(std::array::from_fn(|j| bytes[4 * i + j])))
}
fn pack([a, b, c, d]: [u32; 4]) -> u128 {
    u128::from(a) | (u128::from(b) << 32) | (u128::from(c) << 64) | (u128::from(d) << 96)
}

fn sha1_rounds([mut d, mut c, mut b, mut a]: [u32; 4], message: [u32; 4], group: u128) -> u128 {
    // The top message word already includes the incoming E.
    let mut e = 0;
    for w in message.into_iter().rev() {
        let (f, k) = match group {
            0 => ((b & c) ^ (!b & d), 0x5a827999),
            1 => (b ^ c ^ d, 0x6ed9eba1),
            2 => ((b & c) ^ (b & d) ^ (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(w)
            .wrapping_add(k);
        (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
    }
    pack([d, c, b, a])
}

fn sha256_rounds(
    [mut h, mut g, mut d, mut c]: [u32; 4],
    [mut f, mut e, mut b, mut a]: [u32; 4],
    wk: [u32; 4],
) -> u128 {
    for w in [wk[0], wk[1]] {
        let t1 = h
            .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
            .wrapping_add((e & f) ^ (!e & g))
            .wrapping_add(w);
        let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
            .wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (a, b, c, d, e, f, g, h) = (t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g);
    }
    pack([f, e, b, a])
}
