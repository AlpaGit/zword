// Added in the AlpaGit/zword fork. See "About this fork" in README.md.
//! Generation 10. Only the returned IR owns storage. Build each quarter in
//! place, with no operand lists or decoded instructions kept as scratch.

use super::*;
use crate::ir::{X86Crypto, x86_core};

pub(super) fn lift(i: &Instruction) -> Option<Vec<Effect>> {
    match i.encoding() {
        EncodingKind::Legacy => legacy(i),
        EncodingKind::VEX => masks(i),
        EncodingKind::EVEX => evex(i),
        _ => None,
    }
}

fn legacy(i: &Instruction) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let operation = match i.mnemonic() {
        Adcx => return x86_core::lift_carry(i, BinaryOp::Add, FlagRule::X86Adcx),
        Adox => return x86_core::lift_carry(i, BinaryOp::Add, FlagRule::X86Adox),
        Aesenc => X86Crypto::AesEnc,
        Aesenclast => X86Crypto::AesEncLast,
        Aesdec => X86Crypto::AesDec,
        Aesdeclast => X86Crypto::AesDecLast,
        Aesimc => X86Crypto::AesImc,
        Aeskeygenassist => X86Crypto::AesKeygenAssist,
        Sha1msg1 => X86Crypto::Sha1Msg1,
        Sha1msg2 => X86Crypto::Sha1Msg2,
        Sha1nexte => X86Crypto::Sha1NextE,
        Sha1rnds4 => X86Crypto::Sha1Rounds4,
        Sha256msg1 => X86Crypto::Sha256Msg1,
        Sha256msg2 => X86Crypto::Sha256Msg2,
        Sha256rnds2 => X86Crypto::Sha256Rounds2,
        _ => return None,
    };
    let (dst, 1) = evex_vec_reg(i, 0)? else {
        return None;
    };
    let src = quarter(i, 1, 0)?;
    // The intrinsic owns its operands. Only SHA256RNDS2 has an implicit input.
    let operands = match operation {
        X86Crypto::AesImc => vec![src],
        X86Crypto::AesKeygenAssist => vec![src, imm8_val(imm8(i, 2)?)],
        X86Crypto::Sha1Rounds4 => vec![read_xmm(dst), src, imm8_val(imm8(i, 2)?)],
        X86Crypto::Sha256Rounds2 => vec![
            read_xmm(dst),
            src,
            read(Location::Register {
                slice: xmm_slice(0, 0, 64),
            }),
        ],
        _ => vec![read_xmm(dst), src],
    };
    Some(vec![write_xmm(
        dst,
        intrinsic(X86IntrinsicOp::Crypto { operation }, operands),
    )])
}

fn masks(i: &Instruction) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let bits = match i.mnemonic() {
        Kortestb | Kxnorb => 8,
        Kortestw | Kxnorw => 16,
        Kortestd | Kxnord => 32,
        Kortestq | Kxnorq => 64,
        _ => return None,
    };
    let source = |op| Some(read_k_masked(k_reg(i, op)?, bits));
    if i.op_count() == 2 {
        return Some(vec![Effect::Flags {
            op: BinaryOp::Or,
            rule: FlagRule::X86Kortest,
            left: source(0)?,
            right: source(1)?,
            bits: u16::from(bits),
        }]);
    }
    let xor = binary(BinaryOp::Xor, source(1)?, source(2)?, 64);
    let active = Value::Constant {
        value: u64::MAX >> (64 - bits),
        bits: 64,
    };
    Some(vec![write_loc(
        k_loc(k_reg(i, 0)?),
        binary(BinaryOp::Xor, xor, active, 64),
        false,
    )])
}

// A memory broadcast reads the one encoded scalar at the original address.
// Other memory inputs cover consecutive, disjoint 16-byte chunks.
fn quarter(i: &Instruction, op: u32, q: usize) -> Option<Value> {
    if i.op_kind(op) == OpKind::Memory {
        if i.is_broadcast() {
            let lane = u8::try_from(i.memory_size().size() * 8).ok()?;
            if !matches!(lane, 32 | 64) {
                return None;
            }
            return Some(intrinsic(
                X86IntrinsicOp::Broadcast { lane, float: false },
                vec![read(mem_loc(i, u16::from(lane), 0)?)],
            ));
        }
        if q >= i.memory_size().size() / 16 {
            return None;
        }
        return Some(read(mem_loc(i, 128, i64::try_from(q).ok()? * 16)?));
    }
    let (src, n) = evex_vec_reg(i, op)?;
    (q < n).then(|| read_evex_quarter(src, q))
}

// All reads refer to the pre-instruction state, even for an aliased source.
// The four effects belong to InstructionIr and must outlive the decoder.
fn vector(
    i: &Instruction,
    lane: u8,
    mut compute: impl FnMut(usize) -> Option<Value>,
) -> Option<Vec<Effect>> {
    let (dst, n) = evex_vec_reg(i, 0)?;
    let mut effects = Vec::with_capacity(4);
    for q in 0..4 {
        let v = if q >= n {
            Value::Constant {
                value: 0,
                bits: 128,
            }
        } else {
            let value = compute(q)?;
            if i.has_op_mask() {
                let mut mask = read(k_loc(i.op_mask().number()));
                if q != 0 {
                    let shift = u64::try_from(q).ok()? * (128 / u64::from(lane));
                    mask = binary(
                        BinaryOp::ShiftRight,
                        mask,
                        Value::Constant {
                            value: shift,
                            bits: 64,
                        },
                        64,
                    );
                }
                let zeroing = i.zeroing_masking();
                // Only merging reads the old destination for inactive elements.
                let args = if zeroing {
                    vec![mask, value]
                } else {
                    vec![mask, read_evex_quarter(dst, q), value]
                };
                intrinsic(X86IntrinsicOp::OpmaskBlend { lane, zeroing }, args)
            } else {
                value
            }
        };
        effects.push(write_evex_quarter(dst, q, v));
    }
    Some(effects)
}

fn evex(i: &Instruction) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    if i.rounding_control() != RoundingControl::None
        || i.suppress_all_exceptions()
        || ((i.has_op_mask()
            || i.memory_base().is_gpr32()
            || i.memory_index().is_gpr32()
            || (i.memory_base() == Register::None
                && i.memory_index() == Register::None
                && i.memory_displ_size() == 4))
            && (0..i.op_count()).any(|op| i.op_kind(op) == OpKind::Memory))
    {
        // A whole-vector access would touch masked-off memory.
        // Splitting a 32-bit effective address can wrap a later quarter
        // at 4 GiB instead of advancing the original linear address.
        return None;
    }
    match i.mnemonic() {
        Vmovq => scalar_move(i, 64),
        Vmovd => scalar_move(i, 32),
        Vpmovb2m | Vptestmb | Vpcmpb | Vpcmpub => byte_mask(i),
        Vpcompressb | Vpcompressw => compress(i, if i.mnemonic() == Vpcompressb { 8 } else { 16 }),
        Vpermb | Vpermi2b | Vpermt2b => lookup(i, 8),
        Vpermi2d | Vpermt2d => lookup(i, 32),
        Vpermi2q | Vpermt2q => lookup(i, 64),
        Vpmovsxbd | Vpmovzxbd => widen_bytes(i, 32, i.mnemonic() == Vpmovsxbd),
        Vpmovsxbq | Vpmovzxbq => widen_bytes(i, 64, i.mnemonic() == Vpmovsxbq),
        Vpmovsxbw | Vpmovzxbw => widen_bytes(i, 16, i.mnemonic() == Vpmovsxbw),
        Vpmovqd if i.op0_kind() == OpKind::Memory => narrow_store(i),
        Vextracti32x4 | Vextractf32x4 => extract(i, 1, 32),
        Vextracti64x4 | Vextractf64x4 => extract(i, 2, 64),
        Vshufi64x2 => shuffle_blocks(i),
        Vpopcntb | Vpopcntw | Vpopcntd | Vpopcntq => {
            let lane = match i.mnemonic() {
                Vpopcntb => 8,
                Vpopcntw => 16,
                Vpopcntd => 32,
                _ => 64,
            };
            vector(i, lane, |q| {
                Some(intrinsic(
                    X86IntrinsicOp::Population { lane },
                    vec![quarter(i, 1, q)?],
                ))
            })
        }
        Vpsubusb | Vpmaddwd => {
            let (lanes, lane) = integer_lane_op(i.mnemonic())?;
            let result_lane = if i.mnemonic() == Vpmaddwd { 32 } else { 8 };
            vector(i, result_lane, |q| {
                Some(intrinsic(
                    X86IntrinsicOp::Lanes { lanes, lane },
                    vec![quarter(i, 1, q)?, quarter(i, 2, q)?],
                ))
            })
        }
        Vpternlogd | Vpternlogq => {
            let lane = if i.mnemonic() == Vpternlogd { 32 } else { 64 };
            vector(i, lane, |q| {
                Some(intrinsic(
                    X86IntrinsicOp::Ternary { lane },
                    vec![
                        quarter(i, 0, q)?,
                        quarter(i, 1, q)?,
                        quarter(i, 2, q)?,
                        imm8_val(imm8(i, 3)?),
                    ],
                ))
            })
        }
        Vpalignr | Vshufps | Vpclmulqdq | Vgf2p8affineqb => {
            let (op, lane) = match i.mnemonic() {
                Vpalignr => (X86IntrinsicOp::AlignRight, 8),
                Vshufps => (X86IntrinsicOp::ShuffleFloat { lane: 32 }, 32),
                Vpclmulqdq => (X86IntrinsicOp::CarrylessMultiply, 64),
                _ => (X86IntrinsicOp::AffineBytes, 8),
            };
            vector(i, lane, |q| {
                Some(intrinsic(
                    op,
                    vec![quarter(i, 1, q)?, quarter(i, 2, q)?, imm8_val(imm8(i, 3)?)],
                ))
            })
        }
        _ => None,
    }
}

fn scalar_move(i: &Instruction, bits: u8) -> Option<Vec<Effect>> {
    let loc = |op| match i.op_kind(op) {
        OpKind::Memory => mem_loc(i, u16::from(bits), 0),
        OpKind::Register => {
            let r = i.op_register(op);
            let slice = if r.is_xmm() {
                xmm_slice(r.number(), 0, bits)
            } else {
                register_slice(r)?
            };
            (slice.bits == bits).then_some(Location::Register { slice })
        }
        _ => None,
    };
    if i.op0_register().is_xmm() {
        return vector(i, bits, |_| Some(zext(read(loc(1)?), 128)));
    }
    let dst = loc(0)?;
    let clear = zero_extends(&dst);
    Some(vec![write_loc(dst, read(loc(1)?), clear)])
}

fn byte_mask(i: &Instruction) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let dst = k_reg(i, 0)?;
    let (_, n) = evex_vec_reg(i, 1)?;
    if matches!(i.mnemonic(), Vpcmpb | Vpcmpub) && !i.has_op_mask() {
        return None;
    }
    let part = |q| {
        // Each operand list is part of the resulting IR. The 16-bit masks
        // pack directly into the k root without temporary comparison vectors.
        let a = quarter(i, 1, q)?;
        let v = match i.mnemonic() {
            Vpmovb2m => intrinsic(X86IntrinsicOp::MoveMask { lane: 8 }, vec![a]),
            Vptestmb => intrinsic(X86IntrinsicOp::TestBytes, vec![a, quarter(i, 2, q)?]),
            _ => intrinsic(
                X86IntrinsicOp::CompareBytes {
                    signed: i.mnemonic() == Vpcmpb,
                },
                vec![a, quarter(i, 2, q)?, imm8_val(imm8(i, 3)?)],
            ),
        };
        Some(zext(v, 64))
    };
    let mut result = part(0)?;
    for q in 1..n {
        let shift = Value::Constant {
            value: u64::try_from(q * 16).ok()?,
            bits: 64,
        };
        let high = binary(BinaryOp::ShiftLeft, part(q)?, shift, 64);
        result = binary(BinaryOp::Or, result, high, 64);
    }
    // A writemask on a mask destination always zeroes the inactive bits.
    if i.has_op_mask() {
        result = binary(BinaryOp::And, result, read(k_loc(i.op_mask().number())), 64);
    }
    Some(vec![write_loc(k_loc(dst), result, false)])
}

fn compress(i: &Instruction, lane: u8) -> Option<Vec<Effect>> {
    let (dst, n) = evex_vec_reg(i, 0)?;
    let (src, m) = evex_vec_reg(i, 1)?;
    if n != m {
        return None;
    }
    if !i.has_op_mask() {
        return vector(i, lane, |q| Some(read_evex_quarter(src, q)));
    }
    let quarters = u8::try_from(n).ok()?;
    let zeroing = i.zeroing_masking();
    // Compression masks source elements, so destination merging starts
    // at popcount(mask) rather than at clear mask bit positions.
    let mut effects = Vec::with_capacity(4);
    for quarter in 0..4 {
        let q = usize::from(quarter);
        let value = if q < n {
            let op = X86IntrinsicOp::Compress {
                lane,
                quarters,
                quarter,
                zeroing,
            };
            // Each IR result owns its full rank inputs, even across quarters.
            let mut args = Vec::with_capacity(op.operand_bits().len());
            args.push(read(k_loc(i.op_mask().number())));
            if !zeroing {
                args.push(read_evex_quarter(dst, q));
            }
            args.extend((0..n).map(|p| read_evex_quarter(src, p)));
            intrinsic(op, args)
        } else {
            Value::Constant {
                value: 0,
                bits: 128,
            }
        };
        effects.push(write_evex_quarter(dst, q, value));
    }
    Some(effects)
}

fn lookup(i: &Instruction, lane: u8) -> Option<Vec<Effect>> {
    use Mnemonic::*;
    let (dst, n) = evex_vec_reg(i, 0)?;
    let (a, _) = evex_vec_reg(i, 1)?;
    let (b, _) = evex_vec_reg(i, 2)?;
    // VPERMI2 reads indices from the old destination, VPERMT2 reads
    // the first table there. Neither limits the lookup to a quarter.
    let (indices, first) = match i.mnemonic() {
        Vpermb => (a, None),
        Vpermi2b | Vpermi2d | Vpermi2q => (dst, Some(a)),
        _ => (a, Some(dst)),
    };
    let op = X86IntrinsicOp::Lookup {
        lane,
        quarters: u8::try_from(n).ok()?,
        two: first.is_some(),
    };
    vector(i, lane, |q| {
        // Populate the owned SSA inputs directly in table order.
        let mut args = Vec::with_capacity(op.operand_bits().len());
        args.push(read_evex_quarter(indices, q));
        for table in first.into_iter().chain([b]) {
            args.extend((0..n).map(|p| read_evex_quarter(table, p)));
        }
        Some(intrinsic(op, args))
    })
}

fn widen_bytes(i: &Instruction, to: u8, signed: bool) -> Option<Vec<Effect>> {
    let bits = 128 / (to / 8);
    vector(i, to, |q| {
        let offset = q * usize::from(bits);
        let loc = if i.op1_kind() == OpKind::Memory {
            mem_loc(i, u16::from(bits), i64::try_from(offset / 8).ok()?)?
        } else {
            let (src, n) = evex_vec_reg(i, 1)?;
            if offset >= n * 128 {
                return None;
            }
            let mut slice = xmm_slice(src, u8::try_from(offset % 128).ok()?, bits);
            if offset >= 128 {
                slice.root = YMMH_ROOTS[src].into();
            }
            Location::Register { slice }
        };
        Some(intrinsic(
            X86IntrinsicOp::Extend {
                signed,
                from: 8,
                to,
            },
            vec![read(loc)],
        ))
    })
}

fn narrow_store(i: &Instruction) -> Option<Vec<Effect>> {
    let (src, 4) = evex_vec_reg(i, 1)? else {
        return None;
    };
    let address = effective_address_with_absolute(i, true)?;
    if address.segment.is_some() {
        return None;
    }
    // SHUFPS 88h concatenates even dwords, the low halves of four qwords.
    let pair = |q| {
        intrinsic(
            X86IntrinsicOp::ShuffleFloat { lane: 32 },
            vec![
                read_evex_quarter(src, q),
                read_evex_quarter(src, q + 1),
                imm8_val(0x88),
            ],
        )
    };
    // StorePair owns the second half and commits a single memory state.
    Some(vec![Effect::StorePair {
        address,
        element_bits: 128,
        first: pair(0),
        second: Box::new(pair(2)),
    }])
}

fn extract(i: &Instruction, width: usize, lane: u8) -> Option<Vec<Effect>> {
    let (src, n) = evex_vec_reg(i, 1)?;
    let base = (usize::from(imm8(i, 2)?) & (n / width - 1)) * width;
    vector(i, lane, |q| Some(read_evex_quarter(src, base + q)))
}

fn shuffle_blocks(i: &Instruction) -> Option<Vec<Effect>> {
    let (_, n) = evex_vec_reg(i, 0)?;
    let (a, _) = evex_vec_reg(i, 1)?;
    let (b, _) = evex_vec_reg(i, 2)?;
    let select = usize::from(imm8(i, 3)?);
    let stride = if n == 4 { 2 } else { 1 };
    vector(i, 64, |q| {
        let source = if q < n / 2 { a } else { b };
        Some(read_evex_quarter(
            source,
            (select >> (stride * q)) & (n - 1),
        ))
    })
}
