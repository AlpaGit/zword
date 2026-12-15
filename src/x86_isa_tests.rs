// Added in the AlpaGit/zword fork. See "About this fork" in README.md.
use super::*;
use crate::decompile::eval::{Machine, V, initial_register, run_ir};
use crate::ir::lift_function_for_profile;
use crate::ssa::{SsaStatus, Variable, build_ssa};

#[test]
fn sha_implicit_input_is_in_ssa_only_with_the_new_lift() {
    let graph = graph_from_insns(
        "elf",
        &[(&[0x0f, 0x38, 0xcb, 0xca], "next"), (&[0xc3], "return")],
    );
    let selected = profile::for_graph(profile::current(), &graph);
    let low = selected.id & !profile::GENERATION_FIELD;
    for generation in 0..10u128 {
        let archived = profile::profile(low | (1 << 127) | (generation << 115)).unwrap();
        assert_eq!(lift_function_for_profile(&graph, archived).opaque_count, 1);
    }
    let ir = lift_function_for_profile(&graph, selected);
    let ssa = build_ssa(&ir);
    let binding = &ssa.blocks[0].instructions[0].effects[0];
    let registers = |ids: &[crate::ssa::DefinitionId]| {
        let mut names = ids
            .iter()
            .map(|&id| match &ssa.definitions[id as usize].variable {
                Variable::Register { root } => root.as_str(),
                _ => panic!(),
            })
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    };
    assert_eq!(registers(&binding.reads), ["xmm0", "xmm1", "xmm2"]);
    assert_eq!(registers(&binding.writes), ["xmm1"]);
}

#[test]
fn extended_body_cannot_prove_the_width_of_a_returned_temporary() {
    // KORTESTQ followed by SETZ AL preserves the unrelated high 56 bits.
    // Even a closed local computation cannot declare those bits an ABI result.
    let graph = graph_from_insns(
        "elf",
        &[
            (&[0xb8, 0x80, 0x80, 0x80, 0x80], "next"),
            (&[0xc4, 0xe1, 0xf8, 0x98, 0xc0], "next"),
            (&[0x0f, 0x94, 0xc0], "next"),
            (&[0xc3], "return"),
        ],
    );
    let out = pipeline::run(&graph, &pipeline::Context::current());
    assert_eq!(out.ir.exact_count, 4);
    assert_eq!(
        out.decompilation.status,
        crate::decompile::DecompilationStatus::Partial
    );
    assert!(out.decompilation.unknowns.iter().any(|u| {
        u.address == Some(graph.entry) && u.reason.contains("result register set uncertain")
    }));
}

#[test]
fn register_only_helper_preserves_the_computed_exit_quarters() {
    let graph = graph_from_insns(
        "elf",
        &[
            (&[0x62, 0xf2, 0x65, 0x48, 0x8d, 0xd0], "next"),
            (&[0xc3], "return"),
        ],
    );
    let out = pipeline::run(&graph, &pipeline::Context::current());
    let text = out.decompilation.text();
    assert_eq!(
        out.decompilation.status,
        crate::decompile::DecompilationStatus::Partial
    );
    for root in ["xmm2", "ymmh2", "zmm2_2", "zmm3_2"] {
        assert!(
            text.contains(&format!("__register_at_exit(\"{root}\",")),
            "{text}"
        );
    }
    assert!(text.contains("__lookup_epi8("), "{text}");
}

#[test]
fn independent_carry_chains() {
    for (prefix, overflow) in [(0x66, false), (0xf3, true)] {
        let m = execute(&[prefix, 0x48, 0x0f, 0x38, 0xf6, 0xf1]);
        let V::Flags(mut f) = Machine::new(17).variable(&Variable::Flags) else {
            panic!()
        };
        let bit = if overflow { &mut f.of } else { &mut f.cf };
        let sum = input("rsi") + input("rcx") + u128::from(bit.unwrap());
        *bit = Some(sum >> 64 != 0);
        assert_eq!(m.register("rsi"), Some(sum & u128::from(u64::MAX)));
        assert_eq!(m.variable(&Variable::Flags), V::Flags(f));
    }
}

#[test]
fn shuffle_halves_and_words() {
    let m = execute(&[0x62, 0xf3, 0xfd, 0x48, 0x43, 0xd1, 0xe4]);
    for (dst, src) in [
        ("xmm2", "xmm0"),
        ("ymmh2", "ymmh0"),
        ("zmm2_2", "zmm2_1"),
        ("zmm3_2", "zmm3_1"),
    ] {
        assert_eq!(m.register(dst), Some(input(src)));
    }
    let m = execute(&[0x62, 0xf1, 0x7c, 0x48, 0xc6, 0xc1, 0xb1]);
    let a = input("xmm0");
    let b = input("xmm1");
    assert_eq!(
        m.register("xmm0"),
        Some(
            ((a >> 32) & 0xffffffff)
                | ((a & 0xffffffff) << 32)
                | (((b >> 96) & 0xffffffff) << 64)
                | ((b >> 64) << 96)
        )
    );
}

#[test]
fn narrowing_store_and_signed_loads() {
    let m = execute(&[0x62, 0xb2, 0x7e, 0x48, 0x35, 0x0c, 0xb6]);
    let a = (input("rsi") + input("r14") * 4) as u64;
    for (i, s) in ["xmm1", "ymmh1", "zmm2_1", "zmm3_1"].iter().enumerate() {
        let z = input(s);
        assert_eq!(
            m.load(a + 8 * i as u64, 64),
            Some((z & 0xffffffff) | (((z >> 64) & 0xffffffff) << 32))
        );
    }
    for (op, width) in [(0x20, 16), (0x21, 32), (0x22, 64)] {
        let m = execute(&[0x62, 0xf2, 0x7d, 0x48, op, 0x08]);
        let b = Machine::new(17)
            .load(input("rax") as u64 + (512 / width) - 1, 8)
            .unwrap();
        let mask = (1u128 << width) - 1;
        assert_eq!(
            m.register("zmm3_1").unwrap() >> (128 - width),
            (b as i8 as u128) & mask
        );
    }
}

// Expected values from Intel intrinsics on a SHA-NI, AES-NI and AVX-512 host.
fn hardware(bytes: &[u8], args: &[u128], expected: u128) {
    let graph = graph_from_insns("elf", &[(bytes, "next"), (&[0xc3], "return")]);
    let ir = lift_function_for_profile(&graph, profile::for_graph(profile::current(), &graph));
    let first = &ir.blocks[0].instructions[0];
    assert_eq!(first.status, LiftStatus::Exact, "{bytes:x?}");
    assert_eq!(build_ssa(&ir).status, SsaStatus::Complete);
    let Effect::Write {
        value: Value::X86Intrinsic { op, operands },
        ..
    } = &first.effects[0]
    else {
        panic!("{first:?}")
    };
    assert_eq!(operands.len(), args.len());
    assert_eq!(
        crate::ir::x86_intrinsic::evaluate(*op, args),
        Some(expected),
        "{bytes:x?}"
    );
}

const A: u128 = 0x0123456789abcdef76543210fedcba98;
const B: u128 = 0xfedcba98765432101122334455667788;
const C: u128 = 0x13839dbe7abcd123abcdef43016789ab;

#[test]
fn aes_rounds_and_key_schedule() {
    for (code, v) in [
        (0xdc, 0xeb1f0b0994ba98b9a2cf498a2643ad7f),
        (0xdd, 0x59fc4e1d4ed25ccfaa048e8e290454ce),
        (0xde, 0x76a748e285b1ddb39d1975c9a348eb47),
        (0xdf, 0xf2213a927fc79371e310f3385a681f6a),
    ] {
        hardware(&[0x66, 0x0f, 0x38, code, 0xc1], &[A, B], v);
    }
    hardware(
        &[0x66, 0x0f, 0x38, 0xdb, 0xc1],
        &[B],
        0x39937dd7b11bf55f6195cb7b8a632b0e,
    );
    hardware(
        &[0x66, 0x0f, 0x3a, 0xdf, 0xc1, 0x87],
        &[B, 0x87],
        0x46bb8673bb86f4461b8293448293c31b,
    );
    let m = execute(&[0x66, 0x0f, 0x38, 0xdc, 0xc1]);
    assert_eq!(m.register("ymmh0"), Some(input("ymmh0")));
}

#[test]
fn sha_schedule_and_rounds() {
    for (code, v) in [
        (0xc9, 0x77777777777777778888888888888888),
        (0xca, 0xeeeeeeee3113fd5746648b302064a8ec),
        (0xc8, 0xbf258bf1765432101122334455667788),
        (0xcc, 0x89075caea92bbc5db3b1fe5c217eee4b),
        (0xcd, 0x27141add30411fb9407509ab9e345b84),
    ] {
        hardware(&[0x0f, 0x38, code, 0xca], &[A, B], v);
    }
    for (i, v) in [
        0x190a7da0d9eb8ea1b26b0f7c7d0704c8,
        0x9061843cd71e9893f85edb1924d0a620,
        0xde8106d0c45a475a639abea32c4f77bb,
        0x6c8cc768e2a39cb6eb87c2517bb2dbad,
    ]
    .into_iter()
    .enumerate()
    {
        hardware(&[0x0f, 0x3a, 0xcc, 0xca, i as u8], &[A, B, i as u128], v);
    }
    hardware(
        &[0x0f, 0x38, 0xcb, 0xca],
        &[A, B, C & u128::from(u64::MAX)],
        0x9d3a13a97188739e06213d16eb4553c5,
    );
}

#[test]
fn gfni_polynomial_and_multiply_add() {
    hardware(
        &[0x62, 0xf3, 0xfd, 0x48, 0xce, 0xc1, 0x35],
        &[A, B, 0x35],
        0x35353535353535356060606060606060,
    );
    hardware(
        &[0x62, 0xf3, 0x55, 0x48, 0x44, 0xf0, 0x10],
        &[A, B, 0x10],
        0x2db409907de459c06df449d03da41980,
    );
    hardware(
        &[0x62, 0xf1, 0x65, 0x48, 0xf5, 0xdc],
        &[A, B],
        0xed2dbf3cbf838b0c11f1c768df366068,
    );
}

#[test]
fn byte_permute_and_population_count() {
    hardware(
        &[0x62, 0xf2, 0x7d, 0x08, 0x8d, 0xc4],
        &[A, B],
        0x775533113276bafe22446688dc985410,
    );
    hardware(
        &[0x62, 0xf2, 0x7d, 0x08, 0x75, 0xcc],
        &[A, B, C],
        0x775533113276bafecd4367ab83bebc23,
    );
    hardware(
        &[0x62, 0xf2, 0x75, 0x08, 0x76, 0xda],
        &[A, B, C],
        0x13839dbe13839dbe5566778855667788,
    );
    let m = execute(&[0x62, 0xf2, 0x7d, 0x48, 0x54, 0xd9]);
    assert_eq!(
        m.register("xmm3"),
        Some(u128::from_le_bytes(
            input("xmm1").to_le_bytes().map(|b| b.count_ones() as u8)
        ))
    );
}

fn input(name: &str) -> u128 {
    initial_register(17, name)
}

#[test]
fn mask_output_zeroes_inactive_bits() {
    let m = execute(&[0x62, 0xf3, 0x6d, 0x09, 0x3f, 0xea, 0]);
    assert_eq!(m.register("k5"), Some(input("k1") & 0xffff));
    let m = execute(&[0x62, 0xf2, 0x7e, 0x48, 0x29, 0xe9]);
    let bytes = ["xmm1", "ymmh1", "zmm2_1", "zmm3_1"]
        .into_iter()
        .flat_map(|r| input(r).to_le_bytes());
    let bits = bytes
        .enumerate()
        .fold(0, |v, (i, b)| v | (u128::from(b >> 7) << i));
    assert_eq!(m.register("k5"), Some(bits));
    let m = execute(&[0x62, 0xf2, 0x75, 0x48, 0x26, 0xc1]);
    let bytes = ["xmm1", "ymmh1", "zmm2_1", "zmm3_1"]
        .into_iter()
        .flat_map(|r| input(r).to_le_bytes());
    let bits = bytes
        .enumerate()
        .fold(0, |v, (i, b)| v | (u128::from(b != 0) << i));
    assert_eq!(m.register("k0"), Some(bits));
}

#[test]
fn two_table_permute_preserves_old_indices_and_data() {
    for (bytes, dst, indices, first) in [
        (
            [0x62, 0xf2, 0xdd, 0x48, 0x76, 0xc8],
            "zmm3_1",
            "zmm3_1",
            ["xmm4", "ymmh4", "zmm2_4", "zmm3_4"],
        ),
        (
            [0x62, 0xf2, 0xf5, 0x48, 0x7e, 0xe8],
            "zmm3_5",
            "zmm3_1",
            ["xmm5", "ymmh5", "zmm2_5", "zmm3_5"],
        ),
    ] {
        let m = execute(&bytes);
        let table = first
            .into_iter()
            .chain(["xmm0", "ymmh0", "zmm2_0", "zmm3_0"])
            .map(input)
            .collect::<Vec<_>>();
        let expected = (0..2).fold(0, |v, j| {
            let idx = ((input(indices) >> (64 * j)) & 15) as usize;
            v | (((table[idx / 2] >> (64 * (idx % 2))) & u128::from(u64::MAX)) << (64 * j))
        });
        assert_eq!(m.register(dst), Some(expected));
    }
}

fn execute(bytes: &[u8]) -> Machine {
    let graph = graph_from_insns("elf", &[(bytes, "next"), (&[0xc3], "return")]);
    let selected = profile::for_graph(profile::current(), &graph);
    let ir = lift_function_for_profile(&graph, selected);
    let first = &ir.blocks[0].instructions[0];
    assert_eq!(first.status, LiftStatus::Exact, "{bytes:x?}");
    let ssa = build_ssa(&ir);
    assert_eq!(ssa.status, SsaStatus::Complete, "{:?}", ssa.issues);
    run_ir(&ir, 17, 3).unwrap().machine
}

#[test]
fn mask_logic_and_flags() {
    // KXNORQ k2,k2,k2 and KORTESTQ k0,k1.
    let m = execute(&[0xc4, 0xe1, 0xec, 0x46, 0xd2]);
    assert_eq!(m.register("k2"), Some(u128::from(u64::MAX)));
    assert_eq!(
        m.variable(&Variable::Flags),
        Machine::new(17).variable(&Variable::Flags)
    );
    let m = execute(&[0xc4, 0xe1, 0xf8, 0x98, 0xc1]);
    let V::Flags(f) = m.variable(&Variable::Flags) else {
        panic!()
    };
    let union = input("k0") | input("k1");
    assert_eq!(f.cf, Some(union == u128::from(u64::MAX)));
    assert_eq!(f.zf, Some(union == 0));
    assert_eq!([f.of, f.pf, f.af, f.sf], [Some(false); 4]);
}

#[test]
fn ternary_masking_and_upper_zero() {
    // 0xca selects the second source for set destination bits.
    let d = input("xmm1");
    let r = (d & input("xmm2")) | (!d & input("xmm0"));
    let mask = (0..4).fold(0u128, |m, i| {
        if input("k3") >> i & 1 != 0 {
            m | (0xffff_ffffu128 << (32 * i))
        } else {
            m
        }
    });
    for (p, expected) in [(0x0b, (r & mask) | (d & !mask)), (0x8b, r & mask)] {
        let m = execute(&[0x62, 0xf3, 0x6d, p, 0x25, 0xc8, 0xca]);
        assert_eq!(m.register("xmm1"), Some(expected));
        for root in ["ymmh1", "zmm2_1", "zmm3_1"] {
            assert_eq!(m.register(root), Some(0));
        }
    }
}

#[test]
fn ternary_dword_broadcast() {
    let m = execute(&[0x62, 0xf3, 0x6d, 0x38, 0x25, 0x48, 0x02, 0xaa]);
    let word = Machine::new(17).load(input("rax") as u64 + 8, 32).unwrap();
    let repeated = word * 0x00000001_00000001_00000001_00000001;
    for root in ["xmm1", "ymmh1"] {
        assert_eq!(m.register(root), Some(repeated));
    }
    for root in ["zmm2_1", "zmm3_1"] {
        assert_eq!(m.register(root), Some(0));
    }
}

#[test]
fn high_register_scalar_moves() {
    let m = execute(&[0x62, 0xc1, 0xfd, 0x08, 0x6e, 0xd2]);
    assert_eq!(m.register("xmm18"), Some(input("r10")));
    for root in ["ymmh18", "zmm2_18", "zmm3_18"] {
        assert_eq!(m.register(root), Some(0));
    }
    let m = execute(&[0x62, 0xc1, 0xfd, 0x08, 0x7e, 0xd2]);
    assert_eq!(
        m.register("r10"),
        Some(input("xmm18") & u128::from(u64::MAX))
    );
}

#[test]
fn unsigned_saturation_and_alignment() {
    let m = execute(&[0x62, 0xf1, 0x55, 0x48, 0xd8, 0xeb]);
    let a = input("zmm3_5").to_le_bytes();
    let b = input("zmm3_3").to_le_bytes();
    assert_eq!(
        m.register("zmm3_5"),
        Some(u128::from_le_bytes(std::array::from_fn(
            |i| a[i].saturating_sub(b[i])
        )))
    );
    let m = execute(&[0x62, 0xf3, 0x7d, 0x48, 0x0f, 0xe1, 15]);
    assert_eq!(
        m.register("zmm2_4"),
        Some((input("zmm2_0") << 8) | (input("zmm2_1") >> 120))
    );
}

#[test]
fn widening_and_extract() {
    let m = execute(&[0x62, 0xf2, 0x7d, 0x48, 0x31, 0xca]);
    let bytes = input("xmm2").to_le_bytes();
    let expected = (0..4).fold(0, |v, j| v | (u128::from(bytes[12 + j]) << (32 * j)));
    assert_eq!(m.register("zmm3_1"), Some(expected));
    let m = execute(&[0x62, 0xf3, 0x7d, 0x48, 0x39, 0xd1, 0xfd]);
    assert_eq!(m.register("xmm1"), Some(input("ymmh2")));
    assert_eq!(m.register("ymmh1"), Some(0));
}

#[test]
fn compress_bytes_across_quarters() {
    for mode in [0x49, 0xc9] {
        let m = execute(&[0x62, 0xf2, 0x7d, mode, 0x63, 0xd1]);
        let mut bytes = ["xmm2", "ymmh2", "zmm2_2", "zmm3_2"]
            .into_iter()
            .flat_map(|r| input(r).to_le_bytes())
            .enumerate()
            .filter(|(i, _)| input("k1") >> i & 1 != 0);
        for dst in ["xmm1", "ymmh1", "zmm2_1", "zmm3_1"] {
            let mut out = if mode == 0x49 {
                input(dst).to_le_bytes()
            } else {
                [0; 16]
            };
            for byte in &mut out {
                if let Some((_, b)) = bytes.next() {
                    *byte = b;
                }
            }
            assert_eq!(m.register(dst), Some(u128::from_le_bytes(out)));
        }
    }
}
