// Added in the AlpaGit/zword fork; see "About this fork" in README.md.
use iced_x86::{Decoder, DecoderOptions};

use super::*;
use crate::analysis::{
    AnalysisStatus, Block, BoundaryConfidence, FunctionGraph, InstructionRecord, Limits,
};
use crate::decompile::{pipeline, profile};
use crate::ir::{
    LiftStatus, X86_SIMD_IR_SCHEMA_VERSION, graph_has_x86_simd, lift_function_for_schema,
    lift_record_for_schema,
};

fn decode(bytes: &[u8]) -> Instruction {
    let mut decoder = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
    let instruction = decoder.decode();
    assert!(!instruction.is_invalid());
    assert_eq!(instruction.len(), bytes.len());
    instruction
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn record_at(address: u64, bytes: &[u8], flow: &str) -> InstructionRecord {
    InstructionRecord {
        address,
        size: bytes.len() as u32,
        bytes: hex_of(bytes),
        text: String::new(),
        flow: flow.to_owned(),
        successors: if flow == "next" {
            vec![address + bytes.len() as u64]
        } else {
            Vec::new()
        },
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    }
}

fn graph_from_insns(format: &str, insns: &[(&[u8], &str)]) -> FunctionGraph {
    let mut address = 0x140001000_u64;
    let mut records = Vec::with_capacity(insns.len());
    for &(bytes, flow) in insns {
        records.push(record_at(address, bytes, flow));
        address += bytes.len() as u64;
    }
    FunctionGraph {
        schema_version: 1,
        stage: "test".to_owned(),
        format: format.to_owned(),
        architecture: "x86_64".to_owned(),
        arm_mode: None,
        entry: 0x140001000,
        limits: Limits {
            max_instructions: 256,
            max_blocks: 64,
        },
        status: AnalysisStatus::Complete,
        boundary_confidence: BoundaryConfidence::Verified,
        instruction_count: records.len(),
        blocks: vec![Block {
            start: 0x140001000,
            instructions: records,
            successors: Vec::new(),
        }],
        call_targets: Vec::new(),
        exception_cleanup: None,
        warnings: Vec::new(),
    }
}

#[test]
fn lifts_sse_avx_avx2_fma_and_ptest_to_exact_effects() {
    let cases: &[(&str, &[u8])] = &[
        ("pcmpeqb xmm0, xmm1", &[0x66, 0x0f, 0x74, 0xc1]),
        ("pminub xmm7, xmm1", &[0x66, 0x0f, 0xda, 0xf9]),
        ("pmaxub xmm5, xmm1", &[0x66, 0x0f, 0xde, 0xe9]),
        ("pandn xmm5, xmm2", &[0x66, 0x0f, 0xdf, 0xea]),
        ("pmovmskb eax, xmm0", &[0x66, 0x0f, 0xd7, 0xc0]),
        ("pshufb xmm0, xmm1", &[0x66, 0x0f, 0x38, 0x00, 0xc1]),
        ("pshufd xmm0, xmm1, 0x1b", &[0x66, 0x0f, 0x70, 0xc1, 0x1b]),
        ("punpcklbw xmm0, xmm1", &[0x66, 0x0f, 0x60, 0xc1]),
        ("ptest xmm0, xmm1", &[0x66, 0x0f, 0x38, 0x17, 0xc1]),
        ("addps xmm0, xmm1", &[0x0f, 0x58, 0xc1]),
        ("cmpltps xmm0, xmm1", &[0x0f, 0xc2, 0xc1, 0x01]),
        (
            "roundsd xmm0, xmm1, 9",
            &[0x66, 0x0f, 0x3a, 0x0b, 0xc1, 0x09],
        ),
        ("stmxcsr [rsp]", &[0x0f, 0xae, 0x1c, 0x24]),
        ("ldmxcsr [rsp]", &[0x0f, 0xae, 0x14, 0x24]),
        ("vzeroupper", &[0xc5, 0xf8, 0x77]),
        ("vmovdqu ymm0, [rcx]", &[0xc5, 0xfe, 0x6f, 0x01]),
        ("vmovntdq [rcx], ymm0", &[0xc5, 0xfd, 0xe7, 0x01]),
        ("vpcmpeqb ymm0, ymm1, ymm2", &[0xc5, 0xf5, 0x74, 0xc2]),
        ("vpmovmskb eax, ymm0", &[0xc5, 0xfd, 0xd7, 0xc0]),
        ("vpbroadcastb ymm0, xmm1", &[0xc4, 0xe2, 0x7d, 0x78, 0xc1]),
        ("vpbroadcastd ymm0, [rcx]", &[0xc4, 0xe2, 0x7d, 0x58, 0x01]),
        (
            "vpermq ymm0, ymm0, 0x4e",
            &[0xc4, 0xe3, 0xfd, 0x00, 0xc0, 0x4e],
        ),
        ("vpermd ymm0, ymm1, ymm0", &[0xc4, 0xe2, 0x75, 0x36, 0xc0]),
        (
            "vperm2i128 ymm0, ymm0, ymm1, 0x21",
            &[0xc4, 0xe3, 0x7d, 0x46, 0xc1, 0x21],
        ),
        (
            "vinsertf128 ymm0, ymm1, xmm2, 1",
            &[0xc4, 0xe3, 0x75, 0x18, 0xc2, 0x01],
        ),
        (
            "vextractf128 xmm0, ymm1, 1",
            &[0xc4, 0xe3, 0x7d, 0x19, 0xc8, 0x01],
        ),
        ("vaddps ymm0, ymm1, ymm2", &[0xc5, 0xf4, 0x58, 0xc2]),
        (
            "vfmadd213sd xmm0, xmm1, xmm2",
            &[0xc4, 0xe2, 0xf1, 0xa9, 0xc2],
        ),
        (
            "vfmadd132sd xmm0, xmm1, xmm2",
            &[0xc4, 0xe2, 0xf1, 0x99, 0xc2],
        ),
        ("vcomisd xmm0, xmm1", &[0xc5, 0xf9, 0x2f, 0xc1]),
        ("vcvtdq2pd xmm0, xmm1", &[0xc5, 0xfa, 0xe6, 0xc1]),
    ];
    for &(label, bytes) in cases {
        let hex = hex_of(bytes);
        assert!(
            candidate_hex(hex.as_bytes()),
            "candidate_hex rejected {label}"
        );
        let insn = decode(bytes);
        let effects = lift(&insn).unwrap_or_else(|| panic!("not lifted: {label}"));
        assert!(!effects.is_empty(), "empty effects for {label}");
        let record = record_at(0x1000, bytes, "next");
        let ir = lift_record_for_schema(&record, X86_SIMD_IR_SCHEMA_VERSION);
        assert_eq!(ir.status, LiftStatus::Exact, "non-exact IR for {label}");
    }
}

#[test]
fn vex_256_float_writes_mxcsr_status_once_and_vex_128_zeroes_ymmh() {
    // vaddps ymm0, ymm1, ymm2: writes xmm0, ymmh0, zeroes zmm2_0/zmm3_0, and one mxcsr_status.
    let effects = lift(&decode(&[0xc5, 0xf4, 0x58, 0xc2])).unwrap();
    assert_eq!(effects.len(), 5);
    let roots: Vec<&str> = effects
        .iter()
        .map(|e| match e {
            Effect::Write {
                destination: Location::Register { slice },
                ..
            } => slice.root.as_str(),
            other => panic!("unexpected effect: {other:?}"),
        })
        .collect();
    assert_eq!(
        roots,
        vec!["xmm0", "ymmh0", "zmm2_0", "zmm3_0", "mxcsr_status"]
    );

    // vpcmpeqb xmm0, xmm1, xmm2: writes xmm0 and zeroes ymmh0, zmm2_0, zmm3_0.
    let effects128 = lift(&decode(&[0xc5, 0xf1, 0x74, 0xc2])).unwrap();
    assert_eq!(effects128.len(), 4);
    for (idx, expected_root) in [(1, "ymmh0"), (2, "zmm2_0"), (3, "zmm3_0")] {
        assert!(matches!(
            &effects128[idx],
            Effect::Write {
                destination: Location::Register { slice },
                value: Value::Constant { value: 0, bits: 128 },
                ..
            } if slice.root == expected_root
        ));
    }

    // vzeroupper zeroes ymmh0..15, zmm2_0..15, and zmm3_0..15.
    let zu = lift(&decode(&[0xc5, 0xf8, 0x77])).unwrap();
    assert_eq!(zu.len(), 48);
    assert!(zu.iter().any(|e| matches!(
        e,
        Effect::Write {
            destination: Location::Register { slice },
            value: Value::Constant { value: 0, bits: 128 },
            ..
        } if slice.root == "zmm2_15"
    )));
    assert!(zu.iter().any(|e| matches!(
        e,
        Effect::Write {
            destination: Location::Register { slice },
            value: Value::Constant { value: 0, bits: 128 },
            ..
        } if slice.root == "zmm3_0"
    )));
}

#[test]
fn decompiles_simd_sequence_to_intel_intrinsics_on_pe_and_elf() {
    // Load two 16-byte vectors from [rcx] / [rdx], compare equality, extract
    // byte mask into eax, return.
    let insns: &[(&[u8], &str)] = &[
        (&[0xf3, 0x0f, 0x6f, 0x01], "next"), // movdqu xmm0, [rcx]
        (&[0xf3, 0x0f, 0x6f, 0x0a], "next"), // movdqu xmm1, [rdx]
        (&[0x66, 0x0f, 0xda, 0xc1], "next"), // pminub xmm0, xmm1
        (&[0x66, 0x0f, 0x74, 0xc1], "next"), // pcmpeqb xmm0, xmm1
        (&[0x66, 0x0f, 0xd7, 0xc0], "next"), // pmovmskb eax, xmm0
        (&[0xc3], "return"),                 // ret
    ];
    for format in ["pe", "elf"] {
        let graph = graph_from_insns(format, insns);
        assert!(graph_has_x86_simd(&graph), "{format}");
        let selected = profile::for_graph(profile::current(), &graph);
        assert_eq!(
            profile::base_profile_id(selected.id),
            profile::X86_SIMD_PROFILE,
            "{format}"
        );
        let ir = lift_function_for_schema(&graph, X86_SIMD_IR_SCHEMA_VERSION);
        assert!(
            ir.blocks[0]
                .instructions
                .iter()
                .all(|i| i.status == LiftStatus::Exact)
        );
        let output = pipeline::run(&graph, &pipeline::Context::current());
        let text = output.decompilation.text();
        assert!(!text.contains("__opaque"), "{format}:\n{text}");
        assert!(text.contains("_mm_min_epu8("), "{format}:\n{text}");
        assert!(text.contains("_mm_cmpeq_epi8("), "{format}:\n{text}");
        assert!(text.contains("_mm_movemask_epi8("), "{format}:\n{text}");
    }
}

#[test]
fn decompiles_avx2_search_and_ptest_without_opaque() {
    // vmovdqu ymm0, [rcx]; vpbroadcastb ymm1, xmm1; vpcmpeqb ymm0, ymm0, ymm1;
    // vpmovmskb eax, ymm0; vzeroupper; ret
    let insns: &[(&[u8], &str)] = &[
        (&[0xc5, 0xfe, 0x6f, 0x01], "next"),       // vmovdqu ymm0, [rcx]
        (&[0xc4, 0xe2, 0x7d, 0x78, 0xc9], "next"), // vpbroadcastb ymm1, xmm1
        (&[0xc5, 0xfd, 0x74, 0xc1], "next"),       // vpcmpeqb ymm0, ymm0, ymm1
        (&[0xc5, 0xfd, 0xd7, 0xc0], "next"),       // vpmovmskb eax, ymm0
        (&[0xc5, 0xf8, 0x77], "next"),             // vzeroupper
        (&[0xc3], "return"),                       // ret
    ];
    let graph = graph_from_insns("pe", insns);
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(!text.contains("__opaque"), "{text}");
    assert!(text.contains("_mm_set1_epi8("), "{text}");
    assert!(text.contains("_mm_cmpeq_epi8("), "{text}");
    assert!(text.contains("_mm_movemask_epi8("), "{text}");

    // ptest xmm0, xmm0; sete al; movzx eax, al; ret -> readable `== 0` check.
    let ptest_insns: &[(&[u8], &str)] = &[
        (&[0xf3, 0x0f, 0x6f, 0x01], "next"),       // movdqu xmm0, [rcx]
        (&[0x66, 0x0f, 0x38, 0x17, 0xc0], "next"), // ptest xmm0, xmm0
        (&[0x0f, 0x94, 0xc0], "next"),             // sete al
        (&[0x0f, 0xb6, 0xc0], "next"),             // movzx eax, al
        (&[0xc3], "return"),                       // ret
    ];
    let pgraph = graph_from_insns("elf", ptest_insns);
    let pout = pipeline::run(&pgraph, &pipeline::Context::current());
    let ptext = pout.decompilation.text();
    assert!(!ptext.contains("__opaque"), "{ptext}");
    assert!(ptext.contains("== 0"), "{ptext}");
}

#[test]
fn decompiles_avx2_fma_and_256bit_store_without_conflicting_writes() {
    // vmovups ymm0, [rcx]; vmovups ymm1, [rdx]; vmovups ymm2, [r8];
    // vfmadd213ps ymm0, ymm1, ymm2; vmovups [r9], ymm0; vzeroupper; ret
    let insns: &[(&[u8], &str)] = &[
        (&[0xc5, 0xfc, 0x10, 0x01], "next"),
        (&[0xc5, 0xfc, 0x10, 0x0a], "next"),
        (&[0xc4, 0xc1, 0x7c, 0x10, 0x10], "next"),
        (&[0xc4, 0xe2, 0x75, 0xa8, 0xc2], "next"),
        (&[0xc4, 0xc1, 0x7c, 0x11, 0x01], "next"),
        (&[0xc5, 0xf8, 0x77], "next"),
        (&[0xc3], "return"),
    ];
    let graph = graph_from_insns("pe", insns);
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(!text.contains("__opaque"), "{text}");
    assert!(text.contains("_mm_fmadd_ps("), "{text}");
    assert!(text.contains("+ 0x10"), "{text}");
}

#[test]
fn decompiles_avx512_evex_parse_string_sequence_without_opaque() {
    // Exact AVX-512 sequence from simdjson icelake::stringparsing::parse_string:
    // vmovdqu64 zmm0, [rax]
    // vpbroadcastb zmm2, edi
    // vmovdqu64 [rdx], zmm0
    // vpcmpeqb k3, zmm0, zmm2  (vpcmpub k3, zmm0, zmm2, 0)
    // kmovq rdi, k3
    // vzeroupper; mov rax, rdi; ret
    let insns: &[(&[u8], &str)] = &[
        (&[0x62, 0xf1, 0xfe, 0x48, 0x6f, 0x00], "next"),
        (&[0x62, 0xf2, 0x7d, 0x48, 0x7a, 0xd7], "next"),
        (&[0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x02], "next"),
        (&[0x62, 0xf3, 0x7d, 0x48, 0x3f, 0xda, 0x00], "next"),
        (&[0xc4, 0xe1, 0xfb, 0x93, 0xfb], "next"),
        (&[0xc5, 0xf8, 0x77], "next"),
        (&[0x48, 0x89, 0xf8], "next"),
        (&[0xc3], "return"),
    ];
    let graph = graph_from_insns("elf", insns);
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(!text.contains("__opaque"), "{text}");
    assert!(text.contains("_mm_set1_epi8("), "{text}");
    assert!(text.contains("_mm_cmpeq_epi8("), "{text}");
    assert!(text.contains("_mm_movemask_epi8("), "{text}");
}

#[test]
fn lifts_vpmaskmov_vpcompress_knot_evex_shifts_and_schema50_mem_shift_cl() {
    use crate::ir::x86_intrinsic::{X86IntrinsicOp, evaluate};

    // VPMASKMOVQ / VPMASKMOVD load and store (128-bit and 256-bit), KNOTB/W/D/Q,
    // VPCOMPRESSQ/D (reg {k}{z}, reg {k}, mem {k}), EVEX VPSLLQ/VPSRAQ, and SHL [rax], cl.
    let insns: &[(&[u8], &str)] = &[
        (&[0xc4, 0xe2, 0xf5, 0x8c, 0x00], "next"),         // vpmaskmovq ymm0, ymm1, [rax]
        (&[0xc4, 0xe2, 0xf5, 0x8e, 0x02], "next"),         // vpmaskmovq [rdx], ymm1, ymm0
        (&[0xc4, 0xe2, 0x71, 0x8c, 0x00], "next"),         // vpmaskmovd xmm0, xmm1, [rax]
        (&[0xc4, 0xe2, 0x71, 0x8e, 0x02], "next"),         // vpmaskmovd [rdx], xmm1, xmm0
        (&[0xc5, 0xf9, 0x44, 0xc9], "next"),               // knotb k1, k1
        (&[0xc5, 0xf8, 0x44, 0xd1], "next"),               // knotw k2, k1
        (&[0x62, 0xf2, 0xfd, 0xca, 0x8b, 0xc8], "next"),   // vpcompressq zmm0 {k2}{z}, zmm1
        (&[0x62, 0xf2, 0x7d, 0x29, 0x8b, 0x02], "next"),   // vpcompressd [rdx] {k1}, ymm0
        (&[0x62, 0xf1, 0xf5, 0x48, 0x73, 0xf1, 0x03], "next"), // vpsllq zmm1, zmm1, 3
        (&[0x62, 0xf1, 0xf5, 0x48, 0x72, 0xe1, 0x02], "next"), // vpsraq zmm1, zmm1, 2
        (&[0x48, 0xd3, 0x20], "next"),                     // shl qword ptr [rax], cl
        (&[0xc5, 0xf8, 0x77], "next"),                     // vzeroupper
        (&[0xc3], "return"),
    ];
    let graph = graph_from_insns("elf", insns);
    assert!(graph_has_x86_simd(&graph));
    let ir = lift_function_for_schema(&graph, X86_SIMD_IR_SCHEMA_VERSION);
    for insn in &ir.blocks[0].instructions {
        assert_eq!(
            insn.status,
            LiftStatus::Exact,
            "instruction {} at 0x{:x} stayed {:?}",
            insn.bytes,
            insn.address,
            insn.status
        );
    }
    let output = pipeline::run(&graph, &pipeline::Context::current());
    let text = output.decompilation.text();
    assert!(!text.contains("__opaque"), "{text}");

    // Legacy schema < 50 must still leave `shl qword ptr [rax], cl` opaque.
    let shift_only = graph_from_insns("elf", &[(&[0x48, 0xd3, 0x20], "next"), (&[0xc3], "return")]);
    assert!(graph_has_x86_simd(&shift_only));
    let legacy = lift_function_for_schema(&shift_only, crate::ir::IR_SCHEMA_VERSION);
    assert_eq!(legacy.blocks[0].instructions[0].status, LiftStatus::Opaque);
    let current_ir = lift_function_for_schema(&shift_only, X86_SIMD_IR_SCHEMA_VERSION);
    assert_eq!(current_ir.blocks[0].instructions[0].status, LiftStatus::Exact);

    // I12: `graph_has_x86_simd` must select schema 50 for standalone
    // CMPXCHG16B, XGETBV, BT* [mem], reg, and SHL [mem], cl with 0x0f disp or 4 prefixes.
    for (label, insn_bytes) in [
        ("lock cmpxchg16b [rdi]", &[0xf0, 0x48, 0x0f, 0xc7, 0x0f][..]),
        ("xgetbv", &[0x0f, 0x01, 0xd0][..]),
        ("bt [rdi], rax", &[0x48, 0x0f, 0xa3, 0x07][..]),
        ("shl qword ptr [rax+0xf], cl", &[0x48, 0xd3, 0x60, 0x0f][..]),
        ("shl qword ptr fs:[eax], cl", &[0x64, 0x67, 0x48, 0xd3, 0x20][..]),
    ] {
        let g = graph_from_insns("elf", &[(insn_bytes, "next"), (&[0xc3], "return")]);
        assert!(
            graph_has_x86_simd(&g),
            "graph_has_x86_simd must select schema 50 for {label}"
        );
    }

    // I14: VEX float conversions (`vcvtsi2sd xmm0, xmm0, eax` = c5 fb 2a c0)
    // must zero `zmm2_0` and `zmm3_0` in addition to `ymmh0`.
    let mut dec = Decoder::with_ip(64, &[0xc5, 0xfb, 0x2a, 0xc0], 0x1000, DecoderOptions::NONE);
    let cvt_insn = dec.decode();
    let cvt_effects = super::lift(&cvt_insn).expect("vcvtsi2sd lifts");
    assert!(
        cvt_effects.iter().any(|e| matches!(
            e,
            Effect::Write {
                destination: crate::ir::Location::Register { slice },
                value: crate::ir::Value::Constant { value: 0, bits: 128 },
                ..
            } if slice.root == "zmm2_0"
        )),
        "expected zmm2_0 zeroing in {cvt_effects:?}"
    );
    assert!(
        cvt_effects.iter().any(|e| matches!(
            e,
            Effect::Write {
                destination: crate::ir::Location::Register { slice },
                value: crate::ir::Value::Constant { value: 0, bits: 128 },
                ..
            } if slice.root == "zmm3_0"
        )),
        "expected zmm3_0 zeroing in {cvt_effects:?}"
    );

    // Exact evaluation of MaskLoad, MaskStore, and Compress (256-bit, zeroing & merging).
    let mask = (1u128 << 63) | 0u128; // lane 0 active, lane 1 inactive
    let mem = 0x1111_2222_3333_4444u128 | (0x5555_6666_7777_8888u128 << 64);
    assert_eq!(
        evaluate(X86IntrinsicOp::MaskLoad { lane: 64 }, &[mask, mem]),
        Some(0x1111_2222_3333_4444u128)
    );
    let src = 0xaaaa_bbbb_cccc_ddddu128 | (0xeeee_ffff_0000_1111u128 << 64);
    assert_eq!(
        evaluate(X86IntrinsicOp::MaskStore { lane: 64 }, &[mem, mask, src]),
        Some(0xaaaa_bbbb_cccc_ddddu128 | (0x5555_6666_7777_8888u128 << 64))
    );
    // Compress 4x64 across 2 quarters with mask 0b1010 (lanes 1 and 3 active):
    let q0 = 10u128 | (20u128 << 64);
    let q1 = 30u128 | (40u128 << 64);
    let old_q1 = 77u128 | (88u128 << 64);
    assert_eq!(
        evaluate(
            X86IntrinsicOp::Compress {
                lane: 64,
                quarters: 2,
                quarter: 0,
                zeroing: true,
            },
            &[0b1010, q0, q1],
        ),
        Some(20u128 | (40u128 << 64))
    );
    assert_eq!(
        evaluate(
            X86IntrinsicOp::Compress {
                lane: 64,
                quarters: 2,
                quarter: 1,
                zeroing: false,
            },
            &[0b1010, old_q1, q0, q1],
        ),
        Some(old_q1)
    );
}
