//! The field-types layer (`PassSet::FIELD_TYPES`, profile bit 37): each
//! case is a PE32+ x86-64 function given by its instruction bytes, decoded
//! and lifted through the whole pipeline, printed under the dispatcher
//! before the layer and under `current()`. The expected text is worked out
//! from the listing beside the case: what C computes from the new text is
//! the value the old text states.

use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind};

use super::calls::CalleeSource;
use super::literals::{LiteralSource, StringWindow};
use super::names::AddressName;
use super::pipeline::{self, Context};
use super::profile::{self, SemanticProfile};
use crate::analysis::{
    AnalysisStatus, Block, BoundaryConfidence, FunctionGraph, InstructionRecord, Limits,
};

const ENTRY: u64 = 0x1_4000_1000;
/// The image's writable data, `[start, end)`.
const DATA: (u64, u64) = (0x1_4000_3000, 0x1_4000_4000);

/// An image whose only facts are a mapped data section.
struct Image;

impl CalleeSource for Image {
    fn constant_literals(&self) -> Option<&dyn LiteralSource> {
        Some(self)
    }

    fn address_name(&self, address: u64) -> Option<AddressName> {
        (DATA.0..DATA.1)
            .contains(&address)
            .then_some(AddressName::Data)
    }
}

impl LiteralSource for Image {
    fn string_window(&self, _address: u64, _max: usize) -> Option<StringWindow> {
        None
    }

    fn data_symbol(&self, _address: u64) -> Option<(u64, String)> {
        None
    }
}

/// A complete PE32+ x86-64 graph: each block is its start, its code and
/// its successors, the first block the entry.
fn graph(blocks: &[(u64, &[u8], &[u64])]) -> FunctionGraph {
    let mut decoded = Vec::new();
    for &(start, code, successors) in blocks {
        let mut decoder = Decoder::with_ip(64, code, start, DecoderOptions::NONE);
        let mut instructions = Vec::new();
        while decoder.can_decode() {
            let position = decoder.position();
            let instruction = decoder.decode();
            assert!(!instruction.is_invalid(), "invalid code at {start:#x}");
            let bytes = &code[position..position + instruction.len()];
            let flow = match instruction.flow_control() {
                FlowControl::Next => "next",
                FlowControl::Call => "call",
                FlowControl::Return => "return",
                FlowControl::UnconditionalBranch => "branch",
                FlowControl::ConditionalBranch => "conditional_branch",
                other => panic!("unexpected flow {other:?}"),
            };
            let mut targets = Vec::new();
            if instruction.flow_control() == FlowControl::ConditionalBranch {
                assert_eq!(instruction.op0_kind(), OpKind::NearBranch64);
                targets.push(instruction.near_branch_target());
                targets.push(instruction.next_ip());
            }
            instructions.push(InstructionRecord {
                address: instruction.ip(),
                size: instruction.len() as u32,
                bytes: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
                text: instruction.to_string(),
                flow: flow.to_owned(),
                successors: targets,
                thumb_it: None,
                jump_table: None,
                go_call: None,
                pe_import: None,
                xbe_kernel_import: None,
            });
        }
        decoded.push(Block {
            start,
            instructions,
            successors: successors.to_vec(),
        });
    }
    FunctionGraph {
        schema_version: 1,
        stage: "reachable_disassembly".to_owned(),
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        arm_mode: None,
        entry: decoded[0].start,
        limits: Limits {
            max_instructions: 512,
            max_blocks: 64,
        },
        status: AnalysisStatus::Complete,
        boundary_confidence: BoundaryConfidence::Verified,
        instruction_count: decoded.iter().map(|block| block.instructions.len()).sum(),
        blocks: decoded,
        exception_cleanup: None,
        call_targets: Vec::new(),
        warnings: Vec::new(),
    }
}

fn text(graph: &FunctionGraph, profile: &'static SemanticProfile) -> String {
    pipeline::run_with(graph, &Context::for_profile(profile), &Image)
        .decompilation
        .text()
}

/// The text before the layer and with it.
fn texts(blocks: &[(u64, &[u8], &[u64])]) -> (String, String) {
    let graph = graph(blocks);
    assert!(profile::current().has_field_types());
    assert!(!profile::before_field_types().has_field_types());
    (
        text(&graph, profile::before_field_types()),
        text(&graph, profile::current()),
    )
}

fn has(text: &str, line: &str) {
    assert!(
        text.lines().any(|candidate| candidate.trim() == line),
        "missing `{line}` in:\n{text}"
    );
}

#[test]
fn an_address_of_data_is_no_element_step() {
    // movsxd rcx, edx; lea rsi, [rip+0x2016] (0x140003020, mapped data);
    // shl rcx, 5; mov [rcx+rsi+0x18], r8d; mov [rcx+rsi+0x1c], r9d; ret.
    // The scaled index is kept in a variable read by both stores.
    let code: &[u8] = &[
        0x48, 0x63, 0xca, // movsxd rcx, edx
        0x48, 0x8d, 0x35, 0x16, 0x20, 0x00, 0x00, // lea rsi, [rip+0x2016]
        0x48, 0xc1, 0xe1, 0x05, // shl rcx, 5
        0x44, 0x89, 0x44, 0x31, 0x18, // mov [rcx+rsi+0x18], r8d
        0x44, 0x89, 0x4c, 0x31, 0x1c, // mov [rcx+rsi+0x1c], r9d
        0xc3, // ret
    ];
    let (before, after) = texts(&[(ENTRY, code, &[])]);
    // Before the layer the variable was a `uint32_t *` and the address of
    // the data its element number 0x50000c0e.
    assert!(before.contains("[0x50000c0e]"), "{before}");
    // The address is what the index is added to: no element of anything.
    assert!(!after.contains("[0x5000"), "{after}");
    assert!(!after.contains("uint32_t *"), "{after}");
    assert!(after.contains(" + 0x140003038) = r8;"), "{after}");
    assert!(after.contains(" + 0x14000303c) = r9;"), "{after}");
}

#[test]
fn a_structure_pointer_steps_by_its_size() {
    // test rdx, rdx; jz done;
    // loop: mov eax, [rcx+0x18]; add eax, [rcx+0x1c]; mov [rcx+0x18], eax;
    // add rcx, 0x20; dec rdx; jnz loop;
    // done: ret.
    let head: &[u8] = &[
        0x48, 0x85, 0xd2, // test rdx, rdx
        0x74, 0x12, // jz 0x140001017
    ];
    let body: &[u8] = &[
        0x8b, 0x41, 0x18, // mov eax, [rcx+0x18]
        0x03, 0x41, 0x1c, // add eax, [rcx+0x1c]
        0x89, 0x41, 0x18, // mov [rcx+0x18], eax
        0x48, 0x83, 0xc1, 0x20, // add rcx, 0x20
        0x48, 0xff, 0xca, // dec rdx
        0x75, 0xee, // jnz 0x140001005
    ];
    let done: &[u8] = &[0xc3];
    let (before, after) = texts(&[
        (ENTRY, head, &[ENTRY + 0x17, ENTRY + 5]),
        (ENTRY + 5, body, &[ENTRY + 5, ENTRY + 0x17]),
        (ENTRY + 0x17, done, &[]),
    ]);
    // Before the layer the step kept the pointer from being a structure.
    assert!(!before.contains("struct"), "{before}");
    let lines: Vec<&str> = after.lines().collect();
    assert_eq!(
        lines[..6],
        [
            "struct s_140001000_1 {",
            "    uint8_t pad_0[0x18];",
            "    uint32_t field_18;",
            "    uint32_t field_1c;",
            "};",
            "void sub_140001000(struct s_140001000_1 *rcx, uint64_t rdx) {",
        ],
        "{after}"
    );
    has(&after, "uint32_t *v3 = &v2->field_18;");
    has(&after, "*v3 = *v3 + v2->field_1c;");
    has(&after, "v2 = v2 + 1 /* 0x20 bytes */;");
    assert!(!after.contains("*(uint"), "{after}");
}

#[test]
fn an_inline_phi_stride_steps_a_structure_pointer() {
    // Same stride when the step feeds the loop phi directly without a
    // separate variable:
    // test edx, edx; jle done; xor r8d, r8d;
    // loop: add r8d, [rcx+0x18]; add r8d, [rcx+0x1c]; dec edx; jz done;
    // add rcx, 0x20; jmp loop;
    // done: mov eax, r8d; ret.
    let head: &[u8] = &[
        0x85, 0xd2, // test edx, edx
        0x7e, 0x16, // jle done (+0x1a)
        0x45, 0x31, 0xc0, // xor r8d, r8d
    ];
    let body: &[u8] = &[
        0x44, 0x03, 0x41, 0x18, // add r8d, [rcx+0x18]
        0x44, 0x03, 0x41, 0x1c, // add r8d, [rcx+0x1c]
        0xff, 0xca, // dec edx
        0x74, 0x06, // jz done (+0x1a)
    ];
    let step: &[u8] = &[
        0x48, 0x83, 0xc1, 0x20, // add rcx, 0x20
        0xeb, 0xee, // jmp body (+7)
    ];
    let done: &[u8] = &[
        0x44, 0x89, 0xc0, // mov eax, r8d
        0xc3, // ret
    ];
    let (before, after) = texts(&[
        (ENTRY, head, &[ENTRY + 0x1a, ENTRY + 7]),
        (ENTRY + 7, body, &[ENTRY + 0x1a, ENTRY + 0x13]),
        (ENTRY + 0x13, step, &[ENTRY + 7]),
        (ENTRY + 0x1a, done, &[]),
    ]);
    assert!(!before.contains("struct"), "{before}");
    assert!(after.contains("struct s_140001000_1 {"), "{after}");
    assert!(after.contains("->field_18"), "{after}");
    assert!(after.contains("->field_1c"), "{after}");
    assert!(after.contains("+ 1 /* 0x20 bytes */;"), "{after}");
    assert!(!after.contains("*(uint"), "{after}");
}
