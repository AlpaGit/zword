// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! A 16-byte result returned in a register pair (the pair-results layer).
//!
//! Each case is a function given by its instruction bytes, the code clang 18
//! emits at -O2 for the C beside it (`struct pair { unsigned long long a, b;
//! }`). The expected text follows from the convention: System V AMD64
//! returns such a structure in RAX and RDX, AAPCS64 in X0 and X1.

use std::sync::Arc;

use super::*;
use crate::analysis::{AnalysisStatus, Block, FunctionGraph};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::{CalleeSource, NoCallees, ResultProof, ResultRisk};
use crate::decompile::hir::{Function, IssueKind};
use crate::decompile::pipeline::{GraphSideInfo, Output, SsaDocument, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::return_uses::{CallerIndex, UnreadResult};
use crate::decompile::ssa_build::BuildOptions;
use crate::ir::lift_function_for_schema;

const ENTRY: u64 = 0x10488;

/// One block of instruction bytes laid out from [`ENTRY`].
fn graph(format: &str, architecture: &str, instructions: &[Vec<u8>]) -> FunctionGraph {
    let mut graph = super::super::macho_cleanup::tests::fixture();
    graph.architecture = architecture.to_owned();
    graph.format = format.to_owned();
    graph.exception_cleanup = None;
    graph.call_targets.clear();
    graph.status = AnalysisStatus::Complete;
    graph.entry = ENTRY;
    let template = graph.blocks[0].instructions[0].clone();
    let mut address = ENTRY;
    let mut records = Vec::new();
    for bytes in instructions {
        let mut record = template.clone();
        record.address = address;
        record.size = bytes.len() as u32;
        record.bytes = crate::analysis::RecordBytes::new(&bytes);
        record.flow = "next".into();
        record.text = String::new();
        record.successors.clear();
        address += bytes.len() as u64;
        records.push(record);
    }
    graph.instruction_count = records.len();
    graph.blocks = vec![Block {
        start: ENTRY,
        instructions: records,
        successors: smallvec::SmallVec::new(),
    }];
    graph.limits.max_instructions = 4096;
    graph.limits.max_blocks = 256;
    graph
}

/// Blocks of System V AMD64 instruction bytes laid out one after another
/// from [`ENTRY`], each with the indexes of its successor blocks.
fn sysv_blocks(units: &[(&[&[u8]], &[usize])]) -> FunctionGraph {
    let flat: Vec<Vec<u8>> = units
        .iter()
        .flat_map(|(instructions, _)| instructions.iter().map(|bytes| bytes.to_vec()))
        .collect();
    let mut graph = graph("elf", "x86_64", &flat);
    let records = std::mem::take(&mut graph.blocks[0].instructions);
    let mut records = records.into_iter();
    let mut starts = Vec::new();
    let mut blocks = Vec::new();
    for (instructions, _) in units {
        let block: Vec<_> = records.by_ref().take(instructions.len()).collect();
        starts.push(block[0].address);
        blocks.push(block);
    }
    graph.blocks = blocks
        .into_iter()
        .zip(units)
        .enumerate()
        .map(|(index, (instructions, (_, successors)))| Block {
            start: starts[index],
            instructions,
            successors: successors.iter().map(|&next| starts[next]).collect(),
        })
        .collect();
    graph
}

fn sysv(instructions: &[&[u8]]) -> FunctionGraph {
    let bytes: Vec<Vec<u8>> = instructions.iter().map(|bytes| bytes.to_vec()).collect();
    graph("elf", "x86_64", &bytes)
}

fn aapcs(words: &[u32]) -> FunctionGraph {
    let bytes: Vec<Vec<u8>> = words
        .iter()
        .map(|word| word.to_le_bytes().to_vec())
        .collect();
    graph("elf", "aarch64", &bytes)
}

/// The image's evidence about the function at [`ENTRY`].
#[derive(Default)]
struct Callers {
    second: Option<SecondResult>,
}

impl CalleeSource for Callers {
    fn second_result(&self, address: u64, view: SecondResultView) -> Option<Arc<SecondResult>> {
        visible_second_result(
            (address == ENTRY)
                .then(|| self.second.clone().map(Arc::new))
                .flatten(),
            view,
        )
    }
}

/// A caller in the image reads the second register after its call.
fn read_by_a_caller() -> Callers {
    Callers {
        second: Some(SecondResult::Read { call: 0x10474 }),
    }
}

struct Run {
    output: Output,
}

impl Run {
    fn text(&self) -> String {
        self.output.decompilation.text()
    }

    fn status(&self) -> DecompilationStatus {
        self.output.decompilation.status
    }

    fn function(&self) -> &Function {
        match &self.output.ssa {
            SsaDocument::Pruned(ssa) => &ssa.function,
            SsaDocument::Legacy(_) => panic!("the native pipeline fell back"),
        }
    }

    fn pair_issues(&self) -> Vec<(IssueKind, u64)> {
        self.function()
            .issues
            .iter()
            .filter(|issue| {
                matches!(
                    issue.kind,
                    IssueKind::SecondResultInX1 | IssueKind::SecondResultInRdx
                )
            })
            .map(|issue| (issue.kind, issue.address.unwrap()))
            .collect()
    }

    fn reasons(&self) -> Vec<String> {
        self.output
            .decompilation
            .unknowns
            .iter()
            .map(|unknown| unknown.reason.clone())
            .collect()
    }

    /// The signature line, without its opening brace.
    fn signature(&self) -> String {
        self.text()
            .lines()
            .find(|line| line.ends_with(" {") && !line.starts_with(' '))
            .unwrap_or_default()
            .trim_end_matches(" {")
            .to_owned()
    }
}

fn run_with(
    graph: &FunctionGraph,
    requested: &'static SemanticProfile,
    callees: &dyn CalleeSource,
) -> Run {
    let selected = profile::for_graph(requested, graph);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let ir = lift_function_for_schema(graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(graph, selected, callees);
    Run {
        output: native(ir, side, selected, &options, callees),
    }
}

/// Under today's profile, which has the layer.
fn decompile(graph: &FunctionGraph, callees: &dyn CalleeSource) -> Run {
    assert!(profile::current().has_pair_results());
    run_with(graph, profile::current(), callees)
}

/// Under today's profile without the layer: the layers above it (valid C,
/// source structure) stay, so a difference is the layer's own.
fn decompile_before(graph: &FunctionGraph, callees: &dyn CalleeSource) -> Run {
    let below = profile::without_pair_results(profile::current());
    assert!(!below.has_pair_results() && below.has_valid_c());
    run_with(graph, below, callees)
}

const X86_RET: &[u8] = &[0xc3];

/// `mkpair`: `return (struct pair){ x * 3, y ^ x };`
/// mov rdx, rsi; lea rax, [rdi + rdi*2]; xor rdx, rdi; ret.
fn sysv_mkpair() -> FunctionGraph {
    sysv(&[
        &[0x48, 0x89, 0xf2],
        &[0x48, 0x8d, 0x04, 0x7f],
        &[0x48, 0x31, 0xfa],
        X86_RET,
    ])
}

/// h returns g's result, g returns the result of the function at ENTRY
/// (optionally replacing its low half).
/// The one local caller of h ignores its result. Only h is exported.
struct Forwarders {
    index: CallerIndex,
    strict_index: CallerIndex,
    exported: bool,
}

impl Forwarders {
    fn new(graph: &FunctionGraph, replace_low_half: bool) -> Self {
        Self::with_reader(graph, replace_low_half, false)
    }

    fn with_reader(graph: &FunctionGraph, replace_low_half: bool, read_g: bool) -> Self {
        let mut code: Vec<u8> = graph.blocks[0]
            .instructions
            .iter()
            .flat_map(|insn| insn.bytes.as_slice())
            .copied()
            .collect();
        let mut functions = vec![(ENTRY, ENTRY + code.len() as u64)];
        for offset in [0x20, 0x40, 0x60] {
            code.resize(offset, 0xcc);
            code.extend_from_slice(&[0xe8, 0xdb, 0xff, 0xff, 0xff]); // call .-0x20
            if offset == 0x60 || (offset == 0x20 && replace_low_half) {
                code.extend_from_slice(&[0x31, 0xc0]); // xor eax, eax
            }
            code.push(0xc3);
            functions.push((ENTRY + offset as u64, ENTRY + code.len() as u64));
        }
        if read_g {
            code.resize(0x80, 0xcc);
            // call g; mov rcx, rdx; ret
            code.extend_from_slice(&[0xe8, 0x9b, 0xff, 0xff, 0xff, 0x48, 0x89, 0xd1, 0xc3]);
            functions.push((ENTRY + 0x80, ENTRY + code.len() as u64));
        }
        let mut strict_index = CallerIndex::scan(vec![(ENTRY, code.clone())], &[], None, 0);
        strict_index.set_functions(functions.clone());
        strict_index.use_strict_rules();
        let mut index = CallerIndex::scan(vec![(ENTRY, code)], &[], None, 0);
        index.set_functions(functions);
        assert_eq!(index.unread_result(ENTRY).is_some(), replace_low_half);
        assert!(index.unread_result_handed_on(ENTRY).is_some());
        Self {
            index,
            strict_index,
            exported: true,
        }
    }
}

impl CalleeSource for Forwarders {
    fn unread_result(&self, entry: u64, strict: bool) -> Option<Arc<UnreadResult>> {
        if strict {
            &self.strict_index
        } else {
            &self.index
        }
        .unread_result(entry)
        .map(Arc::new)
    }

    fn unread_result_handed_on(&self, entry: u64, strict: bool) -> Option<Arc<UnreadResult>> {
        if strict {
            &self.strict_index
        } else {
            &self.index
        }
        .unread_result_handed_on(entry)
        .map(Arc::new)
    }

    fn second_result(&self, entry: u64, view: SecondResultView) -> Option<Arc<SecondResult>> {
        let result = if view.strict {
            self.strict_index
                .second_result_precise(entry, view.past_branches, view.extended_search)
        } else {
            self.index.second_result(entry)
        };
        visible_second_result(result.map(Arc::new), view)
    }

    fn exported_entry(&self, entry: u64) -> bool {
        self.exported && entry == ENTRY + 0x40
    }
}

#[test]
fn exported_forwarder_keeps_rax_through_two_returns() {
    let graph = sysv(&[&[0xb8, 42, 0, 0, 0], X86_RET]);
    let callers = Forwarders::new(&graph, false);
    let old = run_with(&graph, profile::before_call_boundaries(), &callers);
    assert!(old.signature().starts_with("void "), "{}", old.text());
    assert!(
        old.text().contains("whose callers do (0x104a8)"),
        "{}",
        old.text()
    );
    let run = decompile(&graph, &callers);
    assert_eq!(run.text(), decompile(&graph, &NoCallees).text());
}

#[test]
fn exported_forwarder_keeps_the_possible_rdx_half() {
    let graph = sysv_mkpair();
    let run = decompile(&graph, &Forwarders::new(&graph, false));
    assert_eq!(run.status(), DecompilationStatus::Partial, "{}", run.text());
    assert_eq!(
        run.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 10)]
    );
    assert_eq!(run.text(), decompile(&graph, &NoCallees).text());
}

#[test]
fn exported_forwarder_keeps_rdx_when_g_replaces_rax() {
    let graph = sysv_mkpair();
    let callers = Forwarders::new(&graph, true);
    assert!(
        callers
            .unread_result(ENTRY, false)
            .unwrap()
            .handed_on
            .is_empty()
    );
    assert!(
        callers
            .second_result(ENTRY, SecondResultView::default())
            .is_none()
    );
    assert_eq!(
        callers.index.second_result(ENTRY),
        Some(SecondResult::Forwarded {
            callers: vec![ENTRY + 0x20]
        })
    );
    let run = decompile(&graph, &callers);
    assert_eq!(run.status(), DecompilationStatus::Partial, "{}", run.text());
    assert_eq!(
        run.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 10)]
    );
    assert_eq!(run.text(), decompile(&graph, &NoCallees).text());
}

#[test]
fn exported_forwarder_keeps_rdx_when_another_caller_reads_it() {
    let graph = sysv_mkpair();
    let callers = Forwarders::with_reader(&graph, true, true);
    assert_eq!(
        callers.index.second_result(ENTRY + 0x20),
        Some(SecondResult::Read { call: ENTRY + 0x80 })
    );
    let run = decompile(&graph, &callers);
    assert_eq!(run.status(), DecompilationStatus::Partial, "{}", run.text());
    assert_eq!(run.text(), decompile(&graph, &NoCallees).text());
}

#[test]
fn exported_forwarder_keeps_rdx_with_plt_export_names() {
    use crate::decompile::elf_plt_exports::ElfPltExports;
    use crate::decompile::pipeline::{Context, run_with};
    let mut graph = sysv_mkpair();
    let context = Context::for_profile(profile::current());
    let expected = run_with(&graph, &context, &NoCallees).decompilation.text();
    assert!(expected.contains("may be the second half"), "{expected}");
    // The PLT naming wrapper must still consult the image's RDX evidence.
    graph.warnings.push(
        "plt export: stub 0x1050 jumps through slot 0x4000, bound to the symbol other, \
         which this image defines at 0x2000"
            .to_owned(),
    );
    for read_g in [false, true] {
        let callers = Forwarders::with_reader(&graph, true, read_g);
        let wrapped = ElfPltExports::for_graph(&graph, &callers).expect("PLT naming wrapper");
        assert!(
            wrapped
                .second_result(ENTRY, SecondResultView::default())
                .is_none()
        );
        assert_eq!(
            run_with(&graph, &context, &callers).decompilation.text(),
            expected
        );
    }
}

#[test]
fn exported_forwarder_keeps_xmm0_through_two_returns() {
    // cvtsi2sd xmm0, edi; ret
    let graph = sysv(&[&[0xf2, 0x0f, 0x2a, 0xc7], X86_RET]);
    for replace_low_half in [false, true] {
        let run = decompile(&graph, &Forwarders::new(&graph, replace_low_half));
        assert!(run.text().contains("return /*double*/"), "{}", run.text());
        assert_eq!(run.text(), decompile(&graph, &NoCallees).text());
    }
}

#[test]
fn a_private_forwarder_does_not_make_an_ignored_pair_a_result() {
    let graph = sysv_mkpair();
    for replace_low_half in [false, true] {
        let mut callers = Forwarders::new(&graph, replace_low_half);
        callers.exported = false;
        let old = run_with(&graph, profile::before_call_boundaries(), &callers);
        assert!(old.signature().starts_with("void "), "{}", old.text());
        // The last caller overwrites RAX only. RDX is still live on RET.
        let gen7 = profile::profile(
            (profile::current().id & !profile::GENERATION_FIELD) | profile::GENERATION_SEVEN_BITS,
        )
        .unwrap();
        let run = run_with(&graph, gen7, &callers);
        assert_eq!(
            decompile(&graph, &callers).status(),
            DecompilationStatus::Partial
        );
        assert_eq!(
            run.status(),
            DecompilationStatus::Complete,
            "{}",
            run.text()
        );
        assert_eq!(run.text(), old.text());
    }
}

/// The same for AArch64: add x8, x0, x0, lsl #1; eor x1, x1, x0;
/// mov x0, x8; ret.
fn aapcs_mkpair() -> FunctionGraph {
    aapcs(&[0x8b00_0408, 0xca00_0021, 0xaa08_03e0, 0xd65f_03c0])
}

#[test]
fn a_pair_a_caller_reads_is_shown_whole_on_system_v() {
    let run = decompile(&sysv_mkpair(), &read_by_a_caller());
    let signature_line = run
        .output
        .decompilation
        .lines
        .iter()
        .find(|line| line.text.starts_with("uint128_t "))
        .unwrap();
    let ty = &signature_line.tokens[0];
    assert_eq!(ty.start, 0);
    assert_eq!(ty.len as usize, "uint128_t".len());
    assert_eq!(ty.basis, crate::decompile::origin::Basis::Assumed);
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(run.pair_issues(), [], "{text}");
    let signature = run.signature();
    assert!(signature.starts_with("uint128_t "), "{text}");
    assert!(
        signature.contains("rdi") && signature.contains("rsi"),
        "{text}"
    );
    let body: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(body.contains("return zw_pair("), "{text}");
    assert!(
        body.contains("rsi ^ rdi") || body.contains("rdi ^ rsi"),
        "{text}"
    );
}

#[test]
fn a_pair_a_caller_reads_is_shown_whole_on_aapcs64() {
    let run = decompile(&aapcs_mkpair(), &read_by_a_caller());
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(run.pair_issues(), [], "{text}");
    let signature = run.signature();
    assert!(signature.starts_with("uint128_t "), "{text}");
    assert!(
        signature.contains("x0") && signature.contains("x1"),
        "{text}"
    );
    let body: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(body.contains("return zw_pair("), "{text}");
    assert!(
        body.contains("x1 ^ x0") || body.contains("x0 ^ x1"),
        "{text}"
    );
}

#[test]
fn a_pair_without_evidence_is_partial_and_keeps_its_parameter_on_system_v() {
    // Before the layer: `uint64_t mkpair(uint64_t rdi)`, complete, with the
    // second half and the second parameter gone.
    let before = decompile_before(&sysv_mkpair(), &NoCallees);
    assert_eq!(before.status(), DecompilationStatus::Complete);
    assert!(!before.signature().contains("rsi"), "{}", before.text());
    let run = decompile(&sysv_mkpair(), &NoCallees);
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Partial, "{text}");
    assert_eq!(
        run.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 10)],
        "{text}"
    );
    assert!(
        run.reasons().iter().any(|reason| reason
            == "a value is left in rdx at the return; it may be the second half of the result"),
        "{:?}",
        run.reasons()
    );
    // The first half is returned as before, the value left in RDX is
    // named after it, and the parameter only it reads stays.
    let signature = run.signature();
    assert!(signature.starts_with("uint64_t "), "{text}");
    assert!(signature.contains("rsi"), "{text}");
    let body: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!body.contains("zw_pair("), "{text}");
    assert!(
        body.contains("/* rdx = rsi ^ rdi: may be the second half of the result */")
            || body.contains("/* rdx = rdi ^ rsi: may be the second half of the result */"),
        "{text}"
    );
}

#[test]
fn a_pair_without_evidence_is_partial_and_keeps_its_parameter_on_aapcs64() {
    let before = decompile_before(&aapcs_mkpair(), &NoCallees);
    assert_eq!(before.status(), DecompilationStatus::Complete);
    assert!(!before.signature().contains("x1"), "{}", before.text());
    let run = decompile(&aapcs_mkpair(), &NoCallees);
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Partial, "{text}");
    assert_eq!(
        run.pair_issues(),
        [(IssueKind::SecondResultInX1, ENTRY + 12)],
        "{text}"
    );
    assert!(
        run.reasons().iter().any(|reason| reason
            == "a value is left in x1 at the return; it may be the second half of the result"),
        "{:?}",
        run.reasons()
    );
    let signature = run.signature();
    assert!(signature.starts_with("uint64_t "), "{text}");
    assert!(signature.contains("x1"), "{text}");
    let body: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!body.contains("zw_pair("), "{text}");
    assert!(
        body.contains("/* x1 = x1 ^ x0: may be the second half of the result */"),
        "{text}"
    );
}

#[test]
fn callers_that_overwrite_the_second_register_leave_the_text_as_it_was() {
    let unread = Callers {
        second: Some(SecondResult::Unread {
            calls: vec![0x10474],
            jumps: Vec::new(),
        }),
    };
    let before = decompile_before(&sysv_mkpair(), &unread);
    let run = decompile(&sysv_mkpair(), &unread);
    assert_eq!(run.status(), DecompilationStatus::Complete);
    assert_eq!(run.text(), before.text());
}

/// keep_arg: `return x * 7;` with the next argument registers untouched.
#[test]
fn an_argument_left_untouched_keeps_the_function_complete() {
    // lea rax, [rdi*8]; sub rax, rdi; ret: RDX is never written.
    let graph = sysv(&[
        &[0x48, 0x8d, 0x04, 0xfd, 0, 0, 0, 0],
        &[0x48, 0x29, 0xf8],
        X86_RET,
    ]);
    let run = decompile(&graph, &NoCallees);
    assert_eq!(
        run.status(),
        DecompilationStatus::Complete,
        "{}",
        run.text()
    );
    assert_eq!(run.pair_issues(), []);
    assert_eq!(run.text(), decompile_before(&graph, &NoCallees).text());
    // lsl x8, x0, #3; sub x0, x8, x0; ret: X1 is never written.
    let graph = aapcs(&[0xd37d_f008, 0xcb00_0100, 0xd65f_03c0]);
    let run = decompile(&graph, &NoCallees);
    assert_eq!(
        run.status(),
        DecompilationStatus::Complete,
        "{}",
        run.text()
    );
    assert_eq!(run.pair_issues(), []);
    assert_eq!(run.text(), decompile_before(&graph, &NoCallees).text());
}

/// call_then_return: `return ext(x) + 1;`
#[test]
fn a_register_a_call_clobbered_and_nothing_wrote_after_keeps_the_function_complete() {
    // push rax; call ext; inc rax; pop rcx; ret.
    let graph = sysv(&[
        &[0x50],
        &[0xe8, 0x1a, 0x00, 0x00, 0x00],
        &[0x48, 0xff, 0xc0],
        &[0x59],
        X86_RET,
    ]);
    let run = decompile(&graph, &NoCallees);
    assert_eq!(
        run.status(),
        DecompilationStatus::Complete,
        "{}",
        run.text()
    );
    assert_eq!(run.pair_issues(), []);
    assert_eq!(run.text(), decompile_before(&graph, &NoCallees).text());
    // stp x29, x30, [sp, #-16]!; mov x29, sp; bl ext; add x0, x0, #1;
    // ldp x29, x30, [sp], #16; ret.
    let graph = aapcs(&[
        0xa9bf_7bfd,
        0x9100_03fd,
        0x9400_000d,
        0x9100_0400,
        0xa8c1_7bfd,
        0xd65f_03c0,
    ]);
    let run = decompile(&graph, &NoCallees);
    assert_eq!(
        run.status(),
        DecompilationStatus::Complete,
        "{}",
        run.text()
    );
    assert_eq!(run.pair_issues(), []);
    assert_eq!(run.text(), decompile_before(&graph, &NoCallees).text());
}

#[test]
fn only_returns_reached_with_a_written_value_are_listed() {
    let ir = lift_function_for_schema(&sysv_mkpair(), profile::current().ir_schema);
    let (written, returns) = written_returns(&ir, PairConvention::SysVAmd64);
    assert_eq!(written, BTreeSet::from([ENTRY + 10]));
    assert_eq!(returns, BTreeSet::from([ENTRY + 10]));
    // The call ends what was written before it.
    let graph = sysv(&[
        &[0x48, 0x89, 0xf2],
        &[0xe8, 0x1a, 0x00, 0x00, 0x00],
        X86_RET,
    ]);
    let ir = lift_function_for_schema(&graph, profile::current().ir_schema);
    let (written, returns) = written_returns(&ir, PairConvention::SysVAmd64);
    assert!(written.is_empty());
    assert_eq!(returns.len(), 1);
    // A callee known to keep RDX (`callee_effects::keep_across_calls`)
    // leaves the value written before the call: still the function's.
    let kept = |mut ir: crate::ir::FunctionIr| {
        let call = &mut ir.blocks[0].instructions[1];
        call.effects = vec![crate::ir::Effect::AbiCall {
            target: crate::ir::ControlTarget::Direct { address: 0x9000 },
            convention: crate::ir::CallConvention::SysvAmd64,
            link_address: None,
            go_evidence: None,
        }];
        crate::callee_effects::keep_across_calls(&mut ir, &[(0x9000, vec!["rdx".to_owned()])]);
        written_returns(&ir, PairConvention::SysVAmd64).0
    };
    assert_eq!(kept(ir), BTreeSet::from([ENTRY + 8]));
    // Without the write before it, the kept value is what the function
    // received: nothing is written. lea rax, [rdi]; call; ret.
    let graph = sysv(&[
        &[0x48, 0x8d, 0x07],
        &[0xe8, 0x1a, 0x00, 0x00, 0x00],
        X86_RET,
    ]);
    let ir = lift_function_for_schema(&graph, profile::current().ir_schema);
    assert!(kept(ir).is_empty());
}

/// use_pair and mkpair_used as clang 18 lays them out in an AArch64
/// shared object.
#[test]
fn an_aarch64_caller_that_reads_x1_is_evidence() {
    let words: [u32; 11] = [
        0xa9bf_7bfd, // 1046c: stp x29, x30, [sp, #-0x10]!
        0x9100_03fd, // mov x29, sp
        0x9400_0005, // 10474: bl 0x10488
        0x8b01_0828, // add x8, x1, x1, lsl #2
        0x8b00_0100, // add x0, x8, x0
        0xa8c1_7bfd, // ldp x29, x30, [sp], #0x10
        0xd65f_03c0, // ret
        0x8b00_0408, // 10488: add x8, x0, x0, lsl #1
        0xca00_0021, // eor x1, x1, x0
        0xaa08_03e0, // mov x0, x8
        0xd65f_03c0, // ret
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let index = A64Callers::scan(vec![(0x1046c, bytes.clone())]);
    assert_eq!(
        index.second_result(0x10488),
        Some(SecondResult::Read { call: 0x10474 })
    );
    // A caller that writes X1 first reads nothing: mov x1, #0 after the
    // bl. With no other way in, every caller overwrites it, which only
    // semantic profile bit 72 reads.
    let mut words = words;
    words[3] = 0xd280_0001;
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let index = A64Callers::scan(vec![(0x1046c, bytes)]);
    assert_eq!(
        index.second_result(0x10488),
        Some(SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps: Vec::new(),
        })
    );
}

/// The index reads its code in pieces and keeps only its answers: a call,
/// and the code after one, that straddle a piece's end read as the bytes
/// whole did, from an unaligned segment start; a callee with more calls
/// than the bound has no answer.
#[test]
fn an_aarch64_index_read_in_pieces_answers_as_the_bytes_whole() {
    const NOP: u32 = 0xd503_201f;
    const READ_X1: u32 = 0x8b01_0828; // add x8, x1, x1, lsl #2
    const CBZ_X1: u32 = 0xb400_0001; // cbz x1, .
    let start = 0x1_0002u64;
    // Two bytes before the first aligned word, then words to past the
    // second piece.
    let mut bytes = vec![0xaa, 0xbb];
    let words = (2 * PIECE_BYTES + 16) / 4;
    bytes.extend((0..words).flat_map(|_| NOP.to_le_bytes()));
    let mut put = |offset: usize, word: u32| {
        bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    };
    let bl = |offset: usize, target: u64| {
        let at = start + offset as u64;
        0x9400_0000 | ((target.wrapping_sub(at) as u32 >> 2) & 0x03ff_ffff)
    };
    let (one, two, many) = (0x1_0004u64, 0x1_0008u64, 0x1_000cu64);
    // The code after this call crosses the first piece's end before it
    // reads X1 (the word at 0xfffe is half in each piece).
    put(0xffee, bl(0xffee, two));
    put(0xfffe, CBZ_X1);
    // This call is itself half in the second piece and half in the third.
    put(0x1_fffe, bl(0x1_fffe, one));
    put(0x2_0002, READ_X1);
    // A later call of the same callee that reads X1 is not its answer.
    put(0x2_0006, bl(0x2_0006, one));
    put(0x2_000a, READ_X1);
    // More calls than the bound, each followed by a read.
    for at in 0..=super::super::return_uses::MAX_CALL_SITES {
        let offset = 0x1002 + 8 * at;
        put(offset, bl(offset, many));
        put(offset + 4, READ_X1);
    }
    let index = A64Callers::scan(vec![(start, bytes)]);
    assert_eq!(
        index.second_result(two),
        Some(SecondResult::Read {
            call: start + 0xffee
        })
    );
    assert_eq!(
        index.second_result(one),
        Some(SecondResult::Read {
            call: start + 0x1_fffe
        })
    );
    assert_eq!(index.second_result(many), None);
    assert_eq!(index.reading.len(), 2);
}

#[test]
fn x1_reads_and_writes_are_classified() {
    let access = |word: u32| x1_access(&crate::aarch64::decode(&word.to_le_bytes()).unwrap());
    assert_eq!(access(0x8b01_0828), Access::Read); // add x8, x1, x1, lsl #2
    assert_eq!(access(0xca00_0021), Access::Read); // eor x1, x1, x0
    assert_eq!(access(0xd280_0001), Access::Write); // mov x1, #0
    assert_eq!(access(0xaa00_03e1), Access::Write); // mov x1, x0
    assert_eq!(access(0xf940_0021), Access::Read); // ldr x1, [x1]
    assert_eq!(access(0xf940_0001), Access::Write); // ldr x1, [x0]
    assert_eq!(access(0xa940_07e0), Access::Write); // ldp x0, x1, [sp]
    assert_eq!(access(0xa900_07e0), Access::Read); // stp x0, x1, [sp]
    assert_eq!(access(0xb400_0001), Access::Read); // cbz x1, .
    assert_eq!(access(0x8b00_0108), Access::None); // add x8, x8, x0
}

/// use_pair and mkpair_used as clang 18 lays them out in an x86-64 shared
/// object.
#[test]
fn an_x86_64_caller_that_reads_rdx_is_evidence() {
    let code: Vec<u8> = [
        &[0x50][..],                     // 1460: push rax
        &[0xe8, 0x0a, 0x00, 0x00, 0x00], // 1461: call 0x1470
        &[0x48, 0x8d, 0x0c, 0x92],       // lea rcx, [rdx + rdx*4]
        &[0x48, 0x01, 0xc8],             // add rax, rcx
        &[0x59],                         // pop rcx
        &[0xc3],                         // ret
        &[0x90],                         // nop
        &[0x48, 0x89, 0xf2],             // 1470: mov rdx, rsi
        &[0x48, 0x8d, 0x04, 0x7f],       // lea rax, [rdi + rdi*2]
        &[0x48, 0x31, 0xfa],             // xor rdx, rdi
        &[0xc3],                         // ret
    ]
    .concat();
    let index = CallerIndex::scan(vec![(0x1460, code.clone())], &[], None, 0x1000);
    assert_eq!(
        index.second_result(0x1470),
        Some(SecondResult::Read { call: 0x1461 })
    );
    // A caller that zeroes EDX first, then returns: every path overwrites.
    let mut zeroed = code.clone();
    zeroed[6..10].copy_from_slice(&[0x31, 0xd2, 0x90, 0x90]); // xor edx, edx; nop; nop
    let index = CallerIndex::scan(vec![(0x1460, zeroed)], &[], None, 0x1000);
    assert_eq!(
        index.second_result(0x1470),
        Some(SecondResult::Unread {
            calls: vec![0x1461],
            jumps: Vec::new(),
        })
    );
    // `or rdx, -1` makes RDX a constant: a write.
    let mut ones = code.clone();
    ones[6..10].copy_from_slice(&[0x48, 0x83, 0xca, 0xff]);
    let index = CallerIndex::scan(vec![(0x1460, ones)], &[], None, 0x1000);
    assert_eq!(
        index.second_result(0x1470),
        Some(SecondResult::Unread {
            calls: vec![0x1461],
            jumps: Vec::new(),
        })
    );
    // `setg dl` writes part of RDX: a later read of EDX may use only that
    // part (`setg dl; or eax, edx`), so it says nothing either way.
    let mut part = code.clone();
    part[6..10].copy_from_slice(&[0x0f, 0x9f, 0xc2, 0x90]);
    part[10..13].copy_from_slice(&[0x09, 0xd0, 0x90]);
    let index = CallerIndex::scan(vec![(0x1460, part)], &[], None, 0x1000);
    assert_eq!(index.second_result(0x1470), None);
}

/// The image's names for a callee that is `strlen`.
struct Strlen;

impl CalleeSource for Strlen {
    fn name(&self, address: u64) -> Option<String> {
        (address == 0x9000).then(|| "strlen".to_owned())
    }

    fn prototype(
        &self,
        callee: &crate::decompile::calls::Callee<'_>,
    ) -> Option<crate::decompile::calls::Prototype> {
        if *callee != crate::decompile::calls::Callee::Address(0x9000) {
            return None;
        }
        let row = crate::decompile::protos::lookup_exact(
            crate::decompile::protos::Family::Posix,
            "strlen",
        )?;
        Some(crate::decompile::calls::Prototype {
            parameters: row.param_count() as u8,
            variadic: row.is_variadic(),
            row: row.row_id().0,
        })
    }
}

/// A callee partial only for what it leaves in RDX still tells its callers
/// the types of its parameters (the callee-types layer), and nothing of
/// its result.
#[test]
fn a_function_partial_only_for_its_second_register_still_types_its_parameters() {
    // push rbx; mov rbx, rsi; call strlen; lea rdx, [rbx + rax]; pop rbx;
    // ret: `const char *` in RDI, a sum left in RDX.
    let graph = sysv(&[
        &[0x53],
        &[0x48, 0x89, 0xf3],
        &[0xe8, 0x6f, 0x8b, 0xff, 0xff],
        &[0x48, 0x8d, 0x14, 0x03],
        &[0x5b],
        X86_RET,
    ]);
    let run = decompile(&graph, &Strlen);
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Partial, "{text}");
    assert_eq!(
        run.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 14)],
        "{text}"
    );
    let signature =
        crate::decompile::callee_reads::signature_of_output(&run.output, ENTRY, "elf", "x86_64")
            .unwrap_or_else(|| panic!("no signature for\n{text}"));
    assert!(
        signature.params.first().is_some_and(Option::is_some),
        "{signature:?}\n{text}"
    );
    assert_eq!(
        signature.returns,
        crate::decompile::library_types::BodyReturn::Uncertain
    );
    let old = profile::profile(
        (profile::current().id & !profile::GENERATION_FIELD) | profile::GENERATION_SEVEN_BITS,
    )
    .unwrap();
    let prior = run_with(&graph, old, &Strlen);
    assert_eq!(
        crate::decompile::callee_reads::signature_of_output(&prior.output, ENTRY, "elf", "x86_64")
            .unwrap()
            .returns,
        crate::decompile::library_types::BodyReturn::Unknown
    );
}

/// Without evidence either way, a return some path reaches with what a
/// call left in RDX is no candidate: not every path brings a value the
/// function made for the return alone. The text is the layer below's.
#[test]
fn a_second_value_a_call_may_have_left_changes_nothing() {
    // test edi, edi; je L; mov edx, 1; jmp R; L: call f; R: ret.
    let graph = sysv_blocks(&[
        (&[&[0x85, 0xff], &[0x74, 0x07]], &[1, 2]),
        (&[&[0xba, 0x01, 0, 0, 0], &[0xeb, 0x05]], &[3]),
        (&[&[0xe8, 0x00, 0x10, 0x00, 0x00]], &[3]),
        (&[X86_RET], &[]),
    ]);
    unchanged(&graph);
}

/// The layer leaves the function as the profile below it prints it:
/// the same status, no pair issue, the same text.
fn unchanged(graph: &FunctionGraph) {
    unchanged_with(graph, &NoCallees);
}

/// [`unchanged`] with `callees` as the image's evidence.
fn unchanged_with(graph: &FunctionGraph, callees: &dyn CalleeSource) {
    let before = decompile_before(graph, callees);
    let run = decompile(graph, callees);
    assert_eq!(run.pair_issues(), [], "{}", run.text());
    assert_eq!(run.status(), before.status(), "{}", run.text());
    assert_eq!(run.text(), before.text());
}

/// A value the function itself reads after writing it is a temporary, not
/// a candidate result, whatever is left in the register at the return.
#[test]
fn a_temporary_the_function_reads_changes_nothing() {
    // mov edx, edi; shl rdx, 9; lea rax, [rsi + rdx]; ret (tar 0xe260's
    // shape).
    unchanged(&sysv(&[
        &[0x89, 0xfa],
        &[0x48, 0xc1, 0xe2, 0x09],
        &[0x48, 0x8d, 0x04, 0x16],
        X86_RET,
    ]));
    // A loop counter: mov edx, 8; L: add rax, rdi; sub rdx, 1; jne L; ret.
    unchanged(&sysv_blocks(&[
        (&[&[0xba, 0x08, 0, 0, 0]], &[1]),
        (
            &[
                &[0x48, 0x01, 0xf8],
                &[0x48, 0x83, 0xea, 0x01],
                &[0x75, 0xf7],
            ],
            &[1, 2],
        ),
        (&[X86_RET], &[]),
    ]));
}

/// An instruction there for the flags it sets leaves a value nothing
/// reads, which is no candidate either (`and edx, 0x40; jne`, Python 3.12's
/// PyUnicode_FromOrdinal).
#[test]
fn a_value_left_by_a_flag_test_changes_nothing() {
    // mov edx, edi; and edx, 0x40; jne L; mov eax, 1; ret; L: xor eax,
    // eax; ret.
    unchanged(&sysv_blocks(&[
        (
            &[&[0x89, 0xfa], &[0x83, 0xe2, 0x40], &[0x75, 0x06]],
            &[1, 2],
        ),
        (&[&[0xb8, 0x01, 0, 0, 0], X86_RET], &[]),
        (&[&[0x31, 0xc0], X86_RET], &[]),
    ]));
}

/// A function that also leaves an unread value in a register that is only
/// ever an argument hands on an argument list (the machine outliner's
/// fragments), and one whose first register holds no value of its own has
/// no result the second could be half of: neither is reported.
#[test]
fn an_argument_list_or_a_lone_second_register_changes_nothing() {
    // mov x0, x3; mov x1, x2; mov w2, #16; ret.
    unchanged(&aapcs(&[
        0xaa03_03e0,
        0xaa02_03e1,
        0x5280_0202,
        0xd65f_03c0,
    ]));
    // mov x4, sp; mov x1, x2; mov w2, #16; ret (OUTLINED_FUNCTION_3).
    unchanged(&aapcs(&[
        0x9100_03e4,
        0xaa02_03e1,
        0x5280_0202,
        0xd65f_03c0,
    ]));
    // lsl x1, x1, #1; ret: X0 passes through.
    unchanged(&aapcs(&[0xd37f_f821, 0xd65f_03c0]));
    // adrp x1, 0; add x1, x1, #0x32a; ret (OUTLINED_FUNCTION_2): X0 is
    // never named, so even a caller that reads X1 proves no pair.
    unchanged_with(
        &aapcs(&[0x9000_0001, 0x910c_a821, 0xd65f_03c0]),
        &read_by_a_caller(),
    );
}

/// A `pop` into RDX only restores the stack pointer (`push rax ... pop
/// rdx`, whatever was pushed); `idiv` leaves the remainder in RDX as a
/// second output. Neither is a candidate.
#[test]
fn a_pop_or_an_implicit_output_changes_nothing() {
    // push rax; lea rax, [rdi + rdi]; pop rdx; ret.
    unchanged(&sysv(&[
        &[0x50],
        &[0x48, 0x8d, 0x04, 0x3f],
        &[0x5a],
        X86_RET,
    ]));
    // mov eax, edi; cdq; idiv esi; ret.
    unchanged(&sysv(&[&[0x89, 0xf8], &[0x99], &[0xf7, 0xfe], X86_RET]));
    // ldr x2, [x1], #8; mov x0, x2; ret: X1 is written back as a base.
    unchanged(&aapcs(&[0xf840_8422, 0xaa02_03e0, 0xd65f_03c0]));
}

/// The image's name for a datum at 0x5000.
struct Table;

impl CalleeSource for Table {
    fn data_name(&self, address: u64) -> Option<String> {
        (address == 0x5000).then(|| "table".to_owned())
    }

    fn address_name(&self, address: u64) -> Option<crate::decompile::names::AddressName> {
        (address == 0x5000).then_some(crate::decompile::names::AddressName::Data)
    }
}

/// The note naming an unproven second value is one comment however the
/// value prints: a note of its own (`/* 0x5000 */`) does not end it early.
#[test]
fn the_note_on_a_second_value_is_one_comment() {
    // mov eax, edi; mov edx, 0x5000; ret.
    let graph = sysv(&[&[0x89, 0xf8], &[0xba, 0x00, 0x50, 0x00, 0x00], X86_RET]);
    let run = decompile(&graph, &Table);
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Partial, "{text}");
    let line = text
        .lines()
        .find(|line| line.contains("second half"))
        .unwrap_or_else(|| panic!("{text}"));
    let note = &line[line.find("/* rdx = ").unwrap_or_else(|| panic!("{text}"))..];
    assert_eq!(note.matches("/*").count(), 1, "{text}");
    assert_eq!(note.matches("*/").count(), 1, "{text}");
    assert!(
        note.ends_with(": may be the second half of the result */"),
        "{text}"
    );
    assert!(note.contains("0x5000"), "{text}");
}

/// `mkpair` in a Mach-O image.
fn macho_mkpair() -> FunctionGraph {
    let mut graph = aapcs_mkpair();
    graph.format = "macho".to_owned();
    graph
}

/// A caller in the image reads X1 only past the branches after its call.
fn read_past_a_branch() -> Callers {
    Callers {
        second: Some(SecondResult::ReadPastBranch { call: 0x10474 }),
    }
}

/// Under semantic profile bit 67, which a Mach-O arm64 graph that writes X1
/// selects, a caller's read of X1 past its branches is evidence of the pair
/// where every return holds an X1 the function wrote; below it, the read is
/// no evidence and the value left in X1 is reported as before.
#[test]
fn a_read_of_x1_past_a_branch_is_evidence_under_bit_67() {
    let graph = macho_mkpair();
    assert!(profile::for_graph(profile::current(), &graph).has_x1_past_branches());
    assert!(!profile::for_graph(profile::current(), &aapcs_mkpair()).has_x1_past_branches());
    // A graph that only reads X1 keeps the profile below the bit.
    let reads_only = self::graph(
        "macho",
        "aarch64",
        &[
            0x8b01_0000u32.to_le_bytes().to_vec(), // add x0, x0, x1
            0xd63f_0020u32.to_le_bytes().to_vec(), // blr x1
            0xd65f_03c0u32.to_le_bytes().to_vec(), // ret
        ],
    );
    assert!(!profile::for_graph(profile::current(), &reads_only).has_x1_past_branches());
    let run = decompile(&graph, &read_past_a_branch());
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(run.pair_issues(), [], "{text}");
    assert!(run.signature().starts_with("uint128_t "), "{text}");
    let below = profile::without_x1_past_branches(profile::current());
    let before = run_with(&graph, below, &read_past_a_branch());
    let text = before.text();
    assert_eq!(before.status(), DecompilationStatus::Partial, "{text}");
    assert_eq!(
        before.pair_issues(),
        [(IssueKind::SecondResultInX1, ENTRY + 12)],
        "{text}"
    );
    assert!(before.signature().starts_with("uint64_t "), "{text}");
}

#[test]
fn every_return_written_needs_a_write_after_the_last_call_on_every_path() {
    use crate::decompile::ssa_build::tests::{
        block, branch, call, compare, constant, function, read, write,
    };
    let ret = || Effect::Return { stack_pop_bytes: 0 };
    let two_returns = |other: Vec<Effect>| {
        function(vec![
            block(
                0,
                &[2, 8],
                vec![compare(read("x0"), constant(0)), branch(8, Some("ne"))],
            ),
            block(2, &[], vec![write("x1", constant(7)), ret()]),
            block(8, &[], other),
        ])
    };
    let both = two_returns(vec![write("x1", constant(1)), ret()]);
    assert!(every_return_written(&both, PairConvention::Aapcs64));
    let one = two_returns(vec![ret()]);
    assert!(!every_return_written(&one, PairConvention::Aapcs64));
    let clobbered = two_returns(vec![
        write("x1", constant(1)),
        call(CallConvention::Aapcs64, Some(0xa)),
        ret(),
    ]);
    assert!(!every_return_written(&clobbered, PairConvention::Aapcs64));
    // A write before the branch reaches both returns.
    let before = function(vec![
        block(
            0,
            &[2, 8],
            vec![write("x1", constant(1)), branch(8, Some("ne"))],
        ),
        block(2, &[], vec![ret()]),
        block(8, &[], vec![ret()]),
    ]);
    assert!(every_return_written(&before, PairConvention::Aapcs64));
    // A loop back to the entry carries no write in.
    let looped = function(vec![
        block(0, &[4], vec![branch(4, None)]),
        block(4, &[0, 8], vec![branch(0, Some("ne"))]),
        block(8, &[], vec![ret()]),
    ]);
    assert!(!every_return_written(&looped, PairConvention::Aapcs64));
    // No return, no proof.
    let none = function(vec![block(0, &[], vec![write("x1", constant(1))])]);
    assert!(!every_return_written(&none, PairConvention::Aapcs64));
}

/// The caller of `an_aarch64_caller_that_reads_x1_is_evidence` with a
/// `cbz x0` between its call and its read of X1.
#[test]
fn an_aarch64_caller_that_reads_x1_past_a_branch_is_weaker_evidence() {
    let words: [u32; 12] = [
        0xa9bf_7bfd, // 1046c: stp x29, x30, [sp, #-0x10]!
        0x9100_03fd, // mov x29, sp
        0x9400_0005, // 10474: bl 0x10488
        0xb400_0040, // cbz x0, 0x10480
        0x8b01_0828, // 1047c: add x8, x1, x1, lsl #2
        0xa8c1_7bfd, // 10480: ldp x29, x30, [sp], #0x10
        0xd65f_03c0, // ret
        0x8b00_0408, // 10488: add x8, x0, x0, lsl #1
        0xca00_0021, // eor x1, x1, x0
        0xaa08_03e0, // mov x0, x8
        0xd65f_03c0, // ret
        0xd503_201f, // nop
    ];
    let scan = |words: &[u32]| {
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        A64Callers::scan(vec![(0x1046c, bytes)])
    };
    assert_eq!(
        scan(&words).second_result(0x10488),
        Some(SecondResult::ReadPastBranch { call: 0x10474 })
    );
    // A write of X1 before the branch reads nothing: every caller
    // overwrites it (bit 72).
    let mut written = words;
    written[3] = 0xd280_0001; // mov x1, #0
    assert_eq!(
        scan(&written).second_result(0x10488),
        Some(SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps: Vec::new(),
        })
    );
    // A straight read is the stronger evidence.
    let mut straight = words;
    straight[3] = 0x8b01_0828;
    assert_eq!(
        scan(&straight).second_result(0x10488),
        Some(SecondResult::Read { call: 0x10474 })
    );
}

#[test]
fn a_read_past_a_branch_is_hidden_from_profiles_before_bit_67() {
    let past = Some(Arc::new(SecondResult::ReadPastBranch { call: 0x10474 }));
    let view = |past_branches, extensions| SecondResultView {
        call_boundaries: false,
        past_branches,
        extensions,
        call_reads: false,
        x64_precision: false,
        strict: false,
        extended_search: false,
        rdx_calls: false,
    };
    assert_eq!(visible_second_result(past.clone(), view(false, true)), None);
    assert_eq!(visible_second_result(past.clone(), view(true, false)), past);
    let read = Some(Arc::new(SecondResult::Read { call: 0x10474 }));
    assert_eq!(
        visible_second_result(read.clone(), view(false, false)),
        read
    );
    // A read through an instruction only the extension decoder classifies
    // is seen only under bit 69.
    let extension = Some(Arc::new(SecondResult::ReadThroughExtension {
        call: 0x10474,
        past_branch: false,
    }));
    assert_eq!(
        visible_second_result(extension.clone(), view(true, false)),
        None
    );
    assert_eq!(
        visible_second_result(extension.clone(), view(false, true)),
        extension
    );
}

/// A caller that reads X1 with `addpt` (FEAT_CPA), which the vendored
/// decoder rejects, is evidence only as a read through the extension
/// decoder (semantic profile bit 69); one that writes X1 with it says
/// nothing.
#[test]
fn an_aarch64_caller_that_reads_x1_with_addpt_is_evidence_through_the_extension_decoder() {
    let words: [u32; 10] = [
        0xa9bf_7bfd, // 1046c: stp x29, x30, [sp, #-0x10]!
        0x9100_03fd, // mov x29, sp
        0x9400_0004, // 10474: bl 0x10484
        0x9a01_2000, // addpt x0, x0, x1
        0xa8c1_7bfd, // ldp x29, x30, [sp], #0x10
        0xd65f_03c0, // ret
        0x8b00_0408, // 10484: add x8, x0, x0, lsl #1
        0xca00_0021, // eor x1, x1, x0
        0xaa08_03e0, // mov x0, x8
        0xd65f_03c0, // ret
    ];
    assert!(crate::aarch64::decode(&words[3].to_le_bytes()).is_err());
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let index = A64Callers::scan(vec![(0x1046c, bytes)]);
    assert_eq!(
        index.second_result(0x10484),
        Some(SecondResult::ReadThroughExtension {
            call: 0x10474,
            past_branch: false,
        })
    );
    // addpt x1, x0, x2 writes X1 before anything reads it (bit 72).
    let mut written = words;
    written[3] = 0x9a02_2001;
    let bytes: Vec<u8> = written.iter().flat_map(|word| word.to_le_bytes()).collect();
    let index = A64Callers::scan(vec![(0x1046c, bytes)]);
    assert_eq!(
        index.second_result(0x10484),
        Some(SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps: Vec::new(),
        })
    );
    // maddpt x8, x9, x1, x7 reads it; subpt sp, sp, xzr names neither.
    let ext = |word: u32| crate::aarch64_ext::decode(word).map(|ext| extension_x1_access(&ext));
    assert_eq!(ext(0x9b61_1d28), Some(Access::Read));
    assert_eq!(ext(0xda1f_37ff), Some(Access::None));
}

/// The caller of `an_aarch64_caller_that_reads_x1_is_evidence` with words
/// at 0x10478 (after its call) and 0x1047c, and the callee from 0x10490.
fn reaching_caller(after: [u32; 2]) -> Vec<u8> {
    let words: [u32; 13] = [
        0xa9bf_7bfd, // 1046c: stp x29, x30, [sp, #-0x10]!
        0x9100_03fd, // mov x29, sp
        0x9400_0007, // 10474: bl 0x10490
        after[0],    // 10478
        after[1],    // 1047c
        0xa8c1_7bfd, // ldp x29, x30, [sp], #0x10
        0xd65f_03c0, // ret
        0xd503_201f, // nop
        0xd503_201f, // 1048c: nop
        0x8b00_0408, // 10490: add x8, x0, x0, lsl #1
        0xca00_0021, // eor x1, x1, x0
        0xaa08_03e0, // mov x0, x8
        0xd65f_03c0, // ret
    ];
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Under semantic profile bit 72 the index also answers for a callee none
/// of whose calls reads X1: where the straight code after a call reaches a
/// direct call with X1 untouched, that call and its callee
/// (`CallReaches`); where every call writes X1 first and no `adr` names
/// the entry and no `adrp` its page, the calls and the other branches to
/// it (`Overwritten`).
#[test]
fn an_aarch64_index_answers_reached_calls_and_overwrites() {
    let scan = |bytes: Vec<u8>| A64Callers::scan(vec![(0x1046c, bytes)]);
    // mov x0, #1; bl 0x10488: X1 untouched up to the call of 0x10488.
    let index = scan(reaching_caller([0xd280_0020, 0x9400_0003]));
    assert_eq!(
        index.second_result(0x10490),
        Some(SecondResult::CallReaches {
            calls: vec![(0x10474, 0x10488)],
        })
    );
    // mov x1, #0 first: overwritten.
    let index = scan(reaching_caller([0xd280_0001, 0x9400_0003]));
    assert_eq!(
        index.second_result(0x10490),
        Some(SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps: Vec::new(),
        })
    );
    // adr x2, 0x10490 names the entry: no answer.
    let adr = 0x1000_0000 | (0x14 >> 2) << 5 | 2;
    let index = scan(reaching_caller([0xd280_0001, adr]));
    assert_eq!(index.second_result(0x10490), None);
    // adrp x2 of its page: no answer.
    let index = scan(reaching_caller([0xd280_0001, 0x9000_0002]));
    assert_eq!(index.second_result(0x10490), None);
    // A branch to the entry is listed as one of its jumps: b 0x10490 at
    // 0x1047c, after the write.
    let index = scan(reaching_caller([0xd280_0001, 0x1400_0005]));
    assert_eq!(
        index.second_result(0x10490),
        Some(SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps: vec![0x1047c],
        })
    );
    // An instruction that reads X1, or a transfer of control, first: no
    // answer (cbz x0 at 0x10478).
    let index = scan(reaching_caller([0xb400_0040, 0xd280_0001]));
    assert_eq!(index.second_result(0x10490), None);
}

#[test]
fn branch_targets_and_formed_addresses_are_decoded() {
    assert_eq!(branch_target(0x1000, 0x1400_0004), Some(0x1010)); // b
    assert_eq!(branch_target(0x1000, 0x17ff_ffff), Some(0xffc)); // b .-4
    assert_eq!(branch_target(0x1000, 0x5400_0080), Some(0x1010)); // b.eq
    assert_eq!(branch_target(0x1000, 0xb4ff_ffe0), Some(0xffc)); // cbz x0
    assert_eq!(branch_target(0x1000, 0x3600_0080), Some(0x1010)); // tbz w0, #0
    assert_eq!(branch_target(0x1000, 0x9400_0004), None); // bl
    assert_eq!(branch_target(0x1000, 0xd61f_0200), None); // br x16
    assert_eq!(address_formed(0x1000, 0x1000_0082), Some((0x1010, false))); // adr x2
    assert_eq!(address_formed(0x1000, 0x10ff_ffe2), Some((0xffc, false))); // adr x2, .-4
    assert_eq!(address_formed(0x1234, 0xb000_0002), Some((0x2000, true))); // adrp x2, +1
    assert_eq!(address_formed(0x1234, 0xf0ff_ffe2), Some((0x0, true))); // adrp x2, -1
    assert_eq!(address_formed(0x1000, 0x9100_0000), None); // add
}

/// The image's evidence about [`ENTRY`] for bit 72, and the register
/// summary of the callee its caller reaches.
struct Reached {
    second: SecondResult,
    reads: u32,
}

impl CalleeSource for Reached {
    fn second_result(&self, address: u64, view: SecondResultView) -> Option<Arc<SecondResult>> {
        visible_second_result(
            (address == ENTRY).then(|| Arc::new(self.second.clone())),
            view,
        )
    }

    fn argument_reads(&self, address: u64, _convention: CallConvention) -> Option<u32> {
        (address == 0x9000).then_some(self.reads)
    }
}

/// Under semantic profile bit 72, which a Mach-O arm64 graph that writes X1
/// selects, a call that the caller reaches with X1 untouched is evidence
/// of the pair when its callee's register summary reads X1, and X1 that
/// every caller overwrites is no result; below the bit both leave the
/// value in X1 reported as before.
#[test]
fn reached_calls_and_overwrites_are_evidence_under_bit_72() {
    let graph = macho_mkpair();
    assert!(profile::for_graph(profile::current(), &graph).has_call_reads());
    assert!(!profile::for_graph(profile::current(), &aapcs_mkpair()).has_call_reads());
    let below = profile::without_call_reads(profile::current());
    let reaches = |reads| Reached {
        second: SecondResult::CallReaches {
            calls: vec![(0x10474, 0x9000)],
        },
        reads,
    };
    let run = decompile(&graph, &reaches(0b11));
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(run.pair_issues(), [], "{text}");
    assert!(run.signature().starts_with("uint128_t "), "{text}");
    let before = run_with(&graph, below, &reaches(0b11));
    let partial = before.text();
    assert_eq!(before.status(), DecompilationStatus::Partial, "{partial}");
    assert_eq!(
        before.pair_issues(),
        [(IssueKind::SecondResultInX1, ENTRY + 12)],
        "{partial}"
    );
    assert!(before.signature().starts_with("uint64_t "), "{partial}");
    // A callee that reads X0 only is no evidence either way.
    let run = decompile(&graph, &reaches(0b01));
    assert_eq!(run.text(), partial);
    assert_eq!(run.status(), DecompilationStatus::Partial);
    let overwritten = |jumps| Reached {
        second: SecondResult::Overwritten {
            calls: vec![0x10474],
            jumps,
        },
        reads: 0,
    };
    let run = decompile(&graph, &overwritten(Vec::new()));
    let text = run.text();
    assert_eq!(run.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(run.pair_issues(), [], "{text}");
    assert!(run.signature().starts_with("uint64_t "), "{text}");
    assert!(!text.contains("x1"), "{text}");
    assert_eq!(
        run_with(&graph, below, &overwritten(Vec::new())).text(),
        partial
    );
    // A branch to the entry from outside the function may be a tail call
    // whose caller reads X1: no evidence.
    let run = decompile(&graph, &overwritten(vec![0x1047c]));
    assert_eq!(run.text(), partial);
}

/// The reserved rows of the runtime contracts count their parameters; a
/// prototype from the database counts its integer and pointer parameters
/// in order, and without one the callee's register summary decides.
#[test]
fn a_second_argument_is_read_by_prototype_or_summary() {
    use crate::decompile::calls::{Callee, Prototype};
    struct Proto(Option<Prototype>, Option<u32>);
    impl CalleeSource for Proto {
        fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
            (*callee == Callee::Address(0x9000))
                .then_some(self.0)
                .flatten()
        }
        fn argument_reads(&self, _address: u64, _convention: CallConvention) -> Option<u32> {
            self.1
        }
    }
    let reserved = |row, parameters| {
        Proto(
            Some(Prototype {
                parameters,
                variadic: false,
                row,
            }),
            Some(0b11),
        )
    };
    assert!(reads_second_argument(&reserved(u32::MAX - 2, 2), 0x9000));
    assert!(!reads_second_argument(&reserved(u32::MAX - 2, 0), 0x9000));
    assert!(reads_second_argument(&reserved(u32::MAX - 1, 2), 0x9000));
    let posix = |name| {
        let row =
            crate::decompile::protos::lookup_exact(crate::decompile::protos::Family::Posix, name)
                .unwrap();
        Proto(
            Some(Prototype {
                parameters: row.param_count() as u8,
                variadic: row.is_variadic(),
                row: row.row_id().0,
            }),
            Some(0b11),
        )
    };
    // A prototype decides over the summary.
    assert!(reads_second_argument(&posix("memmove"), 0x9000));
    assert!(!reads_second_argument(&posix("strlen"), 0x9000));
    assert!(reads_second_argument(&Proto(None, Some(0b11)), 0x9000));
    assert!(!reads_second_argument(&Proto(None, Some(0b01)), 0x9000));
    assert!(!reads_second_argument(&Proto(None, None), 0x9000));
}

#[test]
fn generation_seven_sysv_pair_proofs_and_vtable_arrays() {
    // Pair-returning System V AMD64 function:
    //   mov rax, rdi; mov rdx, rsi; ret
    let pair_fn = sysv(&[&[0x48, 0x89, 0xf8], &[0x48, 0x89, 0xf2], &[0xc3]]);
    let current = profile::current();
    let gen6 =
        profile::profile((current.id & !profile::GENERATION_FIELD) | profile::GENERATION_SIX_BITS)
            .expect("valid gen6 profile");

    // 1. Without evidence, an unproven pair stays partial in generation 7.
    let unproven = decompile(&pair_fn, &NoCallees);
    assert_eq!(unproven.status(), DecompilationStatus::Partial);
    assert_eq!(
        unproven.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 6)]
    );

    // 2. ReadViaVtable proves the pair in generation 7 and stays hidden in generation 6.
    let via_vt = Callers {
        second: Some(SecondResult::ReadViaVtable { call: 0x20000 }),
    };
    let ok_vt = decompile(&pair_fn, &via_vt);
    assert_eq!(
        ok_vt.status(),
        DecompilationStatus::Complete,
        "{}",
        ok_vt.text()
    );
    assert!(
        ok_vt.signature().starts_with("uint128_t "),
        "{}",
        ok_vt.text()
    );
    let old_vt = run_with(&pair_fn, gen6, &via_vt);
    assert_eq!(
        old_vt.status(),
        DecompilationStatus::Partial,
        "{}",
        old_vt.text()
    );

    // 3. ReadPastBranch proves the pair on SysV AMD64 in generation 7 only when
    //    every return writes RDX; a function with one return leaving RDX untouched
    //    stays partial.
    let past = Callers {
        second: Some(SecondResult::ReadPastBranch { call: 0x20010 }),
    };
    let gen7 = profile::profile(
        (current.id & !profile::GENERATION_FIELD) | profile::GENERATION_SEVEN_BITS,
    )
    .unwrap();
    let ok_past = run_with(&pair_fn, gen7, &past);
    assert_eq!(
        decompile(&pair_fn, &past).status(),
        DecompilationStatus::Partial
    );
    assert_eq!(
        ok_past.status(),
        DecompilationStatus::Complete,
        "{}",
        ok_past.text()
    );
    assert!(
        ok_past.signature().starts_with("uint128_t "),
        "{}",
        ok_past.text()
    );
    let old_past = run_with(&pair_fn, gen6, &past);
    assert_eq!(
        old_past.status(),
        DecompilationStatus::Partial,
        "{}",
        old_past.text()
    );

    // Function where only one branch writes RDX:
    //   test rdi, rdi; jz ret_only; mov rax, rdi; mov rdx, rsi; ret; ret_only: xor eax, eax; ret
    let partial_rdx = sysv_blocks(&[
        (&[&[0x48, 0x85, 0xff], &[0x74, 0x07]], &[1, 2]),
        (&[&[0x48, 0x89, 0xf8], &[0x48, 0x89, 0xf2], &[0xc3]], &[]),
        (&[&[0x31, 0xc0], &[0xc3]], &[]),
    ]);
    let still_partial = decompile(&partial_rdx, &past);
    assert_eq!(
        still_partial.status(),
        DecompilationStatus::Partial,
        "{}",
        still_partial.text()
    );
}

#[test]
fn strict67_vtable_reads_only_the_loaded_field() {
    // CallerIndex::second_result_precise proves:
    //    (a) dominated fallthrough read after a conditional branch,
    //    (b) straight-line direct call whose callee unconditionally reads RDX,
    //    (c) static vtable-array indirect calls surviving across stack-spilled calls,
    //    while preserving SecondResult::Unread when a callee overwrites RDX.
    let code_base = 0x10000u64;
    let fn_a = 0x10000u64; // mov rax, rdi; mov rdx, rsi; ret (7 bytes)
    let fn_b = 0x10010u64; // mov rax, rdi; mov rdx, rsi; ret (7 bytes)
    let must_rdx = 0x10020u64; // mov r14, rdx; ret (4 bytes)
    let clobber_rdx = 0x10030u64; // xor edx, edx; ret (3 bytes)
    let caller_fall = 0x10040u64; // call fn_a; test rax, rax; jz +4; mov rbx, rdx; ret; xor eax, eax; ret
    let caller_call = 0x10060u64; // call fn_b; call must_rdx; ret
    let fn_unread = 0x10080u64; // mov rax, rdi; mov rdx, rsi; ret
    let caller_unread = 0x10090u64; // call fn_unread; call clobber_rdx; ret
    let vt_caller = 0x100b0u64;
    let arr_va = 0x20000u64;
    let vt0 = 0x20100u64;
    let vt1 = 0x20200u64;
    let vt_fn0_s20 = 0x10100u64;
    let vt_fn1_s20 = 0x10110u64;
    let vt_fn0_s28 = 0x10120u64;
    let vt_fn1_s28 = 0x10130u64;

    let mut code = vec![0xccu8; 0x180];
    let put = |buf: &mut [u8], addr: u64, bytes: &[u8]| {
        let off = (addr - code_base) as usize;
        buf[off..off + bytes.len()].copy_from_slice(bytes);
    };
    let rel32 = |from_next: u64, to: u64| (to.wrapping_sub(from_next) as i32).to_le_bytes();
    let call_ins = |at: u64, to: u64| {
        let r = rel32(at + 5, to);
        [0xe8, r[0], r[1], r[2], r[3]]
    };

    for addr in [
        fn_a, fn_b, fn_unread, vt_fn0_s20, vt_fn1_s20, vt_fn0_s28, vt_fn1_s28,
    ] {
        put(&mut code, addr, &[0x48, 0x89, 0xf8, 0x48, 0x89, 0xf2, 0xc3]);
    }
    put(&mut code, must_rdx, &[0x49, 0x89, 0xd6, 0xc3]);
    put(&mut code, clobber_rdx, &[0x31, 0xd2, 0xc3]);

    // caller_fall: call fn_a; test rax, rax; jz +4; mov rbx, rdx; ret; xor eax, eax; ret
    put(&mut code, caller_fall, &call_ins(caller_fall, fn_a));
    put(
        &mut code,
        caller_fall + 5,
        &[
            0x48, 0x85, 0xc0, 0x74, 0x04, 0x48, 0x89, 0xd3, 0xc3, 0x31, 0xc0, 0xc3,
        ],
    );
    // caller_call: call fn_b; call must_rdx; ret
    put(&mut code, caller_call, &call_ins(caller_call, fn_b));
    put(
        &mut code,
        caller_call + 5,
        &call_ins(caller_call + 5, must_rdx),
    );
    put(&mut code, caller_call + 10, &[0xc3]);
    // caller_unread: call fn_unread; call clobber_rdx; ret
    put(
        &mut code,
        caller_unread,
        &call_ins(caller_unread, fn_unread),
    );
    put(
        &mut code,
        caller_unread + 5,
        &call_ins(caller_unread + 5, clobber_rdx),
    );
    put(&mut code, caller_unread + 10, &[0xc3]);

    // vt_caller:
    //   lea rcx, [rip + (arr_va - (vt_caller + 7))]
    //   mov rax, [rcx + 8]
    //   mov [rsp + 0x20], rax
    //   call [rax + 0x20]         ; next call must_rdx reads rdx!
    //   call must_rdx
    //   mov rdx, [rsp + 0x20]     ; spill survives across calls!
    //   call [rdx + 0x28]
    //   test rdx, rdx
    //   ret
    let lea_disp = rel32(vt_caller + 7, arr_va);
    let mut p = vt_caller;
    put(
        &mut code,
        p,
        &[
            0x48,
            0x8d,
            0x0d,
            lea_disp[0],
            lea_disp[1],
            lea_disp[2],
            lea_disp[3],
        ],
    );
    p += 7;
    put(&mut code, p, &[0x48, 0x8b, 0x41, 0x08]); // mov rax, [rcx+8]
    p += 4;
    put(&mut code, p, &[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp+0x20], rax
    p += 5;
    let call_s20 = p;
    put(&mut code, p, &[0xff, 0x50, 0x20]); // call [rax+0x20]
    p += 3;
    put(&mut code, p, &call_ins(p, must_rdx));
    p += 5;
    put(&mut code, p, &[0x48, 0x8b, 0x54, 0x24, 0x20]); // mov rdx, [rsp+0x20]
    p += 5;
    let call_s28 = p;
    put(&mut code, p, &[0xff, 0x52, 0x28]); // call [rdx+0x28]
    p += 3;
    put(&mut code, p, &[0x48, 0x85, 0xd2, 0xc3]); // test rdx, rdx; ret

    let mut index = CallerIndex::scan(vec![(code_base, code)], &[], None, code_base);
    index.set_functions(vec![
        (fn_a, fn_a + 7),
        (fn_b, fn_b + 7),
        (must_rdx, must_rdx + 4),
        (clobber_rdx, clobber_rdx + 3),
        (caller_fall, caller_fall + 17),
        (caller_call, caller_call + 11),
        (fn_unread, fn_unread + 7),
        (caller_unread, caller_unread + 11),
        (vt_caller, vt_caller + 40),
        (vt_fn0_s20, vt_fn0_s20 + 7),
        (vt_fn1_s20, vt_fn1_s20 + 7),
        (vt_fn0_s28, vt_fn0_s28 + 7),
        (vt_fn1_s28, vt_fn1_s28 + 7),
    ]);
    index.use_strict_rules();
    index.attach_vtable_relocations(
        vec![
            (arr_va + 8, vt0),
            (arr_va + 24, vt1),
            (vt0 + 0x20, vt_fn0_s20),
            (vt1 + 0x20, vt_fn1_s20),
            (vt0 + 0x28, vt_fn0_s28),
            (vt1 + 0x28, vt_fn1_s28),
        ],
        vec![(arr_va, vt_caller)],
        std::slice::from_ref(&(0x20000..0x20400)),
    );

    assert_eq!(
        index.second_result_precise(fn_b, false, false),
        Some(SecondResult::Read { call: caller_call })
    );
    assert!(matches!(
        index.second_result_precise(fn_unread, false, false),
        Some(SecondResult::Unread { .. })
    ));
    assert_eq!(
        index.second_result_precise(vt_fn0_s20, false, false),
        Some(SecondResult::ReadViaVtable { call: call_s20 })
    );
    assert_eq!(
        index.second_result_precise(vt_fn0_s28, false, false),
        Some(SecondResult::ReadViaVtable { call: call_s28 })
    );
    for pc in [vt_fn1_s20, vt_fn1_s28] {
        assert_eq!(index.second_result_precise(pc, false, false), None);
    }
    assert_eq!(index.second_result_precise(fn_a, true, false), None);
}

#[test]
fn strict67_void_text_does_not_exclude_a_forwarded_go_argument() {
    use crate::decompile::library_types::{BodyReturn, BodySignature};
    struct GoBody;
    impl CalleeSource for GoBody {
        fn go_compiled_entry(&self, address: u64) -> bool {
            address != ENTRY
        }
        fn body_signature(
            &self,
            _: u64,
            _: &'static SemanticProfile,
        ) -> Option<Arc<BodySignature>> {
            // The test source shares the same kind of signature as the image cache.
            Some(Arc::new(BodySignature {
                name: "identity".into(),
                params: Vec::new(),
                returns: BodyReturn::Void,
            }))
        }
    }
    let wrapper = sysv(&[&[0xe8, 0x00, 0x20, 0x00, 0x00], X86_RET]);
    let forwarded = decompile(&wrapper, &GoBody);
    assert_eq!(forwarded.status(), DecompilationStatus::Partial);
    assert!(
        forwarded
            .function()
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::UncertainResult)
    );
}

#[test]
fn strict67_unresolved_callee_only_affects_the_value_it_supplies() {
    use crate::decompile::library_types::{BodyReturn, BodySignature};
    struct Uncertain;
    impl CalleeSource for Uncertain {
        fn body_signature(
            &self,
            _: u64,
            _: &'static SemanticProfile,
        ) -> Option<Arc<BodySignature>> {
            Some(Arc::new(BodySignature {
                name: "callee".into(),
                params: Vec::new(),
                returns: BodyReturn::Uncertain,
            }))
        }
    }
    let call = &[0xe8, 0x00, 0x20, 0x00, 0x00];
    let forwarded = decompile(&sysv(&[call, X86_RET]), &Uncertain);
    assert!(
        forwarded
            .function()
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::UncertainResult)
    );
    assert_eq!(forwarded.status(), DecompilationStatus::Partial);
    let computed = decompile(&sysv(&[call, &[0xb8, 3, 0, 0, 0], X86_RET]), &Uncertain);
    assert_eq!(
        computed.status(),
        DecompilationStatus::Complete,
        "{:?}",
        computed.function().issues
    );
    assert!(computed.text().contains("return 3;"), "{}", computed.text());
}

struct ObservedCaller(ResultRisk);

impl CalleeSource for ObservedCaller {
    fn uncertain_result(&self, address: u64) -> Option<ResultRisk> {
        (address == ENTRY).then_some(self.0)
    }
    fn result_proof(&self, address: u64, proof: ResultProof) -> bool {
        address == ENTRY && proof == ResultProof::LocalScalarDiscard
    }
}

#[test]
fn source17_mixed_tail_exits_keep_both_calls_as_statements() {
    let mut graph = sysv_blocks(&[
        (&[&[0x85, 0xff], &[0x74, 5]], &[1, 2]),
        (&[&[0xe9, 0, 0x20, 0, 0]], &[]),
        (&[&[0xe9, 0, 0x30, 0, 0]], &[]),
    ]);
    for (site, offset) in [(ENTRY + 4, 0x2005), (ENTRY + 9, 0x3005)] {
        // The graph owns each tail target annotation until lifting.
        graph.warnings.push(format!(
            "{}jump at 0x{site:x} to 0x{:x}",
            crate::analysis::TAIL_JUMP_WARNING_PREFIX,
            site + offset
        ));
    }
    let run = decompile(&graph, &ObservedCaller(ResultRisk::Discard));
    assert_eq!(run.status(), DecompilationStatus::Partial);
    let text = run.text();
    assert!(run.signature().starts_with("void "), "{text}");
    assert_eq!(text.matches("tail call").count(), 2, "{text}");
    assert_eq!(
        text.lines()
            .filter(|line| line.trim_start().starts_with("sub_"))
            .count(),
        2,
        "{text}"
    );
}

#[test]
fn source17_discarded_scalar_does_not_turn_a_call_into_a_value() {
    let graph = sysv(&[&[0xe8, 0x00, 0x20, 0x00, 0x00], X86_RET]);
    let discarded = decompile(&graph, &ObservedCaller(ResultRisk::Discard));
    assert_eq!(discarded.status(), DecompilationStatus::Partial);
    let text = discarded.text();
    assert!(discarded.signature().starts_with("void "), "{text}");
    assert!(text.contains("    sub_1248d("), "{text}");
    assert!(text.contains("unconfirmed"), "{text}");
    let other = decompile(&graph, &ObservedCaller(ResultRisk::SecondRegister));
    assert!(
        other.text().contains("return sub_1248d("),
        "{}",
        other.text()
    );
}

#[test]
fn strict67_discard_also_warns_on_a_forwarded_tail_result() {
    struct Discard;
    impl CalleeSource for Discard {
        fn uncertain_result(&self, _: u64) -> Option<ResultRisk> {
            Some(ResultRisk::Discard)
        }
    }
    let mut f = sysv(&[&[0xe9, 0x00, 0x20, 0x00, 0x00]]);
    f.warnings.push(format!(
        "{}jump at 0x{ENTRY:x} to 0x{:x}",
        crate::analysis::TAIL_JUMP_WARNING_PREFIX,
        ENTRY + 0x2005
    ));
    let run = decompile(&f, &Discard);
    assert!(
        run.function()
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::UncertainResult)
    );
    assert_eq!(run.status(), DecompilationStatus::Partial);
}

#[test]
fn strict67_possible_secondary_use_also_warns_on_a_bare_return() {
    struct Unresolved;
    impl CalleeSource for Unresolved {
        fn uncertain_result(&self, _: u64) -> Option<ResultRisk> {
            Some(ResultRisk::SecondRegister)
        }
    }
    let graph = sysv(&[X86_RET]);
    let run = decompile(&graph, &Unresolved);
    let signature = crate::decompile::pipeline::read_signature(
        graph,
        profile::without_callee_types(profile::current()),
        &Unresolved,
    );
    assert_eq!(
        signature.map(|s| s.returns),
        Some(crate::decompile::library_types::BodyReturn::Uncertain)
    );
    assert!(
        run.function()
            .issues
            .iter()
            .any(|issue| issue.kind == IssueKind::UncertainResult)
    );
    assert_eq!(run.status(), DecompilationStatus::Partial);
}

#[test]
fn strict67_direct_read_requires_a_representable_high_half() {
    for first in [&[0xb8, 1, 0, 0, 0][..], &[0x90][..]] {
        let f = sysv(&[&[0xe8, 0, 1, 0, 0], &[0x48, 0x89, 0xca], first, X86_RET]);
        let run = decompile(&f, &read_by_a_caller());
        assert_eq!(
            run.pair_issues(),
            [(IssueKind::SecondResultInRdx, ENTRY + 8 + first.len() as u64)],
            "{}",
            run.text()
        );
        assert_eq!(run.status(), DecompilationStatus::Partial);
    }
}

#[test]
fn strict67_positive_read_blocks_contradictory_erasure() {
    struct Conflict;
    impl CalleeSource for Conflict {
        fn second_result(&self, _: u64, _: SecondResultView) -> Option<Arc<SecondResult>> {
            Some(Arc::new(SecondResult::Read { call: 0x2000 }))
        }
        fn unread_result(&self, _: u64, _strict: bool) -> Option<Arc<UnreadResult>> {
            Some(Arc::new(UnreadResult {
                reached_calls: Default::default(),
                calls: vec![0x2000],
                jumps: vec![],
                handed_on: vec![],
                float_handed_on: false,
                vector: None,
            }))
        }
    }
    let run = decompile(&sysv_mkpair(), &Conflict);
    assert_eq!(run.status(), DecompilationStatus::Partial, "{}", run.text());
    assert!(!run.pair_issues().is_empty());
}
// RDX that reaches a later call (semantic profile bit 92).

/// Where [`calling_mkpair`] puts the code its caller calls after `mkpair`.
const STUB: u64 = 0x104a0;

/// The callers' evidence of scanned code, as a callee source gives it; the
/// code at [`STUB`] is an import stub of the POSIX function named, when one
/// is.
struct ScannedCallers(CallerIndex, Option<&'static str>);

impl CalleeSource for ScannedCallers {
    fn name(&self, address: u64) -> Option<String> {
        self.1
            .filter(|_| address == STUB)
            .map(|name| name.to_owned())
    }

    fn prototype(
        &self,
        callee: &crate::decompile::calls::Callee<'_>,
    ) -> Option<crate::decompile::calls::Prototype> {
        let name = self.1?;
        if *callee != crate::decompile::calls::Callee::Address(STUB) {
            return None;
        }
        let row =
            crate::decompile::protos::lookup_exact(crate::decompile::protos::Family::Posix, name)?;
        Some(crate::decompile::calls::Prototype {
            parameters: row.param_count() as u8,
            variadic: row.is_variadic(),
            row: row.row_id().0,
        })
    }

    fn unread_result(&self, entry: u64, _: bool) -> Option<Arc<UnreadResult>> {
        self.unread_result_viewed(entry, Default::default())
    }

    fn unread_result_viewed(
        &self,
        entry: u64,
        view: crate::decompile::return_uses::UnreadView,
    ) -> Option<Arc<UnreadResult>> {
        crate::decompile::return_uses::visible_unread_result(
            self.0.unread_result(entry).map(Arc::new),
            view,
        )
    }

    fn second_result(&self, address: u64, view: SecondResultView) -> Option<Arc<SecondResult>> {
        visible_second_result(self.0.second_result_with_calls(address).map(Arc::new), view)
    }
}

/// Code from 0x10470: `push rax; call mkpair; <after>; pop rcx; ret`,
/// `mkpair` at [`ENTRY`], and `stub` at [`STUB`].
fn calling_mkpair(after: &[u8], stub: &[u8]) -> CallerIndex {
    let mut bytes = vec![0xcc_u8; 0x40];
    bytes[0] = 0x50;
    bytes[1..6].copy_from_slice(&[0xe8, 0x12, 0, 0, 0]); // 0x10471: call 0x10488
    bytes[6..6 + after.len()].copy_from_slice(after);
    bytes[6 + after.len()..8 + after.len()].copy_from_slice(&[0x59, 0xc3]);
    let mkpair: &[u8] = &[
        0x48, 0x89, 0xf2, 0x48, 0x8d, 0x04, 0x7f, 0x48, 0x31, 0xfa, 0xc3,
    ];
    bytes[0x18..0x18 + mkpair.len()].copy_from_slice(mkpair);
    bytes[0x30..0x30 + stub.len()].copy_from_slice(stub);
    CallerIndex::scan(vec![(0x10470, bytes)], &[], None, 0x10000)
}

/// `before`, then a `call` of [`STUB`], as the bytes after the call of
/// `mkpair` (which returns to 0x10476).
fn then_the_stub(before: &[u8]) -> Vec<u8> {
    let next = 0x10476 + before.len() as u64 + 5;
    let mut bytes = before.to_vec();
    bytes.push(0xe8);
    bytes.extend(((STUB - next) as u32).to_le_bytes());
    bytes
}

/// `jmp [rip + 0]`: an import stub.
const IMPORT_STUB: &[u8] = &[0xff, 0x25, 0, 0, 0, 0];
/// mov rsi, rax: the first half becomes the second argument.
const RAX_TO_RSI: &[u8] = &[0x48, 0x89, 0xc6];

fn unread_at_the_call() -> SecondResult {
    SecondResult::Unread {
        calls: vec![0x10471],
        jumps: Vec::new(),
    }
}

#[test]
fn an_x86_64_call_reached_with_rdx_untouched_is_listed() {
    let reached = |callee, slot, straight, reads| ReachedCall {
        call: 0x10471,
        callee,
        slot,
        straight,
        reads,
    };
    let wrapped = |reached: Vec<ReachedCall>, unresolved| SecondResult::RdxReachesCalls {
        reached,
        unresolved,
        otherwise: Some(Box::new(unread_at_the_call())),
    };
    // mov rsi, rax; call memcpy@plt: the answer below bit 92 takes the
    // call for an overwrite of RDX; the answer with the calls lists it.
    let index = calling_mkpair(&then_the_stub(RAX_TO_RSI), IMPORT_STUB);
    assert_eq!(index.second_result(ENTRY), Some(unread_at_the_call()));
    let listed = wrapped(vec![reached(STUB, false, true, None)], false);
    assert_eq!(index.second_result_with_calls(ENTRY), Some(listed.clone()));
    // A profile before the bit is given the answer it was given before.
    let before = SecondResultView::default();
    let with = SecondResultView {
        rdx_calls: true,
        ..before
    };
    let answer = Some(Arc::new(listed.clone()));
    assert_eq!(
        visible_second_result(answer.clone(), before).as_deref(),
        Some(&unread_at_the_call())
    );
    assert_eq!(
        visible_second_result(answer, with).as_deref(),
        Some(&listed)
    );
    let json = serde_json::to_string(&listed).unwrap();
    assert_eq!(
        json,
        r#"{"rdx_reaches_calls":{"reached":[{"call":66673,"callee":66720,"straight":true}],"otherwise":{"unread":{"calls":[66673],"jumps":[]}}}}"#
    );
    assert_eq!(serde_json::from_str::<SecondResult>(&json).unwrap(), listed);
    // A callee of the image comes with what its body does with RDX:
    // `xor edx, edx; ret` writes it first, `mov rax, rdx; ret` reads it,
    // `push rdx; ...` may only save it, `jmp rcx` cannot be followed.
    for (stub, reads) in [
        (&[0x31, 0xd2, 0xc3][..], Some(false)),
        (&[0xc3][..], Some(false)),
        (&[0x48, 0x89, 0xd0, 0xc3][..], Some(true)),
        (&[0x52, 0x31, 0xd2, 0x5a, 0xc3][..], None),
        (&[0xff, 0xe1][..], None),
    ] {
        let index = calling_mkpair(&then_the_stub(RAX_TO_RSI), stub);
        let answer = index.second_result_with_calls(ENTRY).expect("an answer");
        let SecondResult::RdxReachesCalls { reached: calls, .. } = &answer else {
            panic!("{answer:?}");
        };
        assert_eq!(calls, &[reached(STUB, false, true, reads)], "{stub:x?}");
    }
    // test eax, eax; je +0; mov rsi, rax; call: past a branch the call is
    // not reached by straight code.
    let branch = [&[0x85, 0xc0, 0x74, 0x00][..], RAX_TO_RSI].concat();
    let index = calling_mkpair(&then_the_stub(&branch), IMPORT_STUB);
    assert_eq!(
        index.second_result_with_calls(ENTRY),
        Some(wrapped(vec![reached(STUB, false, false, None)], false))
    );
    // mov rsi, rax; call [rip + 0]: an import slot.
    let slot = [RAX_TO_RSI, &[0xff, 0x15, 0, 0, 0, 0]].concat();
    let index = calling_mkpair(&slot, IMPORT_STUB);
    assert_eq!(
        index.second_result_with_calls(ENTRY),
        Some(wrapped(vec![reached(0x1047f, true, true, None)], false))
    );
    // mov rsi, rax; call rcx: a call through a register is not listed.
    let register = [RAX_TO_RSI, &[0xff, 0xd1]].concat();
    let index = calling_mkpair(&register, IMPORT_STUB);
    assert_eq!(
        index.second_result_with_calls(ENTRY),
        Some(wrapped(Vec::new(), true))
    );
    // mov rsi, rax; xor edx, edx; call: the caller's own third argument.
    let own = [RAX_TO_RSI, &[0x31, 0xd2]].concat();
    let index = calling_mkpair(&then_the_stub(&own), IMPORT_STUB);
    assert_eq!(
        index.second_result_with_calls(ENTRY),
        Some(unread_at_the_call())
    );
    // lea rcx, [rdx + rdx*4]; ...: a read before the call is a read.
    let read = [0x48, 0x8d, 0x0c, 0x92];
    let index = calling_mkpair(&then_the_stub(&read), IMPORT_STUB);
    assert_eq!(
        index.second_result_with_calls(ENTRY),
        Some(SecondResult::Read { call: 0x10471 })
    );
}

/// `mkpair` under the profile before bit 92 and under today's.
fn before_and_after(index: CallerIndex, import: Option<&'static str>) -> (Run, Run) {
    let source = ScannedCallers(index, import);
    let before = run_with(&sysv_mkpair(), profile::before_pair_result_calls(), &source);
    let after = decompile(&sysv_mkpair(), &source);
    (before, after)
}

/// What `mkpair` printed while the call after it counted as an overwrite
/// of RDX: the second half and the parameter only it reads are gone.
const WITHOUT_THE_SECOND_HALF: &str =
    "uint64_t sub_10488(uint64_t rdi) {\n    return rdi + rdi * 2;\n}";

/// `mkpair` with the pair shown.
const WITH_BOTH_HALVES: &str = "uint128_t sub_10488(uint64_t rdi, uint64_t rsi) {\n    return zw_pair(rdi + rdi * 2, rsi ^ rdi);\n}";

/// `mkpair` where nothing says whether RDX holds a result.
const REPORTED_SECOND_HALF: &str = "uint64_t sub_10488(uint64_t rdi, uint64_t rsi) {\n    return rdi + rdi * 2; /* rdx = rsi ^ rdi: may be the second half of the result */\n}";

#[test]
fn the_second_half_passed_straight_into_a_call_is_shown() {
    // use: mov rsi, rax; call memcpy@plt: `memcpy(dst, p.a, p.b)` leaves
    // RDX as mkpair returned it, and memcpy takes three integer arguments.
    let caller = then_the_stub(RAX_TO_RSI);
    let (before, after) = before_and_after(calling_mkpair(&caller, IMPORT_STUB), Some("memcpy"));
    let old = before.text();
    assert_eq!(before.status(), DecompilationStatus::Complete, "{old}");
    assert!(old.contains(WITHOUT_THE_SECOND_HALF), "{old}");
    let text = after.text();
    assert_eq!(after.status(), DecompilationStatus::Complete, "{text}");
    assert_eq!(after.pair_issues(), [], "{text}");
    assert!(text.contains(WITH_BOTH_HALVES), "{text}");
    // `size_t strlen(const char *)` takes one: the call reads nothing of
    // RDX, and the text is the one before.
    let (before, after) = before_and_after(calling_mkpair(&caller, IMPORT_STUB), Some("strlen"));
    assert_eq!(after.text(), before.text());
    assert_eq!(after.status(), DecompilationStatus::Complete);
    assert!(after.text().contains(WITHOUT_THE_SECOND_HALF));
    // A variadic callee with fewer named parameters, an import nothing
    // declares and a call the straight code does not reach say nothing
    // either way: the value in RDX is reported, not dropped.
    let branch = then_the_stub(&[&[0x85, 0xc0, 0x74, 0x00][..], RAX_TO_RSI].concat());
    for (caller, import) in [
        (&caller, Some("printf")),
        (&caller, None),
        (&branch, Some("memcpy")),
    ] {
        let (before, after) = before_and_after(calling_mkpair(caller, IMPORT_STUB), import);
        assert!(before.text().contains(WITHOUT_THE_SECOND_HALF));
        assert_eq!(before.status(), DecompilationStatus::Complete);
        let text = after.text();
        assert_eq!(after.status(), DecompilationStatus::Partial, "{text}");
        assert_eq!(
            after.pair_issues(),
            [(IssueKind::SecondResultInRdx, ENTRY + 10)],
            "{text}"
        );
        assert!(text.contains(REPORTED_SECOND_HALF), "{text}");
    }
}

#[test]
fn a_callee_of_the_image_is_judged_by_what_its_body_does_with_rdx() {
    let caller = then_the_stub(RAX_TO_RSI);
    // g: xor edx, edx; ret writes RDX before reading it: no reader.
    let (before, after) = before_and_after(calling_mkpair(&caller, &[0x31, 0xd2, 0xc3]), None);
    assert_eq!(after.text(), before.text());
    assert!(after.text().contains(WITHOUT_THE_SECOND_HALF));
    assert_eq!(after.status(), DecompilationStatus::Complete);
    // g: mov rax, rdx; xor edx, edx; ret reads it, then writes it: the
    // walk before bit 92 stopped at the write and saw an overwrite. A
    // variadic function's register save reads it too, so the read is no
    // proof of a third parameter: the value is reported.
    let (before, after) = before_and_after(
        calling_mkpair(&caller, &[0x48, 0x89, 0xd0, 0x31, 0xd2, 0xc3]),
        None,
    );
    assert!(before.text().contains(WITHOUT_THE_SECOND_HALF));
    assert_eq!(before.status(), DecompilationStatus::Complete);
    assert_eq!(after.status(), DecompilationStatus::Partial);
    assert_eq!(
        after.pair_issues(),
        [(IssueKind::SecondResultInRdx, ENTRY + 10)]
    );
}

#[test]
fn a_pair_whose_first_half_no_caller_reads_keeps_both_halves() {
    // use: mov edi, 1; call write@plt (`write(1, buf, f().b)` with RSI set
    // earlier): no caller reads RAX, and RDX reaches `write` untouched.
    let caller = then_the_stub(&[0xbf, 1, 0, 0, 0]);
    let (before, after) = before_and_after(calling_mkpair(&caller, IMPORT_STUB), Some("write"));
    let old = before.text();
    assert_eq!(before.status(), DecompilationStatus::Complete, "{old}");
    assert!(old.contains("void sub_10488() {\n}"), "{old}");
    let text = after.text();
    assert_eq!(after.status(), DecompilationStatus::Complete, "{text}");
    assert!(text.contains(WITH_BOTH_HALVES), "{text}");
    assert!(!text.contains("the return value is not shown"), "{text}");
    // A callee that takes one argument reads neither half: `void`, as
    // before.
    let (before, after) = before_and_after(calling_mkpair(&caller, IMPORT_STUB), Some("strlen"));
    assert_eq!(after.text(), before.text());
    assert!(after.text().contains("void sub_10488() {\n}"));
    // One nothing declares may read RDX: nothing is dropped.
    let (_, after) = before_and_after(calling_mkpair(&caller, IMPORT_STUB), None);
    let text = after.text();
    assert!(text.contains(REPORTED_SECOND_HALF), "{text}");
    assert_eq!(after.status(), DecompilationStatus::Partial, "{text}");
}
