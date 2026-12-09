// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Tests of the argument registers a callee reads.
//!
//! Bit `i` stands for the `i`th integer argument register of the
//! convention as the conventions list them: Microsoft x64 RCX, RDX, R8,
//! R9; System V AMD64 RDI, RSI, RDX, RCX, R8, R9. The expected masks are
//! written from the instructions of each body by hand.

use super::*;
use crate::decompile::ssa_build::tests::{
    add, based, block, call, compare, constant, function, instruction, load, read, store,
    straight_line, write,
};
use crate::ir::{Effect, FunctionIr, LiftStatus};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

fn program(effects: Vec<Effect>) -> FunctionIr {
    straight_line(
        effects
            .into_iter()
            .enumerate()
            .map(|(index, effect)| {
                let status = match effect {
                    Effect::AbiCall { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                instruction(0x1000 + index as u64, status, vec![effect])
            })
            .collect(),
    )
}

fn reads(ir: &FunctionIr, convention: CallConvention) -> BodyReads {
    jump_reads(ir, convention, &[])
}

fn jump_reads(ir: &FunctionIr, convention: CallConvention, tail_jumps: &[u64]) -> BodyReads {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(ir, &options).expect("builds");
    body_reads(&build.function, convention, tail_jumps)
}

#[test]
fn registers_read_before_written_are_read() {
    // rax = rcx + r8: the first and third Microsoft x64 argument registers.
    let ir = program(vec![write("rax", add(read("rcx"), read("r8"))), ret()]);
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0b0101);
    assert!(found.forwarded.is_empty());
    // The same body under System V: RCX is the fourth register, R8 the
    // fifth.
    let found = reads(&ir, CallConvention::SysvAmd64);
    assert_eq!(found.direct, 0b1_1000);
}

#[test]
fn a_register_written_first_or_only_observed_is_not_read() {
    // RDX is set before it is read; RCX and R9 reach the return untouched.
    let ir = program(vec![
        write("rdx", constant(7)),
        write("rax", add(read("rdx"), constant(1))),
        ret(),
    ]);
    assert_eq!(
        reads(&ir, CallConvention::MicrosoftX64),
        BodyReads::default()
    );
    // A body that only returns reads nothing.
    let ir = program(vec![ret()]);
    assert_eq!(
        reads(&ir, CallConvention::MicrosoftX64),
        BodyReads::default()
    );
}

#[test]
fn zeroing_a_register_with_itself_is_not_a_read() {
    // xor r9, r9; sub r8, r8: both registers become zero whatever they
    // held. rax = r9 + r8 then reads only the zeros.
    let xor = |root: &str| crate::ir::Value::Binary {
        op: crate::ir::BinaryOp::Xor,
        left: Box::new(read(root)),
        right: Box::new(read(root)),
        bits: 64,
    };
    let sub = |root: &str| crate::ir::Value::Binary {
        op: crate::ir::BinaryOp::Subtract,
        left: Box::new(read(root)),
        right: Box::new(read(root)),
        bits: 64,
    };
    let ir = program(vec![
        write("r9", xor("r9")),
        write("r8", sub("r8")),
        write("rax", add(read("r9"), read("r8"))),
        ret(),
    ]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0);
    // xor r9, rdx reads both.
    let ir = program(vec![
        write(
            "r9",
            crate::ir::Value::Binary {
                op: crate::ir::BinaryOp::Xor,
                left: Box::new(read("r9")),
                right: Box::new(read("rdx")),
                bits: 64,
            },
        ),
        write("rax", read("r9")),
        ret(),
    ]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0b1010);
}

#[test]
fn a_variadic_prologue_saving_every_register_is_not_a_read_of_each() {
    // The System V variadic prologue: the register save area receives
    // RSI, RDX, RCX, R8 and R9, and AL (the vector register count) is
    // tested. The fixed parameter RDI is used as a pointer.
    let mut effects = vec![compare(read("rax"), constant(0))];
    for (slot, root) in ["rsi", "rdx", "rcx", "r8", "r9"].iter().enumerate() {
        effects.push(store(based("rsp", -0xa8 + 8 * slot as i64), read(root)));
    }
    effects.push(write("rax", load(based("rdi", 0))));
    effects.push(ret());
    let ir = program(effects.clone());
    assert_eq!(reads(&ir, CallConvention::SysvAmd64).direct, 0b1);
    // Without the AL test the stores are reads like any other.
    effects.remove(0);
    let ir = program(effects);
    assert_eq!(reads(&ir, CallConvention::SysvAmd64).direct, 0b11_1111);
}

#[test]
fn a_spill_of_an_argument_register_is_a_read() {
    // mov [rsp+8], rcx: the home-space spill MSVC writes for a parameter.
    let ir = program(vec![store(based("rsp", 8), read("rcx")), ret()]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0b0001);
}

#[test]
fn registers_handed_unchanged_to_a_call_are_forwarded_not_read() {
    // RDX is set for the call; RCX, R8 and R9 still hold their entry
    // values when the call to 0x9000 reads its arguments.
    let ir = program(vec![
        write("rdx", constant(2)),
        call(CallConvention::MicrosoftX64, None),
        ret(),
    ]);
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0);
    assert_eq!(found.forwarded, vec![(0x9000, 0b1101)]);
    // Only what the destination reads of them counts: R8 and R9 here.
    assert_eq!(found.resolve(|_| Some(0b1110)), 0b1100);
    // A destination without an answer contributes nothing.
    assert_eq!(found.resolve(|_| None), 0);
    // A call under another convention hands nothing on.
    let found = reads(&ir, CallConvention::SysvAmd64);
    assert!(found.forwarded.is_empty());
}

#[test]
fn registers_in_place_at_a_jump_out_are_forwarded() {
    // rcx += 8, then a jump to 0x5000, which is not part of the body: RDX,
    // R8 and R9 reach it as they came, RCX does not (and was read).
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", add(read("rcx"), constant(8))),
            Effect::Branch {
                target: crate::ir::ControlTarget::Direct { address: 0x5000 },
                condition: None,
            },
        ],
    )]);
    // The jump (instruction 1) is one the graph names as a jump to a
    // function start.
    let found = jump_reads(&ir, CallConvention::MicrosoftX64, &[1]);
    assert_eq!(found.direct, 0b0001);
    assert_eq!(found.forwarded, vec![(0x5000, 0b1110)]);
    // An exit the graph does not name (a traversal cut short) continues
    // in the same function: nothing is handed on there.
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0b0001);
    assert!(found.forwarded.is_empty());
}

#[test]
fn forwarding_is_followed_through_chains_without_looping() {
    let body = |direct: u32, forwarded: Vec<(u64, u32)>| BodyReads { direct, forwarded };
    // A hands RCX and RDX to B; B reads RDX and hands RCX back to A. Only
    // RDX is read anywhere on the chain.
    let table = |address: u64| match address {
        0xa => Some(body(0, vec![(0xb, 0b11)])),
        0xb => Some(body(0b10, vec![(0xa, 0b01)])),
        _ => None,
    };
    assert_eq!(resolve_reads(0xa, table), Some(0b10));
    assert_eq!(resolve_reads(0xb, table), Some(0b10));
    assert_eq!(resolve_reads(0xc, table), None);
    // F0 -> F1 -> F2 -> F3 -> F4 forward RCX, and only F4 reads it: four
    // steps are past the depth, three are not.
    let chain = |reader: u64| {
        move |address: u64| {
            (address <= 4).then(|| {
                if address == reader {
                    body(1, Vec::new())
                } else {
                    body(0, vec![(address + 1, 1)])
                }
            })
        }
    };
    assert_eq!(MAX_DEPTH, 3);
    assert_eq!(resolve_reads(0, chain(4)), Some(0));
    assert_eq!(resolve_reads(0, chain(3)), Some(1));
}

#[test]
fn a_register_never_named_is_not_handed_on_after_an_unmodeled_instruction() {
    // An unmodeled instruction, then a jump to the function at 0x5000.
    // The body names no argument register; without the instruction all
    // four Microsoft x64 registers reach the jump as they came, after it
    // none is known to.
    let jump = |first: Vec<Effect>| {
        let mut effects = first;
        effects.push(Effect::Branch {
            target: crate::ir::ControlTarget::Direct { address: 0x5000 },
            condition: None,
        });
        let jump = effects.len() as u64 - 1;
        jump_reads(
            &function(vec![block(0, &[], effects)]),
            CallConvention::MicrosoftX64,
            &[jump],
        )
    };
    assert_eq!(jump(Vec::new()).forwarded, vec![(0x5000, 0b1111)]);
    let found = jump(vec![Effect::Opaque {
        reason: "not modeled".to_owned(),
    }]);
    assert_eq!(found, BodyReads::default());
}

#[test]
fn one_answer_looks_at_a_bounded_number_of_bodies() {
    // Function 0 hands RCX to the functions 1 to 200, and only `reader`
    // reads it. One answer looks at no more than MAX_BODIES bodies (64:
    // function 0 and the destinations 1 to 63, in order).
    fn body(
        reader: u64,
        asked: &std::cell::Cell<usize>,
    ) -> impl FnMut(u64) -> Option<BodyReads> + '_ {
        move |address: u64| {
            asked.set(asked.get() + 1);
            Some(if address == 0 {
                BodyReads {
                    direct: 0,
                    forwarded: (1..=200).map(|destination| (destination, 1)).collect(),
                }
            } else {
                BodyReads {
                    direct: u32::from(address == reader),
                    forwarded: Vec::new(),
                }
            })
        }
    }
    assert_eq!(MAX_BODIES, 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(63, &asked)), Some(1));
    assert_eq!(asked.get(), 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(64, &asked)), Some(0));
    assert_eq!(asked.get(), 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(200, &asked)), Some(0));
    assert_eq!(asked.get(), 64);
}

#[test]
fn a_body_read_while_the_capture_failed_is_not_remembered() {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};

    // An x86-64 ELF whose one segment maps `mov rax, rdi; ret` at 0x1000
    // (read, execute): under System V the function reads its first argument.
    let code = [0x48_u8, 0x89, 0xf8, 0xc3];
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[0x100..].copy_from_slice(&code);
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-callee-reads-{}-{}.elf",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, &bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let handle = Image::open_paged_snapshot(&path, std::sync::Arc::clone(&pages)).unwrap();
    let _ = std::fs::remove_file(&path);

    let mut reads = StoredReads::new(PathBuf::from("unused"), "unused".to_owned());
    reads.use_owned_snapshot(handle.owned_snapshot().expect("a verified capture"));
    let convention = CallConvention::SysvAmd64;
    let key = (0x1000_u64, std::mem::discriminant(&convention));
    let remembered = |reads: &StoredReads| reads.bodies.contains_key(key.0, &key);
    // The reader's own handle opens while the capture reads well.
    assert!(reads.image().is_some());
    assert_eq!(handle.capture_failure(), None);

    // The function's bytes cannot be read: there is no answer, the capture
    // is marked, and "no answer" is not what later callers are told.
    pages.forget_resident_pages();
    pages.inject_read_failures(usize::MAX);
    assert!(reads.body(0x1000, convention).is_none());
    assert_eq!(reads.argument_reads(0x1000, convention), None);
    let cause = handle.capture_failure().expect("the capture is marked");
    assert!(cause.contains("injected page read failure"), "{cause}");
    assert!(!remembered(&reads));

    // Reads work again: the body is analyzed and answered, and still not
    // remembered for a capture that failed once.
    pages.inject_read_failures(0);
    assert!(reads.body(0x1000, convention).is_some());
    assert!(reads.argument_reads(0x1000, convention).is_some());
    assert!(!remembered(&reads));
}

#[test]
fn cross_register_call_forwarding_marks_source_register_read() {
    // find_item(name): moves rdi into rsi and passes a constant in rdi to
    // strcmp(stock, name). Even without analyzing strcmp, moving rdi into
    // another argument register proves rdi is read.
    let ir = program(vec![
        write("rsi", read("rdi")),
        write("rdi", constant(0x4080)),
        call(CallConvention::SysvAmd64, None),
        ret(),
    ]);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(&ir, &options).expect("builds");
    let arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert_eq!(arity.reads.direct, 0b1);
    assert!(arity.exact);
}

#[test]
fn zero_argument_closed_body_is_exact_and_stack_or_float_reads_are_not() {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    // Pure zero-argument function with sub-register self-xor (`xor ecx, ecx`
    // and `xor eax, eax`, which extract 32-bit slices before xoring): must
    // neither mark `rcx` read nor flag System V variadic (`rax` read).
    use crate::decompile::ssa_build::tests::read_bits;
    let xor32 = |root: &str| crate::ir::Value::Binary {
        op: crate::ir::BinaryOp::Xor,
        left: Box::new(read_bits(root, 32)),
        right: Box::new(read_bits(root, 32)),
        bits: 32,
    };
    let zero_xor = program(vec![
        write(
            "rcx",
            crate::ir::Value::Extend {
                value: Box::new(xor32("rcx")),
                bits: 64,
                signed: false,
            },
        ),
        write(
            "rax",
            crate::ir::Value::Extend {
                value: Box::new(xor32("rax")),
                bits: 64,
                signed: false,
            },
        ),
        ret(),
    ]);
    let build = ssa_build::build(&zero_xor, &options).expect("builds");
    let arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert_eq!(arity.reads.direct, 0);
    assert!(arity.exact);

    // Pure zero-argument function: exact with mask 0.
    let zero = program(vec![write("rax", constant(42)), ret()]);
    let build = ssa_build::build(&zero, &options).expect("builds");
    let arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert_eq!(arity.reads.direct, 0);
    assert!(arity.exact);

    // Reading a caller stack argument at [rsp + 8] clears `exact`.
    let stack_arg = program(vec![write("rax", load(based("rsp", 8))), ret()]);
    let build = ssa_build::build(&stack_arg, &options).expect("builds");
    let arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert!(!arity.exact);

    // Reading an entry XMM register clears `exact`.
    let float_arg = program(vec![write("xmm0", add(read("xmm0"), constant(1))), ret()]);
    let build = ssa_build::build(&float_arg, &options).expect("builds");
    let arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert!(!arity.exact);
}

#[test]
fn resolve_arity_tracks_exactness_across_forwarded_calls() {
    let found = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b01,
                forwarded: Vec::new(),
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        found,
        Some(CalleeArity {
            reads: 0b01,
            exact: true,
            exact_extended: true,
        })
    );

    // If the forwarded target is not exact and leaves a forwarded bit unread,
    // exactness drops to false while keeping the proved lower bound.
    let partial = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b01,
                forwarded: Vec::new(),
            },
            exact: false,
            exact_extended: false,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        partial,
        Some(CalleeArity {
            reads: 0b01,
            exact: false,
            exact_extended: false,
        })
    );
}

#[test]
fn noreturn_helpers_and_arg0_killed_chains_recover_exact_extended_arity() {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    // A short helper that sets rdi and traps with `int3` (`Terminator::NoReturn`):
    // `exact` stays false for archived profiles, while `exact_extended` is true.
    let trap_helper = function(vec![block(
        0,
        &[],
        vec![
            write("rdi", constant(0x4000)),
            call(CallConvention::SysvAmd64, None),
            Effect::X86System {
                op: crate::ir::X86SystemOp::Breakpoint,
            },
        ],
    )]);
    let build = ssa_build::build(&trap_helper, &options).expect("builds");
    let helper_arity = body_arity(&build.function, CallConvention::SysvAmd64, &[], true);
    assert_eq!(helper_arity.reads.direct, 0);
    assert!(!helper_arity.exact);
    assert!(helper_arity.exact_extended);
    assert!(helper_arity.arg0_killed);
    assert!(helper_arity.noreturn_or_trap);

    // Even if the inner runtime helper is unanalyzed (`None`), overwriting
    // `rdi` (arg 0) before forwarding only higher registers leaves `arg 0`
    // proved unread, so `exact_extended` resolves to 0 arguments.
    let resolved = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(helper_arity.clone()),
        _ => None,
    });
    assert_eq!(
        resolved,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: true,
        })
    );

    // By contrast, a wrapper that forwards arg 0 untouched to an unanalyzed
    // callee keeps `exact_extended = false`.
    let forwarding = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x9000, 0b1111)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        forwarding,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );

    // An ordinary returning wrapper `f(unused, msg) { unknown(CONST, msg); }`
    // that overwrites arg 0 but forwards arg 1.. to an unanalyzed callee must
    // NOT be promoted to an exact 0-argument signature.
    let ordinary_arg1_forward = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x9000, 0b1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        ordinary_arg1_forward,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );

    // A nested throw wrapper that overwrites arg 0, has no normal return, and
    // tail-calls or calls an inner noreturn/trap helper inherits noreturn_or_trap
    // and resolves to an exact 0-argument signature under EXTENDED_ABI_ARITY.
    let nested_noreturn = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x9000, 0b1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        nested_noreturn,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: true,
        })
    );
}

#[test]
fn noreturn_propagation_rejects_truncated_and_mixed_tail_jump_functions() {
    // 1. A budget-truncated function (`exact_extended = false`, `has_return = false`)
    //    that calls a cold panic helper must NOT become `noreturn_or_trap` and must
    //    NOT fan out into its forwarded callees just to check noreturn.
    let mut visited = Vec::new();
    let truncated = resolve_arity(0x1000, |addr| {
        visited.push(addr);
        match addr {
            0x1000 => Some(BodyArity {
                reads: BodyReads {
                    direct: 0,
                    forwarded: vec![(0x2000, 0)],
                },
                exact: false,
                exact_extended: false,
                arg0_killed: true,
                killed_args: 1,
                noreturn_or_trap: false,
                has_return: false,
                positional_no_tail_jump: false,
            }),
            0x2000 => Some(BodyArity {
                reads: BodyReads::default(),
                exact: false,
                exact_extended: true,
                arg0_killed: true,
                killed_args: 1,
                noreturn_or_trap: true,
                has_return: false,
                positional_no_tail_jump: false,
            }),
            _ => None,
        }
    });
    assert_eq!(
        truncated,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );
    assert_eq!(
        visited,
        vec![0x1000],
        "truncated function must not fan out to check noreturn"
    );

    // 2. A complete function with a cold panic branch AND a returning tail-jump
    //    must NOT become `noreturn_or_trap` (universal ALL semantics, never ANY).
    let mixed_exits = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b1110), (0x3000, 0b1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads::default(),
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x3000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x9000, 0b1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        mixed_exits,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );

    // 3. A complete function whose ONLY two exits are BOTH proved noreturn_or_trap
    //    still propagates noreturn_or_trap and resolves to exact_extended = true.
    let all_noreturn = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b1110), (0x3000, 0b1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 | 0x3000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x9000, 0b1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 1,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        all_noreturn,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: true,
        })
    );
}

#[test]
fn killed_prefix_tail_jump_wrapper_resolves_exact_zero_arity() {
    // 1. Short tail-jump wrapper: kills rdi, rsi, rdx (bits 0..3) before
    //    jumping to a closed helper that reads only rdi, rsi, rdx and calls a
    //    closed callee reading rdi, rsi. No uncertain register is forwarded,
    //    so arity is exact 0.
    let tail_wrapper = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1000)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0111,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0111,
                forwarded: vec![(0x3000, 0b11_1000)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        0x3000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0011,
                forwarded: Vec::new(),
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        tail_wrapper,
        Some(CalleeArity {
            reads: 0,
            exact: true,
            exact_extended: true,
        })
    );

    // 1b. Counterexample (I9): wrapper P kills rdi (0b1) and tail-jumps to
    //     closed child C which reads rdi (0b1) and forwards unkilled rsi (0b10)
    //     to uncertain grandchild G. Because G may read rsi, P MUST NOT be
    //     promoted to exact 0 arguments.
    let unkilled_grandchild = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0001,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0001,
                forwarded: vec![(0x3000, 0b11_1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        0x3000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: Vec::new(),
            },
            exact: false,
            exact_extended: false,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        unkilled_grandchild,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );

    // 2. If the immediate tail-jump target itself is NOT closed (e.g. contains
    //    an indirect call directly or was truncated), do NOT promote.
    let unclosed_target = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1000)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0111,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0111,
                forwarded: Vec::new(),
            },
            exact: false,
            exact_extended: false,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        unclosed_target,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: false,
        })
    );

    // 3. If the closed target reads an argument register NOT killed by the
    //    wrapper (e.g. rsi), that bit propagates into `reads` and is NOT
    //    collapsed to 0 arguments.
    let reads_unwritten = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0001,
            noreturn_or_trap: false,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0011,
                forwarded: vec![(0x3000, 0b11_1100)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        0x3000 => Some(BodyArity {
            reads: BodyReads::default(),
            exact: false,
            exact_extended: false,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        reads_unwritten,
        Some(CalleeArity {
            reads: 0b00_0010,
            exact: false,
            exact_extended: false,
        })
    );
}

#[test]
fn infinite_loop_with_callee_preserves_warning_is_not_noreturn_or_trap() {
    // Regression for I9: a body with no Return and no tail jump (e.g. an
    // infinite loop) whose graph has `graph_complete_extended = true` only
    // because of a callee_preserves warning MUST NOT be marked `noreturn_or_trap`
    // unless the graph actually carried a noreturn/trap warning or terminator.
    let ir = function(vec![block(
        0,
        &[0],
        vec![Effect::Branch {
            target: crate::ir::ControlTarget::Direct { address: 0 },
            condition: None,
        }],
    )]);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(&ir, &options).expect("builds");
    let without_trap = body_arity_with(
        &build.function,
        CallConvention::SysvAmd64,
        &[],
        false,
        true,
        false,
        &|_| None,
    );
    assert!(!without_trap.noreturn_or_trap);

    let with_trap = body_arity_with(
        &build.function,
        CallConvention::SysvAmd64,
        &[],
        false,
        true,
        true,
        &|_| None,
    );
    assert!(with_trap.noreturn_or_trap);
}

#[test]
fn rang4_post_call_indirect_and_zero_arg_c_bodies_prove_exact_extended_arity() {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };

    let indirect_call = |value: crate::ir::Value| Effect::AbiCall {
        target: crate::ir::ControlTarget::Indirect { value },
        convention: CallConvention::SysvAmd64,
        link_address: None,
        go_evidence: None,
    };
    let fn_ptr = || load(crate::decompile::ssa_build::tests::absolute(0x7000));

    // 1. Post-call indirect call (`zmalloc` pattern): reads rdi, calls a direct
    //    allocator (`0x9000`), then on OOM calls an indirect handler (`*[0x7000]`)
    //    passing a computed value in rdi. Because the prior call clobbered all
    //    caller-saved entry registers on every path from entry, the post-call
    //    indirect call cannot read unread entry arguments: `exact_extended` stays
    //    true with `reads.direct = 0b1`, while archived `exact` stays false.
    let zmalloc_ir = program(vec![
        write("rbx", read("rdi")),
        write("rdi", add(read("rbx"), constant(8))),
        call(CallConvention::SysvAmd64, None),
        write("rdi", read("rbx")),
        indirect_call(fn_ptr()),
        ret(),
    ]);
    let zmalloc_build = ssa_build::build(&zmalloc_ir, &options).expect("builds");
    let zmalloc_arity = body_arity_with(
        &zmalloc_build.function,
        CallConvention::SysvAmd64,
        &[],
        true,
        true,
        false,
        &|_| None,
    );
    assert_eq!(zmalloc_arity.reads.direct, 0b0001);
    assert!(!zmalloc_arity.exact);
    assert!(zmalloc_arity.exact_extended);

    // 1b. Negative counterexample: a first-wave indirect call that DOES read
    //     rdi and leaves rsi..r9 unclobbered MUST NOT keep `exact_extended`.
    let first_wave_ir = program(vec![
        write("rdi", add(read("rdi"), constant(1))),
        indirect_call(fn_ptr()),
        ret(),
    ]);
    let first_wave_build = ssa_build::build(&first_wave_ir, &options).expect("builds");
    let first_wave_arity = body_arity_with(
        &first_wave_build.function,
        CallConvention::SysvAmd64,
        &[],
        true,
        true,
        false,
        &|_| None,
    );
    assert!(!first_wave_arity.exact_extended);

    // 2. 0-arg C helper (`sqlite3Initialize` pattern): kills arg0 (rdi) with
    //    no entry reads and no tail jump, then calls an indirect function.
    let init_ir = program(vec![
        write("rdi", constant(2)),
        indirect_call(fn_ptr()),
        ret(),
    ]);
    let init_build = ssa_build::build(&init_ir, &options).expect("builds");
    let init_arity = body_arity_with(
        &init_build.function,
        CallConvention::SysvAmd64,
        &[],
        true,
        true,
        false,
        &|_| None,
    );
    assert_eq!(init_arity.reads.direct, 0);
    assert!(init_arity.arg0_killed);
    assert!(init_arity.positional_no_tail_jump);
    assert!(!init_arity.exact);
    assert!(init_arity.exact_extended);

    // 2b. Direct callee that actually reads rsi still surfaces bit 1 (not
    //     dropped to 0 args!).
    let forwards_real_rsi = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0001,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: true,
        }),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b00_0011,
                forwarded: Vec::new(),
            },
            exact: false,
            exact_extended: false,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        forwards_real_rsi,
        Some(CalleeArity {
            reads: 0b00_0010,
            exact: false,
            exact_extended: false,
        })
    );

    // 2c. 0-arg C helper calling a callee that hits LIMITS (`None`) resolves
    //     to exact 0 args when `positional_no_tail_jump` and `arg0_killed`.
    let zero_arg_with_big_callee = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0,
                forwarded: vec![(0x2000, 0b11_1110)],
            },
            exact: true,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b00_0001,
            noreturn_or_trap: false,
            has_return: true,
            positional_no_tail_jump: true,
        }),
        _ => None,
    });
    assert_eq!(
        zero_arg_with_big_callee,
        Some(CalleeArity {
            reads: 0,
            exact: false,
            exact_extended: true,
        })
    );
}

#[test]
fn rang4_got_slot_resolution_and_noreturn_panic_helpers_recover_exact_arity() {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    // 1. GOT/RELRO local slot resolution inside `callee_reads` (`panic_bounds_check`
    //    calling `*GOT[0x6000]` -> `0x2000` `panic_fmt` with rdi, rsi stored and
    //    overwritten, rdx forwarded unchanged, ending in NoReturn).
    let panic_bounds_ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rsp", -8), read("rdi")),
            store(based("rsp", -16), read("rsi")),
            write("rdi", constant(0x8000)),
            write("rsi", add(read("rsp"), constant(0x10))),
            Effect::AbiCall {
                target: crate::ir::ControlTarget::Indirect {
                    value: load(crate::decompile::ssa_build::tests::absolute(0x6000)),
                },
                convention: CallConvention::SysvAmd64,
                link_address: None,
                go_evidence: None,
            },
        ],
    )]);
    let pb_build = ssa_build::build(&panic_bounds_ir, &options).expect("builds");
    let pb_without_slot = body_arity_with(
        &pb_build.function,
        CallConvention::SysvAmd64,
        &[],
        false,
        true,
        true,
        &|_| None,
    );
    assert!(!pb_without_slot.exact_extended);
    assert!(pb_without_slot.reads.forwarded.is_empty());

    let pb_with_slot = body_arity_with(
        &pb_build.function,
        CallConvention::SysvAmd64,
        &[],
        false,
        true,
        true,
        &|slot| (slot == 0x6000).then_some(0x2000),
    );
    assert!(pb_with_slot.exact_extended);
    assert!(pb_with_slot.noreturn_or_trap);
    assert!(pb_with_slot.positional_no_tail_jump);
    assert_eq!(pb_with_slot.reads.direct, 0b0011);
    assert!(
        pb_with_slot
            .reads
            .forwarded
            .iter()
            .any(|&(dst, handed)| dst == 0x2000 && (handed & 0b0100) != 0 && (handed & 0b0001) == 0),
        "expected GOT slot call to forward rdx while overwriting rdi: {:?}",
        pb_with_slot.reads.forwarded
    );

    // 2. Full Rust panic chain: `panic_bounds_check` (0x1000) -> `panic_fmt`
    //    (0x2000, reads 0b111, overwrites rdi) -> `rust_begin_unwind` (0x3000,
    //    reads 0b1, overwrites rdi) -> `begin_panic_handler` (0x4000, exceeds
    //    MAX_DEPTH / LIMITS). `panic_bounds_check` must resolve to exact 3 args
    //    (`0b111`: index, len, location).
    let panic_chain = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(pb_with_slot.clone()),
        0x2000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b0111,
                forwarded: vec![(0x3000, 0b11_1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: true,
        }),
        0x3000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b0001,
                forwarded: vec![(0x4000, 0b11_1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: true,
        }),
        _ => None,
    });
    assert_eq!(
        panic_chain,
        Some(CalleeArity {
            reads: 0b0111,
            exact: false,
            exact_extended: true,
        })
    );

    // 3. Negative counterexamples for `noreturn_rebound`:
    // 3a. A noreturn helper that forwards LiveIn(rdi) unchanged (`handed & 1 != 0`)
    //     to an unclosed callee MUST NOT be promoted.
    let forwards_arg0 = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b0001,
                forwarded: vec![(0x2000, 0b00_0011)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: true,
        }),
        _ => None,
    });
    assert_eq!(
        forwards_arg0,
        Some(CalleeArity {
            reads: 0b0001,
            exact: false,
            exact_extended: false,
        })
    );

    // 3b. A gapped read mask (`0b10` without `0b01`) MUST NOT be promoted.
    let gapped_noreturn = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b0010,
                forwarded: vec![(0x2000, 0b11_1100)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: true,
            killed_args: 0b0001,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: true,
        }),
        _ => None,
    });
    assert_eq!(
        gapped_noreturn,
        Some(CalleeArity {
            reads: 0b0010,
            exact: false,
            exact_extended: false,
        })
    );

    // 3c. A noreturn tail-jump wrapper (`positional_no_tail_jump == false`)
    //     with `reads.direct != 0` MUST NOT be promoted.
    let tail_jump_noreturn = resolve_arity(0x1000, |addr| match addr {
        0x1000 => Some(BodyArity {
            reads: BodyReads {
                direct: 0b0001,
                forwarded: vec![(0x2000, 0b11_1110)],
            },
            exact: false,
            exact_extended: true,
            arg0_killed: false,
            killed_args: 0,
            noreturn_or_trap: true,
            has_return: false,
            positional_no_tail_jump: false,
        }),
        _ => None,
    });
    assert_eq!(
        tail_jump_noreturn,
        Some(CalleeArity {
            reads: 0b0001,
            exact: false,
            exact_extended: false,
        })
    );
}
