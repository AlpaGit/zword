//! The source-expressions layer (`PassSet::SOURCE_EXPRESSIONS`): an `if`
//! whose arms only set one join variable prints as one assignment from a
//! conditional expression, and the System V x86-64 variadic prologue's save
//! of the vector registers under its `al` test prints as one statement. Each
//! text is run by the mechanised check (`structure_check`) against its IR.

use crate::decompile::emit::tests::{run_profile, side, text};
use crate::decompile::pipeline::Output;
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::ssa_build::tests::{
    absolute, add, based, block, branch, compare, constant, function, legacy_fixtures, load,
    memory, read, read_bits, shaped_fixtures, store, write,
};
use crate::decompile::structure_check::{TextCheck, check};
use crate::ir::{BinaryOp, Effect, FlagRule, FunctionIr};

fn layer() -> &'static SemanticProfile {
    profile::with_source_expressions(profile::native())
}

fn emitted(ir: &FunctionIr, profile: &'static SemanticProfile) -> Output {
    run_profile(ir, Some(side("elf", "x86_64")), profile)
}

/// The text of `ir` under `profile`, after the mechanised check passed it.
fn checked(name: &str, ir: &FunctionIr, profile: &'static SemanticProfile) -> String {
    let output = emitted(ir, profile);
    match check(ir, &output, 1..9) {
        TextCheck::Passed { .. } => {}
        other => panic!("{name}: {other:?}\n{}", text(&output)),
    }
    text(&output)
}

/// What runs after the join: `rax` stored and used, and more statements
/// than the layout copies into each arm of a branch (`MAX_SHARED_TAIL_COST`).
fn join_tail() -> Vec<Effect> {
    let mut tail = vec![
        store(absolute(0x2000), read("rax")),
        store(absolute(0x2008), add(read("rax"), read("rdi"))),
    ];
    tail.extend((0..48).map(|k| store(absolute(0x3000 + 8 * k), read("rsi"))));
    tail.push(Effect::Return { stack_pop_bytes: 0 });
    tail
}

/// `rax = rdi == 0 ? else_value : then_value`, by a branch, then stored:
/// `if (rdi != 0) rax = then_value; else rax = else_value;`.
fn diamond(then_value: u64, else_value: u64) -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rdi"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(
            2,
            &[0x14],
            vec![write("rax", constant(then_value)), branch(0x14, None)],
        ),
        block(0x10, &[0x14], vec![write("rax", constant(else_value))]),
        block(0x14, &[], join_tail()),
    ])
}

/// `rax = rdi < 4 || rsi < 4`, as unoptimized code computes it: two tests
/// that both reach the arm setting 1, the other arm setting 0.
fn either() -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rdi"), constant(4)), branch(0x10, Some("b"))],
        ),
        block(
            2,
            &[0x10, 4],
            vec![compare(read("rsi"), constant(4)), branch(0x10, Some("b"))],
        ),
        block(
            4,
            &[0x14],
            vec![write("rax", constant(0)), branch(0x14, None)],
        ),
        block(0x10, &[0x14], vec![write("rax", constant(1))]),
        block(0x14, &[], join_tail()),
    ])
}

#[test]
fn a_variable_both_arms_set_is_assigned_from_a_conditional_expression() {
    let ir = diamond(7, 9);
    let below = checked("diamond below the layer", &ir, profile::native());
    assert!(below.contains("if (") && below.contains("else"), "{below}");
    let printed = checked("diamond", &ir, layer());
    assert!(!printed.contains("if ("), "{printed}");
    assert!(
        printed.contains(") ? 7 : 9;") || printed.contains(") ? 9 : 7;"),
        "{printed}"
    );
}

#[test]
fn arms_that_set_one_and_zero_assign_the_condition() {
    let printed = checked("Boolean of two tests", &either(), layer());
    assert!(!printed.contains("if ("), "{printed}");
    assert!(printed.contains(" || "), "{printed}");
    for (name, ir) in [("carry", carry(1, 0)), ("no carry", carry(0, 1))] {
        let printed = checked(name, &ir, layer());
        assert!(
            !printed.contains("if (") && !printed.contains(" ? "),
            "{printed}"
        );
    }
}

#[test]
fn arms_that_set_one_and_zero_after_one_comparison_stay_an_if() {
    // A comparison used as a value takes no branch: a branch around 1 and 0
    // is a source `if` or a `?:` of named constants.
    for (yes, no) in [(1, 0), (0, 1)] {
        let printed = checked("Boolean diamond", &diamond(yes, no), layer());
        assert!(
            printed.contains("if (") && !printed.contains(" ? "),
            "{printed}"
        );
    }
}

/// `rax = rdi + rsi; jc`: arms setting `then_value` when the add carries
/// and `else_value` when it does not, the shape of an overflow check.
fn carry(then_value: u64, else_value: u64) -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x10, 2],
            vec![
                write("rax", add(read("rdi"), read("rsi"))),
                Effect::Flags {
                    op: BinaryOp::Add,
                    rule: FlagRule::X86Add,
                    left: read("rdi"),
                    right: read("rsi"),
                    bits: 64,
                },
                store(absolute(0x1ff8), read("rax")),
                branch(0x10, Some("ae")),
            ],
        ),
        block(
            2,
            &[0x14],
            vec![write("rax", constant(then_value)), branch(0x14, None)],
        ),
        block(0x10, &[0x14], vec![write("rax", constant(else_value))]),
        block(0x14, &[], join_tail()),
    ])
}

/// `rax = rdi == 0 ? 0 : rdi + 8` by a branch: the null pointer against an
/// address.
fn null_or_field(offset: Option<u64>) -> FunctionIr {
    let address = match offset {
        Some(offset) => add(read("rdi"), constant(offset)),
        None => load(based("rdi", 8)),
    };
    function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rdi"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(2, &[0x14], vec![write("rax", address), branch(0x14, None)]),
        block(0x10, &[0x14], vec![write("rax", constant(0))]),
        block(0x14, &[], join_tail()),
    ])
}

#[test]
fn the_null_pointer_against_an_address_stays_an_if() {
    let printed = checked("null or field", &null_or_field(Some(8)), layer());
    assert!(
        printed.contains("if (") && !printed.contains(" ? "),
        "{printed}"
    );
    // A loaded value against 0 is not an address the text can tell.
    let printed = checked("null or load", &null_or_field(None), layer());
    assert!(
        !printed.contains("if (") && printed.contains(" ? "),
        "{printed}"
    );
}

#[test]
fn an_arm_that_does_more_than_set_the_variable_stays_an_if() {
    let mut ir = diamond(7, 9);
    // The `then` arm also stores.
    ir.blocks[1] = block(
        2,
        &[0x14],
        vec![
            write("rax", constant(7)),
            store(absolute(0x3000), constant(1)),
            branch(0x14, None),
        ],
    );
    let printed = checked("an arm with a store", &ir, layer());
    assert!(
        printed.contains("if (") && !printed.contains(" ? "),
        "{printed}"
    );
}

/// `test al, al; je 0x20; movaps [rsp - 0x88 + 16 * k], xmm<k> for k in
/// 0..8; 0x20: store rdi; ret`, the shape GCC gives a variadic function.
fn variadic(saved: usize) -> FunctionIr {
    let mut saves: Vec<Effect> = (0..saved)
        .map(|k| Effect::Write {
            destination: memory(based("rsp", -0x88 + 16 * k as i64), 128),
            value: read_bits(&format!("xmm{k}"), 128),
            zero_extend_upper: false,
        })
        .collect();
    saves.push(branch(0x20, None));
    function(vec![
        block(
            0,
            &[0x20, 2],
            vec![
                Effect::Flags {
                    op: BinaryOp::And,
                    rule: FlagRule::X86Logic,
                    left: read_bits("rax", 8),
                    right: read_bits("rax", 8),
                    bits: 8,
                },
                branch(0x20, Some("e")),
            ],
        ),
        block(2, &[0x20], saves),
        block(
            0x20,
            &[],
            vec![
                store(absolute(0x2000), read("rdi")),
                Effect::Return { stack_pop_bytes: 0 },
            ],
        ),
    ])
}

#[test]
fn the_variadic_save_of_the_vector_registers_is_one_statement() {
    let ir = variadic(8);
    let below = checked("variadic below the layer", &ir, profile::native());
    assert!(
        below.contains("if (") && below.contains("= xmm7;"),
        "{below}"
    );
    let printed = checked("variadic", &ir, layer());
    assert!(!printed.contains("if ("), "{printed}");
    assert!(
        printed.contains("__x86_save_vector_arguments("),
        "{printed}"
    );
    assert!(printed.contains("(uint8_t)rax != 0);"), "{printed}");
    // Seven saves are not the prologue's.
    let partial = checked("seven saves", &variadic(7), layer());
    assert!(partial.contains("if ("), "{partial}");
    assert!(
        !partial.contains("__x86_save_vector_arguments("),
        "{partial}"
    );
}

#[test]
fn out_of_order_vector_registers_or_offsets_keep_their_stores() {
    for swap_registers in [false, true] {
        let mut ir = variadic(8);
        for (slot, swapped) in [(3, 4), (4, 3)] {
            let (reg, offset) = if swap_registers {
                (swapped, slot)
            } else {
                (slot, swapped)
            };
            ir.blocks[1].instructions[slot].effects[0] = Effect::Write {
                destination: memory(based("rsp", -0x88 + 16 * offset as i64), 128),
                value: read_bits(&format!("xmm{reg}"), 128),
                zero_extend_upper: false,
            };
        }
        let printed = checked("out-of-order saves", &ir, layer());
        assert!(printed.contains("if ("), "{printed}");
        assert_eq!(printed.matches("= xmm").count(), 8, "{printed}");
        assert!(
            !printed.contains("__x86_save_vector_arguments("),
            "{printed}"
        );
    }
}

fn passed(name: &str, ir: &FunctionIr, output: &Output) -> usize {
    match check(ir, output, 1..9) {
        TextCheck::Passed { compared } => compared,
        TextCheck::Skipped(_) => 0,
        TextCheck::Failed(error) => panic!("{name}: {error}\n{}", text(output)),
    }
}

// The call runs at each test. Both back edges must evaluate it again.
fn polling_loop(slot: Option<crate::ir::EffectiveAddress>) -> FunctionIr {
    use crate::decompile::ssa_build::tests::call;
    use crate::ir::CallConvention;

    let first = if slot.is_some() { 3 } else { 4 };
    let mut head = vec![call(CallConvention::SysvAmd64, None)];
    if let Some(slot) = slot {
        head.push(store(slot, read("rax")));
    }
    head.extend([compare(read("rax"), constant(0)), branch(0x20, Some("e"))]);
    function(vec![
        block(
            0,
            &[first],
            vec![write("rbx", constant(3)), branch(first, None)],
        ),
        block(first, &[0x20, 7], head),
        block(
            7,
            &[first, 10],
            vec![
                write("rbx", add(read("rbx"), constant(u64::MAX))),
                compare(read("rbx"), constant(2)),
                branch(first, Some("e")),
            ],
        ),
        block(
            10,
            &[0x20, 12],
            vec![compare(read("rbx"), constant(0)), branch(0x20, Some("e"))],
        ),
        block(
            12,
            &[first],
            vec![store(absolute(0x8000), read("rbx")), branch(first, None)],
        ),
        block(
            0x20,
            &[],
            vec![
                write("rax", read("rbx")),
                Effect::Return { stack_pop_bytes: 0 },
            ],
        ),
    ])
}

#[test]
fn polling_call_runs_once_per_loop_test() {
    for slot in [None, Some(based("rsp", -24))] {
        let code = checked("poll", &polling_loop(slot), profile::current());
        assert!(
            code.lines()
                .any(|line| line.contains("while (") && line.contains("sub_9000(")),
            "{code}"
        );
        assert_eq!(code.matches("sub_9000(").count(), 1, "{code}");
    }
}

#[test]
fn polling_preserves_the_store_through_a_pointer() {
    let code = checked(
        "poll store",
        &polling_loop(Some(based("r12", 0))),
        profile::current(),
    );
    assert!(
        code.contains("while (true)") && code.contains("if ("),
        "{code}"
    );
    assert_eq!(code.matches("sub_9000(").count(), 1, "{code}");
}

fn adjusted_result(shared: bool) -> FunctionIr {
    selected_result(
        write("rax", load(based("rdi", 0))),
        write("rax", add(read("rax"), read("rsi"))),
        shared,
    )
}

fn selected_result(initial: Effect, update: Effect, shared: bool) -> FunctionIr {
    let finish = Effect::Return { stack_pop_bytes: 0 };
    let mut arms = vec![block(
        0,
        &[0x20, 3],
        vec![
            initial,
            compare(read("rax"), constant(0)),
            branch(0x20, Some("e")),
        ],
    )];
    arms.push(if shared {
        block(3, &[0x20], vec![update, branch(0x20, None)])
    } else {
        block(3, &[], vec![update, Effect::Return { stack_pop_bytes: 0 }])
    });
    arms.push(block(0x20, &[], vec![finish]));
    function(arms)
}

#[test]
fn one_conditional_update_has_a_single_shared_return() {
    let code = checked(
        "adjusted result",
        &adjusted_result(true),
        profile::current(),
    );
    assert_eq!(code.matches("return ").count(), 1, "{code}");
    assert!(code.contains("if (") && code.contains(" + "), "{code}");
}

#[test]
fn separate_exits_keep_their_own_result() {
    let code = checked(
        "separate results",
        &adjusted_result(false),
        profile::current(),
    );
    assert_eq!(code.matches("return ").count(), 2, "{code}");
}

#[test]
fn a_status_and_a_loaded_value_keep_separate_returns() {
    use crate::decompile::ssa_build::tests::call;
    use crate::ir::CallConvention;

    let ir = selected_result(
        call(CallConvention::SysvAmd64, None),
        write("rax", load(based("rbx", 0))),
        true,
    );
    let code = checked("status or data", &ir, profile::current());
    assert_eq!(code.matches("return ").count(), 2, "{code}");
    assert_eq!(code.matches("sub_9000(").count(), 1, "{code}");
}

fn shifted_word(op: BinaryOp, bits: u16) -> FunctionIr {
    use crate::ir::Value;
    let src = Value::Binary {
        op,
        // The instruction owns both IR operands.
        left: Box::new(read_bits("rdi", u8::try_from(bits).unwrap())),
        right: Box::new(read_bits("rsi", 8)),
        bits,
    };
    function(vec![block(
        0,
        &[],
        vec![
            Effect::Write {
                destination: memory(absolute(0x7000), bits),
                value: src,
                zero_extend_upper: false,
            },
            Effect::Return { stack_pop_bytes: 0 },
        ],
    )])
}

#[test]
fn signed_variable_shifts_mask_the_x86_count() {
    for (bits, mask) in [(32, " & 0x1f"), (64, " & 0x3f")] {
        let ir = shifted_word(BinaryOp::X86ShiftArithmeticRight, bits);
        let code = checked("variable sar", &ir, profile::current());
        assert!(
            code.contains(mask)
                && code.contains(" >> (")
                && code.contains(&format!("(uint{bits}_t)((int{bits}_t)")),
            "{code}"
        );
    }
}

#[test]
fn narrow_or_unmasked_counts_keep_their_own_shift_semantics() {
    for (op, bits, name) in [
        (
            BinaryOp::X86ShiftArithmeticRight,
            16,
            "__x86_shift_arithmetic_right16(",
        ),
        (
            BinaryOp::ShiftArithmeticRight,
            32,
            "__shift_arithmetic_right32(",
        ),
    ] {
        let code = checked("other shift", &shifted_word(op, bits), profile::current());
        assert!(code.contains(name), "{code}");
    }
}

#[test]
fn each_named_frame_slot_has_its_own_declaration() {
    // Use stores so that these frame words are locals, not incoming data.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rsp", -16), read("rdi")),
            store(based("rsp", -24), read("rsi")),
            write("rax", load(absolute(0x7000))),
            Effect::Return { stack_pop_bytes: 0 },
        ],
    )]);
    for previous in [profile::generation_sixteen(), profile::upstream_023()] {
        let grouped = checked("previous frame slots", &ir, previous);
        assert!(
            grouped.contains("uint64_t local_10, local_18;"),
            "{grouped}"
        );
    }
    let code = checked("frame slots", &ir, profile::current());
    assert!(
        code.contains("uint64_t local_10;") && code.contains("uint64_t local_18;"),
        "{code}"
    );
    assert!(code.contains("extern uint64_t g_7000;"), "{code}");
}

#[test]
fn a_frame_pointer_declaration_keeps_its_dereferences() {
    use crate::decompile::pipeline::{self, Context};
    use crate::decompile::tail_paths_tests::graph_of;
    // Keep a byte cursor in a frame slot, write through it and advance it.
    let graph = graph_of(
        "elf",
        "x86_64",
        &[(
            0x1000,
            &[
                ("55", "next", &[]),
                ("4889e5", "next", &[]),
                ("4883ec20", "next", &[]),
                ("48897df8", "next", &[]),
                ("488b45f8", "next", &[]),
                ("c60001", "next", &[]),
                ("488345f801", "next", &[]),
                ("488b45f8", "next", &[]),
                ("0fb600", "next", &[]),
                ("c9", "next", &[]),
                ("c3", "return", &[]),
            ],
        )],
    );
    for previous in [profile::generation_sixteen(), profile::upstream_023()] {
        let code = pipeline::run(&graph, &Context::for_profile(previous))
            .decompilation
            .text();
        assert!(
            code.contains("uint8_t *var_8;") && code.contains("*var_8 = 1;"),
            "{code}"
        );
    }
    let code = pipeline::run(&graph, &Context::current())
        .decompilation
        .text();
    assert!(
        code.contains("uint8_t* var_8;") && code.contains("*var_8 = 1;"),
        "{code}"
    );
}

#[test]
fn the_text_of_every_fixture_and_random_program_runs_as_its_ir_does() {
    let mut fixtures: Vec<(String, FunctionIr)> = legacy_fixtures();
    fixtures.extend(shaped_fixtures());
    let mut compared = 0;
    for (name, ir) in &fixtures {
        for format in [None, Some("pe"), Some("elf")] {
            for profile in [layer(), profile::current()] {
                let image = format.map(|format| side(format, "x86_64"));
                compared += passed(name, ir, &run_profile(ir, image, profile));
            }
        }
    }
    use crate::decompile::dom::tests::Rng;
    use crate::decompile::ssa_build::tests::Generator;
    let mut generator = Generator {
        rng: Rng(0x5e1e_c7ed),
    };
    let mut choices = 0;
    for round in 0..400 {
        let ir = generator.function();
        let image = if round % 2 == 0 { "pe" } else { "elf" };
        let output = run_profile(&ir, Some(side(image, "x86_64")), layer());
        choices += text(&output).matches(") ? ").count();
        compared += passed(&format!("random program {round}"), &ir, &output);
    }
    eprintln!("text runs compared {compared}, conditional expressions {choices}");
    assert!(compared >= 1_500, "only {compared} runs were compared");
}

#[test]
fn bc2_a_second_call_guard_runs_only_after_the_first_test() {
    use crate::decompile::ssa_build::tests::call;
    use crate::ir::CallConvention;
    let ir = |writes: bool| {
        let next = if writes { 9 } else { 8 };
        let mut test = vec![call(CallConvention::SysvAmd64, None)];
        if writes {
            test.push(store(based("r12", 0), read("rax")));
        }
        test.extend([compare(read("rax"), constant(0)), branch(0x20, Some("e"))]);
        function(vec![
            block(0, &[3], vec![write("rbx", read("rdi")), branch(3, None)]),
            block(
                3,
                &[0x20, 5],
                vec![compare(read("rbx"), constant(0)), branch(0x20, Some("e"))],
            ),
            block(5, &[0x20, next], test),
            block(
                next,
                &[3],
                vec![write("rbx", load(based("rbx", 8))), branch(3, None)],
            ),
            block(
                0x20,
                &[],
                vec![
                    write("rax", read("rbx")),
                    Effect::Return { stack_pop_bytes: 0 },
                ],
            ),
        ])
    };
    let other = checked("indirect write", &ir(true), profile::current());
    assert!(
        other.contains("if (") && other.matches("sub_9000(").count() == 1,
        "{other}"
    );
    let code = checked("call guard", &ir(false), profile::current());
    assert!(
        code.contains("while (") && code.contains(" && ") && code.matches("sub_9000(").count() == 1,
        "{code}"
    );
}
