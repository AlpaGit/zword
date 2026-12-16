// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Tests of the source-structure layer (`PassSet::SOURCE_STRUCTURE`):
//! rotated loops printed as `while`, error paths nested under their test,
//! and a loop left through blocks that only jump on left by `break`.
//!
//! Each program is written by hand with the control flow named in its
//! comment. Every text is checked three ways: the statement tree runs as
//! the IR does on six seeds (`check_traces`), the printed text runs as the
//! IR does on eight seeds (`structure_check::check`), and every instruction
//! is cited. The same program under the profile below the layer keeps the
//! shape it had, so archived texts are unchanged.

use crate::decompile::emit::tests::{check_citations, check_traces, run_profile, side, text};
use crate::decompile::pipeline::Output;
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::ssa_build::tests::{
    absolute, add, based, block, branch, call, compare, constant, function, load, read, store,
    write,
};
use crate::decompile::structure_check::{TextCheck, check};
use crate::ir::{BinaryOp, CallConvention, Effect, FunctionIr, Value};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

fn masked(root: &str, mask: u64) -> Effect {
    write(
        root,
        Value::Binary {
            op: BinaryOp::And,
            left: Box::new(read(root)),
            right: Box::new(constant(mask)),
            bits: 64,
        },
    )
}

fn decrement(root: &str) -> Effect {
    write(root, add(read(root), constant(u64::MAX)))
}

/// Run under `selected` as a PE x86-64 image; the tree and the text must
/// both run as the IR does, and every instruction must be cited.
fn checked_under(
    name: &str,
    ir: &FunctionIr,
    selected: &'static SemanticProfile,
) -> (Output, String) {
    let output = run_profile(ir, Some(side("pe", "x86_64")), selected);
    assert_eq!(check_traces(name, ir, &output), 6, "{name}: tree seeds");
    match check(ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert_eq!(compared, 8, "{name}: text seeds"),
        other => panic!("{name}: {other:?}\n{}", text(&output)),
    }
    check_citations(name, &output);
    let printed = text(&output);
    (output, printed)
}

/// The text under today's profile and under the one below the layer.
fn both(name: &str, ir: &FunctionIr) -> (String, String) {
    let current = profile::current();
    assert!(current.has_source_structure());
    let below = profile::without_source_structure(current);
    assert!(!below.has_source_structure());
    let (_, now) = checked_under(name, ir, current);
    let (_, before) = checked_under(&format!("{name} (below the layer)"), ir, below);
    (now, before)
}

/// 48 stores of `rax`: a tail far longer than any that is copied.
fn long_tail() -> Vec<Effect> {
    let mut effects = Vec::new();
    for slot in 0..48u64 {
        effects.push(store(absolute(0xa000 + slot * 8), read("rax")));
    }
    effects.push(write("rax", constant(0)));
    effects.push(ret());
    effects
}

/// ```c
/// rcx = *(rdx + 8);               // 0: the first node
/// if (rcx == 0) goto L20;         // the guard before the loop
/// do {                            // 4: the loop, tested at its end
///     *0x9000 += 1;
///     rcx = *(rcx + 8);           // the next node
/// } while (rcx != 0);
/// goto L20;                       // 7
/// L20: tail; return 0;            // 0x20
/// ```
/// A compiler's rotated walk of a list, `for (p = q->next; p; p = p->next)`:
/// the guard and the loop's own test read the same variable.
fn rotated(tail: Vec<Effect>) -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x20, 3],
            vec![
                write("rcx", load(based("rdx", 8))),
                compare(read("rcx"), constant(0)),
                branch(0x20, Some("e")),
            ],
        ),
        block(
            3,
            &[3, 7],
            vec![
                store(absolute(0x9000), add(load(absolute(0x9000)), constant(1))),
                write("rcx", load(based("rcx", 8))),
                compare(read("rcx"), constant(0)),
                branch(3, Some("ne")),
            ],
        ),
        block(7, &[0x20], vec![branch(0x20, None)]),
        block(0x20, &[], tail),
    ])
}

#[test]
fn a_guarded_do_while_is_a_while_when_both_tests_print_alike() {
    // The tail after the loop is laid out once: the guard wraps the loop.
    let ir = rotated(long_tail());
    let (now, before) = both("rotated_long_tail", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(
        !now.contains("do {") && !now.contains("while (true)"),
        "{now}"
    );
    assert_eq!(now.matches("while (").count(), 1, "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
    // A short tail: copied to the guard or laid out once after the loop,
    // the loop is a `while` either way, followed by one `return`.
    let ir = rotated(vec![write("rax", constant(0)), ret()]);
    let (now, before) = both("rotated_short_tail", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(
        !now.contains("do {") && !now.contains("while (true)"),
        "{now}"
    );
    assert_eq!(now.matches("while (").count(), 1, "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
}

/// The guard tests `rdx` and the loop `rcx`: the loop stays a
/// `do`/`while` under the layer.
#[test]
fn a_guard_that_tests_something_else_keeps_the_do_while() {
    let mut ir = rotated(long_tail());
    ir.blocks[0].instructions[1].effects = vec![compare(read("rdx"), constant(0))];
    let (now, before) = both("rotated_other_guard", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(now.contains("do {"), "{now}");
    assert_eq!(now, before);
}

/// ```c
/// if (rcx == 0) {                 // 0
///     sub_9000(); sub_9000();     // 4, 5: the second does not return
/// }
/// rax = 5; return;                // 2
/// ```
/// The arm that does not return is longer: before the layer the shorter
/// arm, the one that returns, was nested and the error path came last.
#[test]
fn an_arm_that_does_not_return_is_nested_under_its_test() {
    let ir = function(vec![
        block(
            0,
            &[4, 2],
            vec![compare(read("rcx"), constant(0)), branch(4, Some("e"))],
        ),
        block(2, &[], vec![write("rax", constant(5)), ret()]),
        block(4, &[5], vec![call(CallConvention::MicrosoftX64, Some(5))]),
        block(5, &[], vec![call(CallConvention::MicrosoftX64, None)]),
    ]);
    let (now, before) = both("noreturn_arm", &ir);
    let returned = |text: &str| text.find("return 5;").expect(text);
    let stopped = |text: &str| text.find("__no_fallthrough").expect(text);
    // Before: `if (rcx != 0) return 5;` and the calls after it.
    assert!(returned(&before) < stopped(&before), "{before}");
    // Now: the calls under the `if`, then `return 5;`.
    assert!(stopped(&now) < returned(&now), "{now}");
    assert!(now.find("if (").expect(&now) < stopped(&now), "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
}

/// ```c
/// rcx &= 7; rdx &= 7; goto L0x20;
/// L0x10: if (rcx == rdx) goto L0x30;   // a `break` through 0x30
///        rax += 1; rcx--;
/// L0x20: if (rcx != 0) goto L0x10;     // the loop's test
///        goto L0x40;                   // 0x22: only jumps on
/// L0x30: goto L0x40;                   // only jumps on
/// L0x40: return rcx;
/// ```
/// Both ways out of the loop pass a block that only jumps to 0x40. Before
/// the layer the second copied the return into the loop.
#[test]
fn a_loop_left_through_empty_blocks_to_one_place_breaks() {
    let ir = function(vec![
        block(
            0,
            &[0x20],
            vec![masked("rcx", 7), masked("rdx", 7), branch(0x20, None)],
        ),
        block(
            0x10,
            &[0x30, 0x12],
            vec![compare(read("rcx"), read("rdx")), branch(0x30, Some("e"))],
        ),
        block(
            0x12,
            &[0x20],
            vec![
                write("rax", add(read("rax"), constant(1))),
                decrement("rcx"),
                branch(0x20, None),
            ],
        ),
        block(
            0x20,
            &[0x10, 0x22],
            vec![compare(read("rcx"), constant(0)), branch(0x10, Some("ne"))],
        ),
        block(0x22, &[0x40], vec![branch(0x40, None)]),
        block(0x30, &[0x40], vec![branch(0x40, None)]),
        block(0x40, &[], vec![write("rax", read("rcx")), ret()]),
    ]);
    let (now, before) = both("empty_exits", &ir);
    assert_eq!(before.matches("return").count(), 2, "{before}");
    assert!(!before.contains("break;"), "{before}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
    assert!(now.contains("break;"), "{now}");
    assert!(!now.contains("goto"), "{now}");
}

/// ```c
/// if (rcx == 0) rax = rdx + 1;    // 0, 0x10
/// else rax = *0x9000;             // 2
/// goto L30;                       // 0x20: where a canary check stood
/// L30: return rax;                // 0x30: the one epilogue
/// ```
/// The epilogue only returns the value each way into it sets, through a
/// block that prints nothing: under the layer each way returns its own
/// value, as a source writes the early return a compiler joined; below it
/// the arms meet before one `return`.
#[test]
fn a_joined_return_value_is_returned_where_it_is_set() {
    let ir = function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rcx"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(
            2,
            &[0x20],
            vec![write("rax", load(absolute(0x9000))), branch(0x20, None)],
        ),
        block(
            0x10,
            &[0x20],
            vec![
                write("rax", add(read("rdx"), constant(1))),
                branch(0x20, None),
            ],
        ),
        block(0x20, &[0x30], vec![branch(0x30, None)]),
        block(0x30, &[], vec![ret()]),
    ]);
    let (now, before) = both("joined_return", &ir);
    assert_eq!(before.matches("return").count(), 1, "{before}");
    assert_eq!(now.matches("return").count(), 2, "{now}");
}

fn counted_with_header_store(two_latches: bool) -> FunctionIr {
    // The header stores once even on a zero trip count, and once more
    // after each iteration. A continue must run that store as well.
    let mut blocks = vec![
        block(0, &[4], vec![masked("rcx", 7), branch(4, None)]),
        block(
            4,
            &[0x20, 7],
            vec![
                store(absolute(0x9000), read("rcx")),
                compare(read("rcx"), constant(0)),
                branch(0x20, Some("e")),
            ],
        ),
    ];
    if two_latches {
        blocks.push(block(
            7,
            &[4, 10],
            vec![
                decrement("rcx"),
                compare(read("rcx"), read("rdx")),
                branch(4, Some("e")),
            ],
        ));
        blocks.push(block(
            10,
            &[4],
            vec![store(absolute(0x9008), read("rcx")), branch(4, None)],
        ));
    } else {
        blocks.push(block(7, &[4], vec![decrement("rcx"), branch(4, None)]));
    }
    blocks.push(block(0x20, &[], vec![ret()]));
    function(blocks)
}

#[test]
fn the_loop_test_follows_the_header_store_even_on_zero_trips() {
    let (_, now) = checked_under(
        "header store",
        &counted_with_header_store(false),
        profile::current(),
    );
    assert!(
        now.contains("while (") && !now.contains("while (true)"),
        "{now}"
    );
    assert_eq!(now.matches("g_9000 =").count(), 2, "{now}");
}

#[test]
fn a_continue_runs_the_header_store_before_retesting() {
    let (_, now) = checked_under(
        "continue to header store",
        &counted_with_header_store(true),
        profile::current(),
    );
    assert!(now.contains("while (true)"), "{now}");
    assert_eq!(now.matches("g_9000 =").count(), 1, "{now}");
}

#[test]
fn a_second_break_skips_the_next_call_in_the_loop_header() {
    // At most eight calls. Reaching either exit stops before the next call.
    let ir = function(vec![
        block(
            0,
            &[4],
            vec![write("rbx", read("rcx")), masked("rbx", 7), branch(4, None)],
        ),
        block(
            4,
            &[0x20, 7],
            vec![
                call(CallConvention::MicrosoftX64, None),
                compare(read("rax"), constant(0)),
                branch(0x20, Some("e")),
            ],
        ),
        block(
            7,
            &[0x20, 9],
            vec![compare(read("rbx"), constant(0)), branch(0x20, Some("e"))],
        ),
        block(9, &[4], vec![decrement("rbx"), branch(4, None)]),
        block(0x20, &[], vec![ret()]),
    ]);
    let (_, now) = checked_under("stop on either guard", &ir, profile::current());
    assert_eq!(now.matches("sub_9000(").count(), 2, "{now}");
    assert_eq!(now.matches("break;").count(), 1, "{now}");
}

fn split_header(guard_store: bool) -> FunctionIr {
    let mut test = vec![store(absolute(0x9008), read("rax"))];
    if guard_store {
        test.push(store(absolute(0x9010), read("rbx")));
    }
    test.extend([compare(read("rbx"), constant(0)), branch(0x20, Some("e"))]);
    let next = if guard_store { 9 } else { 8 };
    function(vec![
        block(
            0,
            &[4],
            vec![write("rbx", read("rcx")), masked("rbx", 7), branch(4, None)],
        ),
        block(4, &[5], vec![call(CallConvention::MicrosoftX64, Some(5))]),
        block(5, &[0x20, next], test),
        block(
            next,
            &[0x20, next + 2],
            vec![compare(read("rax"), constant(0)), branch(0x20, Some("e"))],
        ),
        block(next + 2, &[4], vec![decrement("rbx"), branch(4, None)]),
        block(0x20, &[], long_tail()),
    ])
}

#[test]
fn split_loop_header_repeats_the_call_and_store_only_on_fallthrough() {
    let (_, now) = checked_under("split header", &split_header(false), profile::current());
    assert_eq!(now.matches("sub_9000(").count(), 2, "{now}");
    assert_eq!(now.matches("g_9008 =").count(), 2, "{now}");
    assert_eq!(now.matches("break;").count(), 1, "{now}");
}

#[test]
fn split_loop_header_bounds_the_copied_work() {
    let (_, now) = checked_under("long header", &split_header(true), profile::current());
    assert_eq!(now.matches("sub_9000(").count(), 1, "{now}");
    assert_eq!(now.matches("g_9010 =").count(), 1, "{now}");
}

fn counted_entry(signed: bool) -> FunctionIr {
    let mut setup = vec![masked("rdx", 7)];
    if signed {
        setup.push(write("rdx", add(read("rdx"), constant(u64::MAX - 2))));
    }
    setup.extend([
        compare(read("rdx"), constant(0)),
        branch(10, Some(if signed { "le" } else { "e" })),
    ]);
    let next = if signed { 4 } else { 3 };
    function(vec![
        block(0, &[10, next], setup),
        block(next, &[6], vec![write("rcx", constant(0)), branch(6, None)]),
        block(
            6,
            &[6, 10],
            vec![
                store(absolute(0x9000), read("rcx")),
                write("rcx", add(read("rcx"), constant(1))),
                compare(read("rcx"), read("rdx")),
                branch(6, Some("ne")),
            ],
        ),
        block(10, &[], long_tail()),
    ])
}

#[test]
fn counted_entry_substitutes_the_initial_counter_in_the_test() {
    let (_, now) = checked_under("counted entry", &counted_entry(false), profile::current());
    assert_eq!(now.matches("if (").count(), 0, "{now}");
    assert_eq!(now.matches("while (").count(), 1, "{now}");
}

#[test]
fn counted_entry_does_not_identify_a_signed_guard_with_inequality() {
    let (_, now) = checked_under("signed guard", &counted_entry(true), profile::current());
    assert_eq!(now.matches("if (").count(), 1, "{now}");
}

fn selected_store(distinct: bool) -> FunctionIr {
    let mut finish = vec![store(absolute(0x9020), read("rax"))];
    if distinct {
        finish.push(write("rax", constant(1)));
    }
    finish.push(ret());
    function(vec![
        block(
            0,
            &[12, 3],
            vec![
                write("rax", add(read("rcx"), constant(3))),
                compare(read("rdx"), constant(0)),
                branch(12, Some("e")),
            ],
        ),
        block(
            3,
            &[12, 5],
            vec![compare(read("r8"), constant(0)), branch(12, Some("e"))],
        ),
        block(5, &[], finish),
        block(12, &[], vec![store(absolute(0x9028), read("rax")), ret()]),
    ])
}

#[test]
fn selected_store_returns_the_same_dominating_operand_once() {
    let (_, now) = checked_under("same operand", &selected_store(false), profile::current());
    assert_eq!(now.matches("return ").count(), 1, "{now}");
    assert_eq!(now.matches("g_9028 =").count(), 1, "{now}");
    assert!(now.contains(" || ") || now.contains(" && "), "{now}");
}

#[test]
fn selected_store_keeps_distinct_results() {
    let (_, now) = checked_under("other result", &selected_store(true), profile::current());
    assert_eq!(now.matches("return ").count(), 2, "{now}");
    assert!(now.contains("return 1;"), "{now}");
}
