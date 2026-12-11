//! Loops as source code writes them (the source-structure layer,
//! `PassSet::SOURCE_STRUCTURE`, docs/pseudocode-semantics.md "Source
//! structure").
//!
//! A compiler that rotates `while (c) body` tests `c` once before the loop
//! and again at its end: `if (c) do body while (c);`. The layout prints that
//! shape as it is, a guard and a `do`/`while`. Where the guard's test prints
//! the same text as the loop's own test, and nothing runs between the guard
//! and the loop, the two are one `while (c) body`: at entry the loop's test
//! reads what the guard read, and after each pass it reads what the
//! `do`/`while` read. Two shapes are rewritten:
//!
//! * `if (c) { do body while (c); }`, with nothing else in the arm that
//!   holds the loop and nothing in the other arm, becomes `while (c) body`;
//! * `if (!c) T; do body while (c); R`, where `T` never falls through and
//!   is the same code as `R`, everything after the loop in its list, becomes
//!   `while (c) body; R`. `T` is then a copy of the code the loop leaves to
//!   (a copied tail, or a jump to it).
//!
//! The tests are compared as the text prints them: the same variable, or
//! the same operation of the same width on operands that compare the same,
//! a load at the same address included (the text reads memory again at each
//! test, as the guard and the `do`/`while` did). A comparison and its
//! inverse are opposite tests, and a comparison with its operands swapped
//! (`y > x` for `x < y`) is the same test. Nothing else is rewritten.

use super::dom::NONE;
use super::emit::{Cond, Node, Stmt};
use super::hir::{Function, Op, Pred, ValueId};

/// Operations compared below one test.
const MAX_DEPTH: u32 = 24;
/// Nested node lists visited.
const MAX_NESTING: usize = 256;

/// How two tests relate when both are evaluated in the same state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relation {
    Same,
    Opposite,
    Unknown,
}

struct Tests<'a> {
    function: &'a Function,
    var_of: &'a [u32],
}

impl Tests<'_> {
    fn var(&self, value: ValueId) -> u32 {
        self.var_of.get(value as usize).copied().unwrap_or(NONE)
    }

    /// Whether two values print as the same expression of the same
    /// variables and constants.
    fn same_value(&self, a: ValueId, b: ValueId, depth: u32) -> bool {
        if a == b {
            return true;
        }
        if depth > MAX_DEPTH {
            return false;
        }
        let (var_a, var_b) = (self.var(a), self.var(b));
        if var_a != NONE || var_b != NONE {
            return var_a == var_b;
        }
        let (x, y) = (self.function.value(a), self.function.value(b));
        if x.bits != y.bits {
            return false;
        }
        let same = |p: ValueId, q: ValueId| self.same_value(p, q, depth + 1);
        match (&x.op, &y.op) {
            (Op::Const(p), Op::Const(q)) => {
                let mask = if x.bits >= 128 {
                    u128::MAX
                } else {
                    (1u128 << x.bits) - 1
                };
                p.get() & mask == q.get() & mask
            }
            (Op::LiveIn(p), Op::LiveIn(q)) => p == q,
            (Op::SlotAddr(p), Op::SlotAddr(q)) => p == q,
            (Op::Bin(o, p1, p2), Op::Bin(q, q1, q2)) => o == q && same(*p1, *q1) && same(*p2, *q2),
            (Op::Not(p), Op::Not(q)) | (Op::Neg(p), Op::Neg(q)) => same(*p, *q),
            (Op::Ext { signed: s, v: p }, Op::Ext { signed: t, v: q }) => s == t && same(*p, *q),
            (Op::Extract { lo: l, v: p }, Op::Extract { lo: m, v: q }) => l == m && same(*p, *q),
            (
                Op::Cmp {
                    pred: p,
                    a: p1,
                    b: p2,
                },
                Op::Cmp {
                    pred: q,
                    a: q1,
                    b: q2,
                },
            ) => p == q && same(*p1, *q1) && same(*p2, *q2),
            (Op::Load { addr: p, .. }, Op::Load { addr: q, .. }) => same(*p, *q),
            _ => false,
        }
    }

    /// How the tests `a` and `b` relate.
    fn relation(&self, a: Cond, b: Cond) -> Relation {
        if self.same_value(a.value, b.value, 0) {
            return if a.negate == b.negate {
                Relation::Same
            } else {
                Relation::Opposite
            };
        }
        // `x < y` and `x >= y`, or `y > x`: one comparison, its inverse or
        // its operands swapped, printed in place.
        if self.var(a.value) == NONE && self.var(b.value) == NONE {
            let (x, y) = (self.function.value(a.value), self.function.value(b.value));
            if let (
                Op::Cmp {
                    pred: p,
                    a: p1,
                    b: p2,
                },
                Op::Cmp {
                    pred: q,
                    a: q1,
                    b: q2,
                },
            ) = (&x.op, &y.op)
            {
                let straight = self.same_value(*p1, *q1, 1) && self.same_value(*p2, *q2, 1);
                let crossed = self.same_value(*p1, *q2, 1) && self.same_value(*p2, *q1, 1);
                let equal = (straight && p == q) || (crossed && *p == swapped(*q));
                let inverted =
                    (straight && inverse(*p) == *q) || (crossed && inverse(*p) == swapped(*q));
                let same_polarity = a.negate == b.negate;
                if equal {
                    return if same_polarity {
                        Relation::Same
                    } else {
                        Relation::Opposite
                    };
                }
                if inverted {
                    return if same_polarity {
                        Relation::Opposite
                    } else {
                        Relation::Same
                    };
                }
            }
        }
        Relation::Unknown
    }

    /// Whether two node lists are the same code: the same nodes, and edge
    /// copies of values that print the same into the same variables.
    fn same_code(&self, a: &[&Node], b: &[&Node]) -> bool {
        a.len() == b.len()
            && a.iter().zip(b).all(|(x, y)| match (x, y) {
                (
                    Node::Stmt(Stmt::Copy { var: p, source: x }),
                    Node::Stmt(Stmt::Copy { var: q, source: y }),
                ) => p == q && self.same_value(*x, *y, 0),
                (x, y) => x == y,
            })
    }
}

/// The comparison with its operands swapped: `x < y` is `y > x`.
fn swapped(pred: Pred) -> Pred {
    match pred {
        Pred::Eq => Pred::Eq,
        Pred::Ne => Pred::Ne,
        Pred::Ult => Pred::Ugt,
        Pred::Ugt => Pred::Ult,
        Pred::Ule => Pred::Uge,
        Pred::Uge => Pred::Ule,
        Pred::Slt => Pred::Sgt,
        Pred::Sgt => Pred::Slt,
        Pred::Sle => Pred::Sge,
        Pred::Sge => Pred::Sle,
    }
}

/// The comparison that holds exactly when `pred` does not.
fn inverse(pred: Pred) -> Pred {
    match pred {
        Pred::Eq => Pred::Ne,
        Pred::Ne => Pred::Eq,
        Pred::Ult => Pred::Uge,
        Pred::Uge => Pred::Ult,
        Pred::Ule => Pred::Ugt,
        Pred::Ugt => Pred::Ule,
        Pred::Slt => Pred::Sge,
        Pred::Sge => Pred::Slt,
        Pred::Sle => Pred::Sgt,
        Pred::Sgt => Pred::Sle,
    }
}

/// A node that prints nothing and does nothing the tests could read: a label
/// no jump names, or a memory join.
fn silent(node: &Node, label_used: &[bool]) -> bool {
    match node {
        Node::Label(block) => !label_used.get(*block as usize).copied().unwrap_or(true),
        Node::Stmt(Stmt::MemJoin { .. }) => true,
        _ => false,
    }
}

fn shown<'n>(nodes: &'n [Node], label_used: &[bool]) -> Vec<&'n Node> {
    nodes
        .iter()
        .filter(|node| !silent(node, label_used))
        .collect()
}

/// Whether control never runs past the end of the list.
fn ends_explicitly(nodes: &[&Node]) -> bool {
    match nodes.last() {
        Some(
            Node::Exit { .. } | Node::Break { .. } | Node::Continue { .. } | Node::Goto { .. },
        ) => true,
        Some(Node::If { then_, else_, .. }) => {
            let (then_, else_): (Vec<&Node>, Vec<&Node>) =
                (then_.iter().collect(), else_.iter().collect());
            ends_explicitly(&then_) && ends_explicitly(&else_)
        }
        _ => false,
    }
}

/// Whether the list names a label some jump uses.
fn names_used_label(nodes: &[Node], label_used: &[bool]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Label(block) => label_used.get(*block as usize).copied().unwrap_or(true),
        Node::If { then_, else_, .. } => {
            names_used_label(then_, label_used) || names_used_label(else_, label_used)
        }
        Node::While { prelude, body, .. } => {
            names_used_label(prelude, label_used) || names_used_label(body, label_used)
        }
        Node::DoWhile { body, .. } | Node::Loop { body, .. } => names_used_label(body, label_used),
        Node::Switch { cases, default, .. } => {
            cases
                .iter()
                .any(|case| names_used_label(&case.body, label_used))
                || default
                    .as_ref()
                    .is_some_and(|body| names_used_label(body, label_used))
        }
        _ => false,
    })
}

/// Rewrite every rotated loop of the tree as a `while`; returns how many.
pub(crate) fn unrotate(
    function: &Function,
    var_of: &[u32],
    nodes: &mut Vec<Node>,
    label_used: &[bool],
) -> u32 {
    let tests = Tests { function, var_of };
    let mut count = 0;
    visit(&tests, nodes, label_used, 0, &mut count);
    count
}

fn visit(
    tests: &Tests<'_>,
    nodes: &mut Vec<Node>,
    label_used: &[bool],
    depth: usize,
    count: &mut u32,
) {
    if depth > MAX_NESTING {
        return;
    }
    for node in nodes.iter_mut() {
        match node {
            Node::If { then_, else_, .. } => {
                visit(tests, then_, label_used, depth + 1, count);
                visit(tests, else_, label_used, depth + 1, count);
            }
            Node::While { prelude, body, .. } => {
                visit(tests, prelude, label_used, depth + 1, count);
                visit(tests, body, label_used, depth + 1, count);
            }
            Node::DoWhile { body, .. } | Node::Loop { body, .. } => {
                visit(tests, body, label_used, depth + 1, count);
            }
            Node::Switch { cases, default, .. } => {
                for case in cases {
                    visit(tests, &mut case.body, label_used, depth + 1, count);
                }
                if let Some(default) = default {
                    visit(tests, default, label_used, depth + 1, count);
                }
            }
            _ => {}
        }
    }
    let mut index = 0;
    while index < nodes.len() {
        if wrapped(tests, nodes, index, label_used) || guarded(tests, nodes, index, label_used) {
            *count += 1;
        }
        index += 1;
    }
}

/// The loop of an arm that holds nothing else: its index.
fn only_loop(arm: &[Node], label_used: &[bool]) -> Option<usize> {
    let mut found = None;
    for (index, node) in arm.iter().enumerate() {
        if silent(node, label_used) {
            continue;
        }
        if found.is_some() || !matches!(node, Node::DoWhile { .. }) {
            return None;
        }
        found = Some(index);
    }
    found
}

/// The silent nodes of a list, in order.
fn silent_nodes(nodes: &[Node], label_used: &[bool]) -> Vec<Node> {
    nodes
        .iter()
        .filter(|node| silent(node, label_used))
        .cloned()
        .collect()
}

/// `if (c) { do body while (c); }` at `index`: becomes `while (c) body`.
fn wrapped(tests: &Tests<'_>, nodes: &mut Vec<Node>, index: usize, label_used: &[bool]) -> bool {
    let Node::If {
        cond, then_, else_, ..
    } = &nodes[index]
    else {
        return false;
    };
    let (arm, other, at, wanted) =
        match (only_loop(then_, label_used), only_loop(else_, label_used)) {
            (Some(at), None) if shown(else_, label_used).is_empty() => {
                (then_, else_, at, Relation::Same)
            }
            (None, Some(at)) if shown(then_, label_used).is_empty() => {
                (else_, then_, at, Relation::Opposite)
            }
            _ => return false,
        };
    let Node::DoWhile {
        latch,
        body,
        cond: test,
    } = &arm[at]
    else {
        return false;
    };
    if tests.relation(*cond, *test) != wanted {
        return false;
    }
    // The silent nodes of both arms print nothing: they stand where the
    // `if` stood, before the loop.
    let mut replacement = silent_nodes(other, label_used);
    replacement.extend(silent_nodes(arm, label_used));
    replacement.push(Node::While {
        header: *latch,
        prelude: Vec::new(),
        cond: *test,
        body: body.clone(),
    });
    nodes.splice(index..=index, replacement);
    true
}

/// `if (!c) T; do body while (c); R` at `index`, `T` the same code as `R`:
/// becomes `while (c) body; R`.
fn guarded(tests: &Tests<'_>, nodes: &mut Vec<Node>, index: usize, label_used: &[bool]) -> bool {
    let Node::If {
        cond, then_, else_, ..
    } = &nodes[index]
    else {
        return false;
    };
    // The arm the guard leaves by, and the test that leads there.
    let (left, leave) = match (
        shown(then_, label_used).is_empty(),
        shown(else_, label_used).is_empty(),
    ) {
        (false, true) => (then_, *cond),
        (true, false) => (
            else_,
            Cond {
                value: cond.value,
                negate: !cond.negate,
            },
        ),
        _ => return false,
    };
    let left_shown = shown(left, label_used);
    if !ends_explicitly(&left_shown) || names_used_label(left, label_used) {
        return false;
    }
    // Nothing but silent nodes between the guard and the loop.
    let mut at = index + 1;
    while at < nodes.len() && silent(&nodes[at], label_used) {
        at += 1;
    }
    let Some(Node::DoWhile { cond: test, .. }) = nodes.get(at) else {
        return false;
    };
    if tests.relation(leave, *test) != Relation::Opposite {
        return false;
    }
    let after = &nodes[at + 1..];
    let rest = shown(after, label_used);
    // `T` is `R` itself, or a jump to the label `R` starts with.
    let first = after
        .iter()
        .find(|node| !matches!(node, Node::Stmt(Stmt::MemJoin { .. })));
    let same = tests.same_code(&left_shown, &rest)
        || matches!(
            (left_shown.as_slice(), first),
            ([Node::Goto { target, .. }], Some(Node::Label(label))) if target == label
        );
    if rest.is_empty() || !same {
        return false;
    }
    let mut kept = silent_nodes(then_, label_used);
    kept.extend(silent_nodes(else_, label_used));
    let Node::DoWhile { latch, body, cond } = nodes[at].clone() else {
        return false;
    };
    nodes[at] = Node::While {
        header: latch,
        prelude: Vec::new(),
        cond,
        body,
    };
    nodes.splice(index..=index, kept);
    true
}
