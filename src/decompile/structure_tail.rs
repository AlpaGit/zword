// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Indirect jumps that leave the function as tail calls.
//!
//! `calls::prepare` turns a jump through an observed import slot into a tail
//! call. This pass does the same for the other shapes a tail jump has in
//! compiled code, when nothing names a destination inside the function:
//!
//! * a jump through a fixed slot that is not an import (a GOT entry, a
//!   stub's pointer, a control-flow-guard dispatch pointer), and
//! * a jump through a pointer read or computed without indexing a table
//!   (a method slot, a pointer argument).
//!
//! Both are taken as tail calls only where the stack pointer at the jump is
//! the one the function was entered with: the jump then hands the caller's
//! frame, return address included, to its target, which is what a tail call
//! is. The convention of the target is an assumption, recorded as for any
//! other call under the image's convention, and the jump's state is
//! observed as at a return to the caller. A jump into the function's own
//! blocks, or one with inferred destinations, is left as it is.

use crate::ir::{BinaryOp, CallConvention};
use crate::ssa::Variable;

use super::calls::{CalleeSource, Start, stack_pointer};
use super::hir::{
    Arg, ArgLoc, Assumption, AssumptionKind, CallSite, Function, Issue, IssueKind, Op, RetLoc,
    Target, Terminator, ValueId, VarId,
};
use super::origin::AssumptionId;
use super::pipeline::GraphSideInfo;

/// Operations followed when folding an address or a stack offset.
const MAX_FOLD_DEPTH: u32 = 32;

pub(super) fn register(function: &Function, root: &str) -> Option<VarId> {
    function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId)
}

/// The register a call leaves the return address in, where it is one: the
/// AAPCS64 link register X30 (Arm ARM, `BL`/`BLR`: "X30 is set to the
/// address of the next instruction"). x86-64 calls push it on the stack.
pub(super) fn link_register(convention: CallConvention) -> Option<&'static str> {
    match convention {
        CallConvention::Aapcs64 | CallConvention::GoInternalArm64 => Some("x30"),
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp => Some("arm_r14"),
        _ => None,
    }
}

fn assumption(function: &mut Function, convention: CallConvention) -> AssumptionId {
    let kind = AssumptionKind::CallAbi { convention };
    if let Some(known) = function.assumptions.iter().find(|known| known.kind == kind) {
        return known.id;
    }
    let id = function.assumptions.len() as AssumptionId;
    function.assumptions.push(Assumption { id, kind });
    id
}

/// The value as a constant, folding additions, subtractions and ORs of
/// constants at the value's width.
pub(crate) fn constant(function: &Function, id: ValueId, depth: u32) -> Option<u128> {
    if depth > MAX_FOLD_DEPTH {
        return None;
    }
    let value = function.values.get(id as usize)?;
    let mask = if value.bits >= 128 {
        u128::MAX
    } else {
        (1u128 << value.bits) - 1
    };
    let result = match &value.op {
        Op::Const(constant) => constant.get(),
        Op::Bin(op, a, b) => {
            let (a, b) = (
                constant(function, *a, depth + 1)?,
                constant(function, *b, depth + 1)?,
            );
            match op {
                BinaryOp::Add => a.wrapping_add(b),
                BinaryOp::Subtract => a.wrapping_sub(b),
                BinaryOp::Or => a | b,
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(result & mask)
}

/// The value as the entry value of `sp` plus a constant offset.
pub(super) fn entry_offset(
    function: &Function,
    id: ValueId,
    sp: VarId,
    depth: u32,
) -> Option<i128> {
    entry_offset_with(function, id, sp, depth, None)
}

/// [`entry_offset`] through joins of paths at one offset (see
/// [`entry_offset_with`]): every path to the value brings the entry value
/// of `sp` plus the same constant.
pub(crate) fn joined_entry_offset(function: &Function, id: ValueId, sp: VarId) -> Option<i128> {
    let mut joins = Joins {
        assumed: Vec::new(),
        budget: MAX_STACK_JOINS,
    };
    entry_offset_with(function, id, sp, 0, Some(&mut joins))
}

/// The joins [`entry_offset_with`] reads: those it assumes an offset for
/// while it reads the paths that come back into them, and how many more it
/// may read.
struct Joins {
    assumed: Vec<(ValueId, i128)>,
    budget: u32,
}

/// Most joins one reading of the stack pointer at a jump reads.
const MAX_STACK_JOINS: u32 = 64;

/// [`entry_offset`], and with `joins` (semantic profile bit 70) also a
/// join at one offset: the stack pointer where paths that popped the same
/// frame meet. The inputs that do not come back through the join itself
/// must agree on the offset; then, with the join assumed at it, so must
/// the inputs that do (a path that jumps back to the function's start
/// with the caller's frame, as a tail jump of a function the graph merged
/// into this one does).
fn entry_offset_with(
    function: &Function,
    id: ValueId,
    sp: VarId,
    depth: u32,
    mut joins: Option<&mut Joins>,
) -> Option<i128> {
    if depth > MAX_FOLD_DEPTH {
        return None;
    }
    let value = function.values.get(id as usize)?;
    if value.bits != 64 {
        return None;
    }
    let signed = |constant: u128| constant as u64 as i64 as i128;
    match &value.op {
        Op::LiveIn(var) if *var == sp => Some(0),
        Op::Bin(BinaryOp::Add, a, b) => {
            match (
                entry_offset_with(function, *a, sp, depth + 1, joins.as_deref_mut()),
                constant(function, *b, depth + 1),
            ) {
                (Some(offset), Some(constant)) => Some(offset + signed(constant)),
                _ => Some(
                    entry_offset_with(function, *b, sp, depth + 1, joins)?
                        + signed(constant(function, *a, depth + 1)?),
                ),
            }
        }
        Op::Bin(BinaryOp::Subtract, a, b) => Some(
            entry_offset_with(function, *a, sp, depth + 1, joins)?
                - signed(constant(function, *b, depth + 1)?),
        ),
        Op::Phi { inputs, .. } => {
            let joins = joins?;
            if let Some(&(_, offset)) = joins.assumed.iter().find(|(join, _)| *join == id) {
                return Some(offset);
            }
            if joins.budget == 0 {
                return None;
            }
            joins.budget -= 1;
            let mut agreed = None;
            let mut back = Vec::new();
            for &(_, input) in inputs.iter().filter(|&&(_, input)| input != id) {
                match entry_offset_with(function, input, sp, depth + 1, Some(&mut *joins)) {
                    Some(offset) if agreed.is_some_and(|seen| seen != offset) => return None,
                    Some(offset) => agreed = Some(offset),
                    None => back.push(input),
                }
            }
            let offset = agreed?;
            if !back.is_empty() {
                joins.assumed.push((id, offset));
                let agree = back.iter().all(|&input| {
                    entry_offset_with(function, input, sp, depth + 1, Some(&mut *joins))
                        == Some(offset)
                });
                joins.assumed.pop();
                if !agree {
                    return None;
                }
            }
            Some(offset)
        }
        _ => None,
    }
}

/// Whether the computation of a value scales a variable index, as the
/// address of a table entry does: a product or left shift of a variable by
/// a constant. A computation too large to walk counts as one.
///
/// Under the indirect-tail-targets layer (`call_results`, profile bit 91)
/// the value a call returned is no index, whatever the call was given: a
/// pointer read from what a call returned (`call f; jmp [rax + 8]`) is not
/// an entry of a table this function indexes, even when an argument of the
/// call is a scaled index (a switch's selector before it).
fn scales_an_index(function: &Function, id: ValueId, budget: &mut u32, call_results: bool) -> bool {
    if *budget == 0 {
        return true;
    }
    *budget -= 1;
    let Some(value) = function.values.get(id as usize) else {
        return true;
    };
    // The memory state a load reads through is no index.
    if value.class == super::hir::Class::Mem {
        return false;
    }
    if call_results && matches!(value.op, Op::CallResult { .. }) {
        return false;
    }
    let is_constant = |id: ValueId| matches!(function.value(id).op, Op::Const(_));
    match &value.op {
        Op::Bin(BinaryOp::Multiply | BinaryOp::ShiftLeft, a, b)
            if is_constant(*a) != is_constant(*b) =>
        {
            true
        }
        // A join of pointers each read from memory (a slot reloaded after
        // its initialisation) is no index; any other join may be a loop's.
        Op::Phi { inputs, .. } => inputs.iter().any(|&(_, input)| {
            !matches!(function.value(input).op, Op::Load { .. })
                || scales_an_index(function, input, budget, call_results)
        }),
        op => {
            let mut scaled = false;
            op.for_each_operand(|operand| {
                if !scaled && scales_an_index(function, operand, budget, call_results) {
                    scaled = true;
                }
            });
            scaled
        }
    }
}

/// Whether `id` computes a dynamic pointer base (loaded from memory, live-in
/// parameter, or call result, optionally offset by a constant) rather than a
/// static table address. Used to distinguish vtable / interface dispatch loads
/// like `jmp [rax + rcx * 8]` from unrecovered static switch tables like
/// `jmp [0x5000 + rcx * 8]`.
fn has_dynamic_base(function: &Function, id: ValueId, depth: u8) -> bool {
    if depth >= 8 {
        return false;
    }
    let Some(value) = function.values.get(id as usize) else {
        return false;
    };
    match &value.op {
        Op::Load { .. } | Op::LiveIn(_) | Op::CallResult { .. } | Op::SlotAddr(_) => true,
        Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b) => {
            if constant(function, *b, 0).is_some() {
                has_dynamic_base(function, *a, depth + 1)
            } else if constant(function, *a, 0).is_some() {
                has_dynamic_base(function, *b, depth + 1)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Whether `addr` is a dynamic indexed table slot `dynamic_base + index * scale`
/// (e.g. a virtual method table or interface dispatch slot), as opposed to a
/// static switch jump table `static_addr + index * scale`.
fn is_dynamic_vtable_slot(function: &Function, mut addr: ValueId) -> bool {
    // Peel outer constant displacements such as `(base + idx * 8) + 0x18`.
    for _ in 0..4 {
        match function.values.get(addr as usize).map(|v| &v.op) {
            Some(Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b))
                if constant(function, *b, 0).is_some() =>
            {
                addr = *a;
            }
            Some(Op::Bin(BinaryOp::Add, a, b)) if constant(function, *a, 0).is_some() => {
                addr = *b;
            }
            _ => break,
        }
    }
    let Some(value) = function.values.get(addr as usize) else {
        return false;
    };
    let Op::Bin(BinaryOp::Add, a, b) = value.op else {
        return false;
    };
    let is_scaled = |id: ValueId| -> bool {
        let inner = match function.values.get(id as usize).map(|v| &v.op) {
            Some(Op::Ext { v, .. }) => *v,
            _ => id,
        };
        let is_const = |x: ValueId| {
            matches!(
                function.values.get(x as usize).map(|v| &v.op),
                Some(Op::Const(_))
            )
        };
        matches!(
            function.values.get(inner as usize).map(|v| &v.op),
            Some(Op::Bin(BinaryOp::Multiply | BinaryOp::ShiftLeft, x, y))
                if is_const(*x) != is_const(*y)
        )
    };
    (is_scaled(a) && has_dynamic_base(function, b, 0))
        || (is_scaled(b) && has_dynamic_base(function, a, 0))
}
/// Semantic profile bit 70's judgement of whether a jump target's
/// computation scales an index (`PassSet::TAIL_POINTERS`). Three shapes
/// [`scales_an_index`] took for an index are none:
///
/// - a value a call returned, and the call's own arguments: the address
///   of a table entry is computed in the function, not by its callees;
/// - below a target read from memory, a pointer itself read from memory:
///   `*(*(object + 0x30) + 0x18)` is a method slot of an object, which may
///   be an element of an array (`base + i * 744`); a table of code
///   pointers is indexed in the address of the target's own load;
/// - a join no input of which steps back to it arithmetically (through a
///   computation other than a copy, `x | 0` or `x + 0`): the paths' values
///   meet there, and no loop counts through it. A join a loop's step
///   reaches is judged as before.
///
/// A value used twice in the computation is walked once, so the walk's
/// budget counts the distinct values it reads.
struct IndexWalk<'a> {
    function: &'a Function,
    visited: usize,
    seen: [ValueId; 32],
}

impl IndexWalk<'_> {
    fn scales(&mut self, id: ValueId, root: bool, objects: bool) -> bool {
        if self.seen[..self.visited].contains(&id) {
            return false;
        }
        if self.visited == self.seen.len() {
            return true;
        }
        self.seen[self.visited] = id;
        self.visited += 1;
        let function = self.function;
        let Some(value) = function.values.get(id as usize) else {
            return true;
        };
        if value.class == super::hir::Class::Mem {
            return false;
        }
        match &value.op {
            Op::CallResult { .. } | Op::Call(_) => false,
            Op::Load { .. } if objects && !root => false,
            Op::Bin(BinaryOp::Multiply | BinaryOp::ShiftLeft, a, b)
                if matches!(function.value(*a).op, Op::Const(_))
                    != matches!(function.value(*b).op, Op::Const(_)) =>
            {
                true
            }
            Op::Phi { inputs, .. }
                if !inputs
                    .iter()
                    .any(|&(_, input)| steps_back(function, input, id, &mut 64, false)) =>
            {
                inputs
                    .iter()
                    .any(|&(_, input)| self.scales(input, false, objects))
            }
            Op::Phi { inputs, .. } => inputs.iter().any(|&(_, input)| {
                !matches!(function.value(input).op, Op::Load { .. })
                    || self.scales(input, false, objects)
            }),
            op => {
                let mut scaled = false;
                op.for_each_operand(|operand| {
                    if !scaled && self.scales(operand, false, objects) {
                        scaled = true;
                    }
                });
                scaled
            }
        }
    }
}

/// Whether `from` is computed from the join `to` through an arithmetic
/// step (`stepped`: some operation on the way other than a copy). A load,
/// a call's result and memory end the walk; a walk past its budget counts
/// as a step back.
fn steps_back(
    function: &Function,
    from: ValueId,
    to: ValueId,
    budget: &mut u32,
    stepped: bool,
) -> bool {
    if from == to {
        return stepped;
    }
    if *budget == 0 {
        return true;
    }
    *budget -= 1;
    let Some(value) = function.values.get(from as usize) else {
        return true;
    };
    if value.class == super::hir::Class::Mem
        || matches!(
            value.op,
            Op::CallResult { .. } | Op::Call(_) | Op::Load { .. }
        )
    {
        return false;
    }
    let zero = |id: ValueId| matches!(&function.value(id).op, Op::Const(c) if c.get() == 0);
    match &value.op {
        Op::Bin(BinaryOp::Or | BinaryOp::Xor | BinaryOp::Add, a, b) if zero(*a) => {
            steps_back(function, *b, to, budget, stepped)
        }
        Op::Bin(BinaryOp::Or | BinaryOp::Xor | BinaryOp::Add, a, b) if zero(*b) => {
            steps_back(function, *a, to, budget, stepped)
        }
        Op::Phi { inputs, .. } => inputs
            .iter()
            .any(|&(_, input)| steps_back(function, input, to, budget, stepped)),
        op => {
            let mut back = false;
            op.for_each_operand(|operand| {
                if !back && steps_back(function, operand, to, budget, true) {
                    back = true;
                }
            });
            back
        }
    }
}

/// Whether the target of a jump has a tail jump's shape: a load from a
/// fixed address, a dynamic vtable/interface dispatch slot, a pointer
/// returned by a resolver call (`call RhpResolveInterfaceMethod; jmp rax`),
/// or a pointer read or computed without indexing a static jump table.
/// A jump through a static table entry (`[0x5000 + idx * 8]`) may be a
/// switch whose table was not recovered; it stays as it is.
///
/// `known` is the indirect-tail-targets layer (profile bit 91): with it, a
/// target that can only be constants at which the tables declare another
/// function (`only_function_starts`) leaves the function, and a call's
/// result is no table index (`scales_an_index`).
fn tail_target(
    function: &Function,
    mut target: ValueId,
    known: Option<&dyn CalleeSource>,
    pointers: bool,
    dynamic_slot: bool,
    mixed: bool,
) -> bool {
    if let Some(callees) = known
        && only_function_starts(function, target, callees)
    {
        return true;
    }
    #[cfg(test)]
    let _probe = crate::recursion_probe::enter("structure_tail::tail_target");
    // A loop, not a call per authentication: a block of `autia x16, x17`
    // repeated tens of thousands of times before `br x16` is a few hundred
    // kilobytes of code, and one stack frame for each overflows the stack.
    for _ in 0..=MAX_AUTHENTICATIONS {
        match function.values.get(target as usize).map(|value| &value.op) {
            Some(Op::Load { addr, .. })
                if constant(function, *addr, 0).is_some()
                    || (dynamic_slot && is_dynamic_vtable_slot(function, *addr)) =>
            {
                return true;
            }
            // A jump to the function pointer returned by a resolver helper
            // (e.g. `call RhpResolveInterfaceMethod; jmp rax`) at entry stack.
            // Legacy fork profiles recognized these stubs before the mixed-tail
            // pass. That pass needs either resolver evidence or fork targets.
            Some(Op::CallResult { .. }) => return !mixed || known.is_some(),
            // An arm64e jump through an authenticated pointer (`braa`,
            // `braaz`): the target is the pointer the authentication
            // checked, judged as the jump through the pointer itself would
            // be.
            Some(Op::Result { of, index: 0 }) => match authenticated_pointer(function, *of) {
                Some(pointer) => target = pointer,
                None => return false,
            },
            Some(Op::Const(_) | Op::Result { .. }) | None => return false,
            // A join of constants can also branch within this function.
            // Only the declaration check above can certify every destination.
            Some(Op::Phi { inputs, .. })
                if known.is_some()
                    && inputs
                        .iter()
                        .any(|&(_, v)| matches!(function.value(v).op, Op::Const(_))) =>
            {
                return false;
            }
            Some(op) if pointers => {
                let mut walk = IndexWalk {
                    function,
                    visited: 0,
                    seen: [0; 32],
                };
                let objects = matches!(op, Op::Load { .. });
                return !walk.scales(target, true, objects);
            }
            Some(_) => return !scales_an_index(function, target, &mut 32, known.is_some()),
        }
    }
    // More authentications than the limit: not judged. The jump stays the
    // indirect jump it is, printed as one, with its unresolved-continuation
    // issue.
    false
}

/// The callees of the static-jump-targets layer (profile bit 92) for
/// `only_function_starts`: a start the image's function table declares
/// (`CalleeSource::declared_start`) is a function even without a name. Only
/// `start` is asked of it.
pub(crate) struct DeclaredStarts<'a>(pub(crate) &'a dyn CalleeSource);

impl CalleeSource for DeclaredStarts<'_> {
    fn start(&self, address: u64) -> Option<Start> {
        self.0
            .start(address)
            .or_else(|| self.0.declared_start(address).then_some(Start::Function))
    }
}

/// Most values of a jump's target `only_function_starts` reads.
const MAX_TARGET_VALUES: usize = 16;

/// Whether every value `target` may hold is a constant at which the tables
/// declare a function other than this one (`CalleeSource::start`): a
/// dispatcher that picks an implementation (`memchr`'s CPU feature
/// detection stores `find_avx2` or `find_sse2` in a static and jumps there)
/// leaves the function whichever it picked. A join of such constants is
/// followed; any other value, or a constant that starts no declared
/// function, or this function's own entry, is not one.
fn only_function_starts(function: &Function, target: ValueId, callees: &dyn CalleeSource) -> bool {
    // A few values, each once: a loop's join may name itself.
    let mut pending = [0 as ValueId; MAX_TARGET_VALUES];
    let mut seen = [0 as ValueId; MAX_TARGET_VALUES];
    let (mut queued, mut visited) = (1, 0);
    pending[0] = target;
    let mut any = false;
    while queued > 0 {
        queued -= 1;
        let id = pending[queued];
        if seen[..visited].contains(&id) {
            continue;
        }
        if visited == MAX_TARGET_VALUES {
            return false;
        }
        seen[visited] = id;
        visited += 1;
        match &function.value(id).op {
            Op::Const(constant) => {
                let Ok(address) = u64::try_from(constant.get()) else {
                    return false;
                };
                if address == function.entry
                    || !matches!(callees.start(address), Some(Start::Function | Start::Go))
                {
                    return false;
                }
                any = true;
            }
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs {
                    if queued == MAX_TARGET_VALUES {
                        return false;
                    }
                    pending[queued] = input;
                    queued += 1;
                }
            }
            _ => return false,
        }
    }
    any
}
/// A jump's target as a constant address, folded through zero and sign
/// extension, narrowing and sums of constants (`mov eax, 0x401000; jmp
/// rax` targets the zero-extended constant, `adrp x27, page; add x27, x27,
/// #0x700; br x27` a sum): a jump to a fixed address, not one through a
/// code pointer. Semantic profile bit 101; before it [`tail_target`]
/// refused only a target that was itself a constant.
pub(super) fn constant_address(function: &Function, id: ValueId, depth: u32) -> Option<u64> {
    if depth > MAX_FOLD_DEPTH {
        return None;
    }
    let value = function.values.get(id as usize)?;
    let mask = |bits: u16| {
        if bits >= 64 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        }
    };
    if value.bits == 0 || value.bits > 64 {
        return None;
    }
    let result = match &value.op {
        Op::Const(constant) => constant.get() as u64,
        Op::Ext { signed, v } => {
            let bits = function.values.get(*v as usize)?.bits;
            let inner = constant_address(function, *v, depth + 1)?;
            if *signed && bits > 0 && bits < 64 && inner & (1u64 << (bits - 1)) != 0 {
                inner | !mask(bits)
            } else {
                inner
            }
        }
        Op::Extract { lo, v } => {
            let inner = constant_address(function, *v, depth + 1)?;
            inner.checked_shr(u32::from(*lo)).unwrap_or(0)
        }
        Op::Bin(op @ (BinaryOp::Add | BinaryOp::Subtract | BinaryOp::Or), a, b) => {
            let (a, b) = (
                constant_address(function, *a, depth + 1)?,
                constant_address(function, *b, depth + 1)?,
            );
            match op {
                BinaryOp::Add => a.wrapping_add(b),
                BinaryOp::Subtract => a.wrapping_sub(b),
                _ => a | b,
            }
        }
        _ => return None,
    };
    Some(result & mask(value.bits))
}

/// A register jump that was made a direct jump for `calls::prepare` to
/// judge ([`constant_jumps`]): the block and the jump it was.
pub struct ConstantJump {
    block: usize,
    /// The address of the jump instruction.
    pub jump: u64,
    /// The constant it jumps to.
    pub target: u64,
    /// Go's function table lists the target.
    pub go: bool,
    was: Terminator,
}

/// Make each register jump to a constant address that a name table
/// declares a function start the direct jump it is (semantic profile bit
/// 101): `adrp x27, page; add x27, x27, #0x700; br x27` and `mov eax,
/// 0x401000; jmp rax` jump where `b 0x...` and `jmp 0x...` would. The
/// evidence is that of a direct jump the decompiler leaves out
/// (`tailcall::trim`): `CalleeSource::start` names the address a function
/// or a Go function, not a split-off fragment. A constant that is the
/// address of an instruction of the function itself, or that no table
/// names, is left as it is. `calls::prepare` then judges the jump by the
/// rules of a direct tail jump; [`restore_constant_jumps`] puts back those
/// it refuses.
pub fn constant_jumps(
    function: &mut Function,
    callees: &dyn super::calls::CalleeSource,
) -> Vec<ConstantJump> {
    use super::calls::Start;
    let mut found = Vec::new();
    for index in 0..function.blocks.len() {
        let block = &function.blocks[index];
        let Terminator::IndirectJump {
            target,
            targets,
            values,
        } = &block.term
        else {
            continue;
        };
        if !targets.is_empty() || block.insn_count == 0 {
            continue;
        }
        let Some(address) = constant_address(function, *target, 0) else {
            continue;
        };
        let last = block.first_insn + block.insn_count - 1;
        let Some(jump) = function.insns.get(last as usize).map(|insn| insn.address) else {
            continue;
        };
        if function.insns.iter().any(|insn| insn.address == address) {
            continue;
        }
        let go = match callees.start(address) {
            Some(Start::Function) => false,
            Some(Start::Go) => true,
            Some(Start::Fragment) | None => continue,
        };
        let direct = Terminator::Unrecovered {
            target: Some(address),
            targets: Vec::new(),
            values: values.clone(),
        };
        let was = std::mem::replace(&mut function.blocks[index].term, direct);
        found.push(ConstantJump {
            block: index,
            jump,
            target: address,
            go,
            was,
        });
    }
    found
}

/// Put back the register jumps of [`constant_jumps`] that
/// `calls::prepare` did not make tail calls: each is the indirect jump it
/// was, with the unresolved continuation it had.
pub fn restore_constant_jumps(function: &mut Function, jumps: Vec<ConstantJump>) {
    for jump in jumps {
        if let Some(block) = function.blocks.get_mut(jump.block)
            && matches!(block.term, Terminator::Unrecovered { .. })
        {
            block.term = jump.was;
        }
    }
}

/// Whether a jump's target is what a register outside the convention's
/// parameters held when the function was entered (semantic profile bit
/// 101): `mov rsi, rdx; jmp rax`, `br x9`, `br x16` with the register
/// untouched. A caller defines the argument registers; RAX, R10 and R11,
/// or X8 to X17 (the veneer registers X16 and X17 among them, which a
/// real thunk loads first), hold nothing it promised, so such a jump is
/// most likely a part of another function entered with that function's
/// state. The target is read through copies (`x | 0`, `x + 0`), pointer
/// authentications and joins; a join counts when any of its paths brings
/// such a value. A convention whose argument registers are not listed is
/// not judged.
pub(super) fn target_outside_parameters(
    function: &Function,
    target: ValueId,
    convention: CallConvention,
) -> bool {
    let arguments = super::calls::argument_registers(convention);
    if arguments.is_empty() {
        return false;
    }
    fn walk(
        function: &Function,
        id: ValueId,
        arguments: &[&str],
        seen: &mut Vec<ValueId>,
        budget: &mut u32,
    ) -> bool {
        if *budget == 0 || seen.contains(&id) {
            return false;
        }
        *budget -= 1;
        seen.push(id);
        let zero = |id: ValueId| matches!(&function.value(id).op, Op::Const(c) if c.get() == 0);
        match function.values.get(id as usize).map(|value| &value.op) {
            Some(Op::LiveIn(var)) => matches!(
                function.vars.get(usize::from(*var)).map(|var| &var.variable),
                Some(Variable::Register { root }) if !arguments.contains(&root.as_ref())
            ),
            Some(Op::Bin(BinaryOp::Or | BinaryOp::Xor | BinaryOp::Add, a, b)) if zero(*a) => {
                walk(function, *b, arguments, seen, budget)
            }
            Some(Op::Bin(BinaryOp::Or | BinaryOp::Xor | BinaryOp::Add, a, b)) if zero(*b) => {
                walk(function, *a, arguments, seen, budget)
            }
            Some(Op::Result { of, index: 0 }) => authenticated_pointer(function, *of)
                .is_some_and(|pointer| walk(function, pointer, arguments, seen, budget)),
            Some(Op::Phi { inputs, .. }) => inputs
                .iter()
                .any(|&(_, input)| walk(function, input, arguments, seen, budget)),
            _ => false,
        }
    }
    walk(function, target, arguments, &mut Vec::new(), &mut 64)
}

/// Most pointer authentications followed from a jump's target to the pointer
/// they check. Compilers authenticate a pointer once before jumping through
/// it (`braa` is one authentication); sixteen leaves room for hand-written
/// re-signing sequences.
const MAX_AUTHENTICATIONS: usize = 16;

/// The pointer an AArch64 pointer authentication intrinsic `of` checks, when
/// `of` is one that authenticates a register into itself.
fn authenticated_pointer(function: &Function, of: ValueId) -> Option<ValueId> {
    use crate::ir::{Aarch64PacOp, Effect, Location, Value};
    let Op::Intrinsic { name, args } = &function.values.get(of as usize)?.op else {
        return None;
    };
    let super::hir::IntrinsicDef::Effect { effect, reads, .. } =
        function.intrinsics.get(*name as usize)?
    else {
        return None;
    };
    let Effect::Aarch64PointerAuth {
        op: Aarch64PacOp::Authenticate,
        pointer: Value::Read { location },
        destination: Some(destination),
        ..
    } = effect.as_ref()
    else {
        return None;
    };
    let Location::Register { slice } = location.as_ref() else {
        return None;
    };
    if slice.root != destination.root {
        return None;
    }
    let position = reads.iter().position(|&var| {
        matches!(function.vars.get(usize::from(var)).map(|var| &var.variable),
            Some(Variable::Register { root }) if *root == slice.root)
    })?;
    args.get(position).copied()
}

/// Whether a jump with `values` reaching it hands its target the caller's
/// return address where that is a register (AAPCS64's X30, not the stack
/// slot a frame check covers): the register was not set to an address of
/// the function's own or left by a call. A link register set to a constant
/// (`adr x30, label; br x16`, or the link a `bl` wrote) makes the jump a
/// call that returns into the function, and one a call left behind
/// returns nowhere the caller knows: neither is a tail call. Its entry
/// value, or one reloaded from a frame record (authenticated or not), is
/// the caller's. Direct jumps to other functions' starts are judged by the
/// same rule (`calls::in_tail_position`).
pub(crate) fn link_is_the_callers(
    function: &Function,
    values: &[(RetLoc, ValueId)],
    convention: CallConvention,
) -> bool {
    let Some(link) = link_register(convention).and_then(|root| register(function, root)) else {
        return true;
    };
    match values.iter().find(|(loc, _)| loc.var() == link) {
        Some(&(_, value)) => {
            constant(function, value, 0).is_none()
                && !matches!(function.value(value).op, Op::CallResult { .. })
        }
        None => true,
    }
}

/// Most memory states followed back from a reload to the spill it reads.
const MAX_SPILL_WALK: usize = 64;
/// The Microsoft x64 home space: the 32 bytes the caller reserves above
/// the return address for the callee (entry offsets 8 to 0x28).
const HOME_SPACE: std::ops::Range<i128> = 8..0x28;

/// Whether a call's argument candidates hold no address of the stack: each
/// is a constant or a register's entry value (other than the stack
/// pointer's), or a computation of those without a load.
fn given_no_frame_address(function: &Function, site: &CallSite, sp: VarId) -> bool {
    fn plain(function: &Function, id: ValueId, sp: VarId, budget: &mut u32) -> bool {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        match &function.value(id).op {
            Op::Const(_) => true,
            Op::LiveIn(var) => *var != sp,
            Op::Bin(_, a, b) => plain(function, *a, sp, budget) && plain(function, *b, sp, budget),
            Op::Not(v) | Op::Neg(v) | Op::Ext { v, .. } | Op::Extract { v, .. } => {
                plain(function, *v, sp, budget)
            }
            _ => false,
        }
    }
    site.args.iter().all(|arg| {
        matches!(arg.loc, ArgLoc::Register(var) if var == sp)
            || plain(function, arg.value, sp, &mut 16)
    })
}

/// The entry value of `var` that `value`, the register's value at a jump,
/// holds again: the entry value itself, or a reload of the slot the entry
/// value was spilled to, at the reload's full width, when nothing between
/// the spill and the reload writes the slot. Between them only stores to
/// other bytes at known entry offsets and calls given no address of the
/// stack may stand.
///
/// The slot is the function's own: its Microsoft x64 home space (entry
/// offsets 8 to 0x28, which the convention gives the callee), or, for a
/// whole vector register, its frame below the entry stack pointer and, at
/// every call between, at or above the 32 bytes of home space that call
/// gives its callee (the call's stack pointer plus 0x20), so that neither
/// the return address the call pushes nor the callee's own home space
/// covers it. No pointer the function was given reaches those bytes, and a
/// callee given no frame address leaves them as they were: the assumption
/// `condense_alias` and the stack-save rules rest on. Above the callee's
/// home space lie its stack arguments, of which the call's inferred
/// arguments (an assumption the header prints) hold none.
pub(crate) fn spilled_entry_value(
    function: &Function,
    value: ValueId,
    var: VarId,
    sp: VarId,
) -> Option<ValueId> {
    spilled_entry_value_with(function, value, var, sp, false)
}

/// [`spilled_entry_value`], and with `clear` (semantic profile bit 102) a
/// slot in the function's own home space is held to the same condition at
/// every call between as a slot of its frame: the 32 bytes of home space
/// that call gives its callee (from the call's stack pointer up) end at or
/// below the slot. A call made with the stack pointer less than 0x20 below
/// the slot (`push rbx; call g` with a save at `[rsp+0x10]`) hands the
/// callee a home space that covers it.
pub(crate) fn spilled_entry_value_with(
    function: &Function,
    value: ValueId,
    var: VarId,
    sp: VarId,
    clear: bool,
) -> Option<ValueId> {
    let reload = function.values.get(value as usize)?;
    let (mut memory, addr) = match reload.op {
        Op::LiveIn(same) if same == var => return Some(value),
        Op::Load { mem, addr } if reload.bits % 8 == 0 => (mem, addr),
        _ => return None,
    };
    let width = i128::from(reload.bits / 8);
    let slot = entry_offset(function, addr, sp, 0)?;
    let home = HOME_SPACE.contains(&slot) && slot + width <= HOME_SPACE.end;
    if !home && (width != 16 || slot + width > 0) {
        return None;
    }
    for _ in 0..MAX_SPILL_WALK {
        match &function.value(memory).op {
            Op::Store { mem_in, addr, v } => {
                let bytes = i128::from(function.value(*v).bits.div_ceil(8));
                let offset = entry_offset(function, *addr, sp, 0)?;
                if offset == slot && bytes == width {
                    return matches!(function.value(*v).op, Op::LiveIn(same) if same == var)
                        .then_some(*v);
                }
                if offset < slot + width && slot < offset + bytes {
                    return None;
                }
                memory = *mem_in;
            }
            Op::CallResult {
                call,
                loc: RetLoc::Memory(_),
            } => {
                let Op::Call(site) = &function.value(*call).op else {
                    return None;
                };
                if !given_no_frame_address(function, site, sp) {
                    return None;
                }
                if !home || clear {
                    let stack = site.args.iter().find_map(|arg| match arg.loc {
                        ArgLoc::Register(at) if at == sp => Some(arg.value),
                        ArgLoc::Register(_) => None,
                    })?;
                    if slot < entry_offset(function, stack, sp, 0)? + 0x20 {
                        return None;
                    }
                }
                memory = site.mem;
            }
            _ => return None,
        }
    }
    None
}

/// The arguments a Microsoft x64 resolver thunk forwards when it jumps to
/// what its call returned (the use-types layer): the delay-load helper's
/// thunk spills the argument registers to its home space and the vector
/// argument registers to its frame, calls the resolver, reloads them and
/// jumps to the address the resolver returned. Each argument register
/// reaching the jump, and each floating-point register the jump shows,
/// must hold its entry value again (`spilled_entry_value`); the arguments
/// are then those entry values, written by nothing.
fn resolver_arguments(
    function: &Function,
    values: &[(RetLoc, ValueId)],
    inputs: &[VarId],
    float: &[(VarId, bool)],
    sp: VarId,
) -> Option<Vec<Arg>> {
    let mut args = Vec::new();
    for (var, spare) in inputs
        .iter()
        .map(|&var| (var, false))
        .chain(float.iter().copied())
    {
        let Some(&(_, value)) = values.iter().find(|(loc, _)| loc.var() == var) else {
            continue;
        };
        let value = if var == sp {
            value
        } else {
            spilled_entry_value(function, value, var, sp)?
        };
        args.push(Arg {
            loc: ArgLoc::Register(var),
            value,
            written: false,
            spare,
        });
    }
    Some(args)
}

/// Turn every indirect jump of one of the two shapes into a tail call
/// under the image's convention. Returns how many were converted.
/// `resolvers` is the use-types layer: a Microsoft x64 jump to what a call
/// returned that forwards its entry arguments (`resolver_arguments`) passes
/// them as the caller's own; one whose arguments are not proved stays the
/// tail call `tail_target` makes of it, with the registers it jumps with.
/// `known` is the indirect-tail-targets layer (profile bit 91, see
/// `tail_target`).
pub fn indirect_tail_calls(
    function: &mut Function,
    side: Option<&GraphSideInfo>,
    resolvers: bool,
    known: Option<&dyn CalleeSource>,
    pointers: bool,
    schema: u32,
) -> u32 {
    indirect_tail_calls_after(function, side, resolvers, known, pointers, schema, None)
}

/// [`indirect_tail_calls`], and with `built` (semantic profile bit 101,
/// `PassSet::MIXED_TAIL_JUMPS`) the jumps are judged against the function
/// as it was built: `built` is the number of variables the builder named.
///
/// `calls::prepare` runs first. Where it converts a direct jump to another
/// function's start, it names the convention's input registers the
/// function never named, the stack pointer among them, with their entry
/// values. No instruction named such a register: it holds its entry value
/// at every jump, and no jump's observed values list it. Without `built`
/// an indirect jump of the same function finds the stack pointer named,
/// finds no value for it, and is left as it is (`braaz x2` beside a jump
/// to a stub, on arm64e). With it such a jump is judged as in a function
/// that never names the stack pointer, takes the entry values the direct
/// jump was given, and must also leave the registers the convention
/// preserves unchanged (`tail_entry`), which a function
/// without a frame restores from nowhere.
pub fn indirect_tail_calls_after(
    function: &mut Function,
    side: Option<&GraphSideInfo>,
    resolvers: bool,
    known: Option<&dyn CalleeSource>,
    pointers: bool,
    schema: u32,
    built: Option<usize>,
) -> u32 {
    let dynamic_slot = side.is_some_and(|info| info.architecture == "x86_64");
    let Some(image_convention) = side.and_then(|side| super::calls::image_convention(schema, side))
    else {
        return 0;
    };
    let convention = function
        .assumptions
        .iter()
        .find_map(|assumption| match assumption.kind {
            AssumptionKind::CallAbi {
                convention:
                    convention @ (CallConvention::GoInternalAmd64 | CallConvention::GoInternalArm64),
            } => Some(convention),
            _ => None,
        })
        .unwrap_or(image_convention);
    let Some(sp_root) = stack_pointer(convention) else {
        return 0;
    };
    // Named by `calls::prepare`, not by an instruction.
    let later = |var: VarId| built.is_some_and(|built| usize::from(var) >= built);
    // A function that never names the stack pointer leaves it as it was.
    let named_sp = register(function, sp_root);
    let sp = named_sp.filter(|&sp| !later(sp));
    let inputs: Vec<VarId> = convention
        .input_registers()
        .iter()
        .filter_map(|root| register(function, root))
        .collect();
    let mut converted = 0;
    for index in 0..function.blocks.len() {
        let block = &function.blocks[index];
        let Terminator::IndirectJump {
            target,
            targets,
            values,
        } = &block.term
        else {
            continue;
        };
        if !targets.is_empty() || block.insn_count == 0 {
            continue;
        }
        // Bit 101: the return address is the caller's, and a function
        // without a frame, which restores a register from nowhere, leaves
        // the registers its convention preserves as it received them
        // (`tail_entry`).
        if let Some(built) = built {
            let state = super::tail_entry::EntryState::new(function, convention, built);
            if !state.link_kept(values)
                || (state.frameless() && !state.preserved_kept(values, convention))
            {
                continue;
            }
        }
        // The entry values of the registers `calls::prepare` named, as it
        // gives them to a jump it converts: not after a call or an
        // unmodeled instruction (`calls::unnamed_may_change`).
        let extended: Option<Vec<(RetLoc, ValueId)>> = (inputs.iter().any(|&var| later(var))
            && !super::calls::unnamed_may_change(function, index))
        .then(|| {
            let mut values = values.clone();
            for &var in inputs.iter().filter(|&&var| later(var)) {
                let entry = function
                    .values
                    .iter()
                    .position(|value| value.op == Op::LiveIn(var));
                if let Some(entry) = entry
                    && !values.iter().any(|(loc, _)| loc.var() == var)
                {
                    values.push((RetLoc::Live(var), entry as ValueId));
                }
            }
            values
        });
        let values: &[(RetLoc, ValueId)] = extended.as_deref().unwrap_or(values);
        let resolver = resolvers
            && convention == CallConvention::MicrosoftX64
            && sp.is_some()
            && matches!(function.value(*target).op, Op::CallResult { .. });
        if !resolver
            && !tail_target(
                function,
                *target,
                known,
                pointers,
                dynamic_slot,
                built.is_some(),
            )
        {
            continue;
        }
        // Bit 101: a constant behind an extension is a fixed address, and
        // the entry value of a register outside the convention's
        // parameters is no code pointer the caller handed over.
        if built.is_some()
            && !resolver
            && (constant_address(function, *target, 0).is_some()
                || target_outside_parameters(function, *target, convention))
        {
            continue;
        }
        let last = block.first_insn + block.insn_count - 1;
        let Some(insn) = function.insns.get(last as usize) else {
            continue;
        };
        let address = insn.address;
        // The memory the target reads. Bit 101: where the jump's values
        // list none because no instruction of the function names memory
        // (`mov x2, x0; mov w0, w1; br x2`), it is the memory the function
        // was entered with (`calls::memory_as_at_entry`), named once the
        // jump is accepted. Without the bit such a jump stays as it is.
        let listed = values
            .iter()
            .find(|(loc, _)| matches!(loc, RetLoc::Memory(_)))
            .map(|&(_, mem)| mem);
        if listed.is_none()
            && !built.is_some_and(|built| super::calls::memory_as_at_entry(function, index, built))
        {
            continue;
        }
        // The frame is the caller's again.
        if let Some(sp) = sp {
            let Some(&(_, stack)) = values.iter().find(|(loc, _)| loc.var() == sp) else {
                continue;
            };
            let mut joins = Joins {
                assumed: Vec::new(),
                budget: MAX_STACK_JOINS,
            };
            if entry_offset_with(function, stack, sp, 0, pointers.then_some(&mut joins)) != Some(0)
            {
                continue;
            }
        }
        if built.is_none() && !link_is_the_callers(function, values, convention) {
            continue;
        }
        // The XMM registers that reach the jump with a floating-point
        // value nothing else shows (semantic row 74, `xmm_results`), and
        // those of them an instruction read after writing.
        let mut float: Vec<(VarId, bool)> = Vec::new();
        if convention == CallConvention::MicrosoftX64
            && let Some(sites) = side.map(|side| &side.float_sites)
        {
            let mask = sites.shown(address);
            let read = sites.spare.get(&address).copied().unwrap_or(0);
            for (position, root) in super::ssa_build::MICROSOFT_X64_FLOAT_ARGUMENTS
                .iter()
                .enumerate()
            {
                if mask & (1 << position) != 0
                    && let Some(var) = register(function, root)
                {
                    float.push((var, read & (1 << position) != 0));
                }
            }
        }
        let proven = if resolver {
            sp.and_then(|sp| resolver_arguments(function, values, &inputs, &float, sp))
        } else {
            None
        };
        // A resolver jump whose arguments are not proved to be the entry
        // values is still a tail call where any jump to what a call
        // returned is one (`tail_target`): the callee returns to this
        // function's caller, and its arguments are the registers as they
        // hold at the jump, a reload shown as the load it is.
        if resolver
            && proven.is_none()
            && !tail_target(
                function,
                *target,
                known,
                pointers,
                dynamic_slot,
                built.is_some(),
            )
        {
            continue;
        }
        let args: Vec<Arg> = if let Some(args) = proven {
            args
        } else {
            inputs
                .iter()
                .map(|&var| (var, false))
                .chain(float)
                .filter_map(|(var, spare)| {
                    let &(_, value) = values.iter().find(|(loc, _)| loc.var() == var)?;
                    let written =
                        !matches!(function.value(value).op, Op::LiveIn(same) if same == var);
                    Some(Arg {
                        loc: ArgLoc::Register(var),
                        value,
                        written,
                        spare,
                    })
                })
                .collect()
        };
        let mut kept: Vec<(RetLoc, ValueId)> = values
            .iter()
            .filter_map(|&(loc, value)| match loc {
                RetLoc::Memory(_) => Some((loc, value)),
                _ => {
                    let var = loc.var();
                    let preserved = matches!(
                        function.vars.get(usize::from(var)).map(|var| &var.variable),
                        Some(Variable::Register { root }) if convention.preserves_register(root)
                    );
                    preserved.then_some((RetLoc::Preserved(var), value))
                }
            })
            .collect();
        let target = *target;
        let mem = match listed {
            Some(mem) => mem,
            None => {
                let (var, mem) = super::calls::entry_memory(function);
                kept.push((RetLoc::Memory(var), mem));
                mem
            }
        };
        let assumption = assumption(function, convention);
        function.blocks[index].term = Terminator::TailCall {
            site: Box::new(CallSite {
                target: Target::Indirect { value: target },
                convention: Some(convention),
                args,
                mem,
                link_address: None,
                assumption: Some(assumption),
            }),
            values: kept,
        };
        function.issues.retain(|issue| {
            !(issue.kind == IssueKind::UnresolvedContinuation && issue.address == Some(address))
        });
        if !function.has_issue(IssueKind::InferredCallAbi) {
            function.issues.push(Issue {
                kind: IssueKind::InferredCallAbi,
                address: None,
            });
            function
                .issues
                .sort_by_key(|issue| (issue.kind, issue.address));
        }
        converted += 1;
    }
    if converted > 0 {
        function.recount();
    }
    converted
}

/// Record the exits of a compiler-split part by which it continues in the
/// function it belongs to (`GraphSideInfo::fragment_exits`): each is an
/// `Unrecovered` jump to its known target, and its continuation is that
/// function's code at the target, in that function's frame. Such an exit is
/// no gap: the part's own instructions are all it is. The issue of each
/// exit is removed, and the function-wide note that an edge leaves the
/// recovered blocks goes when no other edge does. Returns how many exits
/// were recorded.
/// Records the calls after which the graph stops at the function's end
/// without proof that the callee does not return
/// (`GraphSideInfo::function_ends`): each ends a block that has no
/// successor, and the text names what is not known there instead of
/// claiming that the call does not return. Returns how many were recorded.
pub fn function_ends(function: &mut Function, side: Option<&GraphSideInfo>) -> u32 {
    let Some(ends) = side
        .map(|side| &side.function_ends)
        .filter(|ends| !ends.is_empty())
    else {
        return 0;
    };
    let mut recorded = 0;
    for block in &function.blocks {
        if !matches!(block.term, Terminator::NoReturn) || block.insn_count == 0 {
            continue;
        }
        let last = block.first_insn + block.insn_count - 1;
        let Some(insn) = function.insns.get(last as usize) else {
            continue;
        };
        if ends.contains(&insn.address) && !function.function_ends.contains(&insn.address) {
            function.function_ends.push(insn.address);
            recorded += 1;
        }
    }
    function.function_ends.sort_unstable();
    recorded
}

/// Drop the unresolved continuation of each jump that cannot run
/// (semantic profile bit 101): its block was removed because a branch
/// that leads to it tests a constant (`mov eax, 0; test rax, rax; je L;
/// mov edi, 1; jmp rax; L: ret`, the shape of `deregister_tm_clones`
/// linked without the weak symbol), so the instruction's fate is
/// `NeverExecuted` and no instruction at its address remains in a block.
/// A jump that never executes continues nowhere. Returns how many issues
/// were dropped; the status is set again as simplification sets it.
pub fn never_executed_exits(function: &mut Function) -> u32 {
    use super::hir::{Elimination, Fate, Status};
    let dead = |address: u64| {
        let mut found = false;
        for insn in function.insns.iter().filter(|insn| insn.address == address) {
            if insn.fate
                != (Fate::Eliminated {
                    reason: Elimination::NeverExecuted,
                })
            {
                return false;
            }
            found = true;
        }
        found
    };
    let dropped: Vec<u64> = function
        .issues
        .iter()
        .filter(|issue| issue.kind == IssueKind::UnresolvedContinuation)
        .filter_map(|issue| issue.address)
        .filter(|&address| dead(address))
        .collect();
    if dropped.is_empty() {
        return 0;
    }
    function.issues.retain(|issue| {
        !(issue.kind == IssueKind::UnresolvedContinuation
            && issue
                .address
                .is_some_and(|address| dropped.contains(&address)))
    });
    let partial = !function.issues.is_empty()
        || function.unknown_count() > 0
        || function.blocks.iter().any(|block| {
            matches!(
                block.term,
                Terminator::Unrecovered { .. } | Terminator::IndirectJump { .. }
            )
        });
    if matches!(function.status, Status::Complete | Status::Partial) {
        function.status = if partial {
            Status::Partial
        } else {
            Status::Complete
        };
    }
    dropped.len() as u32
}

pub fn fragment_exits(function: &mut Function, side: Option<&GraphSideInfo>) -> u32 {
    let Some(exits) = side
        .map(|side| &side.fragment_exits)
        .filter(|exits| !exits.is_empty())
    else {
        return 0;
    };
    let mut recorded = 0;
    for block in &function.blocks {
        let Terminator::Unrecovered {
            target: Some(_),
            targets,
            ..
        } = &block.term
        else {
            continue;
        };
        if block.insn_count == 0 || !targets.is_empty() {
            continue;
        }
        let last = block.first_insn + block.insn_count - 1;
        let Some(insn) = function.insns.get(last as usize) else {
            continue;
        };
        if exits.contains(&insn.address) && !function.fragment_exits.contains(&insn.address) {
            function.fragment_exits.push(insn.address);
            recorded += 1;
        }
    }
    if recorded == 0 {
        return 0;
    }
    function.fragment_exits.sort_unstable();
    let exits = function.fragment_exits.clone();
    function.issues.retain(|issue| {
        !(matches!(
            issue.kind,
            IssueKind::MissingSuccessor | IssueKind::UnresolvedContinuation
        ) && issue
            .address
            .is_some_and(|address| exits.contains(&address)))
    });
    let table_complete = |block: &super::hir::Block, targets: &[super::hir::BlockId]| {
        if block.insn_count == 0 {
            return false;
        }
        let last = block.first_insn + block.insn_count - 1;
        let Some(insn) = function.insns.get(last as usize) else {
            return false;
        };
        side.and_then(|side| {
            side.jump_tables
                .iter()
                .find(|(address, _)| *address == insn.address)
        })
        .is_some_and(|(_, table)| {
            let rows: std::collections::BTreeSet<u64> = table
                .entries
                .iter()
                .map(|entry| entry.target_address)
                .collect();
            rows.len() == targets.len()
        })
    };
    let other_edges = function.blocks.iter().any(|block| {
        let last = (block.first_insn + block.insn_count)
            .checked_sub(1)
            .and_then(|last| function.insns.get(last as usize))
            .map(|insn| insn.address);
        block.kind == super::hir::BlockKind::Leave
            || match &block.term {
                Terminator::Unrecovered {
                    target: Some(_),
                    targets,
                    ..
                } if targets.is_empty() => !last.is_some_and(|address| exits.contains(&address)),
                Terminator::Unrecovered { .. } => true,
                Terminator::IndirectJump { targets, .. } => {
                    !targets.is_empty() && !table_complete(block, targets)
                }
                _ => false,
            }
    });
    if !other_edges {
        function.issues.retain(|issue| {
            !(issue.kind == IssueKind::MissingSuccessor && issue.address.is_none())
        });
    }
    recorded
}

#[cfg(test)]
#[path = "structure_tail_tests.rs"]
mod tests;
