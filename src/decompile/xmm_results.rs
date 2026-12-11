// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Floating-point results the pseudocode of an x86-64 function does not show.
//!
//! The native pipeline observes the integer return register at a return and
//! the integer argument registers at a call. It observes no XMM register
//! there, so a value a function leaves in XMM0 when it returns, or in XMM0
//! to XMM3 when it calls, is dead to the pipeline and absent from the text
//! unless something else the text shows reads it. A function whose text
//! leaves such a value out must not be reported complete.
//!
//! This pass works on the lifted IR alone. A definition of an XMM register
//! is *shown* when, before the register is overwritten on some path, an
//! instruction reads it and writes memory, a general register, a segment
//! base or the flags, or reads it into another XMM definition that is
//! shown. A call shows none of its XMM inputs. A definition of XMM0 to XMM3
//! that is not shown and reaches a call or a jump out of the function is
//! reported as a floating-point call argument; one of XMM0 that reaches a
//! return is reported as a floating-point return value. A call ends the
//! volatile registers XMM0 to XMM5: what they hold afterwards is the
//! callee's, and the text shows the call.
//!
//! Semantic row 74 renders such a value where it is needed: the builder
//! lists the register among a call's candidate arguments, or observes XMM0
//! at a return, at exactly the places [`sites`] gives, and call recovery
//! and the printer show it under the convention's positional rule (the
//! Nth argument is in the Nth integer register or in XMM N). [`discharge`]
//! then runs the analysis again with the places the text shows counted as
//! readers, and keeps the issue only for a value the text still leaves
//! out: an argument register the integer register of the same position
//! contends with, a value unknown on some path, a vector, a return that
//! also sets RAX for nothing else.
//!
//! A value that reaches a call in XMM0 to XMM3 is the argument of that
//! position when nothing read the register since it was written: the
//! function wrote it for the call. When an instruction did read it (into a
//! value that itself reaches the call), the register may equally hold a
//! temporary of that computation. [`Sites`] keeps the two apart, call
//! recovery shows the second kind only as an argument the callee may not
//! take, and only inside the argument list the first kind establishes;
//! otherwise it is shown where the value it fed is.
//!
//! The rule errs toward reporting. It reports a value the function leaves
//! in such a register without the convention requiring one there (a dead
//! temporary). It does not report a value the text shows for another reason
//! (a result that is also stored to memory), and it treats a write to a
//! general register or the flags as shown although the pipeline may drop it
//! when nothing reads it.
//!
//! The same analysis runs over the V registers of an AArch64 function under
//! AAPCS64 (the AAPCS64 floating-point results layer): V0 to V7 and V16 to
//! V31 are volatile across a call, V8 to V15 are kept, FPSR and FPCR are
//! control state like MXCSR. There [`sites_for`] gives only the returns V0
//! reaches with a value nothing else shows, the value a compiler leaves
//! there to return a `float` or a `double`; the AArch64 text names no V
//! register at a call, so no call place is listed.

use std::collections::{BTreeMap, BTreeSet};

use super::calls::{ArgPlace, CallTable};
use super::hir::{Function, Issue, IssueKind, MAX_ISSUES, Terminator};
use crate::ir::{
    CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr, Location, Value,
};
use crate::ssa::{Read, Variable, effect_variables, simple_effect_variables};

/// Microsoft x64: XMM0 to XMM3 are floating-point arguments; XMM0 to XMM5 are
/// volatile across a call.
const MICROSOFT_ARGUMENTS: usize = 4;
const MICROSOFT_VOLATILE: u32 = 0x3f;
/// System V AMD64: XMM0 to XMM7 are floating-point arguments; all XMM0 to
/// XMM15 are volatile across a call.
const SYSV_ARGUMENTS: usize = 8;
const SYSV_VOLATILE: u32 = 0xffff;
/// AAPCS64: V0 to V7 and V16 to V31 are volatile across a call; V8 to V15
/// keep (the low 64 bits of) their values.
const AAPCS64_VOLATILE: u32 = 0xffff_00ff;
const MAX_ARGUMENTS: usize = 8;
/// Passes over the blocks before a fixed point is given up.
const MAX_PASSES: usize = 64;

/// The floating-point registers a convention's values live in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bank {
    /// XMM0 to XMM15 of x86-64.
    Xmm,
    /// V0 to V31 of AArch64.
    V,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FloatAbi {
    bank: Bank,
    /// The registers from 0 the forward pass follows to the places that
    /// need them.
    arguments: usize,
    volatile: u32,
    /// Whether a call or a jump out of the function is a place: false where
    /// the text shows no register of the bank at a call (AAPCS64), so only
    /// returns are.
    argument_sites: bool,
    /// Whether a lane operation the SSA reads no operand of
    /// (`Value::Aarch64Intrinsic`) is followed as reading every V register
    /// (`aarch64_intrinsic_write`): the recorded-answers layer. Without it,
    /// such an operation ends what the pass knows, as the AAPCS64
    /// floating-point results layer first printed.
    follows_intrinsics: bool,
}

impl FloatAbi {
    const MICROSOFT: Self = Self {
        bank: Bank::Xmm,
        arguments: MICROSOFT_ARGUMENTS,
        volatile: MICROSOFT_VOLATILE,
        argument_sites: true,
        follows_intrinsics: false,
    };
    const SYSV: Self = Self {
        bank: Bank::Xmm,
        arguments: SYSV_ARGUMENTS,
        volatile: SYSV_VOLATILE,
        argument_sites: true,
        follows_intrinsics: false,
    };
    /// V0, the return register, is the only one followed forward.
    const AAPCS64: Self = Self {
        bank: Bank::V,
        arguments: 1,
        volatile: AAPCS64_VOLATILE,
        argument_sites: false,
        follows_intrinsics: false,
    };

    fn for_convention(convention: CallConvention) -> Option<Self> {
        match convention {
            CallConvention::MicrosoftX64 => Some(Self::MICROSOFT),
            CallConvention::SysvAmd64 => Some(Self::SYSV),
            CallConvention::Aapcs64 => Some(Self::AAPCS64),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Floating-point roots of the bank read and written, and whether the
    /// instruction also writes state the text shows.
    Plain {
        reads: u32,
        writes: u32,
        shown: bool,
    },
    /// A call, with the registers the text shows as its arguments and any bank
    /// registers proved preserved across it.
    Call { shown: u32, kept: u32 },
    /// An instruction whose effect is unknown: nothing is said about it.
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    Return,
    /// An unconditional jump out of the recovered blocks.
    Leave,
    Other,
}

impl Bank {
    /// The bit of a register root of the bank.
    fn root(self, root: &str) -> Option<u32> {
        let (prefix, count) = match self {
            Bank::Xmm => ("xmm", 16),
            Bank::V => ("v", 32),
        };
        let index: u32 = root.strip_prefix(prefix)?.parse().ok()?;
        (index < count).then_some(1 << index)
    }

    fn variable(self, variable: &Variable) -> Option<u32> {
        let Variable::Register { root } = variable else {
            return None;
        };
        self.root(root)
    }

    /// MXCSR (x86-64) and FPSR and FPCR (AArch64) are not shown state: an
    /// operation that only updates their status flags shows nothing.
    fn control_root(self, root: &str) -> bool {
        match self {
            Bank::Xmm => root == "mxcsr" || root == "mxcsr_status",
            Bank::V => root == "fpsr" || root == "fpcr",
        }
    }

    fn control_state(self, variable: &Variable) -> bool {
        matches!(variable, Variable::Register { root } if self.control_root(root))
    }
}

fn step(
    instruction: &InstructionIr,
    schema_version: u32,
    rendered: &Sites,
    bank: Bank,
    follows_intrinsics: bool,
) -> Step {
    let (mut reads, mut writes, mut shown) = (0, 0, false);
    for effect in &instruction.effects {
        match effect {
            Effect::Call { .. } | Effect::AbiCall { .. } => {
                let mut kept = 0u32;
                for root in crate::callee_effects::kept_registers(&instruction.effects) {
                    if let Some(bit) = bank.root(root) {
                        kept |= bit;
                    }
                }
                return Step::Call {
                    shown: u32::from(rendered.shown(instruction.address)),
                    kept,
                };
            }
            Effect::Opaque { .. } => return Step::Unknown,
            Effect::BoundedOpaque { registers, .. } => {
                // The text shows `__opaque` and none of what it reads.
                for root in registers {
                    writes |= bank.root(root).unwrap_or(0);
                }
            }
            _ => {
                let fast = simple_effect_variables(
                    effect,
                    schema_version,
                    &mut |var| match var {
                        Read::Root(root) => {
                            if let Some(bit) = bank.root(root) {
                                reads |= bit;
                            }
                        }
                        Read::Variable(ref variable) => {
                            if let Some(bit) = bank.variable(variable) {
                                reads |= bit;
                            }
                        }
                    },
                    &mut |var| match var {
                        Read::Root(root) => match bank.root(root) {
                            Some(bit) => writes |= bit,
                            None => shown |= !bank.control_root(root),
                        },
                        Read::Variable(ref variable) => match bank.variable(variable) {
                            Some(bit) => writes |= bit,
                            None => shown |= !bank.control_state(variable),
                        },
                    },
                );
                match fast {
                    Some(true) => {}
                    Some(false) => {
                        match aarch64_intrinsic_write(effect, bank).filter(|_| follows_intrinsics) {
                            Some((read, written, shows)) => {
                                reads |= read;
                                writes |= written;
                                shown |= shows;
                            }
                            None => return Step::Unknown,
                        }
                    }
                    None => {
                        let Some((read, written)) = effect_variables(effect, schema_version) else {
                            return Step::Unknown;
                        };
                        reads |= read
                            .iter()
                            .filter_map(|variable| bank.variable(variable))
                            .fold(0, |all, bit| all | bit);
                        for variable in &written {
                            match bank.variable(variable) {
                                Some(bit) => writes |= bit,
                                None => shown |= !bank.control_state(variable),
                            }
                        }
                    }
                }
            }
        }
    }
    Step::Plain {
        reads,
        writes,
        shown,
    }
}

/// An AArch64 write of a lane operation the SSA reads no operand of
/// (`Value::Aarch64Intrinsic`, IR schema 47): the V registers it writes, or
/// whether it writes shown state, and as reads every V register, since its
/// operands are not followed. A value left in V0 before it therefore stays
/// followed to the return unless the operation's result is shown, in which
/// case V0 may be read into it and is not listed (no return shows a value
/// the text may already show). `None` for any other effect and bank.
fn aarch64_intrinsic_write(effect: &Effect, bank: Bank) -> Option<(u32, u32, bool)> {
    let Effect::Write {
        destination: Location::Register { slice },
        value: Value::Aarch64Intrinsic { .. },
        ..
    } = effect
    else {
        return None;
    };
    if bank != Bank::V {
        return None;
    }
    Some(match bank.root(&slice.root) {
        Some(bit) => (u32::MAX, bit, false),
        None => (u32::MAX, 0, !bank.control_root(&slice.root)),
    })
}

/// Whether an effect returns to the caller: `ret` on x86-64 and AArch64.
fn returns(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Return { .. } | Effect::RegisterReturn { .. }
    )
}

/// The registers whose current value something the text shows will read,
/// before the instruction, given those after it.
fn live_before(step: Step, after: u32, volatile: u32) -> u32 {
    match step {
        Step::Plain {
            reads,
            writes,
            shown,
        } => {
            let result_shown = shown || writes & after != 0;
            (after & !writes) | if result_shown { reads } else { 0 }
        }
        Step::Call { shown, kept } => (after & !(volatile & !kept)) | shown,
        Step::Unknown => after,
    }
}

/// One place that needs a value the text does not show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hidden {
    pub kind: IssueKind,
    /// The instruction that left the value (the earliest, where paths
    /// with different ones meet).
    pub definition: u64,
    /// The call, the jump out of the function or the return.
    pub site: u64,
    /// The register's number, 0 to 7.
    pub register: u8,
    /// An instruction read the register between the one that left the
    /// value and the place: the value may be a temporary of a computation.
    pub read: bool,
}

/// The places of a function that need a floating-point value its text
/// would not show: what the builder observes there under semantic row 74.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sites {
    /// A call or a jump out of the function, by its address, with the
    /// XMM registers (bit N for XMM N, N below 4) that hold such a value
    /// nothing has read since it was written: written for the call.
    pub arguments: BTreeMap<u64, u8>,
    /// The same for a value an instruction has read since: an argument or
    /// a temporary.
    pub spare: BTreeMap<u64, u8>,
    /// The return instructions XMM0 reaches with such a value.
    pub returns: BTreeSet<u64>,
}

impl Sites {
    pub const NONE: Self = Self {
        arguments: BTreeMap::new(),
        spare: BTreeMap::new(),
        returns: BTreeSet::new(),
    };

    pub fn is_empty(&self) -> bool {
        self.arguments.is_empty() && self.spare.is_empty() && self.returns.is_empty()
    }

    /// The XMM registers listed for the call or jump at `address`, of
    /// either kind.
    pub fn shown(&self, address: u64) -> u8 {
        self.arguments.get(&address).copied().unwrap_or(0)
            | self.spare.get(&address).copied().unwrap_or(0)
    }

    fn insert(&mut self, hidden: &Hidden) {
        match hidden.kind {
            IssueKind::FloatReturnNotRendered => {
                self.returns.insert(hidden.site);
            }
            _ if hidden.read => *self.spare.entry(hidden.site).or_default() |= 1 << hidden.register,
            _ => *self.arguments.entry(hidden.site).or_default() |= 1 << hidden.register,
        }
    }
}

/// [`hidden`] by place for Microsoft x64. A register that some path brings to
/// a call unread and another read is listed as read.
pub(crate) fn sites(ir: &FunctionIr) -> Sites {
    sites_for(ir, CallConvention::MicrosoftX64)
}

/// [`hidden`] by place for `convention`: Microsoft x64, System V AMD64, or
/// AAPCS64, where only returns are places.
pub(crate) fn sites_for(ir: &FunctionIr, convention: CallConvention) -> Sites {
    match FloatAbi::for_convention(convention) {
        Some(abi) => sites_with_abi(ir, abi),
        None => Sites::default(),
    }
}

/// [`sites_for`] AAPCS64, where the recorded-answers layer also follows V0
/// through a lane operation the SSA reads no operand of (`follows_intrinsics`).
pub(crate) fn aapcs64_sites(ir: &FunctionIr, follows_intrinsics: bool) -> Sites {
    sites_with_abi(
        ir,
        FloatAbi {
            follows_intrinsics,
            ..FloatAbi::AAPCS64
        },
    )
}

fn sites_with_abi(ir: &FunctionIr, abi: FloatAbi) -> Sites {
    let mut sites = Sites::default();
    // Without a return, a convention whose only places are returns has none.
    if !abi.argument_sites
        && !ir.blocks.iter().any(|block| {
            block
                .instructions
                .last()
                .is_some_and(|last| last.effects.iter().any(returns))
        })
    {
        return sites;
    }
    for entry in hidden_with_abi(ir, &Sites::NONE, abi) {
        if abi.argument_sites || entry.kind == IssueKind::FloatReturnNotRendered {
            sites.insert(&entry);
        }
    }
    for (address, read) in &sites.spare {
        if let Some(unread) = sites.arguments.get_mut(address) {
            *unread &= !read;
        }
    }
    sites.arguments.retain(|_, mask| *mask != 0);
    sites
}

/// The number of XMM0 to XMM3 a register name gives (Microsoft x64).
pub(crate) fn argument_register(name: &str) -> Option<u8> {
    let index: u8 = name.strip_prefix("xmm")?.parse().ok()?;
    (usize::from(index) < MICROSOFT_ARGUMENTS).then_some(index)
}

/// The number of XMM0 to XMM7 a register name gives (System V AMD64).
pub(crate) fn sysv_argument_register(name: &str) -> Option<u8> {
    let index: u8 = name.strip_prefix("xmm")?.parse().ok()?;
    (usize::from(index) < SYSV_ARGUMENTS).then_some(index)
}

/// The places whose value the text of a recovered function shows: an XMM
/// register among the displayed arguments of a call, a Microsoft x64 variadic
/// duplicate already rendered through the matching integer argument, and XMM0
/// as the value a return statement shows.
pub(crate) fn rendered(function: &Function, calls: &CallTable) -> Sites {
    let mut sites = Sites::default();
    for call in &calls.calls {
        let Some(insn) = function.insns.get(call.instruction as usize) else {
            continue;
        };
        if call.float_duplicated != 0 {
            *sites.arguments.entry(insn.address).or_default() |= call.float_duplicated;
        }
        for arg in call.displayed_arguments() {
            if let ArgPlace::Register(var) = arg.place
                && arg.float.is_some()
                && let Some(register) = argument_register(&function.var_name(var))
            {
                *sites.arguments.entry(insn.address).or_default() |= 1 << register;
            }
        }
    }
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        if block.insn_count == 0 || super::emit::float_returned(function, values).is_none() {
            continue;
        }
        // The return statement stands for the block's last instruction.
        let last = block.first_insn + block.insn_count - 1;
        if let Some(insn) = function.insns.get(last as usize) {
            sites.returns.insert(insn.address);
        }
    }
    sites
}

/// Drop the floating-point issues of the places the recovered text shows
/// (see [`rendered`]). `function` carries the issues [`report`] gave it
/// from the same `ir`.
pub(crate) fn discharge(ir: &FunctionIr, function: &mut Function, calls: &CallTable) {
    // Issues that did not fit were only counted: which ones is not known.
    if function.omitted_issues > 0 {
        return;
    }
    let shown = rendered(function, calls);
    if shown.is_empty() {
        return;
    }
    // A place the text shows needs nothing more. A register an
    // instruction read before the place may hold a temporary: it needs
    // nothing more either once the value is shown through what read it,
    // which the analysis finds with the shown places counted as readers.
    // A register nothing read was written for its place, and keeps its
    // issue until that place shows it.
    let still: BTreeSet<(u64, u8)> = hidden(ir, &shown)
        .iter()
        .map(|entry| (entry.site, entry.register))
        .collect();
    // A register call recovery found ambiguous (`calls::ambiguous_floats`)
    // keeps its issue: the text shows the integer register of its position.
    let withheld: BTreeSet<(u64, u8)> = calls
        .calls
        .iter()
        .filter_map(|call| Some((function.insns.get(call.instruction as usize)?, call)))
        .flat_map(|(insn, call)| {
            (0..MICROSOFT_ARGUMENTS as u8)
                .filter(move |register| call.float_withheld & (1 << register) != 0)
                .map(move |register| (insn.address, register))
        })
        .collect();
    let remaining: Vec<Issue> = hidden(ir, &Sites::NONE)
        .iter()
        .filter(|entry| match entry.kind {
            IssueKind::FloatReturnNotRendered => !shown.returns.contains(&entry.site),
            _ => {
                withheld.contains(&(entry.site, entry.register))
                    || (shown.shown(entry.site) & (1 << entry.register) == 0
                        && !(entry.read && !still.contains(&(entry.site, entry.register))))
            }
        })
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    function.issues.retain(|issue| {
        !matches!(
            issue.kind,
            IssueKind::FloatReturnNotRendered | IssueKind::FloatCallArgumentNotRendered
        ) || remaining.contains(issue)
    });
}

/// The issues of a lifted Microsoft x64 function, sorted and without
/// duplicates. An issue's address is the instruction that left the value.
pub(crate) fn unrendered(ir: &FunctionIr) -> Vec<Issue> {
    unrendered_with(ir, &Sites::NONE)
}

/// [`unrendered`] when the text shows the XMM registers of `rendered` at
/// its calls and jumps and XMM0 at its returns.
fn unrendered_with(ir: &FunctionIr, rendered: &Sites) -> Vec<Issue> {
    let mut issues: Vec<Issue> = hidden(ir, rendered)
        .iter()
        .map(|entry| Issue {
            kind: entry.kind,
            address: Some(entry.definition),
        })
        .collect();
    issues.sort_by_key(|issue| (issue.kind, issue.address));
    issues.dedup();
    issues
}

/// Every place of a lifted Microsoft x64 function that needs a value the
/// text does not show, with the instruction that left the value. The text
/// shows the XMM registers of `rendered` at its calls and jumps and XMM0
/// at its returns.
pub(crate) fn hidden(ir: &FunctionIr, rendered: &Sites) -> Vec<Hidden> {
    hidden_with_abi(ir, rendered, FloatAbi::MICROSOFT)
}

fn hidden_with_abi(ir: &FunctionIr, rendered: &Sites, abi: FloatAbi) -> Vec<Hidden> {
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let steps: Vec<Vec<Step>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .instructions
                .iter()
                .map(|instruction| {
                    step(
                        instruction,
                        ir.schema_version,
                        rendered,
                        abi.bank,
                        abi.follows_intrinsics,
                    )
                })
                .collect()
        })
        .collect();
    let successors: Vec<Vec<usize>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .successors
                .iter()
                .filter_map(|start| index.get(start).copied())
                .collect()
        })
        .collect();
    let exits: Vec<Exit> = ir
        .blocks
        .iter()
        .map(|block| {
            let Some(last) = block.instructions.last() else {
                return Exit::Other;
            };
            let leaves = |target: &ControlTarget| match target {
                ControlTarget::Direct { address } => !index.contains_key(address),
                _ => block.successors.is_empty(),
            };
            if last.effects.iter().any(returns) {
                Exit::Return
            } else if last.effects.iter().any(|effect| {
                matches!(effect, Effect::Branch { target, condition: None } if leaves(target))
            }) {
                Exit::Leave
            } else {
                Exit::Other
            }
        })
        .collect();

    // What the text shows of the registers where a block leaves the
    // function: XMM0 at a rendered return, the argument registers of a
    // rendered jump.
    let exit_shown: Vec<u32> = ir
        .blocks
        .iter()
        .zip(&exits)
        .map(|(block, exit)| {
            let Some(last) = block.instructions.last() else {
                return 0;
            };
            match exit {
                Exit::Return => u32::from(rendered.returns.contains(&last.address)),
                Exit::Leave => u32::from(rendered.shown(last.address)),
                Exit::Other => 0,
            }
        })
        .collect();
    // Backward: the registers shown at the start of each block.
    let mut live_in = vec![0_u32; ir.blocks.len()];
    let live_out = |live_in: &[u32], block: usize| {
        successors[block]
            .iter()
            .fold(exit_shown[block], |all, &next| all | live_in[next])
    };
    for _ in 0..MAX_PASSES {
        let mut changed = false;
        for block in (0..ir.blocks.len()).rev() {
            let mut live = live_out(&live_in, block);
            for &step in steps[block].iter().rev() {
                live = live_before(step, live, abi.volatile);
            }
            if live != live_in[block] {
                live_in[block] = live;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Forward: for XMM0 to XMM(arguments-1), the instruction that left a value
    // the text does not show, at the start of each block.
    // With the instruction: whether another has read the register since.
    type Held = [Option<(u64, bool)>; MAX_ARGUMENTS];
    let arg_count = abi.arguments;
    let arguments = |held: &Held, site: u64| {
        let held = *held;
        (0..arg_count).filter_map(move |register| {
            held[register].map(|(definition, read)| Hidden {
                kind: IssueKind::FloatCallArgumentNotRendered,
                definition,
                site,
                register: register as u8,
                read,
            })
        })
    };
    let merge = |into: &mut Held, from: &Held| {
        let mut changed = false;
        for (slot, value) in into[..arg_count].iter_mut().zip(&from[..arg_count]) {
            let merged = match (*slot, *value) {
                (Some((a, read_a)), Some((b, read_b))) => Some((a.min(b), read_a || read_b)),
                (a, b) => a.or(b),
            };
            changed |= merged != *slot;
            *slot = merged;
        }
        changed
    };
    let mut hidden_in = vec![[None; MAX_ARGUMENTS]; ir.blocks.len()];
    let mut issues = Vec::new();
    // The last pass runs once more after the fixed point and reports.
    let mut settled = false;
    for pass in 0..=MAX_PASSES {
        // Without a fixed point the last pass still reports what it has.
        let report = settled || pass == MAX_PASSES;
        let mut changed = false;
        for block in 0..ir.blocks.len() {
            // What the text shows after each instruction of the block.
            let mut after = vec![0_u32; steps[block].len()];
            let mut live = live_out(&live_in, block);
            for (position, &step) in steps[block].iter().enumerate().rev() {
                after[position] = live;
                live = live_before(step, live, abi.volatile);
            }
            let mut hidden = hidden_in[block];
            for (position, instruction) in ir.blocks[block].instructions.iter().enumerate() {
                match steps[block][position] {
                    Step::Plain { reads, writes, .. } => {
                        for (register, slot) in hidden[..arg_count].iter_mut().enumerate() {
                            if reads & (1 << register) != 0
                                && let Some((_, read)) = slot
                            {
                                *read = true;
                            }
                            if writes & (1 << register) != 0 {
                                *slot = (after[position] & (1 << register) == 0)
                                    .then_some((instruction.address, false));
                            }
                        }
                    }
                    Step::Call { .. } => {
                        if report {
                            issues.extend(arguments(&hidden, instruction.address));
                        }
                        hidden = [None; MAX_ARGUMENTS];
                    }
                    Step::Unknown => hidden = [None; MAX_ARGUMENTS],
                }
            }
            if report && let Some(last) = ir.blocks[block].instructions.last() {
                match exits[block] {
                    Exit::Return => issues.extend(hidden[0].map(|(definition, read)| Hidden {
                        kind: IssueKind::FloatReturnNotRendered,
                        definition,
                        site: last.address,
                        register: 0,
                        read,
                    })),
                    Exit::Leave => issues.extend(arguments(&hidden, last.address)),
                    Exit::Other => {}
                }
            }
            for &next in &successors[block] {
                changed |= merge(&mut hidden_in[next], &hidden);
            }
        }
        if report {
            break;
        }
        settled = !changed;
    }
    issues.sort_by_key(|entry| {
        (
            entry.kind,
            entry.definition,
            entry.site,
            entry.register,
            entry.read,
        )
    });
    issues.dedup();
    issues
}

/// Add the issues of [`unrendered`] to a function built from `ir`.
pub(crate) fn report(ir: &FunctionIr, function: &mut Function) {
    for issue in unrendered(ir) {
        if function.issues.contains(&issue) {
            continue;
        }
        if function.issues.len() < MAX_ISSUES {
            function.issues.push(issue);
        } else {
            function.omitted_issues += 1;
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

#[cfg(test)]
mod tests {
    //! Expected issues are worked out from the instruction listing beside
    //! each case and the Microsoft x64 convention.

    use super::*;
    use crate::ir::lift_function_for_schema;

    /// The issues of one block of a PE32+ x86-64 graph at 0x1000 with
    /// these instructions.
    fn issues(instructions: &[&[u8]]) -> Vec<(IssueKind, u64)> {
        unrendered(&lifted(instructions))
            .into_iter()
            .map(|issue| (issue.kind, issue.address.unwrap()))
            .collect()
    }

    fn lifted(instructions: &[&[u8]]) -> FunctionIr {
        let mut graph = super::super::macho_cleanup::tests::fixture();
        graph.architecture = "x86_64".to_owned();
        graph.format = "pe".to_owned();
        graph.exception_cleanup = None;
        graph.call_targets.clear();
        graph.blocks.truncate(1);
        graph.blocks[0].successors.clear();
        let template = graph.blocks[0].instructions[0].clone();
        graph.blocks[0].start = 0x1000;
        graph.entry = 0x1000;
        graph.blocks[0].instructions.clear();
        let mut address = 0x1000;
        for bytes in instructions {
            let mut record = template.clone();
            record.address = address;
            record.size = bytes.len() as u32;
            record.bytes = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            record.flow = "next".to_owned();
            record.text = String::new();
            address += bytes.len() as u64;
            graph.blocks[0].instructions.push(record);
        }
        lift_function_for_schema(&graph, crate::ir::X86_PACKED_CONVERT_IR_SCHEMA_VERSION)
    }

    const RET: &[u8] = &[0xc3];
    const CALL: &[u8] = &[0xe8, 0x10, 0, 0, 0];
    use IssueKind::{FloatCallArgumentNotRendered as Argument, FloatReturnNotRendered as Return};

    #[test]
    fn a_value_left_in_xmm0_at_a_return_is_reported_unless_the_text_shows_it() {
        // cvtsi2sd xmm0, ecx; ret: the result exists only in XMM0.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], RET]),
            [(Return, 0x1000)]
        );
        // mov eax, ecx; ret: no XMM register is written.
        assert_eq!(issues(&[&[0x8b, 0xc1], RET]), []);
        // cvtsi2sd xmm4, ecx; ret: XMM4 returns nothing.
        assert_eq!(issues(&[&[0xf2, 0x0f, 0x2a, 0xe1], RET]), []);
        // cvtsi2sd xmm0, ecx; movq rax, xmm0; ret: a general register
        // carries the value into the text.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0x66, 0x48, 0x0f, 0x7e, 0xc0],
                RET
            ]),
            []
        );
        // xorps xmm0, xmm0; movups [rcx], xmm0; ret: the store shows it.
        assert_eq!(issues(&[&[0x0f, 0x57, 0xc0], &[0x0f, 0x11, 0x01], RET]), []);
        // movss xmm0, [rcx]; comiss xmm0, xmm1; ret: the compare shows it.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x10, 0x01], &[0x0f, 0x2f, 0xc1], RET]),
            []
        );
        // cvtsi2sd xmm0, ecx; mulsd xmm1, xmm0; ret: the only reader leaves
        // its own result in XMM1, which nothing shows.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc1], &[0xf2, 0x0f, 0x59, 0xc8], RET]),
            [(Return, 0x1000)]
        );
        // cvtsi2sd xmm1, ecx; movaps xmm0, xmm1; ret: the copy is what
        // reaches the return.
        assert_eq!(
            issues(&[&[0xf2, 0x0f, 0x2a, 0xc9], &[0x0f, 0x28, 0xc1], RET]),
            [(Return, 0x1004)]
        );
        // cvtdq2pd xmm0, xmm0; ret: a packed conversion is no different.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0xe6, 0xc0], RET]),
            [(Return, 0x1000)]
        );
    }

    #[test]
    fn a_call_takes_hidden_arguments_and_leaves_its_own_result() {
        // cvtsi2ss xmm1, ecx; call; ret: XMM1 is the second argument. After
        // the call XMM0 holds the callee's value, which the call shows.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], CALL, RET]),
            [(Argument, 0x1000)]
        );
        // call; ret: nothing of this function's is in XMM0.
        assert_eq!(issues(&[CALL, RET]), []);
        // call; addss xmm0, xmm1; ret: computed from the callee's value.
        assert_eq!(
            issues(&[CALL, &[0xf3, 0x0f, 0x58, 0xc1], RET]),
            [(Return, 0x1005)]
        );
        // cvtsi2ss xmm4, ecx; call; ret: XMM4 passes no argument.
        assert_eq!(issues(&[&[0xf3, 0x0f, 0x2a, 0xe1], CALL, RET]), []);
        // movss xmm2, [rcx]; movss [rdx], xmm2; call; ret: the store shows it.
        assert_eq!(
            issues(&[
                &[0xf3, 0x0f, 0x10, 0x11],
                &[0xf3, 0x0f, 0x11, 0x12],
                CALL,
                RET
            ]),
            []
        );
        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a call
        // whose callee returns to this function's caller.
        assert_eq!(
            issues(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]),
            [(Argument, 0x1000)]
        );
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; ret: both.
        assert_eq!(
            issues(&[
                &[0xf2, 0x0f, 0x2a, 0xc1],
                &[0xf3, 0x0f, 0x2a, 0xda],
                CALL,
                RET
            ]),
            [(Argument, 0x1000), (Argument, 0x1004)]
        );
    }

    #[test]
    fn sites_keep_a_register_nothing_read_apart_from_one_an_instruction_read() {
        // cvtsi2sd xmm0, ecx; cvtsi2ss xmm3, edx; call; cvtsi2sd xmm0, ecx; ret:
        // two registers written for the call at 0x1008, and XMM0 written
        // for the return at 0x1011.
        let ir = lifted(&[
            &[0xf2, 0x0f, 0x2a, 0xc1],
            &[0xf3, 0x0f, 0x2a, 0xda],
            CALL,
            &[0xf2, 0x0f, 0x2a, 0xc1],
            RET,
        ]);
        let found = sites(&ir);
        assert_eq!(found.arguments, BTreeMap::from([(0x1008, 0b1001)]));
        assert!(found.spare.is_empty());
        assert_eq!(found.returns, BTreeSet::from([0x1011]));
        assert_eq!(found.shown(0x1008), 0b1001);
        assert_eq!(found.shown(0x1000), 0);

        // movss xmm1, [rcx]; movss xmm0, [rdx]; addss xmm0, xmm1; call; ret:
        // XMM0 holds the sum, written for the call at 0x100c. The addition
        // read XMM1, which may be its temporary.
        let ir = lifted(&[
            &[0xf3, 0x0f, 0x10, 0x09],
            &[0xf3, 0x0f, 0x10, 0x02],
            &[0xf3, 0x0f, 0x58, 0xc1],
            CALL,
            RET,
        ]);
        let found = sites(&ir);
        assert_eq!(found.arguments, BTreeMap::from([(0x100c, 0b01)]));
        assert_eq!(found.spare, BTreeMap::from([(0x100c, 0b10)]));
        assert!(found.returns.is_empty());
        assert_eq!(found.shown(0x100c), 0b11);

        // With XMM0 shown at the call, what was read into it is shown.
        let shown = Sites {
            arguments: BTreeMap::from([(0x100c, 0b01)]),
            ..Sites::default()
        };
        assert_eq!(unrendered_with(&ir, &shown), []);
        // With nothing shown there, both instructions are reported: the
        // one that left XMM1 and the one that left XMM0.
        assert_eq!(
            unrendered_with(&ir, &Sites::NONE)
                .iter()
                .map(|issue| issue.address.unwrap())
                .collect::<Vec<_>>(),
            [0x1000, 0x1008]
        );
        // A shown return does not show what reaches a call.
        let shown = Sites {
            returns: BTreeSet::from([0x1011]),
            ..Sites::default()
        };
        assert_eq!(unrendered_with(&ir, &shown).len(), 2);

        // cvtsi2ss xmm1, ecx; jmp rax: a jump out of the function is a
        // place like a call.
        let found = sites(&lifted(&[&[0xf3, 0x0f, 0x2a, 0xc9], &[0xff, 0xe0]]));
        assert_eq!(found.arguments, BTreeMap::from([(0x1004, 0b10)]));

        // mov eax, ecx; ret: no place.
        assert!(sites(&lifted(&[&[0x8b, 0xc1], RET])).is_empty());
    }

    /// One block of a little-endian AArch64 ELF graph at 0x1000 with these
    /// instruction words.
    fn lifted_aarch64(words: &[u32]) -> FunctionIr {
        let mut graph = super::super::macho_cleanup::tests::fixture();
        graph.format = "elf".to_owned();
        graph.exception_cleanup = None;
        graph.call_targets.clear();
        graph.entry = 0x1000;
        let template = graph.blocks[0].instructions[0].clone();
        graph.blocks[0].start = 0x1000;
        graph.blocks[0].instructions = words
            .iter()
            .enumerate()
            .map(|(index, word)| {
                let mut record = template.clone();
                record.address = 0x1000 + 4 * index as u64;
                record.bytes = word
                    .to_le_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                record.flow = if index + 1 == words.len() {
                    "return"
                } else if word >> 26 == 0x25 {
                    "call"
                } else {
                    "next"
                }
                .to_owned();
                record
            })
            .collect();
        let schema =
            super::super::profile::for_graph(super::super::profile::current(), &graph).ir_schema;
        lift_function_for_schema(&graph, schema)
    }

    const RET64: u32 = 0xd65f_03c0;
    const BL: u32 = 0x9400_0040;

    #[test]
    fn aapcs64_sites_are_the_returns_v0_reaches_with_a_value_nothing_shows() {
        let returns = |words: &[u32]| {
            let found = aapcs64_sites(&lifted_aarch64(words), true);
            // AArch64 call places are not listed: the text names no V
            // register at a call.
            assert!(found.arguments.is_empty() && found.spare.is_empty());
            found.returns.into_iter().collect::<Vec<u64>>()
        };
        // scvtf d0, w0; ret: the double exists only in D0.
        assert_eq!(returns(&[0x1e62_0000, RET64]), [0x1004]);
        // scvtf d16, w0; fmov d0, d16; ret: the copy reaches the return.
        assert_eq!(returns(&[0x1e62_0010, 0x1e60_4200, RET64]), [0x1008]);
        // scvtf d8, w0; bl; fmov d0, d8; ret: V8 is kept across the call.
        assert_eq!(returns(&[0x1e62_0008, BL, 0x1e60_4100, RET64]), [0x100c]);
        // scvtf d0, w0; fcvtzs w0, d0; ret: a general register shows it.
        assert_eq!(returns(&[0x1e62_0000, 0x1e78_0000, RET64]), [0_u64; 0]);
        // scvtf d0, w0; str d0, [x1]; ret: the store shows it.
        assert_eq!(returns(&[0x1e62_0000, 0xfd00_0020, RET64]), [0_u64; 0]);
        // scvtf d0, w0; fcmp d0, #0.0; ret: the flags show it.
        assert_eq!(returns(&[0x1e62_0000, 0x1e60_2008, RET64]), [0_u64; 0]);
        // scvtf d0, w0; bl; ret: V0 is the callee's after the call.
        assert_eq!(returns(&[0x1e62_0000, BL, RET64]), [0_u64; 0]);
        // scvtf d1, w0; ret: V1 returns nothing.
        assert_eq!(returns(&[0x1e62_0001, RET64]), [0_u64; 0]);
        // scvtf d0, w0; cnt v2.8b, v3.8b; ret: a lane operation the SSA
        // reads no operand of (`Aarch64Intrinsic`), on other registers, does
        // not lose the value in D0 (audit I7), under the recorded-answers
        // layer; the AAPCS64 floating-point results layer alone keeps the
        // text it first printed, which loses it.
        assert_eq!(returns(&[0x1e62_0000, 0x0e20_5862, RET64]), [0x1008]);
        let alone = aapcs64_sites(&lifted_aarch64(&[0x1e62_0000, 0x0e20_5862, RET64]), false);
        assert!(alone.returns.is_empty());
        // The x86-64 conventions read no V register, nor AAPCS64 an XMM one.
        assert!(
            sites_for(
                &lifted_aarch64(&[0x1e62_0000, RET64]),
                CallConvention::SysvAmd64
            )
            .is_empty()
        );
        assert!(
            sites_for(
                &lifted(&[&[0xf2, 0x0f, 0x2a, 0xc1], RET]),
                CallConvention::Aapcs64
            )
            .is_empty()
        );
    }

    #[test]
    fn an_unmodeled_instruction_that_writes_xmm0_is_reported_too() {
        // vaddsd xmm0, xmm0, xmm1; ret: opaque under schema 48, and its
        // write of XMM0 is what reaches the return.
        assert_eq!(
            issues(&[&[0xc5, 0xfb, 0x58, 0xc1], RET]),
            [(Return, 0x1000)]
        );
    }
}
