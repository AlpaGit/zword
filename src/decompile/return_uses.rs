// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! The return-types layer (`PassSet::RETURN_TYPES`, docs/pseudocode-semantics.md
//! "Return types"): a function whose every caller in the image ignores what
//! it leaves in the return registers is declared `void`.
//!
//! The value an x86-64 function leaves in RAX at a return is often no result
//! at all: the last store's source, a callee's result the function never
//! meant to pass on. Whether it is a result is decided at the callers, not in
//! the body, so the layer reads the callers' own instructions.
//!
//! The evidence is image-wide and observed ([`CallerIndex`]):
//!
//! - every direct call (`call rel32`) to the function's entry, found by
//!   scanning every executable byte of the image; a byte sequence that only
//!   looks like a call adds a call site to check, never removes one;
//! - every direct jump (`jmp`/`jcc` with an 8- or 32-bit displacement) to
//!   the entry: control reaching the entry by a jump returns to whoever
//!   called the jumping code, so each jump must be one of the function's own
//!   instructions (a loop back to its entry or its own tail recursion);
//! - every place that may take the entry's address: a RIP-relative `lea`, a
//!   64-bit immediate (`movabs`), a 32-bit immediate when the image's code
//!   lies below 4 GiB at a fixed address, any 64-bit value of the image's
//!   data segments, a PE relative virtual address in its data (exports,
//!   unwind handlers, exception tables) other than the exception directory's
//!   own function rows, the Control Flow Guard function table, an ELF
//!   relative relocation's addend, and the image's entry point. A function
//!   whose address may be taken has callers the image does not show (a
//!   callback, a virtual method, an export), so it gets no answer.
//!
//! At each call site the instructions after the call are followed on every
//! path (both arms of a branch, direct jumps, at most [`MAX_STEPS`]
//! instructions in all) until each of the registers a result may be returned
//! in (RAX, RDX, XMM0, XMM1, ST0) is overwritten or a call clobbers them. A
//! read of one of them before that is a use of the result; so is anything
//! the walk cannot follow: a return (the caller hands the value on), an
//! indirect jump, an undecodable byte, the end of the code, or the bound.
//! Only a function with at least one call site, no use at any of them and
//! no other way in is answered: its result is unread.
//!
//! A call reads its argument registers, and XMM0 and XMM1 are the first two
//! of both conventions (`h(f(x))` is `call f; call h` with XMM0 untouched
//! between). A call reached while XMM0 or XMM1 may still hold what the
//! function left there is therefore recorded with the answer
//! ([`ReachedCalls`]) unless the callee is code of the image whose body
//! writes the register, or returns, before reading it
//! ([`CallerIndex::callee_may_read`]): a callee the walk cannot see into (a
//! call through a pointer, a body that reads the register or that the walk
//! cannot follow) may take it, and an import is listed for its prototype
//! to say ([`float_reaches_a_taker`]). From semantic profile bit 91
//! (`PassSet::FLOAT_RESULT_CALLS`) a function that writes a floating-point
//! result register keeps its result when a caller reaches such a call: the
//! result is not known to be unread. The x87 stack is empty at a call
//! under both conventions, so ST0 passes nothing to a callee.
//!
//! RDX is an argument register as well (the third of System V AMD64):
//! `write(1, f().ptr, f().len)` leaves the length in RDX from the call of
//! `f` to the call of `write`. From semantic profile bit 92
//! (`PassSet::PAIR_RESULT_CALLS`) the calls RDX reaches untouched are part
//! of the answers ([`ReachedCalls::second`],
//! `SecondResult::RdxReachesCalls`), and the pair-results layer asks what
//! each reached callee does with its third argument instead of taking the
//! call for an overwrite.
//!
//! Every `void` the layer prints is inferred and listed in the reply's
//! `library_types` metadata with the call sites it rests on (source
//! `callers`). A function the image's own name tables give a documented
//! prototype keeps it.

use std::ops::Range;
use std::sync::Mutex;

use crate::fast_hash::{FastHashMap, FastHashSet};
use std::collections::{HashMap, HashSet};

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};

use crate::image::Image;
use crate::image::input::CaptureReader;

use super::calls::{Callee, CalleeSource};
use super::hir::{Function, RetLoc, Terminator};
use super::pair_results::{SecondResult, SecondResultView};
use crate::ir::FunctionIr;

pub(super) mod call_pointers;
mod strict;

/// Executable bytes one index reads.
const MAX_CODE_BYTES: u64 = 256 << 20;
/// Data bytes one index reads.
const MAX_DATA_BYTES: u64 = 512 << 20;
/// ELF relative relocations one index reads; more leave no index.
const MAX_RELOCATIONS: usize = 1 << 24;
/// Rows of a PE Control Flow Guard function table one index reads.
const MAX_GUARD_ROWS: usize = 1 << 22;
/// Limit for exhaustive native caller proofs, including RDX non-use.
pub const MAX_CALL_SITES: usize = 64;
/// A positive SysV read needs one witness. Bound the direct search per
/// root, including the sites reached through tail wrappers.
const MAX_POSITIVE_SITES: usize = 1024;
/// Call sites checked for compiled Go ABIInternal functions in generation 5:
/// covers heavily-called runtime helpers (unlockSlow, unlock2, printunlock).
const MAX_GO_CALL_SITES: usize = 512;
/// Jumps to the entry one answer lists.
pub const MAX_JUMPS: usize = 16;
/// Instructions followed after one call site, on all paths together.
pub const MAX_STEPS: usize = 512;
/// Callers followed that hand a result on by returning it
/// (`unread_result_handed_on`).
pub const MAX_HANDED_ON_DEPTH: usize = 4;

/// Why a function's result is unread: the call sites the image holds, every
/// one of which overwrites the result registers before reading them, and the
/// jumps to its entry, which must be the function's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadResult {
    /// The addresses of the `call` instructions, ascending.
    pub calls: Vec<u64>,
    /// The addresses of the jumps to the entry, ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jumps: Vec<u64>,
    /// Some caller returns while XMM0 or ST0 may still hold what the
    /// function left there (`Outcome::float_handed_on`): the function is
    /// answered only if it never writes those registers itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub float_handed_on: bool,
    /// A Cortex-M exception handler: the vector table slot that names the
    /// entry (the image's only reference to it, with no call or jump to
    /// it). An exception or reset enters it, and nothing reads what it
    /// leaves in R0: exception return restores R0 from the stacked frame.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<u64>,
    /// The functions that return what the function left in RAX to their
    /// own callers, every one of which overwrites it before reading it
    /// (`CallerIndex::unread_result_handed_on`), ascending. Empty for the
    /// return-types layer's own answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handed_on: Vec<u64>,
    /// The result registers that reach a later call of some caller
    /// untouched, where the callee may take them as arguments. Read only
    /// from semantic profile bit 91 on ([`UnreadView`]); a source hands an
    /// earlier profile the answer without it.
    #[serde(default, skip_serializing_if = "ReachedCalls::is_empty")]
    pub reached_calls: ReachedCalls,
}

/// The result registers of a function that, after some call of it, reach a
/// later call (or, for a caller that hands the result on, a later call of
/// that caller's callers) before anything writes them. A call reads its
/// argument registers, so such a register is not known to be unread.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachedCalls {
    /// XMM0 or XMM1, the first two floating-point argument registers of
    /// the System V AMD64 and Microsoft x64 conventions, reach a call
    /// nothing is known of: a call through a register or a computed
    /// address, or more callees than `float_callees` lists.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub float: bool,
    /// They reach a call of code of the image whose body reads the
    /// register before writing it: a reader, whatever else is reached.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub float_read: bool,
    /// The callees XMM0 or XMM1 reach that a prototype can speak for (at
    /// most [`MAX_FLOAT_CALLEES`], sorted): imports, and code of the image
    /// the walk cannot follow to an answer. What each does with the
    /// register is [`takes_float`]'s to say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub float_callees: Vec<ReachedCallee>,
    /// RDX, the third integer argument register of the System V AMD64
    /// convention, reaches a call (semantic profile bit 92). What the
    /// callees do with it is in the second-register answer
    /// (`SecondResult::RdxReachesCalls`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub second: bool,
}

/// A callee that a result register reaches untouched: code of the image
/// or an import stub in it (`callee`), or an import called through the
/// slot `call [rip + slot]` loads its address from (`slot`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReachedCallee {
    pub callee: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slot: bool,
    /// AL is zero at the call on every path the walk took to it (`xor
    /// eax, eax`, `mov eax, 0`): the count of vector registers a variadic
    /// call passes, under System V AMD64.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub al_zero: bool,
}

/// Callees listed in [`ReachedCalls::float_callees`].
pub const MAX_FLOAT_CALLEES: usize = 64;

impl ReachedCalls {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// What a profile with `view` reads of it.
    pub(crate) fn visible(&self, view: UnreadView) -> Self {
        let mut visible = Self::default();
        if view.float_calls {
            visible.float = self.float;
            visible.float_read = self.float_read;
            visible.float_callees = self.float_callees.clone();
        }
        visible.second = self.second && view.second_calls;
        visible
    }

    /// Adds what one walk after a call site found.
    fn add(&mut self, outcome: &Outcome) {
        self.float |= outcome.float_reaches_call;
        self.float_read |= outcome.float_read;
        self.second |= outcome.second_reaches_call;
        self.add_callees(outcome.float_callees.as_slice());
    }

    /// Adds what the callers of a caller that hands the result on reach.
    fn merge(&mut self, above: &Self) {
        self.float |= above.float;
        self.float_read |= above.float_read;
        self.second |= above.second;
        self.add_callees(&above.float_callees);
    }

    fn add_callees(&mut self, callees: &[ReachedCallee]) {
        for callee in callees {
            if self.float_callees.contains(callee) {
                continue;
            }
            if self.float_callees.len() < MAX_FLOAT_CALLEES {
                self.float_callees.push(*callee);
            } else {
                self.float = true;
            }
        }
    }

    /// The answer's form.
    fn finish(mut self) -> Self {
        self.float_callees.sort_unstable();
        self
    }
}

/// What a listed callee does with a floating-point argument register that
/// reaches it untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TakesFloat {
    /// Its prototype has integer-class parameters only and is not
    /// variadic, or it is variadic and AL at the call is zero.
    No,
    /// Nothing declares it, or its prototype has a parameter this pass
    /// cannot place.
    Unknown,
    /// Its prototype has a floating-point parameter, or it is variadic
    /// (or declared without a prototype) and AL at the call is not known
    /// to be zero.
    Yes,
}

pub(crate) fn takes_float(callees: &dyn CalleeSource, reached: &ReachedCallee) -> TakesFloat {
    let callee = if reached.slot {
        Callee::Slot(reached.callee)
    } else {
        Callee::Address(reached.callee)
    };
    let Some(prototype) = callees.prototype(&callee) else {
        return TakesFloat::Unknown;
    };
    let Some(row) = super::protos::by_row_id(super::protos::RowId(prototype.row)) else {
        return TakesFloat::Unknown;
    };
    if row.is_unprototyped() || row.is_variadic() || prototype.variadic {
        return if reached.al_zero {
            TakesFloat::No
        } else {
            TakesFloat::Yes
        };
    }
    let kinds = row.param_kinds(super::abi::DataModel::Lp64);
    if kinds
        .iter()
        .any(|kind| matches!(kind, super::abi::ParamKind::Float { .. }))
    {
        TakesFloat::Yes
    } else if kinds
        .iter()
        .all(|kind| matches!(kind, super::abi::ParamKind::Integer { .. }))
    {
        TakesFloat::No
    } else {
        TakesFloat::Unknown
    }
}

/// Whether a call that a caller reaches with XMM0 or XMM1 untouched may
/// take the register as an argument: `reached` (as the profile sees it,
/// [`ReachedCalls::visible`]) says so itself, or lists a callee that is
/// not known to take none ([`takes_float`]).
pub(crate) fn float_reaches_a_taker(callees: &dyn CalleeSource, reached: &ReachedCalls) -> bool {
    reached.float
        || reached.float_read
        || reached
            .float_callees
            .iter()
            .any(|reached| takes_float(callees, reached) != TakesFloat::No)
}

/// Whether a call that a caller reaches with XMM0 or XMM1 untouched is
/// known to take a floating-point argument there: code of the image whose
/// body reads the register first, or a listed callee whose prototype says
/// so ([`TakesFloat::Yes`]). A call through a register, an undeclared
/// import and code the walk cannot follow are not.
pub(crate) fn float_reaches_a_reader(callees: &dyn CalleeSource, reached: &ReachedCalls) -> bool {
    reached.float_read
        || reached
            .float_callees
            .iter()
            .any(|reached| takes_float(callees, reached) == TakesFloat::Yes)
}

/// Which parts of an [`UnreadResult`] a profile reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UnreadView {
    /// [`ReachedCalls::float`] and [`ReachedCalls::float_callees`]
    /// (semantic profile bit 91).
    pub float_calls: bool,
    /// [`ReachedCalls::second`] (semantic profile bit 92).
    pub second_calls: bool,
}

impl UnreadView {
    /// The view without the calls a floating-point register reaches: the
    /// question a profile asks first, which costs no walk of a callee.
    pub(crate) const fn without_float_calls(self) -> Self {
        Self {
            float_calls: false,
            ..self
        }
    }
}

/// What a callee source answers for `unread_result` and
/// `unread_result_handed_on` under `view`: `answer` without the parts the
/// view does not read, so a profile before their bits reads, and records,
/// what it read before they existed.
pub(crate) fn visible_unread_result(
    answer: Option<std::sync::Arc<UnreadResult>>,
    view: UnreadView,
) -> Option<std::sync::Arc<UnreadResult>> {
    let answer = answer?;
    let reached_calls = answer.reached_calls.visible(view);
    if reached_calls == answer.reached_calls {
        return Some(answer);
    }
    Some(std::sync::Arc::new(UnreadResult {
        reached_calls,
        ..UnreadResult::clone(&answer)
    }))
}

/// `CalleeSource::unread_result` as a profile with `view` reads it. A
/// profile that reads no more than the answer always held asks the
/// question it always asked.
pub(crate) fn unread_result_for(
    callees: &dyn CalleeSource,
    entry: u64,
    view: UnreadView,
) -> Option<std::sync::Arc<UnreadResult>> {
    // A source that holds a fuller answer (a replayed log of a run that
    // asked more of the same entry) gives the parts asked for.
    let answer = if view == UnreadView::default() {
        callees.unread_result(entry, false)
    } else {
        callees.unread_result_viewed(entry, view)
    };
    visible_unread_result(answer, view)
}

/// `CalleeSource::unread_result_handed_on` as a profile with `view` reads
/// it (see [`unread_result_for`]).
pub(crate) fn unread_result_handed_on_for(
    callees: &dyn CalleeSource,
    entry: u64,
    view: UnreadView,
) -> Option<std::sync::Arc<UnreadResult>> {
    let answer = if view == UnreadView::default() {
        callees.unread_result_handed_on(entry, false)
    } else {
        callees.unread_result_handed_on_viewed(entry, view)
    };
    visible_unread_result(answer, view)
}

impl UnreadResult {
    /// What the evidence adds when callers hand the result on
    /// (`handed_on`): empty for the return-types layer's own answer, so
    /// its text is unchanged.
    pub fn handed_on_clause(&self) -> String {
        if self.handed_on.is_empty() {
            return String::new();
        }
        let callers: Vec<String> = self
            .handed_on
            .iter()
            .map(|entry| format!("0x{entry:x}"))
            .collect();
        format!(
            ", or returns them from a function whose callers do ({})",
            callers.join(", ")
        )
    }
}

/// The direct calls, direct jumps and possible address references of one
/// x86-64 image, read once from its bytes (see the module documentation).
#[derive(Debug, Default)]
pub struct CallerIndex {
    strict: bool,
    checked: bool,
    stack_growth: [Option<u64>; 2],
    /// The executable segments' bytes, read again where a walk needs them.
    code: Code,
    /// `(target, return address)` of every `call rel32`, sorted.
    calls: Sites,
    /// `(target, jump address)` of every direct jump, sorted.
    jumps: Sites,
    /// The rows of `jumps` that are `jmp rel32` (opcode 0xe9): the jumps
    /// the call order takes as tail calls. One bit for each row of `jumps`,
    /// set for those rows: a list of their own would hold them again.
    tail_jumps: Vec<u64>,
    /// Addresses some instruction or datum may take, sorted.
    taken: Vec<u64>,
    /// What the body of a callee of the image does with the registers of
    /// a live set (`callee_reads`), by `(entry, live set)`: at most
    /// [`MAX_KNOWN_READERS`] answers.
    readers: Mutex<HashMap<(u64, u8), Reader>>,
    /// The Cortex-M exception handlers of a linked ARM32 ELF whose core
    /// runs Thumb only, when the image is one (`Arm32Handlers`).
    arm32: Option<Arm32Handlers>,
    /// The functions the image's unwind table describes, `(start, end)`,
    /// sorted and without the parts a function runs in another's frame:
    /// where a caller that hands a result on starts.
    functions: Vec<(u64, u64)>,
    /// True when `functions` was populated from `.gopclntab` instead of
    /// `.eh_frame`, so legacy generations (0 to 4) ignore it.
    functions_from_go: bool,
    /// Generation 7: `(fn_entry, indirect_call_pc)` sorted by `fn_entry` for
    /// functions whose static vtable-array indirect call site provably reads
    /// `rdx` on a straight or dominated path after the call.
    vtable_rdx_reads: Vec<(u64, u64)>,
    /// Generation 7: same as `vtable_rdx_reads`, where the read occurs past a
    /// non-dominated branch (valid only with `every_return_written`).
    vtable_rdx_past_branch_reads: Vec<(u64, u64)>,
    /// Generation 11 only. Sorted entries with a verified consumer
    /// after a call through an immutable RIP-relative word.
    slot_rdx_reads: Vec<u64>,
    /// Generation 14. Only the exact final targets, never a table range.
    chain_rdx_reads: Vec<u64>,
}

/// The executable bytes of a [`CallerIndex`]: held whole, or, for an image
/// read from a paged verified capture, read from the capture again where a
/// walk needs them. An image's code is about one byte in six of a sweep's
/// peak memory (shell32: 6.2 MiB), while the walks after call sites read a
/// few instructions around each.
#[derive(Debug)]
enum Code {
    /// The executable segments' bytes, by start address, ascending.
    Held(Vec<(u64, Vec<u8>)>),
    Paged(PagedCode),
}

impl Default for Code {
    fn default() -> Self {
        Self::Held(Vec::new())
    }
}

/// Bytes a walk decodes one instruction from.
const WINDOW: usize = 16;

/// Executable segments read from a paged verified capture.
#[derive(Debug)]
struct PagedCode {
    /// `(address, length, file offset)` of each executable segment, by
    /// address, ascending; each is read whole from consecutive file bytes.
    segments: Vec<(u64, u64, u64)>,
    reader: CaptureReader,
    /// The capture pages the walks read last.
    pages: Mutex<CodePages>,
}

/// Capture pages a [`PagedCode`] keeps: an eighth of the code's pages,
/// from 8 to 64 (32 to 256 KiB; two in unit tests, so that they replace
/// pages). The walks read around call sites all over the code, but a
/// small image's code is mostly resident in the capture already.
fn code_pages(code_bytes: u64) -> usize {
    if cfg!(test) {
        return 2;
    }
    usize::try_from(code_bytes / CODE_PAGE_BYTES / 8)
        .unwrap_or(usize::MAX)
        .clamp(8, 64)
}
/// Bytes per kept page, the capture's page size.
const CODE_PAGE_BYTES: u64 = 4096;

/// The pages a [`PagedCode`] keeps, by page index, replaced in clock order.
#[derive(Default)]
struct CodePages {
    pages: Vec<(u64, Box<[u8]>, bool)>,
    hand: usize,
    /// The most pages kept ([`code_pages`]).
    capacity: usize,
}

impl std::fmt::Debug for CodePages {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodePages")
            .field("pages", &self.pages.len())
            .finish_non_exhaustive()
    }
}

impl CodePages {
    /// Copy what the page `page` holds from `within` on into `out`; the
    /// bytes copied, `None` when the page cannot be read.
    fn copy(
        &mut self,
        reader: &CaptureReader,
        page: u64,
        within: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        let slot = match self.pages.iter().position(|(index, ..)| *index == page) {
            Some(slot) => slot,
            None => {
                let start = page.checked_mul(CODE_PAGE_BYTES)?;
                let size = reader.len().checked_sub(start)?.min(CODE_PAGE_BYTES) as usize;
                let mut bytes = vec![0u8; size].into_boxed_slice();
                reader.read_exact_at_unkept(start, &mut bytes).ok()?;
                if self.pages.len() < self.capacity.max(1) {
                    self.pages.push((page, bytes, true));
                    self.pages.len() - 1
                } else {
                    loop {
                        let hand = self.hand;
                        self.hand = (hand + 1) % self.pages.len();
                        let used = &mut self.pages[hand].2;
                        if *used {
                            *used = false;
                        } else {
                            self.pages[hand] = (page, bytes, true);
                            break hand;
                        }
                    }
                }
            }
        };
        let (_, bytes, used) = &mut self.pages[slot];
        *used = true;
        let take = bytes.len().checked_sub(within)?.min(out.len());
        out[..take].copy_from_slice(&bytes[within..within + take]);
        Some(take)
    }
}

impl Code {
    /// The segment whose start is the nearest at or below `address`: its
    /// start and length.
    fn segment(&self, address: u64) -> Option<(u64, u64)> {
        match self {
            Self::Held(code) => {
                let at = code.partition_point(|(start, _)| *start <= address);
                let (start, bytes) = code.get(at.checked_sub(1)?)?;
                Some((*start, bytes.len() as u64))
            }
            Self::Paged(paged) => {
                let at = paged
                    .segments
                    .partition_point(|(start, ..)| *start <= address);
                let &(start, length, _) = paged.segments.get(at.checked_sub(1)?)?;
                Some((start, length))
            }
        }
    }

    /// Whether `address` lies in that segment or at its end.
    fn contains(&self, address: u64) -> bool {
        self.segment(address)
            .is_some_and(|(start, length)| address - start <= length)
    }

    /// The first [`WINDOW`] bytes from `address` on, fewer at the end of
    /// its segment; `None` outside the code, or when the capture cannot be
    /// read (the capture is then marked as failed).
    fn window(&self, address: u64) -> Option<([u8; WINDOW], usize)> {
        let mut window = [0u8; WINDOW];
        match self {
            Self::Held(code) => {
                let at = code.partition_point(|(start, _)| *start <= address);
                let (start, bytes) = code.get(at.checked_sub(1)?)?;
                let bytes = bytes.get(usize::try_from(address - start).ok()?..)?;
                let length = bytes.len().min(WINDOW);
                window[..length].copy_from_slice(&bytes[..length]);
                Some((window, length))
            }
            Self::Paged(paged) => {
                let at = paged
                    .segments
                    .partition_point(|(start, ..)| *start <= address);
                let &(start, length, file_offset) = paged.segments.get(at.checked_sub(1)?)?;
                let offset = address - start;
                let wanted = length.checked_sub(offset)?.min(WINDOW as u64) as usize;
                let mut file = file_offset.checked_add(offset)?;
                let mut pages = paged
                    .pages
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let mut filled = 0;
                while filled < wanted {
                    let copied = pages.copy(
                        &paged.reader,
                        file / CODE_PAGE_BYTES,
                        (file % CODE_PAGE_BYTES) as usize,
                        &mut window[filled..wanted],
                    )?;
                    if copied == 0 {
                        return None;
                    }
                    filled += copied;
                    file += copied as u64;
                }
                Some((window, wanted))
            }
        }
    }
}

/// The exception handlers of a Cortex-M ELF that only their vector names:
/// `(entry, slot)` of each vector table word (bit 0 set, an executable
/// address) whose entry no direct branch or call of the code reaches and
/// no other word of the image holds. The table is the one the core reads
/// at reset: the start of the first executable segment, as
/// `Image::arm32_elf_core_mode` reads it.
#[derive(Debug, Default)]
struct Arm32Handlers {
    handlers: Vec<(u64, u64)>,
}

/// Vectors one table holds at most: 16 system exceptions and 496
/// interrupts (ARMv7-M).
const MAX_VECTORS: usize = 512;

fn arm32_handlers(image: &Image) -> Option<Arm32Handlers> {
    let segment = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.executable && segment.file_size >= 8)
        .min_by_key(|segment| segment.address)?;
    image.arm32_elf_core_mode(segment.address)?;
    let table = image.read_code(segment.address, 4 * MAX_VECTORS).ok()?;
    let words = |bytes: &[u8]| -> Vec<u32> {
        bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("four bytes")))
            .collect()
    };
    let mut vectors: Vec<(u64, u64)> = Vec::new();
    for (index, word) in words(&table).into_iter().enumerate().skip(1) {
        let entry = u64::from(word & !1);
        if word == 0 {
            continue;
        }
        if word & 1 == 0 || image.arm32_elf_core_mode(entry).is_none() {
            break;
        }
        vectors.push((entry, segment.address + 4 * index as u64));
    }
    if vectors.is_empty() {
        return None;
    }
    let table_end = vectors
        .last()
        .map_or(segment.address, |&(_, slot)| slot + 4);
    // Every direct branch and call target, and every word that may name a
    // handler outside the table.
    let mut reached: Vec<u64> = Vec::new();
    let mut code_bytes = 0u64;
    for (index, segment) in image.info.segments.iter().enumerate() {
        let backed = segment.file_size.min(segment.memory_size);
        if backed == 0 {
            continue;
        }
        code_bytes = code_bytes.checked_add(backed)?;
        if code_bytes > MAX_CODE_BYTES {
            return None;
        }
        let mut bytes = Vec::with_capacity(backed as usize);
        while (bytes.len() as u64) < backed {
            let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
            let chunk = if segment.executable {
                image
                    .read_code(segment.address + bytes.len() as u64, want)
                    .ok()?
            } else {
                image
                    .read_data_chunk(index, bytes.len() as u64, want)
                    .ok()?
            };
            if chunk.is_empty() {
                break;
            }
            bytes.extend_from_slice(&chunk);
        }
        for (offset, word) in bytes.chunks_exact(4).enumerate() {
            let at = segment.address + 4 * offset as u64;
            if (segment.address..table_end).contains(&at) && at >= segment.address + 4 {
                continue;
            }
            let word = u32::from_le_bytes(word.try_into().expect("four bytes"));
            if word & 1 == 1 {
                reached.push(u64::from(word & !1));
            }
        }
        if segment.executable {
            for offset in (0..bytes.len().saturating_sub(1)).step_by(2) {
                let address = segment.address + offset as u64;
                let rest = &bytes[offset..bytes.len().min(offset + 4)];
                let first = u16::from_le_bytes([rest[0], rest[1]]);
                if !matches!(first, 0xd000..=0xe7ff) && first & 0xf800 != 0xf000 {
                    continue;
                }
                let decoded = crate::arm32::decode_with_profile(
                    crate::arm32::ArmMode::Thumb,
                    rest,
                    address,
                    crate::arm32::DecodeProfile::Parallel,
                );
                if let Some(target) = decoded.direct_target(address) {
                    reached.push(target);
                }
            }
        }
    }
    reached.sort_unstable();
    reached.dedup();
    let mut handlers: Vec<(u64, u64)> = vectors
        .into_iter()
        .filter(|(entry, _)| reached.binary_search(entry).is_err())
        .collect();
    handlers.sort_unstable();
    // A handler two vectors name is still only a handler: keep its first.
    handlers.dedup_by_key(|(entry, _)| *entry);
    Some(Arm32Handlers { handlers })
}

/// The `(target, address)` rows of the calls or the jumps of a
/// [`CallerIndex`], sorted. Both addresses of a row lie in the image's code
/// (a call's return address may be the end of its segment), so where the
/// code spans less than 4 GiB a row is kept as two 32-bit offsets from its
/// lowest address: an image holds about one jump row for every 13 to 20
/// bytes of code, most of them bytes that only look like a short jump.
#[derive(Debug)]
enum Sites {
    Narrow { base: u64, rows: Vec<(u32, u32)> },
    Wide(Vec<(u64, u64)>),
}

impl Default for Sites {
    fn default() -> Self {
        Self::Wide(Vec::new())
    }
}

impl Sites {
    /// Empty rows for code from `lowest` up to `highest`.
    fn for_code(lowest: u64, highest: u64) -> Self {
        if highest
            .checked_sub(lowest)
            .is_some_and(|span| span <= u64::from(u32::MAX))
        {
            Self::Narrow {
                base: lowest,
                rows: Vec::new(),
            }
        } else {
            Self::Wide(Vec::new())
        }
    }

    fn push(&mut self, target: u64, address: u64) {
        if let Self::Narrow { base, rows } = self {
            let offset = |value: u64| u32::try_from(value.checked_sub(*base)?).ok();
            if let (Some(target), Some(address)) = (offset(target), offset(address)) {
                rows.push((target, address));
                return;
            }
            // A row outside the code it was made for (a wrapped address):
            // every row is kept whole from here on.
            let base = *base;
            *self = Self::Wide(
                rows.iter()
                    .map(|&(target, address)| (base + u64::from(target), base + u64::from(address)))
                    .collect(),
            );
        }
        if let Self::Wide(rows) = self {
            rows.push((target, address));
        }
    }

    /// Sort the rows, and give back what their growth left unused.
    fn finish(&mut self) {
        match self {
            Self::Narrow { rows, .. } => {
                rows.sort_unstable();
                rows.shrink_to_fit();
            }
            Self::Wide(rows) => {
                rows.sort_unstable();
                rows.shrink_to_fit();
            }
        }
    }

    fn all(&self) -> Rows<'_> {
        match self {
            Self::Narrow { base, rows } => Rows::Narrow(*base, rows),
            Self::Wide(rows) => Rows::Wide(rows),
        }
    }

    /// The rows whose target is `entry`.
    fn targeting(&self, entry: u64) -> Rows<'_> {
        match self {
            Self::Narrow { base, rows } => {
                let Some(entry) = entry
                    .checked_sub(*base)
                    .and_then(|offset| u32::try_from(offset).ok())
                else {
                    return Rows::Narrow(*base, &[]);
                };
                let from = rows.partition_point(|&(target, _)| target < entry);
                let to = rows.partition_point(|&(target, _)| target <= entry);
                Rows::Narrow(*base, &rows[from..to])
            }
            Self::Wide(rows) => Rows::Wide(targeted(rows, entry)),
        }
    }

    /// The index of the first row from `from` on whose target is `target` or
    /// above, for a caller that asks in ascending order: the cost grows
    /// with the rows passed over, not with all of them.
    fn seek(&self, from: usize, target: u64) -> usize {
        fn gallop<T>(rows: &[T], below: impl Fn(&T) -> bool) -> usize {
            let (mut low, mut step) = (0, 1);
            while rows.get(low + step - 1).is_some_and(&below) {
                low += step;
                step *= 2;
            }
            low + rows[low..rows.len().min(low + step)].partition_point(below)
        }
        match self {
            Self::Narrow { base, rows } => {
                let target = target.saturating_sub(*base);
                from + gallop(&rows[from..], |row| u64::from(row.0) < target)
            }
            Self::Wide(rows) => from + gallop(&rows[from..], |row| row.0 < target),
        }
    }

    fn slice(&self, rows: Range<usize>) -> Rows<'_> {
        match self {
            Self::Narrow { base, rows: all } => Rows::Narrow(*base, &all[rows]),
            Self::Wide(all) => Rows::Wide(&all[rows]),
        }
    }
}

/// Some rows of [`Sites`].
#[derive(Clone, Copy)]
enum Rows<'a> {
    Narrow(u64, &'a [(u32, u32)]),
    Wide(&'a [(u64, u64)]),
}

impl<'a> Rows<'a> {
    fn len(self) -> usize {
        match self {
            Self::Narrow(_, rows) => rows.len(),
            Self::Wide(rows) => rows.len(),
        }
    }

    fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// `f` of the `(target, address)` of each row, in order.
    fn each(self, mut f: impl FnMut(u64, u64)) {
        match self {
            Self::Narrow(base, rows) => {
                for &(target, address) in rows {
                    f(base + u64::from(target), base + u64::from(address));
                }
            }
            Self::Wide(rows) => rows
                .iter()
                .for_each(|&(target, address)| f(target, address)),
        }
    }

    /// `(target, address)` of each row, in order.
    fn iter(self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let (narrow, wide) = match self {
            Self::Narrow(base, rows) => (Some((base, rows)), None),
            Self::Wide(rows) => (None, Some(rows)),
        };
        narrow
            .into_iter()
            .flat_map(|(base, rows)| {
                rows.iter().map(move |&(target, address)| {
                    (base + u64::from(target), base + u64::from(address))
                })
            })
            .chain(wide.into_iter().flatten().copied())
    }
}

/// What the direct calls and jumps of an image say of the order in which a
/// sweep analyzes its candidates: a rank under which a function comes after
/// the functions it calls or jumps to (but along a cycle), the candidates
/// that call or jump to each, and which candidates the sweep has started.
/// A call or jump belongs to the candidate with the nearest entry at or
/// below it. Only the order of analysis reads it, never a result.
#[derive(Debug, Default)]
pub struct CallOrder {
    /// By candidate index: the order in which a depth-first walk of the
    /// calls, from the candidates in index order, finishes them.
    ranks: Vec<u32>,
    /// The callers of each candidate, as a compressed list: those of the
    /// candidate at `index` are `callers[first_caller[index]..first_caller[index + 1]]`.
    callers: Callers,
    first_caller: Vec<u32>,
    /// By candidate index: whether the sweep has started it.
    started: Vec<std::sync::atomic::AtomicBool>,
}

/// The candidate indices in the reverse call graph. Bounds in
/// `CallOrder::first_caller` still count edges and may need 32 bits.
#[derive(Debug)]
enum Callers {
    Narrow(Vec<u16>),
    Wide(Vec<u32>),
}

impl Default for Callers {
    fn default() -> Self {
        Self::Narrow(Vec::new())
    }
}

impl Callers {
    fn new(candidates: usize, edges: usize) -> Self {
        if candidates.saturating_sub(1) <= usize::from(u16::MAX) {
            Self::Narrow(vec![0; edges])
        } else {
            Self::Wide(vec![0; edges])
        }
    }

    fn set(&mut self, position: usize, caller: u32) {
        match self {
            Self::Narrow(rows) => rows[position] = caller as u16,
            Self::Wide(rows) => rows[position] = caller,
        }
    }

    fn any(&self, range: Range<usize>, mut predicate: impl FnMut(usize) -> bool) -> bool {
        match self {
            Self::Narrow(rows) => rows[range].iter().any(|&row| predicate(usize::from(row))),
            Self::Wide(rows) => rows[range].iter().any(|&row| predicate(row as usize)),
        }
    }
}

/// `(target, call address)` of `call rel32` instructions given as `(target,
/// return address)`.
fn call_sites(calls: impl Iterator<Item = (u64, u64)>) -> impl Iterator<Item = (u64, u64)> {
    calls.filter_map(|(target, next)| Some((target, next.checked_sub(5)?)))
}

impl CallOrder {
    /// `calls` are `(target, return address)` of `call rel32` instructions,
    /// `jumps` `(target, jump address)` of direct jumps taken as tail calls.
    pub fn new(entries: &[u64], calls: &[(u64, u64)], jumps: &[(u64, u64)]) -> Self {
        Self::from_sites(
            entries,
            call_sites(calls.iter().copied()).chain(jumps.iter().copied()),
        )
    }

    /// [`CallOrder::new`], from `(target, instruction address)` of each call
    /// and jump, with 32-bit indexes and no copy of the sites: it is made
    /// while the image's caller index is held.
    fn from_sites(entries: &[u64], sites: impl Iterator<Item = (u64, u64)>) -> Self {
        Self::try_from_sites(entries, |add| {
            for (target, site) in sites {
                add(target, site);
            }
            Some(())
        })
        .expect("sites from an existing index are always available")
    }

    /// The call order of an AArch64 ELF or Mach-O sweep. Stream executable
    /// bytes directly into edges between candidates, discarding other targets.
    #[cold]
    pub(crate) fn for_aarch64_image(image: &Image, entries: &[u64]) -> Option<Self> {
        if image.info.architecture != "aarch64"
            || !matches!(image.info.format.as_str(), "elf" | "macho")
        {
            return None;
        }
        Self::from_aarch64_code(entries, &CallerIndex::whole_code(image), |at, buffer| {
            image.read_code_into(at, buffer).ok().map(<[u8]>::len)
        })
    }

    /// Scan word-aligned `bl` and `b` instructions. A failed or incomplete
    /// read leaves the sweep without an order.
    fn from_aarch64_code(
        entries: &[u64],
        whole: &[Range<u64>],
        mut read: impl FnMut(u64, &mut [u8]) -> Option<usize>,
    ) -> Option<Self> {
        if whole.is_empty() {
            return None;
        }
        let code_bytes = whole
            .iter()
            .try_fold(0_u64, |sum, range| sum.checked_add(range.end - range.start))?;
        if code_bytes > MAX_CODE_BYTES {
            return None;
        }
        Self::try_from_sites(entries, |add| {
            let mut buffer = vec![0u8; 64 * 1024];
            for range in whole {
                let mut at = range.start.checked_add(3)? & !3;
                while range.end.saturating_sub(at) >= 4 {
                    let want = ((range.end - at) & !3).min(buffer.len() as u64) as usize;
                    let got = read(at, &mut buffer[..want])?.min(want);
                    let words = buffer[..got].chunks_exact(4);
                    let count = words.len();
                    if count == 0 {
                        return None;
                    }
                    for (index, word) in words.enumerate() {
                        let word = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
                        if !matches!(word & 0xfc00_0000, 0x9400_0000 | 0x1400_0000) {
                            continue;
                        }
                        let address = at + 4 * index as u64;
                        // imm26 is sign-extended and expressed in words.
                        let offset = (i64::from((word << 6) as i32) >> 6) * 4;
                        let target = address.wrapping_add_signed(offset);
                        if whole.iter().any(|range| range.contains(&target)) {
                            add(target, address);
                        }
                    }
                    at += 4 * count as u64;
                }
            }
            Some(())
        })
    }

    fn try_from_sites(
        entries: &[u64],
        visit: impl FnOnce(&mut dyn FnMut(u64, u64)) -> Option<()>,
    ) -> Option<Self> {
        // A sweep has far fewer candidates; past this, the rest rank last.
        let count = entries.len().min(u32::MAX as usize - 1);
        let entries = &entries[..count];
        // An already sorted plan with unique entries can use positions as
        // candidate indices. Preserve the old tie ordering for duplicates.
        let by_entry = (!entries.is_sorted_by(|left, right| left < right)).then(|| {
            let mut rows: Vec<(u64, u32)> = entries.iter().copied().zip(0u32..).collect();
            rows.sort_unstable();
            rows
        });
        let exact = |address: u64| match &by_entry {
            Some(rows) => rows
                .binary_search_by_key(&address, |&(entry, _)| entry)
                .ok()
                .map(|position| rows[position].1),
            None => entries
                .binary_search(&address)
                .ok()
                .map(|position| position as u32),
        };
        let owner = |address: u64| match &by_entry {
            Some(rows) => rows
                .partition_point(|&(entry, _)| entry <= address)
                .checked_sub(1)
                .map(|position| rows[position].1),
            None => entries
                .partition_point(|&entry| entry <= address)
                .checked_sub(1)
                .map(|position| position as u32),
        };
        let mut edges: Vec<(u32, u32)> = Vec::new();
        visit(&mut |target, site| {
            if let Some(callee) = exact(target)
                && let Some(caller) = owner(site)
                && caller != callee
            {
                edges.push((caller, callee));
            }
        })?;
        drop(by_entry);
        edges.sort_unstable();
        edges.dedup();
        // An index reads at most `MAX_CODE_BYTES` of code: far fewer edges.
        edges.truncate(u32::MAX as usize);
        let mut offsets = vec![0u32; count + 1];
        Self::edge_offsets(&mut offsets, edges.iter().map(|&(caller, _)| caller));
        let ranks = Self::rank_edges(&offsets, &edges);

        // Reuse the forward offsets to build the reverse caller list.
        offsets.fill(0);
        Self::edge_offsets(&mut offsets, edges.iter().map(|&(_, callee)| callee));
        let mut callers = Callers::new(count, edges.len());
        for (caller, callee) in edges {
            let next = &mut offsets[callee as usize];
            callers.set(*next as usize, caller);
            *next += 1;
        }
        // Inserting advanced each start to its end. Shift the ends to
        // recover the starts, with the sentinel still at the edge count.
        offsets.copy_within(..count, 1);
        offsets[0] = 0;
        Some(Self {
            ranks,
            callers,
            first_caller: offsets,
            started: (0..count)
                .map(|_| std::sync::atomic::AtomicBool::new(false))
                .collect(),
        })
    }

    fn edge_offsets(offsets: &mut [u32], keys: impl Iterator<Item = u32>) {
        for key in keys {
            offsets[key as usize + 1] += 1;
        }
        let mut end = 0;
        for offset in offsets {
            end += *offset;
            *offset = end;
        }
    }

    fn rank_edges(first: &[u32], edges: &[(u32, u32)]) -> Vec<u32> {
        let index = |value: u32| value as usize;
        let count = first.len() - 1;
        let mut ranks = vec![u32::MAX; count];
        let mut visited = vec![false; count];
        let mut next_rank = 0u32;
        let mut stack: Vec<(u32, u32)> = Vec::new();
        for (root, start) in (0u32..).zip(&first[..count]) {
            if visited[index(root)] {
                continue;
            }
            visited[index(root)] = true;
            stack.push((root, *start));
            while let Some((node, edge)) = stack.last_mut() {
                let node = index(*node);
                if *edge < first[node + 1] {
                    let callee = edges[index(*edge)].1;
                    *edge += 1;
                    if !visited[index(callee)] {
                        visited[index(callee)] = true;
                        stack.push((callee, first[index(callee)]));
                    }
                } else {
                    ranks[node] = next_rank;
                    next_rank = next_rank.saturating_add(1);
                    stack.pop();
                }
            }
        }
        ranks
    }

    /// The rank of the candidate at `index`: lower ranks first.
    pub fn rank(&self, index: usize) -> u32 {
        self.ranks.get(index).copied().unwrap_or(u32::MAX)
    }

    /// Record that the sweep has started the candidate at `index`.
    pub fn start(&self, index: usize) {
        if let Some(started) = self.started.get(index) {
            started.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Whether the candidate at `index` has a caller and every one of them
    /// has been started: no caller the sweep analyzes later asks for it.
    pub fn callers_started(&self, index: usize) -> bool {
        let (Some(&from), Some(&to)) = (
            self.first_caller.get(index),
            self.first_caller.get(index + 1),
        ) else {
            return false;
        };
        from < to && !self.awaits_caller(index)
    }

    /// Whether a candidate that calls the candidate at `index` has not been
    /// started yet: one the sweep may analyze after it.
    pub fn awaits_caller(&self, index: usize) -> bool {
        let (Some(&from), Some(&to)) = (
            self.first_caller.get(index),
            self.first_caller.get(index + 1),
        ) else {
            return false;
        };
        self.callers.any(from as usize..to as usize, |caller| {
            self.started
                .get(caller)
                .is_none_or(|started| !started.load(std::sync::atomic::Ordering::Relaxed))
        })
    }
}

/// The facts of a PE32+ image the index needs: its base, and the exception
/// directory, whose rows name every function without taking its address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeLayout {
    pub image_base: u64,
    pub exception_directory: Option<Range<u64>>,
}

// The scan precedes relocation validation. Retain the offsets only until
// the index is built, recycling the call buffer for the verified entries.
#[derive(Default)]
struct DataSites {
    leas: Vec<(u64, u64)>,
    calls: Vec<u64>,
    // Recycle these raw FF /2 hits for the final sorted positive set.
    indirect: Vec<u64>,
}

type BuiltIndex = (CallerIndex, Vec<u64>, DataSites);

impl CallerIndex {
    /// The index of an x86-64 PE or ELF image; `None` for any other image,
    /// or when a bound is reached or a read fails (no answer is then
    /// better than one that missed a caller).
    #[cfg(test)]
    pub fn build(image: &Image) -> Option<Self> {
        Self::build_for(image, true)
    }

    pub fn build_for(image: &Image, strict: bool) -> Option<Self> {
        Self::build_under(image, strict, strict)
    }

    pub(crate) fn build_prior_strict(image: &Image) -> Option<Self> {
        Self::build_under(image, true, false)
    }

    fn build_under(image: &Image, strict: bool, checked: bool) -> Option<Self> {
        if image.info.architecture == "arm" && image.info.format == "elf" {
            return Some(Self {
                arm32: Some(arm32_handlers(image)?),
                ..Self::default()
            });
        }
        if image.info.architecture != "x86_64" {
            return None;
        }
        let pe = match image.info.format.as_str() {
            "pe" => Some(image.pe64_layout()?),
            "elf" => None,
            _ => return None,
        };
        // Read once before scanning so a static image needs no extra sites.
        let (relocations, more) = image.elf_relative_relocations(MAX_RELOCATIONS).ok()?;
        if more {
            return None;
        }
        let chains = checked && !relocations.is_empty();
        let built = match image
            .code_capture()
            .and_then(|reader| Self::build_paged(image, pe.as_ref(), reader, checked, chains))
        {
            Some(built) => built?,
            None => Self::build_held(image, pe.as_ref(), checked, chains)?,
        };
        Self::finish_build(image, pe.as_ref(), built, strict, relocations)
    }

    /// Readable non-executable segment extents, as far as their bytes are backed.
    fn whole_data(image: &Image) -> Vec<Range<u64>> {
        image
            .info
            .segments
            .iter()
            .filter(|segment| !segment.executable && segment.readable)
            .filter_map(|segment| {
                let backed = segment.file_size.min(segment.memory_size);
                (backed != 0).then(|| segment.address..segment.address.saturating_add(backed))
            })
            .collect()
    }

    /// The lowest mapped address of `image`.
    fn lowest_address(image: &Image) -> u64 {
        image
            .info
            .segments
            .iter()
            .filter(|segment| segment.memory_size != 0)
            .map(|segment| segment.address)
            .min()
            .unwrap_or(0)
    }

    /// The executable segments' extents, as far as their bytes are backed.
    fn whole_code(image: &Image) -> Vec<Range<u64>> {
        image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .filter_map(|segment| {
                let backed = segment.file_size.min(segment.memory_size);
                (backed != 0).then(|| segment.address..segment.address.saturating_add(backed))
            })
            .collect()
    }

    /// [`build`](Self::build) of an image read from a paged verified
    /// capture: each executable segment is scanned in the pieces it is read
    /// in and only its place in the capture is kept (see [`Code`]). `None`
    /// when the code cannot be read that way: a segment reads short, or not
    /// from consecutive bytes of the capture; the index is then built with
    /// the code held whole. `Some(None)` where `build` gives no index.
    fn build_paged(
        image: &Image,
        pe: Option<&PeLayout>,
        reader: CaptureReader,
        checked: bool,
        chains: bool,
    ) -> Option<Option<BuiltIndex>> {
        let whole = Self::whole_code(image);
        if whole.is_empty() {
            return None;
        }
        let in_whole = |address: u64| whole.iter().any(|range| range.contains(&address));
        let data_ranges = if pe.is_none() {
            Self::whole_data(image)
        } else {
            Vec::new()
        };
        let mut scan = CodeScan::new(whole.clone(), data_ranges, Self::lowest_address(image));
        scan.checked = checked;
        scan.chains = chains;
        let mut segments = Vec::new();
        let mut taken = Vec::new();
        let (mut code_bytes, mut data_bytes) = (0u64, 0u64);
        let mut pending: Vec<u8> = Vec::new();
        for (index, segment) in image.info.segments.iter().enumerate() {
            let backed = segment.file_size.min(segment.memory_size);
            if backed == 0 {
                continue;
            }
            if segment.executable {
                let Some(total) = code_bytes.checked_add(backed) else {
                    return Some(None);
                };
                code_bytes = total;
                if code_bytes > MAX_CODE_BYTES {
                    return Some(None);
                }
                pending.clear();
                let mut first_offset = None;
                let mut read = 0u64;
                // The address of `pending[0]`.
                let mut at = segment.address;
                while read < backed {
                    let Some(address) = segment.address.checked_add(read) else {
                        return Some(None);
                    };
                    let want = (backed - read).min(64 * 1024) as usize;
                    let Ok(chunk) = image.read_code_evidence(address, want) else {
                        return Some(None);
                    };
                    if chunk.bytes.is_empty() || chunk.source_index != 0 {
                        return None;
                    }
                    let first = *first_offset.get_or_insert(chunk.file_offset);
                    if first.checked_add(read) != Some(chunk.file_offset) {
                        return None;
                    }
                    read += chunk.bytes.len() as u64;
                    scan.stream(&mut pending, &mut at, &chunk.bytes, read >= backed);
                }
                if read != backed {
                    return None;
                }
                segments.push((segment.address, backed, first_offset?));
            } else if segment.readable {
                let Some(total) = data_bytes.checked_add(backed) else {
                    return Some(None);
                };
                data_bytes = total;
                if data_bytes > MAX_DATA_BYTES {
                    return Some(None);
                }
                if scan_data_segment(image, index, pe, &in_whole, &mut taken).is_none() {
                    return Some(None);
                }
            }
        }
        drop(pending);
        segments.sort_by_key(|&(start, ..)| start);
        let code = Code::Paged(PagedCode {
            segments,
            reader,
            pages: Mutex::new(CodePages {
                capacity: code_pages(code_bytes),
                ..CodePages::default()
            }),
        });
        let (index, data_leas) = scan.into_index(code);
        Some(Some((index, taken, data_leas)))
    }

    /// [`build`](Self::build) with the executable bytes held whole: the
    /// index and the addresses the data segments may take.
    fn build_held(
        image: &Image,
        pe: Option<&PeLayout>,
        checked: bool,
        chains: bool,
    ) -> Option<BuiltIndex> {
        // The data segments are scanned as they are read, against the
        // executable segments' extents, and not kept: an image's data is
        // often larger than its code. The extents are those of the segments
        // read whole; should one be read short, the data is scanned again
        // against what was read.
        let whole = Self::whole_code(image);
        let in_whole = |address: u64| whole.iter().any(|range| range.contains(&address));
        let mut code: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut read_whole = true;
        let mut taken = Vec::new();
        let (mut code_bytes, mut data_bytes) = (0u64, 0u64);
        for (index, segment) in image.info.segments.iter().enumerate() {
            let backed = segment.file_size.min(segment.memory_size);
            if backed == 0 {
                continue;
            }
            if segment.executable {
                code_bytes = code_bytes.checked_add(backed)?;
                if code_bytes > MAX_CODE_BYTES {
                    return None;
                }
                let mut bytes = Vec::with_capacity(backed as usize);
                while (bytes.len() as u64) < backed {
                    let at = segment.address.checked_add(bytes.len() as u64)?;
                    let want = (backed - bytes.len() as u64).min(64 * 1024) as usize;
                    let chunk = image.read_code(at, want).ok()?;
                    if chunk.is_empty() {
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                read_whole &= bytes.len() as u64 == backed;
                code.push((segment.address, bytes));
            } else if segment.readable {
                data_bytes = data_bytes.checked_add(backed)?;
                if data_bytes > MAX_DATA_BYTES {
                    return None;
                }
                scan_data_segment(image, index, pe, &in_whole, &mut taken)?;
            }
        }
        if code.is_empty() {
            return None;
        }
        code.sort_by_key(|(start, _)| *start);
        if !read_whole {
            let ranges = code_ranges(&code);
            let executable = |address: u64| ranges.iter().any(|range| range.contains(&address));
            taken.clear();
            for (index, segment) in image.info.segments.iter().enumerate() {
                if !segment.executable
                    && segment.readable
                    && segment.file_size.min(segment.memory_size) != 0
                {
                    scan_data_segment(image, index, pe, &executable, &mut taken)?;
                }
            }
        }
        let data_ranges = if pe.is_none() {
            Self::whole_data(image)
        } else {
            Vec::new()
        };
        let (index, data_leas) = Self::scan_code_with_data(
            code,
            data_ranges,
            Self::lowest_address(image),
            checked,
            chains,
        );
        Some((index, taken, data_leas))
    }

    /// The rest of [`build`](Self::build), once the code and data are
    /// scanned: the image's other address evidence and its functions.
    fn finish_build(
        image: &Image,
        pe: Option<&PeLayout>,
        (mut index, mut taken, sites): BuiltIndex,
        strict: bool,
        mut elf_relocs: Vec<(u64, u64)>,
    ) -> Option<Self> {
        index.strict = strict;
        index.taken.append(&mut taken);
        drop(taken);
        if let Some(entry) = image.info.entry {
            index.taken.push(entry);
        }
        if pe.is_some() {
            let (rows, more) = image.pe_guard_cf_functions(MAX_GUARD_ROWS).ok()?;
            if more {
                return None;
            }
            index
                .taken
                .extend(rows.into_iter().map(|(address, _)| address));
        } else {
            index
                .taken
                .extend(elf_relocs.iter().map(|&(_, addend)| addend));
        }
        index.taken.sort_unstable();
        index.taken.dedup();
        index.taken.shrink_to_fit();
        if pe.is_none() {
            let facts = image.unwind_facts();
            let mut functions: Vec<(u64, u64)> = facts
                .ranges
                .iter()
                .filter(|(start, _)| !facts.fragments.contains_key(start))
                .map(|(&start, &end)| (start, end))
                .collect();
            if functions.is_empty()
                && let Some(go) = image.go_call_index()
                && !go.table.truncated
            {
                // Go ELF binaries lack .eh_frame; keep .gopclntab boundaries
                // isolated to generation 5 Go return recovery.
                functions = go
                    .table
                    .entries
                    .iter()
                    .map(|entry| (entry.address, entry.end))
                    .collect();
                index.functions_from_go = true;
                let mut growth = go.table.entries.iter().filter(|e| e.is_stack_growth());
                for slot in &mut index.stack_growth {
                    *slot = growth.next().map(|e| e.address);
                }
                if growth.next().is_some() {
                    index.stack_growth = [None; 2];
                }
            }
            index.set_functions(functions);
            if !index.functions_from_go
                && !elf_relocs.is_empty()
                && (!sites.leas.is_empty()
                    || (strict && (!sites.calls.is_empty() || !sites.indirect.is_empty())))
            {
                let data_ranges = Self::whole_data(image);
                if strict {
                    if image.unique_relative_slots(&mut elf_relocs).ok()? {
                        let checked = index.checked;
                        if !sites.indirect.is_empty() {
                            index.index_chains(image, &elf_relocs, sites.indirect);
                        }
                        index.exact_indirect_calls(
                            &elf_relocs,
                            &sites.leas,
                            sites.calls,
                            &data_ranges,
                            |pc| {
                                if checked {
                                    image.is_elf_relro_or_readonly(pc)
                                } else {
                                    image.prior_relro_or_readonly(pc)
                                }
                            },
                        );
                    }
                } else {
                    index.build_vtable_rdx_reads(elf_relocs, sites.leas, &data_ranges);
                }
            }
        }
        Some(index)
    }

    /// The functions of the image, `(start, end)`, as its unwind table
    /// describes them; overlapping rows leave none.
    pub fn set_functions(&mut self, mut functions: Vec<(u64, u64)>) {
        functions.sort_unstable();
        let overlapping = functions
            .windows(2)
            .any(|pair| pair[1].0 < pair[0].1 || pair[0].1 <= pair[0].0);
        self.functions = if overlapping { Vec::new() } else { functions };
    }

    /// The start of the function whose range holds `address`.
    fn function_of(&self, address: u64) -> Option<u64> {
        if self.functions_from_go {
            return None;
        }
        self.range_of(address)
    }

    /// The start of the Go function whose `.gopclntab` range holds `address`.
    fn go_function_of(&self, address: u64) -> Option<u64> {
        if !self.functions_from_go {
            return None;
        }
        self.range_of(address)
    }

    fn range_bounds(&self, address: u64) -> Option<(u64, u64)> {
        let at = self
            .functions
            .partition_point(|(start, _)| *start <= address);
        let (start, end) = *self.functions.get(at.checked_sub(1)?)?;
        (address < end).then_some((start, end))
    }

    fn range_of(&self, address: u64) -> Option<u64> {
        self.range_bounds(address).map(|(start, _)| start)
    }

    /// Build static vtable-array indirect call-site RDX read proofs from ELF
    /// relative relocations and aligned data `lea` sites (generation 7).
    /// Also callable directly from synthetic tests via [`Self::attach_vtable_relocations`].
    #[cfg(test)]
    pub fn attach_vtable_relocations(
        &mut self,
        mut relocations: Vec<(u64, u64)>,
        data_leas: Vec<(u64, u64)>,
        data_ranges: &[Range<u64>],
    ) {
        if self.strict {
            relocations.sort_unstable();
            self.exact_vtables(&relocations, &data_leas, data_ranges, |_| true);
        } else {
            self.build_vtable_rdx_reads(relocations, data_leas, data_ranges);
        }
    }

    fn build_vtable_rdx_reads(
        &mut self,
        mut relocations: Vec<(u64, u64)>,
        mut data_leas: Vec<(u64, u64)>,
        data_ranges: &[Range<u64>],
    ) {
        const MAX_VTABLE_ARRAY_LEN: usize = 4096;
        const MAX_VTABLE_WALK_STEPS: usize = 4096;
        const MAX_SLOT_OFFSET: u64 = 0x400;

        relocations.sort_unstable();
        relocations.dedup();
        data_leas.sort_unstable();
        data_leas.dedup();

        let in_data = |addr: u64| data_ranges.iter().any(|r| r.contains(&addr));
        let reloc_at = |slot: u64| -> Option<u64> {
            relocations
                .binary_search_by_key(&slot, |&(s, _)| s)
                .ok()
                .map(|i| relocations[i].1)
        };
        let is_func_start = |addr: u64| -> bool {
            if !self.functions.is_empty() {
                self.functions
                    .binary_search_by_key(&addr, |&(s, _)| s)
                    .is_ok()
            } else {
                self.code.contains(addr)
            }
        };
        let looks_like_vtable = |vt: u64| -> bool {
            vt.is_multiple_of(8)
                && in_data(vt)
                && [0x0u64, 0x8, 0x10, 0x18, 0x20, 0x28, 0x30]
                    .iter()
                    .any(|&off| reloc_at(vt.wrapping_add(off)).is_some_and(is_func_start))
        };
        let has_lea_at = |target: u64| data_leas.binary_search_by_key(&target, |&(t, _)| t).is_ok();

        let mut factory = InstructionInfoFactory::new();
        let mut rdx_callees: HashMap<u64, bool> = HashMap::new();
        let mut vts: Vec<u64> = Vec::new();
        let mut direct_reads: Vec<(u64, u64)> = Vec::new();
        let mut branch_reads: Vec<(u64, u64)> = Vec::new();

        let mut group_start = 0usize;
        while group_start < data_leas.len() {
            let arr_start = data_leas[group_start].0;
            let mut group_end = group_start + 1;
            while group_end < data_leas.len() && data_leas[group_end].0 == arr_start {
                group_end += 1;
            }
            let leas_for_arr = &data_leas[group_start..group_end];
            group_start = group_end;

            // Detect homogeneous contiguous static vtable array at `arr_start`:
            // Rust `&[&dyn Trait]` uses (stride=16, field_off=8) or (stride=16,
            // field_off=0) when `lea` addresses element 0's vtable field; plain
            // vtable pointer tables use (stride=8, field_off=0).
            let mut chosen: Option<(u64, u64)> = None;
            for (stride, field_off) in [(16u64, 8u64), (16u64, 0u64), (8u64, 0u64)] {
                vts.clear();
                for i in 0..MAX_VTABLE_ARRAY_LEN as u64 {
                    if i > 0 && has_lea_at(arr_start.wrapping_add(i * stride)) {
                        break;
                    }
                    let Some(vt) = reloc_at(arr_start.wrapping_add(i * stride + field_off)) else {
                        break;
                    };
                    if !looks_like_vtable(vt) {
                        break;
                    }
                    vts.push(vt);
                }
                if vts.len() >= 2 {
                    chosen = Some((stride, field_off));
                    break;
                }
            }
            let Some((_, field_off)) = chosen else {
                continue;
            };

            // Trace each caller function that loads `arr_start` via RIP-relative `lea`.
            for &(_, lea_pc) in leas_for_arr {
                let Some((fn_start, fn_end)) = self.range_bounds(lea_pc) else {
                    continue;
                };
                self.trace_vtable_array_calls(
                    arr_start,
                    field_off,
                    &vts,
                    lea_pc,
                    fn_start,
                    fn_end,
                    MAX_VTABLE_WALK_STEPS,
                    MAX_SLOT_OFFSET,
                    &reloc_at,
                    &is_func_start,
                    &mut factory,
                    &mut rdx_callees,
                    &mut direct_reads,
                    &mut branch_reads,
                );
            }
        }

        direct_reads.sort_unstable_by_key(|&(fn_addr, call)| (fn_addr, call));
        direct_reads.dedup_by_key(|entry| entry.0);
        direct_reads.shrink_to_fit();
        branch_reads.sort_unstable_by_key(|&(fn_addr, call)| (fn_addr, call));
        branch_reads.dedup_by_key(|entry| entry.0);
        branch_reads.shrink_to_fit();
        self.vtable_rdx_reads = direct_reads;
        self.vtable_rdx_past_branch_reads = branch_reads;
    }

    #[allow(clippy::too_many_arguments)]
    fn trace_vtable_array_calls(
        &self,
        arr_start: u64,
        field_off: u64,
        vts: &[u64],
        lea_pc: u64,
        fn_start: u64,
        fn_end: u64,
        max_steps: usize,
        max_slot_offset: u64,
        reloc_at: &dyn Fn(u64) -> Option<u64>,
        is_func_start: &dyn Fn(u64) -> bool,
        factory: &mut InstructionInfoFactory,
        rdx_callees: &mut HashMap<u64, bool>,
        direct_reads: &mut Vec<(u64, u64)>,
        branch_reads: &mut Vec<(u64, u64)>,
    ) {
        #[derive(Clone, Copy, PartialEq, Eq, Default)]
        enum Tag {
            #[default]
            None,
            Array,
            Vtable,
            /// Function pointer loaded from `[vtable_reg + slot_off]`.
            FnSlot(u16),
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct State {
            regs: [Tag; 16],
            // Fixed-size stack spill tracker: (base_is_rbp, disp, tag).
            slots: [(bool, i32, Tag); 16],
            slot_len: u8,
        }
        impl State {
            fn empty() -> Self {
                Self {
                    regs: [Tag::None; 16],
                    slots: [(false, 0, Tag::None); 16],
                    slot_len: 0,
                }
            }
            fn get_slot(&self, is_rbp: bool, disp: i32) -> Tag {
                for i in 0..usize::from(self.slot_len) {
                    if self.slots[i].0 == is_rbp && self.slots[i].1 == disp {
                        return self.slots[i].2;
                    }
                }
                Tag::None
            }
            fn set_slot(&mut self, is_rbp: bool, disp: i32, tag: Tag) {
                for i in 0..usize::from(self.slot_len) {
                    if self.slots[i].0 == is_rbp && self.slots[i].1 == disp {
                        self.slots[i].2 = tag;
                        return;
                    }
                }
                if tag != Tag::None && usize::from(self.slot_len) < self.slots.len() {
                    let idx = usize::from(self.slot_len);
                    self.slots[idx] = (is_rbp, disp, tag);
                    self.slot_len += 1;
                }
            }
            fn clear_rsp_slots(&mut self) {
                for i in 0..usize::from(self.slot_len) {
                    if !self.slots[i].0 {
                        self.slots[i].2 = Tag::None;
                    }
                }
            }
            fn clear_caller_saved(&mut self) {
                // SysV AMD64 caller-saved GP registers: RAX(0), RCX(1), RDX(2), RSI(6), RDI(7), R8(8)..R11(11).
                for idx in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
                    self.regs[idx] = Tag::None;
                }
            }
        }
        let gpr_index = |reg: Register| -> Option<usize> {
            match reg.full_register() {
                Register::RAX => Some(0),
                Register::RCX => Some(1),
                Register::RDX => Some(2),
                Register::RBX => Some(3),
                Register::RSP => Some(4),
                Register::RBP => Some(5),
                Register::RSI => Some(6),
                Register::RDI => Some(7),
                Register::R8 => Some(8),
                Register::R9 => Some(9),
                Register::R10 => Some(10),
                Register::R11 => Some(11),
                Register::R12 => Some(12),
                Register::R13 => Some(13),
                Register::R14 => Some(14),
                Register::R15 => Some(15),
                _ => None,
            }
        };

        // Handle streaming chunk boundary where the 1-byte REX prefix preceded `0x8d`.
        let lea_pc = if self.decode_at(lea_pc).is_some_and(|i| {
            i.mnemonic() == Mnemonic::Lea
                && i.op1_kind() == OpKind::Memory
                && i.memory_base() == Register::RIP
                && i.ip_rel_memory_address() == arr_start
        }) {
            lea_pc
        } else if lea_pc > fn_start
            && self.decode_at(lea_pc - 1).is_some_and(|i| {
                i.mnemonic() == Mnemonic::Lea
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_base() == Register::RIP
                    && i.ip_rel_memory_address() == arr_start
            })
        {
            lea_pc - 1
        } else {
            return;
        };

        let mut seen: FastHashSet<u64> = FastHashSet::default();
        let mut work: Vec<(u64, State)> = vec![(lea_pc, State::empty())];
        let mut steps = 0usize;
        let mut verified_slots: Vec<(u64, bool)> = Vec::new();
        while let Some((mut pc, mut state)) = work.pop() {
            loop {
                if pc < fn_start || pc >= fn_end || !seen.insert(pc) {
                    break;
                }
                steps += 1;
                if steps > max_steps {
                    break;
                }
                let Some(ins) = self.decode_at(pc) else {
                    break;
                };
                match ins.mnemonic() {
                    Mnemonic::Lea
                        if ins.op_count() == 2
                            && ins.op0_kind() == OpKind::Register
                            && ins.op1_kind() == OpKind::Memory =>
                    {
                        if let Some(dst) = gpr_index(ins.op0_register()) {
                            let tag = if ins.memory_base() == Register::RIP {
                                if ins.ip_rel_memory_address() == arr_start {
                                    Tag::Array
                                } else {
                                    Tag::None
                                }
                            } else {
                                let b = gpr_index(ins.memory_base())
                                    .map_or(Tag::None, |i| state.regs[i]);
                                let x = gpr_index(ins.memory_index())
                                    .map_or(Tag::None, |i| state.regs[i]);
                                if b == Tag::Array || x == Tag::Array {
                                    Tag::Array
                                } else {
                                    Tag::None
                                }
                            };
                            state.regs[dst] = tag;
                        }
                    }
                    Mnemonic::Add if ins.op_count() == 2 && ins.op0_kind() == OpKind::Register => {
                        if let Some(dst) = gpr_index(ins.op0_register()) {
                            if dst == 4 {
                                state.clear_rsp_slots();
                            } else {
                                let src = (ins.op1_kind() == OpKind::Register)
                                    .then(|| gpr_index(ins.op1_register()))
                                    .flatten()
                                    .map_or(Tag::None, |i| state.regs[i]);
                                state.regs[dst] =
                                    if state.regs[dst] == Tag::Array || src == Tag::Array {
                                        Tag::Array
                                    } else {
                                        Tag::None
                                    };
                            }
                        }
                    }
                    Mnemonic::Mov if ins.op_count() == 2 => {
                        match (ins.op0_kind(), ins.op1_kind()) {
                            (OpKind::Register, OpKind::Register) => {
                                if let Some(dst) = gpr_index(ins.op0_register()) {
                                    let src = gpr_index(ins.op1_register())
                                        .map_or(Tag::None, |i| state.regs[i]);
                                    state.regs[dst] = src;
                                    if dst == 4 {
                                        state.clear_rsp_slots();
                                    }
                                }
                            }
                            (OpKind::Register, OpKind::Memory) => {
                                if let Some(dst) = gpr_index(ins.op0_register()) {
                                    let base = ins.memory_base();
                                    let index = ins.memory_index();
                                    let disp = ins.memory_displacement64();
                                    let tag = if matches!(base, Register::RSP | Register::RBP)
                                        && index == Register::None
                                        && let Ok(d) = i32::try_from(disp as i64)
                                    {
                                        state.get_slot(base == Register::RBP, d)
                                    } else {
                                        let b =
                                            gpr_index(base).map_or(Tag::None, |i| state.regs[i]);
                                        let x =
                                            gpr_index(index).map_or(Tag::None, |i| state.regs[i]);
                                        if (b == Tag::Array || x == Tag::Array) && disp == field_off
                                        {
                                            Tag::Vtable
                                        } else if b == Tag::Vtable
                                            && index == Register::None
                                            && disp <= max_slot_offset
                                            && disp % 8 == 0
                                        {
                                            Tag::FnSlot(disp as u16)
                                        } else {
                                            Tag::None
                                        }
                                    };
                                    state.regs[dst] = tag;
                                    if dst == 4 {
                                        state.clear_rsp_slots();
                                    }
                                }
                            }
                            (OpKind::Memory, OpKind::Register) => {
                                let base = ins.memory_base();
                                if matches!(base, Register::RSP | Register::RBP)
                                    && ins.memory_index() == Register::None
                                    && let Ok(d) = i32::try_from(ins.memory_displacement64() as i64)
                                {
                                    let src = gpr_index(ins.op1_register())
                                        .map_or(Tag::None, |i| state.regs[i]);
                                    state.set_slot(base == Register::RBP, d, src);
                                }
                            }
                            (OpKind::Register, _) => {
                                if let Some(dst) = gpr_index(ins.op0_register()) {
                                    state.regs[dst] = Tag::None;
                                    if dst == 4 {
                                        state.clear_rsp_slots();
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        let call_slot = if ins.flow_control() == FlowControl::IndirectCall {
                            if ins.op0_kind() == OpKind::Memory
                                && ins.memory_base() != Register::RIP
                                && ins.memory_index() == Register::None
                            {
                                let off = ins.memory_displacement64();
                                (off <= max_slot_offset
                                    && off % 8 == 0
                                    && gpr_index(ins.memory_base())
                                        .is_some_and(|i| state.regs[i] == Tag::Vtable))
                                .then_some(off)
                            } else if ins.op0_kind() == OpKind::Register {
                                gpr_index(ins.op0_register()).and_then(|i| match state.regs[i] {
                                    Tag::FnSlot(off) => Some(u64::from(off)),
                                    _ => None,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(slot_off) = call_slot {
                            let all_valid = if let Some(&(_, ok)) =
                                verified_slots.iter().find(|&&(off, _)| off == slot_off)
                            {
                                ok
                            } else {
                                let ok = vts.iter().all(|&vt| {
                                    reloc_at(vt.wrapping_add(slot_off)).is_some_and(is_func_start)
                                });
                                verified_slots.push((slot_off, ok));
                                ok
                            };
                            if all_valid {
                                let mut fwd = Vec::new();
                                match self.rdx_after_call_precise(
                                    ins.next_ip(),
                                    factory,
                                    rdx_callees,
                                    &mut fwd,
                                ) {
                                    RdxUsePrecise::Read => {
                                        for &vt in vts {
                                            if let Some(fn_addr) =
                                                reloc_at(vt.wrapping_add(slot_off))
                                            {
                                                direct_reads.push((fn_addr, ins.ip()));
                                            }
                                        }
                                    }
                                    RdxUsePrecise::ReadPastBranch => {
                                        for &vt in vts {
                                            if let Some(fn_addr) =
                                                reloc_at(vt.wrapping_add(slot_off))
                                            {
                                                branch_reads.push((fn_addr, ins.ip()));
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        let is_call = matches!(
                            ins.flow_control(),
                            FlowControl::Call | FlowControl::IndirectCall
                        );
                        let info = factory.info(&ins);
                        for used in info.used_registers() {
                            if matches!(
                                used.access(),
                                OpAccess::Write
                                    | OpAccess::CondWrite
                                    | OpAccess::ReadWrite
                                    | OpAccess::ReadCondWrite
                            ) && let Some(dst) = gpr_index(used.register())
                            {
                                state.regs[dst] = Tag::None;
                                // A call returns with RSP restored; only explicit
                                // stack-pointer adjustments invalidate RSP spill slots.
                                if dst == 4 && !is_call {
                                    state.clear_rsp_slots();
                                }
                            }
                        }
                    }
                }
                match ins.flow_control() {
                    FlowControl::Next => pc = ins.next_ip(),
                    FlowControl::Call | FlowControl::IndirectCall => {
                        state.clear_caller_saved();
                        pc = ins.next_ip();
                    }
                    FlowControl::ConditionalBranch => {
                        if let Some(target) = near_target(&ins)
                            && target >= fn_start
                            && target < fn_end
                        {
                            work.push((target, state));
                        }
                        pc = ins.next_ip();
                    }
                    FlowControl::UnconditionalBranch => {
                        if let Some(target) = near_target(&ins)
                            && target >= fn_start
                            && target < fn_end
                        {
                            pc = target;
                        } else {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }

    /// The index of the given executable and data bytes (see
    /// [`build`](Self::build)); `lowest` is the lowest mapped address.
    pub fn scan(
        code: Vec<(u64, Vec<u8>)>,
        data: &[(u64, Vec<u8>)],
        pe: Option<&PeLayout>,
        lowest: u64,
    ) -> Self {
        let ranges = code_ranges(&code);
        let executable = |address: u64| ranges.iter().any(|range| range.contains(&address));
        let mut index = Self::scan_code(code, lowest);
        for (start, bytes) in data {
            let mut words = DataWords::new(*start, pe);
            words.feed(bytes, &executable, &mut index.taken);
            words.finish(&executable, &mut index.taken);
        }
        index.taken.sort_unstable();
        index.taken.dedup();
        index
    }

    /// The calls, jumps and addresses taken of the executable bytes `code`
    /// (see [`scan`](Self::scan)); the addresses are not sorted yet.
    fn scan_code(code: Vec<(u64, Vec<u8>)>, lowest: u64) -> Self {
        Self::scan_code_with_data(code, Vec::new(), lowest, true, false).0
    }

    fn scan_code_with_data(
        code: Vec<(u64, Vec<u8>)>,
        data_ranges: Vec<Range<u64>>,
        lowest: u64,
        checked: bool,
        chains: bool,
    ) -> (Self, DataSites) {
        let mut scan = CodeScan::new(code_ranges(&code), data_ranges, lowest);
        scan.checked = checked;
        scan.chains = chains;
        for (start, bytes) in &code {
            scan.piece(bytes, *start, bytes.len());
        }
        scan.into_index(Code::Held(code))
    }

    /// The order of the functions at `entries` (a sweep's candidates, by
    /// index) that this index's direct calls and `jmp rel32` tail jumps give
    /// (see [`CallOrder`]). Conditional and short jumps are left out: the
    /// ones that reach another candidate mostly enter a function's cold
    /// part, whose callers' texts read no signature of it.
    pub fn call_order(&self, entries: &[u64]) -> CallOrder {
        CallOrder::from_sites(
            entries,
            call_sites(self.calls.all().iter()).chain(self.tail_jump_rows()),
        )
    }

    /// `(target, jump address)` of the `jmp rel32` rows of `jumps`, sorted.
    // The bitset indexes the sorted jump array. Restrict the search to this
    // destination before walking the bits, including on narrow images.
    fn tail_jumps_to(&self, entry: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let start = match self.jumps.all() {
            Rows::Wide(rows) => rows.partition_point(|&(target, _)| target < entry),
            Rows::Narrow(base, rows) => {
                rows.partition_point(|&(target, _)| base + u64::from(target) < entry)
            }
        };
        self.jumps
            .targeting(entry)
            .iter()
            .enumerate()
            .filter(move |(index, _)| {
                let row = start + index;
                self.tail_jumps[row / 64] >> (row % 64) & 1 == 1
            })
            .map(|(_, site)| site)
    }
    fn tail_jump_rows(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.jumps
            .all()
            .iter()
            .enumerate()
            .filter(|&(row, _)| self.tail_jumps[row / 64] >> (row % 64) & 1 == 1)
            .map(|(_, site)| site)
    }

    /// Whether some direct call or jump of the image's bytes may reach
    /// `entry`.
    pub fn is_direct_target(&self, entry: u64) -> bool {
        !self.calls.targeting(entry).is_empty() || !self.jumps.targeting(entry).is_empty()
    }

    /// Whether the entry's result is unread (see the module documentation):
    /// the call sites and the jumps to the entry when it is, `None` when it
    /// may be read or the evidence does not say.
    pub fn unread_result(&self, entry: u64) -> Option<UnreadResult> {
        self.unread_result_with(entry, true)
    }

    /// As [`unread_result`](Self::unread_result) without the calls a
    /// floating-point register reaches (`ReachedCalls::float`,
    /// `float_read` and `float_callees` stay empty): the walk every
    /// profile asks for, which follows no callee for them. The rest of the
    /// answer is the same.
    pub fn unread_result_without_float_calls(&self, entry: u64) -> Option<UnreadResult> {
        self.unread_result_with(entry, false)
    }

    fn unread_result_with(&self, entry: u64, floats: bool) -> Option<UnreadResult> {
        if self.strict && self.arm32.is_none() {
            return self.strict_unread(entry, strict::Follow::Plain);
        }
        if let Some(arm32) = &self.arm32 {
            let at = arm32
                .handlers
                .binary_search_by_key(&entry, |&(handler, _)| handler)
                .ok()?;
            return Some(UnreadResult {
                calls: Vec::new(),
                jumps: Vec::new(),
                float_handed_on: false,
                vector: Some(arm32.handlers[at].1),
                handed_on: Vec::new(),
                reached_calls: ReachedCalls::default(),
            });
        }
        if self.taken.binary_search(&entry).is_ok() {
            return None;
        }
        let sites = self.calls.targeting(entry);
        if sites.is_empty() || sites.len() > MAX_CALL_SITES {
            return None;
        }
        let jumps = self.jumps.targeting(entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls = Vec::with_capacity(sites.len());
        let mut float_handed_on = false;
        let mut reached_calls = ReachedCalls::default();
        for (_, next) in sites.iter() {
            let outcome = self.after_call_with(next, floats)?;
            float_handed_on |= outcome.float_handed_on;
            reached_calls.add(&outcome);
            calls.push(next - 5);
        }
        calls.sort_unstable();
        calls.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(UnreadResult {
            calls,
            jumps,
            float_handed_on,
            vector: None,
            handed_on: Vec::new(),
            reached_calls: reached_calls.finish(),
        })
    }

    /// Go ABIInternal AMD64 variant of `unread_result_handed_on` (generation 5):
    /// uses `.gopclntab` function boundaries, stops immediately when a caller
    /// that returns RAX is already proven void by Go runtime metadata, rejects
    /// callers that read any extra Go integer return register (RBX..R11) before
    /// writing it, excludes RDX (closure context), and inspects up to
    /// `MAX_GO_CALL_SITES` direct call sites.
    pub fn unread_result_go(
        &self,
        entry: u64,
        is_known_void: &dyn Fn(u64) -> bool,
        is_known_nonvoid: &dyn Fn(u64) -> bool,
    ) -> Option<UnreadResult> {
        if self.strict {
            return self.strict_unread(entry, strict::Follow::Go(is_known_void, is_known_nonvoid));
        }
        let mut asking = Vec::new();
        let mut split_cache: FastHashMap<u64, Option<u16>> = FastHashMap::default();
        self.unread_go_handed_on(
            entry,
            GO_LIVE_ALL,
            &mut asking,
            &mut split_cache,
            is_known_void,
            is_known_nonvoid,
        )
    }

    fn unread_go_handed_on(
        &self,
        entry: u64,
        initial_live: u16,
        asking: &mut Vec<u64>,
        split_cache: &mut FastHashMap<u64, Option<u16>>,
        is_known_void: &dyn Fn(u64) -> bool,
        is_known_nonvoid: &dyn Fn(u64) -> bool,
    ) -> Option<UnreadResult> {
        if asking.len() > MAX_HANDED_ON_DEPTH
            || asking.contains(&entry)
            || (initial_live & GO_RAX != 0 && is_known_nonvoid(entry))
            || self.taken.binary_search(&entry).is_ok()
        {
            return None;
        }
        let sites = self.calls.targeting(entry);
        if sites.is_empty() || sites.len() > MAX_GO_CALL_SITES {
            return None;
        }
        let jumps = self.jumps.targeting(entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls = Vec::with_capacity(sites.len());
        let mut handed_on = Vec::new();
        let mut float_handed_on = false;
        let mut factory = InstructionInfoFactory::new();
        let mut callees: FastHashMap<(u64, u16), Option<u16>> = FastHashMap::default();
        let mut returns = Vec::new();
        for (_, next) in sites.iter() {
            let call = next - 5;
            returns.clear();
            let (outcome, handed_mask) = self.walk_go(
                next,
                initial_live,
                &mut factory,
                split_cache,
                &mut callees,
                &mut returns,
            )?;
            float_handed_on |= outcome.float_handed_on;
            if handed_mask != 0 {
                let caller = self.go_function_of(call)?;
                if returns
                    .iter()
                    .any(|&at| self.go_function_of(at) != Some(caller))
                {
                    return None;
                }
                if is_known_void(caller) {
                    handed_on.push(caller);
                } else if handed_mask & GO_RAX != 0 && is_known_nonvoid(caller) {
                    return None;
                } else {
                    asking.push(entry);
                    let above = self.unread_go_handed_on(
                        caller,
                        handed_mask,
                        asking,
                        split_cache,
                        is_known_void,
                        is_known_nonvoid,
                    );
                    asking.pop();
                    let above = above?;
                    float_handed_on |= above.float_handed_on;
                    handed_on.push(caller);
                }
            }
            calls.push(call);
        }
        calls.sort_unstable();
        calls.dedup();
        handed_on.sort_unstable();
        handed_on.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(UnreadResult {
            calls,
            jumps,
            float_handed_on,
            handed_on,
            vector: None,
            reached_calls: Default::default(),
        })
    }

    fn walk_go(
        &self,
        start: u64,
        initial_live: u16,
        factory: &mut InstructionInfoFactory,
        split_cache: &mut FastHashMap<u64, Option<u16>>,
        callees: &mut FastHashMap<(u64, u16), Option<u16>>,
        returns: &mut Vec<u64>,
    ) -> Option<(Outcome, u16)> {
        let mut outcome = Outcome::default();
        let mut handed_mask = 0u16;
        let mut seen: FastHashSet<(u64, u16)> = FastHashSet::default();
        let mut work: Vec<(u64, u16)> = vec![(start, initial_live)];
        let mut steps = 0usize;
        while let Some((mut address, mut live)) = work.pop() {
            loop {
                if live == 0 || !seen.insert((address, live)) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return None;
                }
                let (bytes, length) = self.code.window(address)?;
                let mut decoder =
                    Decoder::with_ip(64, &bytes[..length], address, DecoderOptions::NONE);
                let instruction = decoder.decode();
                if instruction.code() == iced_x86::Code::INVALID {
                    return None;
                }
                live = step_go(factory, &instruction, live)?;
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        work.push((near_target(&instruction)?, live));
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => address = near_target(&instruction)?,
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    // In Go ABIInternal, all live return registers are also argument
                    // registers. An indirect or external call may consume any of them.
                    FlowControl::IndirectCall => return None,
                    FlowControl::Call => {
                        let target = near_target(&instruction)
                            .filter(|target| self.code.contains(*target))?;
                        if let Some(reads) =
                            self.cached_go_stack_split_reads(target, factory, split_cache)
                        {
                            if reads & live != 0 {
                                return None;
                            }
                            live = 0;
                        } else {
                            let key = (target, live);
                            let kept = if let Some(&cached) = callees.get(&key) {
                                cached?
                            } else {
                                let found =
                                    self.walk_go_callee(target, live, 0, factory, split_cache);
                                callees.insert(key, found);
                                found?
                            };
                            live = kept;
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::Return => {
                        let int_live = live & GO_INT_ALL;
                        if int_live != 0 {
                            returns.push(address);
                            handed_mask |= int_live;
                        }
                        if live & (GO_XMM0 | GO_ST0) != 0 {
                            outcome.float_handed_on = true;
                        }
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some((outcome, handed_mask))
    }

    fn cached_go_stack_split_reads(
        &self,
        target: u64,
        factory: &mut InstructionInfoFactory,
        split_cache: &mut FastHashMap<u64, Option<u16>>,
    ) -> Option<u16> {
        if let Some(&cached) = split_cache.get(&target) {
            return cached;
        }
        let reads = self.go_stack_split_reads(target, factory);
        split_cache.insert(target, reads);
        reads
    }

    /// Inspect a Go ABIInternal AMD64 stack-split prologue at `target`:
    /// `cmp rsp, [r14 + 0x10]; jbe stub` or `lea r12, [rsp - N]; cmp r12, [r14 + 0x10]; jbe stub`,
    /// where `stub` spills every live register input before `call morestack*`,
    /// reloads them and jumps back to `target`. Returns the bitmask of
    /// `GO_LIVE_ALL` registers spilled before the call, or `None` if `target`
    /// has no verified stack-split stub.
    fn go_stack_split_reads(
        &self,
        target: u64,
        factory: &mut InstructionInfoFactory,
    ) -> Option<u16> {
        const MAX_SPLIT_STUB_INSNS: usize = 48;
        let is_g_stackguard0_cmp = |ins: &Instruction, reg: Register| -> bool {
            ins.mnemonic() == Mnemonic::Cmp
                && ins.op_count() == 2
                && ins.op0_kind() == OpKind::Register
                && ins.op0_register() == reg
                && ins.op1_kind() == OpKind::Memory
                && ins.memory_base() == Register::R14
                && ins.memory_index() == Register::None
                && ins.memory_displacement64() == 0x10
        };
        let i0 = self.decode_at(target)?;
        let jbe_ip = if is_g_stackguard0_cmp(&i0, Register::RSP) {
            i0.next_ip()
        } else if i0.mnemonic() == Mnemonic::Lea
            && i0.op_count() == 2
            && i0.op0_kind() == OpKind::Register
            && i0.op0_register() == Register::R12
            && i0.op1_kind() == OpKind::Memory
            && i0.memory_base() == Register::RSP
            && i0.memory_index() == Register::None
        {
            let i1 = self.decode_at(i0.next_ip())?;
            if !is_g_stackguard0_cmp(&i1, Register::R12) {
                return None;
            }
            i1.next_ip()
        } else {
            return None;
        };
        let jbe = self.decode_at(jbe_ip)?;
        if jbe.mnemonic() != Mnemonic::Jbe {
            return None;
        }
        let mut pc = near_target(&jbe)?;
        let mut reads = 0u16;
        let mut after_call = false;
        for _ in 0..MAX_SPLIT_STUB_INSNS {
            let ins = self.decode_at(pc)?;
            match ins.flow_control() {
                FlowControl::Next => {
                    if !after_call && !matches!(ins.mnemonic(), Mnemonic::Nop | Mnemonic::Fnop) {
                        for used in factory.info(&ins).used_registers() {
                            if matches!(
                                used.access(),
                                OpAccess::Read
                                    | OpAccess::CondRead
                                    | OpAccess::ReadWrite
                                    | OpAccess::ReadCondWrite
                            ) {
                                reads |= go_result_bit(used.register());
                            }
                        }
                    }
                    pc = ins.next_ip();
                }
                FlowControl::Call if !after_call => {
                    near_target(&ins).filter(|t| self.code.contains(*t))?;
                    after_call = true;
                    pc = ins.next_ip();
                }
                FlowControl::UnconditionalBranch if after_call => {
                    return (near_target(&ins) == Some(target)).then_some(reads);
                }
                _ => return None,
            }
        }
        None
    }

    /// Bounded check of a direct callee without a verified stack-split stub
    /// reached while Go return registers in `initial` are still live: returns
    /// `None` if any path may read a register in `initial` (including via a
    /// nested call or unresolved branch), or the bitmask of `initial`
    /// registers that can survive untouched to a `ret`.
    fn walk_go_callee(
        &self,
        start: u64,
        initial: u16,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        split_cache: &mut FastHashMap<u64, Option<u16>>,
    ) -> Option<u16> {
        let mut kept = 0u16;
        let mut seen: FastHashSet<(u64, u16)> = FastHashSet::default();
        let mut work: Vec<(u64, u16)> = vec![(start, initial)];
        let mut steps = 0usize;
        while let Some((mut address, mut live)) = work.pop() {
            loop {
                if live == 0 || !seen.insert((address, live)) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return None;
                }
                let (bytes, length) = self.code.window(address)?;
                let mut decoder =
                    Decoder::with_ip(64, &bytes[..length], address, DecoderOptions::NONE);
                let instruction = decoder.decode();
                if instruction.code() == iced_x86::Code::INVALID {
                    return None;
                }
                live = step_go(factory, &instruction, live)?;
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        work.push((near_target(&instruction)?, live));
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => address = near_target(&instruction)?,
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Return => {
                        kept |= live;
                        break;
                    }
                    FlowControl::Call => {
                        let target = near_target(&instruction)
                            .filter(|target| self.code.contains(*target))?;
                        if let Some(reads) =
                            self.cached_go_stack_split_reads(target, factory, split_cache)
                        {
                            if reads & live != 0 {
                                return None;
                            }
                            live = 0;
                        } else if depth + 1 < MAX_CALL_DEPTH {
                            live =
                                self.walk_go_callee(target, live, depth + 1, factory, split_cache)?;
                        } else {
                            return None;
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::IndirectCall
                    | FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some(kept)
    }

    /// As `unread_result`, where a caller that returns while RAX still
    /// holds the result hands it on to its own callers: the result is
    /// unread when that caller's is, by the same rule, at most
    /// `MAX_HANDED_ON_DEPTH` callers up and never through a caller already
    /// asked about. The caller is the function the unwind table says the
    /// call site and each such return lie in; without the table, or with a
    /// return outside that function, the result counts as read.
    /// Generation 7: as `unread_result_handed_on`, also following callers that
    /// return while XMM0 or ST0 remain live, up to `MAX_HANDED_ON_DEPTH` levels.
    /// Returns `Some(UnreadResult)` with `float_handed_on == false` only when
    /// every path through every caller overwrites RAX, RDX, XMM0, XMM1 and ST0.
    pub fn unread_float_result(&self, entry: u64) -> Option<UnreadResult> {
        if self.strict {
            return self.strict_unread(entry, strict::Follow::Float);
        }
        let mut asking = Vec::new();
        self.unread_handed_on_with_mask(entry, RAX | XMM0 | ST0, &mut asking, true)
    }

    /// As [`unread_result_handed_on`](Self::unread_result_handed_on)
    /// without the calls a floating-point register reaches (see
    /// [`unread_result_without_float_calls`](Self::unread_result_without_float_calls)).
    pub fn unread_result_handed_on_without_float_calls(&self, entry: u64) -> Option<UnreadResult> {
        if self.strict {
            return self.strict_unread(entry, strict::Follow::Native);
        }
        let mut asking = Vec::new();
        self.unread_handed_on_with_mask(entry, RAX, &mut asking, false)
    }

    pub fn unread_result_handed_on(&self, entry: u64) -> Option<UnreadResult> {
        if self.strict {
            return self.strict_unread(entry, strict::Follow::Native);
        }
        let mut asking = Vec::new();
        self.unread_handed_on_with_mask(entry, RAX, &mut asking, true)
    }

    fn unread_handed_on_with_mask(
        &self,
        entry: u64,
        handing_on_mask: u8,
        asking: &mut Vec<u64>,
        floats: bool,
    ) -> Option<UnreadResult> {
        if asking.len() > MAX_HANDED_ON_DEPTH || asking.contains(&entry) {
            return None;
        }
        if self.taken.binary_search(&entry).is_ok() {
            return None;
        }
        let sites = self.calls.targeting(entry);
        if sites.is_empty() || sites.len() > MAX_CALL_SITES {
            return None;
        }
        let jumps = self.jumps.targeting(entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls = Vec::with_capacity(sites.len());
        let mut handed_on = Vec::new();
        let mut float_handed_on = false;
        let mut reached_calls = ReachedCalls::default();
        for (_, next) in sites.iter() {
            let call = next - 5;
            let mut factory = InstructionInfoFactory::new();
            let mut callees = FastHashMap::default();
            let mut returns = Vec::new();
            let outcome = self.walk(
                next,
                LIVE_ALL,
                Mode::Caller,
                floats,
                0,
                &mut factory,
                &mut callees,
                Some((&mut returns, handing_on_mask)),
            )?;
            float_handed_on |= outcome.float_handed_on;
            reached_calls.add(&outcome);
            if !returns.is_empty() {
                let caller = self.function_of(call)?;
                if returns
                    .iter()
                    .any(|&at| self.function_of(at) != Some(caller))
                {
                    return None;
                }
                asking.push(entry);
                let above =
                    self.unread_handed_on_with_mask(caller, handing_on_mask, asking, floats);
                asking.pop();
                let above = above?;
                float_handed_on |= above.float_handed_on;
                // What the caller returns reaches what its own callers
                // call next.
                reached_calls.merge(&above.reached_calls);
                handed_on.push(caller);
            }
            calls.push(call);
        }
        calls.sort_unstable();
        calls.dedup();
        handed_on.sort_unstable();
        handed_on.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(UnreadResult {
            calls,
            jumps,
            float_handed_on,
            handed_on,
            vector: None,
            reached_calls: reached_calls.finish(),
        })
    }

    /// What the callers do with RDX, the second integer return register,
    /// after a call of the entry (the pair-results layer, see
    /// `pair_results`): [`SecondResult::Read`] when the code after some
    /// call site reads it before writing it on some path;
    /// [`SecondResult::Unread`] when every call site overwrites it on every
    /// path, and nothing else may reach the entry (the address and jump
    /// evidence of [`unread_result`](Self::unread_result)); or
    /// [`SecondResult::Forwarded`] for known callers that can return it
    /// untouched (visible only under the call-boundaries layer).
    pub fn second_result(&self, entry: u64) -> Option<SecondResult> {
        self.second_result_and_calls(entry).0
    }

    /// [`second_result`](Self::second_result), with the calls RDX reaches
    /// as the function left it (semantic profile bit 92): where a caller
    /// gets to a call before anything writes RDX, and no caller reads it,
    /// the answer is [`SecondResult::RdxReachesCalls`] around the answer
    /// above, which took each such call for an overwrite. A reached callee
    /// of the image's own code comes with what its body does with RDX
    /// ([`callee_reads_rdx`](Self::callee_reads_rdx)).
    pub fn second_result_with_calls(&self, entry: u64) -> Option<SecondResult> {
        let (answer, mut reached, mut unresolved) = self.second_result_and_calls(entry);
        if matches!(answer, Some(SecondResult::Read { .. })) || (reached.is_empty() && !unresolved)
        {
            return answer;
        }
        reached.sort_unstable_by_key(|reached| (reached.call, reached.callee, reached.slot));
        reached.dedup_by_key(|reached| (reached.call, reached.callee, reached.slot));
        if reached.len() > super::pair_results::MAX_REACHED_CALLS {
            reached.truncate(super::pair_results::MAX_REACHED_CALLS);
            unresolved = true;
        }
        Some(SecondResult::RdxReachesCalls {
            reached,
            unresolved,
            otherwise: answer.map(Box::new),
        })
    }

    #[allow(clippy::type_complexity)]
    fn second_result_and_calls(
        &self,
        entry: u64,
    ) -> (
        Option<SecondResult>,
        Vec<super::pair_results::ReachedCall>,
        bool,
    ) {
        let mut reached = Reached::default();
        let answer = self.second_result_reaching(entry, &mut reached);
        (answer, reached.calls, reached.unresolved)
    }

    fn second_result_reaching(&self, entry: u64, reached: &mut Reached) -> Option<SecondResult> {
        let sites = self.calls.targeting(entry);
        if sites.is_empty() || sites.len() > MAX_CALL_SITES {
            return None;
        }
        let mut factory = InstructionInfoFactory::new();
        let mut callees = HashMap::new();
        let mut overwritten = true;
        let mut forwarded = Vec::new();
        for (_, next) in sites.iter() {
            match self.rdx_after_call(next, &mut factory, &mut callees, &mut forwarded, reached) {
                RdxUse::Read => return Some(SecondResult::Read { call: next - 5 }),
                RdxUse::Overwritten => {}
                RdxUse::Unknown => overwritten = false,
            }
        }
        if !forwarded.is_empty() {
            forwarded.sort_unstable();
            forwarded.dedup();
            return Some(SecondResult::Forwarded { callers: forwarded });
        }
        if !overwritten || self.taken.binary_search(&entry).is_ok() {
            return None;
        }
        let jumps = self.jumps.targeting(entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls: Vec<u64> = sites.iter().map(|(_, next)| next - 5).collect();
        calls.sort_unstable();
        calls.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(SecondResult::Unread { calls, jumps })
    }

    /// Current SysV proof. Older profiles retain their original search limit.
    pub fn second_result_precise(
        &self,
        entry: u64,
        past_branches: bool,
        extended: bool,
    ) -> Option<SecondResult> {
        if self.strict {
            let mut budget = extended.then_some(MAX_POSITIVE_SITES);
            return self.strict_second(entry, 0, &mut budget);
        }
        self.second_result_precise_depth(entry, past_branches, 0)
    }

    fn second_result_precise_depth(
        &self,
        entry: u64,
        past_branches: bool,
        depth: usize,
    ) -> Option<SecondResult> {
        let sites = self.calls.targeting(entry);
        let mut factory = InstructionInfoFactory::new();
        let mut callees = HashMap::new();
        let mut overwritten = !sites.is_empty() && sites.len() <= MAX_CALL_SITES;
        let mut forwarded = Vec::new();
        let mut past_branch_call: Option<u64> = None;

        for (_, next) in sites.iter().take(MAX_CALL_SITES) {
            let call = next - 5;
            match self.rdx_after_call_precise(next, &mut factory, &mut callees, &mut forwarded) {
                RdxUsePrecise::Read => return Some(SecondResult::Read { call }),
                RdxUsePrecise::ReadPastBranch => {
                    overwritten = false;
                    past_branch_call.get_or_insert(call);
                }
                RdxUsePrecise::Overwritten => {}
                RdxUsePrecise::Unknown => overwritten = false,
            }
        }
        if let Ok(idx) = self
            .vtable_rdx_reads
            .binary_search_by_key(&entry, |&(fn_addr, _)| fn_addr)
        {
            return Some(SecondResult::ReadViaVtable {
                call: self.vtable_rdx_reads[idx].1,
            });
        }
        if past_branches {
            if let Some(call) = past_branch_call {
                return Some(SecondResult::ReadPastBranch { call });
            }
            if let Ok(idx) = self
                .vtable_rdx_past_branch_reads
                .binary_search_by_key(&entry, |&(fn_addr, _)| fn_addr)
            {
                return Some(SecondResult::ReadViaVtable {
                    call: self.vtable_rdx_past_branch_reads[idx].1,
                });
            }
        }
        // Follow direct `jmp rel32` tail-call wrappers up to depth 2: if a
        // wrapper tail-jumps to `entry` and its callers read `rdx`, `entry`
        // returns a pair.
        if depth < 2 {
            let tailers = self.tail_jumps_to(entry);
            let mut seen_wrappers: Vec<u64> = Vec::new();
            for (_, jmp_pc) in tailers.take(MAX_JUMPS) {
                let Some(wrapper) = self.function_of(jmp_pc) else {
                    continue;
                };
                if wrapper == entry || seen_wrappers.contains(&wrapper) {
                    continue;
                }
                seen_wrappers.push(wrapper);
                if let Some(
                    res @ (SecondResult::Read { .. }
                    | SecondResult::ReadViaVtable { .. }
                    | SecondResult::ReadPastBranch { .. }),
                ) = self.second_result_precise_depth(wrapper, past_branches, depth + 1)
                {
                    return Some(res);
                }
            }
        }
        if !forwarded.is_empty() {
            forwarded.sort_unstable();
            forwarded.dedup();
            return Some(SecondResult::Forwarded { callers: forwarded });
        }
        if !overwritten || self.taken.binary_search(&entry).is_ok() {
            return None;
        }
        let jumps = self.jumps.targeting(entry);
        if jumps.len() > MAX_JUMPS {
            return None;
        }
        let mut calls: Vec<u64> = sites.iter().map(|(_, next)| next - 5).collect();
        calls.sort_unstable();
        calls.dedup();
        let mut jumps: Vec<u64> = jumps.iter().map(|(_, jump)| jump).collect();
        jumps.sort_unstable();
        jumps.dedup();
        Some(SecondResult::Unread { calls, jumps })
    }

    /// Whether every path from `target`'s entry unconditionally reads `rdx`
    /// before writing it (within at most 32 instructions and 1 branch level).
    /// Used to prove that a straight-line direct call following a pair-returning
    /// call genuinely consumes the returned `rdx` as its 3rd SysV argument.
    fn callee_must_read_rdx(&self, target: u64, factory: &mut InstructionInfoFactory) -> bool {
        let mut work: smallvec::SmallVec<[(u64, u8); 4]> = smallvec::smallvec![(target, 0u8)];
        let mut steps = 0usize;
        while let Some((mut addr, branches)) = work.pop() {
            loop {
                steps += 1;
                if steps > 32 {
                    return false;
                }
                let Some(ins) = self.decode_at(addr) else {
                    return false;
                };
                match rdx_access(factory, &ins) {
                    RdxAccess::Read if ins.mnemonic() != Mnemonic::Push => break,
                    RdxAccess::Read | RdxAccess::Write | RdxAccess::Unknown => return false,
                    RdxAccess::None => {}
                }
                match ins.flow_control() {
                    FlowControl::Next => addr = ins.next_ip(),
                    FlowControl::ConditionalBranch if branches < 1 => {
                        let Some(taken) = near_target(&ins) else {
                            return false;
                        };
                        work.push((taken, branches + 1));
                        addr = ins.next_ip();
                    }
                    FlowControl::UnconditionalBranch => {
                        let Some(taken) = near_target(&ins) else {
                            return false;
                        };
                        addr = taken;
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    fn rdx_after_call_precise(
        &self,
        next: u64,
        factory: &mut InstructionInfoFactory,
        callees: &mut HashMap<u64, bool>,
        forwarded: &mut Vec<u64>,
    ) -> RdxUsePrecise {
        let mut unknown = false;
        let mut past_branch_read = false;
        // Track `(address, dominated, straight)` so straight-line direct calls
        // before any branch can check `callee_must_read_rdx` without affecting
        // `Overwritten` / `Unread` when the callee ignores `rdx`.
        let mut seen: FastHashSet<(u64, bool)> = FastHashSet::default();
        let mut work: Vec<(u64, bool, bool)> = vec![(next, true, true)];
        let mut steps = 0usize;
        while let Some((mut address, mut dominated, mut straight)) = work.pop() {
            loop {
                if !seen.insert((address, dominated)) {
                    break;
                }
                steps += 1;
                if steps > MAX_SECOND_STEPS {
                    return if past_branch_read {
                        RdxUsePrecise::ReadPastBranch
                    } else {
                        RdxUsePrecise::Unknown
                    };
                }
                let Some(instruction) = self.decode_at(address) else {
                    unknown = true;
                    break;
                };
                match rdx_access(factory, &instruction) {
                    RdxAccess::Read if instruction.mnemonic() != Mnemonic::Push => {
                        if dominated {
                            return RdxUsePrecise::Read;
                        }
                        past_branch_read = true;
                        unknown = true;
                        break;
                    }
                    RdxAccess::Read | RdxAccess::Unknown => {
                        unknown = true;
                        break;
                    }
                    RdxAccess::Write => break,
                    RdxAccess::None => {}
                }
                match instruction.flow_control() {
                    FlowControl::Next => {
                        let fall = instruction.next_ip();
                        if dominated
                            && address != next
                            && (!self.jumps.targeting(fall).is_empty()
                                || self.taken.binary_search(&fall).is_ok())
                        {
                            dominated = false;
                            straight = false;
                        }
                        address = fall;
                    }
                    FlowControl::ConditionalBranch => {
                        match near_target(&instruction) {
                            Some(target) => work.push((target, false, false)),
                            None => unknown = true,
                        }
                        let fall = instruction.next_ip();
                        dominated = dominated
                            && self.jumps.targeting(fall).is_empty()
                            && self.taken.binary_search(&fall).is_err();
                        straight = false;
                        address = fall;
                    }
                    FlowControl::UnconditionalBranch => match near_target(&instruction) {
                        Some(target) => {
                            dominated = false;
                            straight = false;
                            address = target;
                        }
                        None => {
                            unknown = true;
                            break;
                        }
                    },
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        let direct =
                            near_target(&instruction).filter(|target| self.code.contains(*target));
                        if straight
                            && let Some(target) = direct
                            && self.callee_must_read_rdx(target, factory)
                        {
                            return RdxUsePrecise::Read;
                        }
                        let keeps = direct.is_some_and(|target| {
                            self.callee_keeps_rdx(target, 0, factory, callees)
                        });
                        if !keeps {
                            break;
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::Return => {
                        if let Some(caller) = self.function_of(address)
                            && self.function_of(next - 5) == Some(caller)
                            && forwarded.last() != Some(&caller)
                        {
                            forwarded.push(caller);
                        }
                        unknown = true;
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => {
                        unknown = true;
                        break;
                    }
                }
            }
        }
        if past_branch_read {
            RdxUsePrecise::ReadPastBranch
        } else if unknown {
            RdxUsePrecise::Unknown
        } else {
            RdxUsePrecise::Overwritten
        }
    }

    /// What the code after a call that returns to `next` does with RDX,
    /// on all paths (at most [`MAX_SECOND_STEPS`] instructions). A read in
    /// the straight code after the call, before any transfer of control,
    /// is a read; one further on makes the answer unknown. A call ends a path when the callee overwrites
    /// RDX (an import, an indirect call, or code of the image that writes
    /// it on every path); past a callee of the image that may leave it as
    /// it found it, the path goes on. A path that cannot be followed or a
    /// return (the caller hands RDX on) make the answer unknown unless some
    /// path reads.
    fn rdx_after_call(
        &self,
        next: u64,
        factory: &mut InstructionInfoFactory,
        callees: &mut HashMap<u64, bool>,
        forwarded: &mut Vec<u64>,
        reached: &mut Reached,
    ) -> RdxUse {
        let mut unknown = false;
        let mut seen: HashSet<u64> = HashSet::new();
        let mut work = vec![next];
        let mut steps = 0usize;
        // Until the first transfer of control after the call, every path
        // from the call runs the same instructions.
        let mut straight = true;
        while let Some(mut address) = work.pop() {
            loop {
                if !seen.insert(address) {
                    break;
                }
                steps += 1;
                if steps > MAX_SECOND_STEPS {
                    return RdxUse::Unknown;
                }
                let Some(instruction) = self.decode_at(address) else {
                    unknown = true;
                    break;
                };
                match rdx_access(factory, &instruction) {
                    // A read on the one path straight from the call uses the
                    // value. A read further on may be of a join whose value
                    // on this path nothing uses (an undefined input), and a
                    // push may only align the stack: neither is a use, nor
                    // proof of none.
                    RdxAccess::Read if straight && instruction.mnemonic() != Mnemonic::Push => {
                        return RdxUse::Read;
                    }
                    RdxAccess::Read | RdxAccess::Unknown => {
                        unknown = true;
                        break;
                    }
                    RdxAccess::Write => break,
                    RdxAccess::None => {}
                }
                let was_straight = straight;
                if instruction.flow_control() != FlowControl::Next {
                    straight = false;
                }
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        match near_target(&instruction) {
                            Some(target) => work.push(target),
                            None => unknown = true,
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => match near_target(&instruction) {
                        Some(target) => address = target,
                        None => {
                            unknown = true;
                            break;
                        }
                    },
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // RDX is the callee's third argument register: the
                        // call is reached with what the function left there.
                        self.rdx_reaches(&instruction, next - 5, was_straight, reached);
                        // The convention lets every callee overwrite RDX. A
                        // callee of the image's own code that may leave it
                        // as it found it keeps the value live past the call.
                        let keeps = near_target(&instruction)
                            .filter(|target| self.code.contains(*target))
                            .is_some_and(|target| {
                                self.callee_keeps_rdx(target, 0, factory, callees)
                            });
                        if !keeps {
                            break;
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::Return => {
                        // A caller may replace RAX but return RDX. Use the
                        // same ownership evidence as the RAX walk, once
                        // per site even when several returns are reached.
                        if let Some(caller) = self.function_of(address)
                            && self.function_of(next - 5) == Some(caller)
                            && forwarded.last() != Some(&caller)
                        {
                            forwarded.push(caller);
                        }
                        unknown = true;
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => {
                        unknown = true;
                        break;
                    }
                }
            }
        }
        if unknown {
            RdxUse::Unknown
        } else {
            RdxUse::Overwritten
        }
    }

    /// Records the call `instruction`, which the code after the call at
    /// `site` reaches while RDX is as the function called at `site` left
    /// it.
    fn rdx_reaches(
        &self,
        instruction: &Instruction,
        site: u64,
        straight: bool,
        reached: &mut Reached,
    ) {
        use super::pair_results::ReachedCall;
        let (callee, slot) = match near_target(instruction) {
            Some(target) => (target, false),
            // `call [rip + slot]`: an import slot, or a pointer the image
            // keeps.
            None if instruction.op0_kind() == OpKind::Memory
                && instruction.memory_base() == Register::RIP
                && instruction.memory_index() == Register::None =>
            {
                (instruction.ip_rel_memory_address(), true)
            }
            None => {
                reached.unresolved = true;
                return;
            }
        };
        if reached
            .calls
            .iter()
            .any(|known| known.call == site && known.callee == callee && known.slot == slot)
        {
            // A straight path to it was seen first, or it does not matter.
            return;
        }
        if reached.calls.len() >= MAX_REACHED {
            reached.unresolved = true;
            return;
        }
        let reads = if !slot && self.code.contains(callee) {
            let mut factory = InstructionInfoFactory::new();
            self.callee_reads_rdx(callee, 0, &mut factory, &mut reached.reads)
        } else {
            None
        };
        reached.calls.push(ReachedCall {
            call: site,
            callee,
            slot,
            straight,
            reads,
        });
    }

    /// Whether the code at `start`, called, reads RDX as it found it:
    /// `Some(false)` when every path writes RDX, returns or traps before
    /// any instruction reads it, `Some(true)` when a path reads it first,
    /// `None` when the walk cannot tell (a path it cannot follow, a jump
    /// through an import slot or a call it cannot see into reached with
    /// RDX untouched, a `push rdx`, more than [`MAX_STEPS`] instructions,
    /// more than [`MAX_CALL_DEPTH`] levels of calls).
    fn callee_reads_rdx(
        &self,
        start: u64,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        known: &mut HashMap<u64, Option<bool>>,
    ) -> Option<bool> {
        if let Some(&answer) = known.get(&start) {
            return answer;
        }
        // A cycle of calls back to here is not followed.
        known.insert(start, None);
        let answer = self.callee_reads_rdx_walk(start, depth, factory, known);
        known.insert(start, answer);
        answer
    }

    fn callee_reads_rdx_walk(
        &self,
        start: u64,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        known: &mut HashMap<u64, Option<bool>>,
    ) -> Option<bool> {
        let mut seen: HashSet<u64> = HashSet::new();
        let mut work = vec![start];
        let mut steps = 0usize;
        let mut keeps = HashMap::new();
        while let Some(mut address) = work.pop() {
            loop {
                if !seen.insert(address) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return None;
                }
                let instruction = self.decode_at(address)?;
                match rdx_access(factory, &instruction) {
                    // A push may only align the stack or save the register.
                    RdxAccess::Read if instruction.mnemonic() == Mnemonic::Push => return None,
                    RdxAccess::Read => return Some(true),
                    RdxAccess::Unknown => return None,
                    RdxAccess::Write => break,
                    RdxAccess::None => {}
                }
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        work.push(near_target(&instruction)?);
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => address = near_target(&instruction)?,
                    FlowControl::Exception | FlowControl::Return => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // The nested callee is handed RDX as it is.
                        let target = near_target(&instruction)
                            .filter(|target| self.code.contains(*target))?;
                        if depth + 1 >= MAX_CALL_DEPTH {
                            return None;
                        }
                        match self.callee_reads_rdx(target, depth + 1, factory, known) {
                            Some(false) => {}
                            answer => return answer,
                        }
                        if !self.callee_keeps_rdx(target, depth + 1, factory, &mut keeps) {
                            break;
                        }
                        address = instruction.next_ip();
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some(false)
    }

    /// Whether some path of the code at `start`, called, returns with RDX
    /// as it found it (or the walk cannot tell). A jump through an import
    /// slot is a call of the import, which the convention lets overwrite
    /// RDX; a direct call of the image's own code is followed to
    /// [`MAX_CALL_DEPTH`] levels.
    fn callee_keeps_rdx(
        &self,
        start: u64,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        callees: &mut HashMap<u64, bool>,
    ) -> bool {
        if let Some(&known) = callees.get(&start) {
            return known;
        }
        let keeps = self.callee_keeps_rdx_walk(start, depth, factory, callees);
        callees.insert(start, keeps);
        keeps
    }

    fn callee_keeps_rdx_walk(
        &self,
        start: u64,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        callees: &mut HashMap<u64, bool>,
    ) -> bool {
        if self.strict {
            return self.preserves_rdx(start, factory);
        }
        let mut seen: HashSet<u64> = HashSet::new();
        let mut work = vec![start];
        let mut steps = 0usize;
        while let Some(mut address) = work.pop() {
            loop {
                if !seen.insert(address) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return true;
                }
                let Some(instruction) = self.decode_at(address) else {
                    return true;
                };
                if rdx_access(factory, &instruction) == RdxAccess::Write {
                    break;
                }
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        let Some(target) = near_target(&instruction) else {
                            return true;
                        };
                        work.push(target);
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => match near_target(&instruction) {
                        Some(target) => address = target,
                        None => return true,
                    },
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // A nested callee that may keep RDX keeps this
                        // path's value; one that overwrites it ends the path.
                        match near_target(&instruction).filter(|target| self.code.contains(*target))
                        {
                            Some(target) if depth + 1 < MAX_CALL_DEPTH => {
                                if !self.callee_keeps_rdx(target, depth + 1, factory, callees) {
                                    break;
                                }
                                address = instruction.next_ip();
                            }
                            Some(_) => return true,
                            None => break,
                        }
                    }
                    FlowControl::IndirectBranch
                        if instruction.op0_kind() == OpKind::Memory
                            && instruction.memory_base() == Register::RIP =>
                    {
                        break;
                    }
                    FlowControl::Return
                    | FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return true,
                }
            }
        }
        false
    }

    /// What the callee of the call `instruction` may do with the registers
    /// of `live` (XMM0, XMM1), which reach it as a function left them.
    /// `al`: what is known of AL at the call ([`AL_ZERO`], [`AL_ONE`]).
    fn float_taker(
        &self,
        instruction: &Instruction,
        live: u8,
        al: u8,
        factory: &mut InstructionInfoFactory,
    ) -> Taker {
        let al_zero = al & AL_ZERO != 0;
        match near_target(instruction) {
            Some(target) if self.code.contains(target) => {
                let listed = Taker::Listed(ReachedCallee {
                    callee: target,
                    slot: false,
                    al_zero,
                });
                if self.import_stub(target) {
                    return listed;
                }
                // AL at the call goes with the registers: a variadic
                // callee saves them only when AL is not zero, and is
                // passed XMM0 alone when AL is one.
                let handed = live | al;
                match self.callee_reads(target, handed, factory) {
                    Reader::No => Taker::No,
                    Reader::Reads => Taker::Reads,
                    // Its prototype, if the image has one, may say.
                    Reader::Unknown => listed,
                }
            }
            // `call [rip + slot]`: an import, or a pointer the image keeps.
            None if instruction.op0_kind() == OpKind::Memory
                && instruction.memory_base() == Register::RIP
                && instruction.memory_index() == Register::None =>
            {
                Taker::Listed(ReachedCallee {
                    callee: instruction.ip_rel_memory_address(),
                    slot: true,
                    al_zero,
                })
            }
            _ => Taker::May,
        }
    }

    /// Whether the code at `address` is an import stub: a jump through a
    /// RIP-relative slot, after an `endbr64` if there is one.
    fn import_stub(&self, address: u64) -> bool {
        let Some(mut instruction) = self.decode_at(address) else {
            return false;
        };
        if instruction.mnemonic() == Mnemonic::Endbr64 {
            match self.decode_at(instruction.next_ip()) {
                Some(next) => instruction = next,
                None => return false,
            }
        }
        instruction.flow_control() == FlowControl::IndirectBranch
            && instruction.op0_kind() == OpKind::Memory
            && instruction.memory_base() == Register::RIP
    }

    /// What the code at `start`, called, does with the registers of `live`
    /// as it found them: [`Reader::Reads`] when an instruction on some
    /// path reads one before anything writes it; [`Reader::No`] when every
    /// path writes each of them, returns or traps first; and
    /// [`Reader::Unknown`] when no read was seen and some path could not
    /// be followed: a jump or call out of the image's code or through a
    /// pointer reached with one still live, more than [`MAX_STEPS`]
    /// instructions, more than [`MAX_CALL_DEPTH`] levels of calls.
    fn callee_reads(&self, start: u64, live: u8, factory: &mut InstructionInfoFactory) -> Reader {
        let known = self
            .readers
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(start, live))
            .copied();
        if let Some(known) = known {
            return known;
        }
        let reads = self.callee_reads_walk(start, live, 0, factory);
        let mut readers = self
            .readers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if readers.len() < MAX_KNOWN_READERS {
            readers.insert((start, live), reads);
        }
        reads
    }

    fn callee_reads_walk(
        &self,
        start: u64,
        live: u8,
        depth: usize,
        factory: &mut InstructionInfoFactory,
    ) -> Reader {
        let mut seen: HashSet<(u64, u8)> = HashSet::new();
        let mut work = vec![(start, live)];
        let mut steps = 0usize;
        // Some path could not be followed. The others are still walked: a
        // read on one of them is an answer.
        let mut unknown = false;
        while let Some((mut address, mut live)) = work.pop() {
            // The instruction before this one was `test al, al` with AL
            // known ([`AL_ZERO`] or [`AL_ONE`], else 0): the branch on it
            // goes one way.
            let mut al_tested = 0u8;
            // The instruction before this one was `push rax` with AL known
            // so: a `pop rax` now puts the same value back.
            let mut al_pushed = 0u8;
            // The instructions since that branch, taken with AL one, were
            // the saves of vector registers it guards.
            let mut saving = false;
            loop {
                if !seen.insert((address, live)) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    return Reader::Unknown;
                }
                let Some(instruction) = self.decode_at(address) else {
                    unknown = true;
                    break;
                };
                let tested = std::mem::replace(
                    &mut al_tested,
                    if instruction.mnemonic() == Mnemonic::Test
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op1_kind() == OpKind::Register
                        && instruction.op0_register() == Register::AL
                        && instruction.op1_register() == Register::AL
                    {
                        live & AL_KNOWN
                    } else {
                        0
                    },
                );
                let pushed = std::mem::replace(
                    &mut al_pushed,
                    if instruction.mnemonic() == Mnemonic::Push
                        && instruction.op0_kind() == OpKind::Register
                        && instruction.op0_register() == Register::RAX
                    {
                        live & AL_KNOWN
                    } else {
                        0
                    },
                );
                // A variadic function entered with AL one was passed XMM0
                // alone: its saves of XMM1 and up, which follow the test
                // of AL one after another, store registers that are no
                // arguments. They read nothing the caller handed over.
                if saving {
                    if saves_unpassed_vector(&instruction) {
                        address = instruction.next_ip();
                        continue;
                    }
                    saving = saves_vector(&instruction);
                }
                live = match step(factory, &instruction, live) {
                    Some(live) => live,
                    // `syscall` and `int` count as a use of RAX, not as a
                    // read of these registers.
                    None if matches!(
                        instruction.mnemonic(),
                        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into
                    ) =>
                    {
                        unknown = true;
                        break;
                    }
                    None => return Reader::Reads,
                };
                if live & LIVE_ALL == 0 {
                    break;
                }
                live = al_after(&instruction, live);
                // `push rax; pop rax` (the stack probe at the entry of a
                // function that does not return) leaves RAX as it was.
                if pushed != 0
                    && instruction.mnemonic() == Mnemonic::Pop
                    && instruction.op0_kind() == OpKind::Register
                    && instruction.op0_register() == Register::RAX
                {
                    live |= pushed;
                }
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        let Some(target) = near_target(&instruction) else {
                            unknown = true;
                            break;
                        };
                        // `test al, al; je` around the register saves of a
                        // variadic function, entered with AL zero.
                        match instruction.condition_code() {
                            ConditionCode::e if tested == AL_ZERO => address = target,
                            ConditionCode::ne if tested == AL_ZERO => {
                                address = instruction.next_ip()
                            }
                            ConditionCode::e if tested == AL_ONE => {
                                saving = true;
                                address = instruction.next_ip();
                            }
                            ConditionCode::ne if tested == AL_ONE => {
                                saving = true;
                                address = target;
                            }
                            _ => {
                                work.push((target, live));
                                address = instruction.next_ip();
                            }
                        }
                    }
                    FlowControl::UnconditionalBranch => match near_target(&instruction) {
                        Some(target) => address = target,
                        None => {
                            unknown = true;
                            break;
                        }
                    },
                    FlowControl::Exception | FlowControl::Return => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // The nested callee is handed the registers as they
                        // are; after it they hold what it left.
                        let nested =
                            near_target(&instruction).filter(|target| self.code.contains(*target));
                        match nested {
                            Some(target)
                                if depth + 1 < MAX_CALL_DEPTH && !self.import_stub(target) =>
                            {
                                match self.callee_reads_walk(target, live, depth + 1, factory) {
                                    Reader::Reads => return Reader::Reads,
                                    Reader::Unknown => unknown = true,
                                    Reader::No => {}
                                }
                            }
                            _ => unknown = true,
                        }
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => {
                        unknown = true;
                        break;
                    }
                }
            }
        }
        if unknown { Reader::Unknown } else { Reader::No }
    }

    /// The instruction at `address`, when its bytes decode.
    fn decode_at(&self, address: u64) -> Option<Instruction> {
        let (bytes, length) = self.code.window(address)?;
        let mut decoder = Decoder::with_ip(64, &bytes[..length], address, DecoderOptions::NONE);
        let instruction = decoder.decode();
        (instruction.code() != iced_x86::Code::INVALID).then_some(instruction)
    }

    /// What the code after a call that returns to `next` does with the
    /// result registers (see the module documentation): `None` when it may
    /// read one, the walk's outcome otherwise. Whatever the walk cannot
    /// follow is a read.
    pub fn after_call(&self, next: u64) -> Option<Outcome> {
        self.after_call_with(next, true)
    }

    /// As `after_call`; without `floats` the walk records nothing of the
    /// calls XMM0 and XMM1 reach and follows no callee for them.
    fn after_call_with(&self, next: u64, floats: bool) -> Option<Outcome> {
        let mut factory = InstructionInfoFactory::new();
        let mut callees = FastHashMap::default();
        self.walk(
            next,
            LIVE_ALL,
            Mode::Caller,
            floats,
            0,
            &mut factory,
            &mut callees,
            None,
        )
    }

    /// Follow every path from `start` with `live` result registers.
    ///
    /// With `floats`, a caller's walk records the calls XMM0 and XMM1
    /// reach untouched and AL at them, and follows the callees for what
    /// they do with the registers; without, it does neither, and the rest
    /// of its answer is the same unless the walk with them ran out of
    /// steps.
    ///
    /// In `Mode::Caller` a return with RAX live hands the result on: a
    /// read. In `Mode::Callee` (the body of a function the walk calls, with
    /// RAX alone live) a return with RAX live means the callee may leave
    /// RAX as it found it (`keeps`): compilers do call helpers that keep
    /// every register (`__security_check_cookie`) between a call and the
    /// return that hands its result on.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        start: u64,
        live: u8,
        mode: Mode,
        floats: bool,
        depth: usize,
        factory: &mut InstructionInfoFactory,
        callees: &mut FastHashMap<u64, Option<bool>>,
        mut handing_on: Option<(&mut Vec<u64>, u8)>,
    ) -> Option<Outcome> {
        let mut outcome = Outcome::default();
        let mut seen: FastHashSet<(u64, u8)> = FastHashSet::default();
        let mut work: Vec<(u64, u8)> = vec![(start, live)];
        let mut steps = 0usize;
        while let Some((mut address, mut live)) = work.pop() {
            loop {
                if live & LIVE_ALL == 0 || !seen.insert((address, live)) {
                    break;
                }
                steps += 1;
                if steps > MAX_STEPS {
                    // A callee too long to follow may keep RAX.
                    return match mode {
                        Mode::Caller => None,
                        Mode::Callee => {
                            outcome.keeps = true;
                            Some(outcome)
                        }
                    };
                }
                let (bytes, length) = self.code.window(address)?;
                let mut decoder =
                    Decoder::with_ip(64, &bytes[..length], address, DecoderOptions::NONE);
                let instruction = decoder.decode();
                if instruction.code() == iced_x86::Code::INVALID {
                    return None;
                }
                live = step(factory, &instruction, live)?;
                if floats && mode == Mode::Caller && live & (XMM0 | XMM1) != 0 {
                    live = al_after(&instruction, live);
                }
                match instruction.flow_control() {
                    FlowControl::Next => address = instruction.next_ip(),
                    FlowControl::ConditionalBranch => {
                        work.push((near_target(&instruction)?, live));
                        address = instruction.next_ip();
                    }
                    FlowControl::UnconditionalBranch => address = near_target(&instruction)?,
                    // A trap ends the path; ud2 and int3 have no
                    // continuation.
                    FlowControl::Exception => break,
                    FlowControl::Interrupt if instruction.mnemonic() == Mnemonic::Int3 => break,
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // XMM0 and XMM1 are argument registers too: what
                        // they still hold, the callee may take.
                        if floats && mode == Mode::Caller && live & (XMM0 | XMM1) != 0 {
                            match self.float_taker(
                                &instruction,
                                live & (XMM0 | XMM1),
                                live & AL_KNOWN,
                                factory,
                            ) {
                                Taker::No => {}
                                Taker::Reads => outcome.float_read = true,
                                Taker::Listed(callee) if outcome.float_callees.push(callee) => {}
                                Taker::Listed(_) | Taker::May => outcome.float_reaches_call = true,
                            }
                        }
                        // So is RDX.
                        if mode == Mode::Caller && live & RDX != 0 {
                            outcome.second_reaches_call = true;
                        }
                        // The convention lets every callee overwrite the
                        // result registers. A direct call of the image's
                        // own code is followed: it may keep RAX.
                        let keeps = live & RAX != 0
                            && match near_target(&instruction)
                                .filter(|target| self.code.contains(*target))
                            {
                                Some(target) if depth < MAX_CALL_DEPTH => {
                                    let known = callees.get(&target).copied();
                                    let found = match known {
                                        Some(found) => found,
                                        None => {
                                            let found = self
                                                .walk(
                                                    target,
                                                    RAX,
                                                    Mode::Callee,
                                                    false,
                                                    depth + 1,
                                                    factory,
                                                    callees,
                                                    None,
                                                )
                                                .map(|inner| inner.keeps);
                                            callees.insert(target, found);
                                            found
                                        }
                                    };
                                    found?
                                }
                                // Too deep to follow: it may keep RAX.
                                Some(_) => true,
                                None => false,
                            };
                        live = if keeps { RAX } else { 0 };
                        address = instruction.next_ip();
                    }
                    FlowControl::Return => {
                        match mode {
                            Mode::Caller => match handing_on.as_mut() {
                                Some((returns, mask)) => {
                                    if live & *mask != 0 {
                                        returns.push(address);
                                    }
                                    if (live & (XMM0 | ST0) != 0) && (*mask & (XMM0 | ST0) == 0) {
                                        outcome.float_handed_on = true;
                                    }
                                }
                                None => {
                                    if live & RAX != 0 {
                                        return None;
                                    }
                                    if live & (XMM0 | ST0) != 0 {
                                        outcome.float_handed_on = true;
                                    }
                                }
                            },
                            Mode::Callee => outcome.keeps |= live & RAX != 0,
                        }
                        break;
                    }
                    // A callee's jump through an import slot is a call of
                    // the import, under the convention; any other indirect
                    // jump (a switch) may keep RAX.
                    FlowControl::IndirectBranch if mode == Mode::Callee => {
                        if !(instruction.op0_kind() == OpKind::Memory
                            && instruction.memory_base() == Register::RIP)
                        {
                            outcome.keeps = true;
                        }
                        break;
                    }
                    FlowControl::IndirectBranch
                    | FlowControl::Interrupt
                    | FlowControl::XbeginXabortXend => return None,
                }
            }
        }
        Some(outcome)
    }
}

/// How deep the walk follows direct calls of the image's own code.
const MAX_CALL_DEPTH: usize = 2;
/// Instructions followed after one call site for RDX alone, on all paths
/// together (`CallerIndex::second_result`): such a walk goes on past a
/// callee that may keep RDX, so it is given more than [`MAX_STEPS`].
pub const MAX_SECOND_STEPS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The code after a call of the function.
    Caller,
    /// The body of a function that code calls.
    Callee,
}

/// What a walk found, when it found no read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// A path of a callee's body returns with RAX as it found it.
    pub keeps: bool,
    /// A path of a caller returns, with RAX overwritten, while XMM0 or ST0
    /// may still hold what the function left there: a caller returning a
    /// floating-point value would hand the function's on.
    pub float_handed_on: bool,
    /// A path of a caller reaches a call while XMM0 or XMM1 may still hold
    /// what the function left there, and the callee may take it as an
    /// argument (`CallerIndex::float_taker`).
    pub float_reaches_call: bool,
    /// Such a path reaches code of the image whose body reads the
    /// register first.
    pub float_read: bool,
    /// The callees such a path reaches that a prototype may speak for.
    pub float_callees: SiteCallees,
    /// A path of a caller reaches a call while RDX may still hold what the
    /// function left there.
    pub second_reaches_call: bool,
}

/// The imports one walk reaches with a result register untouched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SiteCallees {
    len: u8,
    held: [ReachedCallee; MAX_SITE_CALLEES],
}

/// Imports one walk lists; a walk that reaches more answers that the
/// register may be taken.
const MAX_SITE_CALLEES: usize = 8;

impl SiteCallees {
    /// Adds `callee`; `false` when there is no room for another.
    fn push(&mut self, callee: ReachedCallee) -> bool {
        if self.as_slice().contains(&callee) {
            return true;
        }
        let Some(slot) = self.held.get_mut(self.len as usize) else {
            return false;
        };
        *slot = callee;
        self.len += 1;
        true
    }

    pub fn as_slice(&self) -> &[ReachedCallee] {
        &self.held[..self.len as usize]
    }
}

/// What the callee of a call reached with a floating-point result register
/// untouched may do with it.
enum Taker {
    /// Its body, code of the image, writes the register or returns first.
    No,
    /// Its prototype says, when it is known ([`takes_float`]).
    Listed(ReachedCallee),
    /// Its body, code of the image, reads the register first.
    Reads,
    /// It may read it: nothing is known of it.
    May,
}

/// `CallerIndex::callee_reads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    No,
    Unknown,
    Reads,
}

/// Answers kept in `CallerIndex::readers`.
const MAX_KNOWN_READERS: usize = 4096;

/// Bytes one instruction the code scan reads spans at most (`movabs`).
const SCAN_SPAN: usize = 10;

/// The scan of a [`CallerIndex`]'s executable bytes (see the module
/// documentation), fed a piece of a segment at a time.
struct CodeScan {
    checked: bool,
    chains: bool,
    /// The extent of each executable segment.
    ranges: Vec<Range<u64>>,
    /// Readable non-executable data segment extents (for aligned static vtable
    /// array `lea` collection; dropped after `finish_build`).
    data_ranges: Vec<Range<u64>>,
    /// Code at a fixed address below 4 GiB may name an address in a 32-bit
    /// immediate (`mov edi, offset f`, `push offset f`).
    absolute32: bool,
    calls: Sites,
    jumps: Sites,
    tail_jumps: Sites,
    taken: Vec<u64>,
    sites: DataSites,
}

impl CodeScan {
    /// A scan of the code at `ranges`; `lowest` is the lowest mapped
    /// address of the image.
    fn new(ranges: Vec<Range<u64>>, data_ranges: Vec<Range<u64>>, lowest: u64) -> Self {
        let highest = ranges.iter().map(|range| range.end).max().unwrap_or(0);
        let base = ranges.iter().map(|range| range.start).min().unwrap_or(0);
        Self {
            absolute32: lowest >= 0x10000 && highest <= u64::from(u32::MAX),
            checked: true,
            chains: false,
            calls: Sites::for_code(base, highest),
            jumps: Sites::for_code(base, highest),
            tail_jumps: Sites::for_code(base, highest),
            taken: Vec::new(),
            sites: DataSites::default(),
            ranges,
            data_ranges,
        }
    }

    /// Scan the instructions that start in `bytes[..limit]`, where
    /// `bytes[0]` is at `start`: `bytes` holds what follows them up to
    /// [`SCAN_SPAN`] bytes on, or up to the end of their segment.
    fn piece(&mut self, bytes: &[u8], start: u64, limit: usize) {
        let Self {
            ranges,
            data_ranges,
            checked,
            chains,
            absolute32,
            calls,
            jumps,
            tail_jumps,
            taken,
            sites,
        } = self;
        let absolute32 = *absolute32;
        let executable = |address: u64| ranges.iter().any(|range| range.contains(&address));
        let in_data = |address: u64| data_ranges.iter().any(|range| range.contains(&address));
        let at = |offset: usize| start.wrapping_add(offset as u64);
        let rel32 = |offset: usize| -> Option<i64> {
            Some(i64::from(i32::from_le_bytes(
                bytes.get(offset..offset + 4)?.try_into().ok()?,
            )))
        };
        for offset in 0..limit.min(bytes.len()) {
            let byte = bytes[offset];
            match byte {
                0xe8 | 0xe9 => {
                    if let Some(displacement) = rel32(offset + 1) {
                        let next = at(offset + 5);
                        let target = next.wrapping_add_signed(displacement);
                        if executable(target) {
                            if byte == 0xe8 {
                                calls.push(target, next);
                            } else {
                                jumps.push(target, at(offset));
                                tail_jumps.push(target, at(offset));
                            }
                        }
                    }
                }
                // Include LOOPcc and J*CXZ in the exclusion index only.
                // Scanning at E3 also covers 67 E3, with the same end PC.
                0xeb | 0x70..=0x7f | 0xe0..=0xe3 if *checked || !(0xe0..=0xe3).contains(&byte) => {
                    if let Some(&displacement) = bytes.get(offset + 1) {
                        let target =
                            at(offset + 2).wrapping_add_signed(i64::from(displacement as i8));
                        if executable(target) {
                            jumps.push(target, at(offset));
                        }
                    }
                }
                0x0f => {
                    if let Some(0x80..=0x8f) = bytes.get(offset + 1)
                        && let Some(displacement) = rel32(offset + 2)
                    {
                        let target = at(offset + 6).wrapping_add_signed(displacement);
                        if executable(target) {
                            jumps.push(target, at(offset));
                        }
                    }
                }
                0xff if bytes.get(offset + 1) == Some(&0x15) => {
                    if sites.calls.len() < MAX_POSITIVE_SITES * MAX_CALL_SITES
                        && let Some(d) = rel32(offset + 2)
                        && in_data(at(offset + 6).wrapping_add_signed(d))
                    {
                        sites.calls.push(at(offset));
                    }
                }
                0xff if *chains && bytes.get(offset + 1).is_some_and(|b| b & 0x38 == 0x10) => {
                    if sites.indirect.len() < MAX_POSITIVE_SITES * MAX_CALL_SITES {
                        sites.indirect.push(at(offset));
                    }
                }
                // `lea r, [rip + disp32]`: the only way x86-64 code
                // computes a code address relative to itself.
                0x8d => {
                    if let Some(modrm) = bytes.get(offset + 1)
                        && modrm & 0xc7 == 0x05
                        && let Some(displacement) = rel32(offset + 2)
                    {
                        let target = at(offset + 6).wrapping_add_signed(displacement);
                        if executable(target) {
                            taken.push(target);
                        } else if target % 8 == 0 && in_data(target) {
                            // `lea` with REX prefix starts at `offset - 1` when
                            // preceded by 0x40..=0x4f (standard 64-bit `lea r64, [rip+disp]`).
                            let lea_pc = if offset > 0 && matches!(bytes[offset - 1], 0x40..=0x4f) {
                                at(offset - 1)
                            } else {
                                at(offset)
                            };
                            sites.leas.push((target, lea_pc));
                        }
                    }
                }
                // `movabs r64, imm64`.
                0x48..=0x4f => {
                    if let Some(0xb8..=0xbf) = bytes.get(offset + 1)
                        && let Some(value) = bytes.get(offset + 2..offset + SCAN_SPAN)
                    {
                        let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                        if executable(value) {
                            taken.push(value);
                        }
                    }
                }
                _ => {}
            }
            if absolute32 && let Some(value) = bytes.get(offset..offset + 4) {
                let value = u64::from(u32::from_le_bytes(value.try_into().expect("four bytes")));
                if executable(value) {
                    taken.push(value);
                }
            }
        }
    }

    /// Scan the next `chunk` of a segment, read in pieces: `pending` holds
    /// the bytes read but not scanned yet, the first of them at `*at`, and
    /// starts empty at the segment's start. An instruction the scan reads
    /// spans at most [`SCAN_SPAN`] bytes, so until the `last` piece the last
    /// `SCAN_SPAN - 1` bytes wait for the next one: the result is that of
    /// [`CodeScan::piece`] over the whole segment.
    fn stream(&mut self, pending: &mut Vec<u8>, at: &mut u64, chunk: &[u8], last: bool) {
        pending.extend_from_slice(chunk);
        let limit = if last {
            pending.len()
        } else {
            pending.len().saturating_sub(SCAN_SPAN - 1)
        };
        self.piece(pending, *at, limit);
        pending.drain(..limit);
        *at = at.wrapping_add(limit as u64);
    }

    /// The index of what was scanned, reading its bytes from `code`.
    fn into_index(self, code: Code) -> (CallerIndex, DataSites) {
        let Self {
            mut calls,
            mut jumps,
            mut tail_jumps,
            taken,
            sites,
            ..
        } = self;
        calls.finish();
        jumps.finish();
        tail_jumps.finish();
        // Every row of `tail_jumps` is a row of `jumps`, and both are
        // sorted: each is found by one walk along `jumps`.
        let mut bits = vec![0u64; jumps.all().len().div_ceil(64)];
        {
            let mut rows = jumps.all().iter().enumerate();
            for tail in tail_jumps.all().iter() {
                for (row, jump) in rows.by_ref() {
                    if jump == tail {
                        bits[row / 64] |= 1 << (row % 64);
                        break;
                    }
                }
            }
        }
        drop(tail_jumps);
        (
            CallerIndex {
                strict: false,
                checked: self.checked,
                stack_growth: [None; 2],
                code,
                calls,
                jumps,
                tail_jumps: bits,
                readers: Mutex::default(),
                taken,
                arm32: None,
                functions: Vec::new(),
                functions_from_go: false,
                vtable_rdx_reads: Vec::new(),
                vtable_rdx_past_branch_reads: Vec::new(),
                slot_rdx_reads: Vec::new(),
                chain_rdx_reads: Vec::new(),
            },
            sites,
        )
    }
}

/// The rows of a sorted `(target, site)` list whose target is `entry`.
/// The extent of each executable segment of `code`.
fn code_ranges(code: &[(u64, Vec<u8>)]) -> Vec<Range<u64>> {
    code.iter()
        .map(|(start, bytes)| *start..start.saturating_add(bytes.len() as u64))
        .collect()
}

/// Scan the data segment at `index` of `image` for the addresses it may
/// take (see [`CallerIndex::scan`]), reading it in pieces; `None` when a
/// read fails.
fn scan_data_segment(
    image: &Image,
    index: usize,
    pe: Option<&PeLayout>,
    executable: &dyn Fn(u64) -> bool,
    taken: &mut Vec<u64>,
) -> Option<()> {
    let segment = image.info.segments.get(index)?;
    let backed = segment.file_size.min(segment.memory_size);
    let mut words = DataWords::new(segment.address, pe);
    let mut read = 0u64;
    while read < backed {
        let want = (backed - read).min(64 * 1024) as usize;
        let chunk = image.read_data_chunk(index, read, want).ok()?;
        if chunk.is_empty() {
            break;
        }
        read += chunk.len() as u64;
        words.feed(&chunk, executable, taken);
    }
    words.finish(executable, taken);
    Some(())
}

/// The words of one data segment, scanned as its bytes arrive: at every
/// offset that is a multiple of four, the 64-bit value there (when eight
/// bytes remain) and, in a PE image outside its exception directory, the
/// relative address there, each kept when it falls in the code.
struct DataWords<'a> {
    start: u64,
    pe: Option<&'a PeLayout>,
    /// The offset in the segment of the first word not scanned yet.
    offset: u64,
    /// The bytes from `offset` on that have arrived: fewer than eight once
    /// a piece is scanned.
    pending: Vec<u8>,
}

impl<'a> DataWords<'a> {
    fn new(start: u64, pe: Option<&'a PeLayout>) -> Self {
        Self {
            start,
            pe,
            offset: 0,
            pending: Vec::new(),
        }
    }

    /// Scan the words of the next `bytes` of the segment whose eight bytes
    /// have all arrived.
    fn feed(&mut self, bytes: &[u8], executable: &dyn Fn(u64) -> bool, taken: &mut Vec<u64>) {
        if self.pending.is_empty() {
            let done = self.words(bytes, false, executable, taken);
            self.pending.extend_from_slice(&bytes[done..]);
        } else {
            let mut pending = std::mem::take(&mut self.pending);
            pending.extend_from_slice(bytes);
            let done = self.words(&pending, false, executable, taken);
            pending.drain(..done);
            self.pending = pending;
        }
    }

    /// Scan the words left at the end of the segment.
    fn finish(mut self, executable: &dyn Fn(u64) -> bool, taken: &mut Vec<u64>) {
        let pending = std::mem::take(&mut self.pending);
        self.words(&pending, true, executable, taken);
    }

    /// Scan the words of `bytes`, which start at `offset`: those with eight
    /// bytes in it, or at the `end` of the segment every word with four.
    /// Returns the bytes scanned past.
    fn words(
        &mut self,
        bytes: &[u8],
        end: bool,
        executable: &dyn Fn(u64) -> bool,
        taken: &mut Vec<u64>,
    ) -> usize {
        let mut at = 0usize;
        while at + 4 <= bytes.len() && (end || at + 8 <= bytes.len()) {
            let address = self.start.wrapping_add(self.offset + at as u64);
            if let Some(value) = bytes.get(at..at + 8) {
                let value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                if executable(value) {
                    taken.push(value);
                }
            }
            if let Some(pe) = self.pe
                && !pe
                    .exception_directory
                    .as_ref()
                    .is_some_and(|directory| directory.contains(&address))
            {
                let rva = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
                let value = pe.image_base.wrapping_add(u64::from(rva));
                if executable(value) {
                    taken.push(value);
                }
            }
            at += 4;
        }
        self.offset += at as u64;
        at
    }
}

fn targeted(rows: &[(u64, u64)], entry: u64) -> &[(u64, u64)] {
    let from = rows.partition_point(|&(target, _)| target < entry);
    let to = rows.partition_point(|&(target, _)| target <= entry);
    &rows[from..to]
}

fn near_target(instruction: &Instruction) -> Option<u64> {
    matches!(
        instruction.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
    .then(|| instruction.near_branch_target())
}

/// The registers a result may be returned in, as bits of the walk's live
/// set: RAX, RDX (the high half of a 128-bit result), XMM0 and XMM1 (a
/// floating-point or vector result), and ST0 (a `long double`).
const RAX: u8 = 1;
const RDX: u8 = 2;
const XMM0: u8 = 4;
const XMM1: u8 = 8;
const ST0: u8 = 16;
const LIVE_ALL: u8 = RAX | RDX | XMM0 | XMM1 | ST0;
/// Beside the live registers of a caller's walk: AL is zero, on the path
/// the walk took.
const AL_ZERO: u8 = 128;
/// AL is one, likewise. Under System V AMD64 AL at a variadic call bounds
/// the vector registers the call passes: zero passes none, one passes XMM0
/// alone. The walk follows XMM0 and XMM1 only, so a larger count says no
/// more of them than an unknown one and is not kept.
const AL_ONE: u8 = 64;
const AL_KNOWN: u8 = AL_ZERO | AL_ONE;

/// `live` after `instruction`, for [`AL_ZERO`]: set by an instruction that
/// zeroes AL (`xor eax, eax`, `sub eax, eax`, `mov eax, 0` and their
/// other widths), and for [`AL_ONE`]: set by `mov eax, 1` and its other
/// widths. [`step`] has cleared both for any write of RAX.
fn al_after(instruction: &Instruction, live: u8) -> u8 {
    let rax = |register: Register| {
        register != Register::None
            && register.full_register() == Register::RAX
            && register != Register::AH
    };
    let immediate = instruction.mnemonic() == Mnemonic::Mov
        && instruction.op0_kind() == OpKind::Register
        && rax(instruction.op0_register())
        && matches!(
            instruction.op1_kind(),
            OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate32to64
        );
    if immediate && instruction.immediate(1) == 1 {
        return live | AL_ONE;
    }
    let zeroes = match instruction.mnemonic() {
        Mnemonic::Xor | Mnemonic::Sub => {
            instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register() == instruction.op1_register()
                && rax(instruction.op0_register())
        }
        Mnemonic::Mov => immediate && instruction.immediate(1) == 0,
        _ => false,
    };
    if zeroes { live | AL_ZERO } else { live }
}

/// `movaps [memory], xmmN` and the other whole-register stores of a
/// vector register: the register number.
fn saved_vector(instruction: &Instruction) -> Option<usize> {
    (matches!(
        instruction.mnemonic(),
        Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
    ) && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Memory
        && instruction.op1_kind() == OpKind::Register
        && instruction.op1_register().is_xmm())
    .then(|| instruction.op1_register().number())
}

/// A save of a vector argument register (XMM0 to XMM7).
fn saves_vector(instruction: &Instruction) -> bool {
    saved_vector(instruction).is_some_and(|number| number < 8)
}

/// A save of one of them a call with AL one does not pass (XMM1 to XMM7).
fn saves_unpassed_vector(instruction: &Instruction) -> bool {
    saved_vector(instruction).is_some_and(|number| (1..8).contains(&number))
}

/// Go ABIInternal AMD64 result register bits: RAX, XMM0, ST0, plus the eight
/// secondary integer return registers (RBX, RCX, RDI, RSI, R8..R11). RDX is
/// the closure context register, never a return register.
const GO_RAX: u16 = 1 << 0;
const GO_XMM0: u16 = 1 << 1;
const GO_ST0: u16 = 1 << 2;
const GO_RBX: u16 = 1 << 3;
const GO_RCX: u16 = 1 << 4;
const GO_RDI: u16 = 1 << 5;
const GO_RSI: u16 = 1 << 6;
const GO_R8: u16 = 1 << 7;
const GO_R9: u16 = 1 << 8;
const GO_R10: u16 = 1 << 9;
const GO_R11: u16 = 1 << 10;
const GO_INT_ALL: u16 =
    GO_RAX | GO_RBX | GO_RCX | GO_RDI | GO_RSI | GO_R8 | GO_R9 | GO_R10 | GO_R11;
const GO_LIVE_ALL: u16 = GO_INT_ALL | GO_XMM0 | GO_ST0;

fn go_result_bit(register: Register) -> u16 {
    if register.is_st() {
        return GO_ST0;
    }
    match register.full_register() {
        Register::RAX => GO_RAX,
        Register::ZMM0 => GO_XMM0,
        Register::RBX => GO_RBX,
        Register::RCX => GO_RCX,
        Register::RDI => GO_RDI,
        Register::RSI => GO_RSI,
        Register::R8 => GO_R8,
        Register::R9 => GO_R9,
        Register::R10 => GO_R10,
        Register::R11 => GO_R11,
        _ => 0,
    }
}

fn go_overwritten_bit(register: Register) -> u16 {
    match register {
        Register::RAX | Register::EAX => GO_RAX,
        Register::XMM0 | Register::YMM0 | Register::ZMM0 => GO_XMM0,
        Register::RBX | Register::EBX => GO_RBX,
        Register::RCX | Register::ECX => GO_RCX,
        Register::RDI | Register::EDI => GO_RDI,
        Register::RSI | Register::ESI => GO_RSI,
        Register::R8 | Register::R8D => GO_R8,
        Register::R9 | Register::R9D => GO_R9,
        Register::R10 | Register::R10D => GO_R10,
        Register::R11 | Register::R11D => GO_R11,
        _ => 0,
    }
}

fn step_go(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
    live: u16,
) -> Option<u16> {
    let mnemonic = instruction.mnemonic();
    if matches!(mnemonic, Mnemonic::Nop) {
        return Some(live);
    }
    if matches!(
        mnemonic,
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into
    ) {
        return None;
    }
    let info = factory.info(instruction);
    let mut after = live;
    for used in info.used_registers() {
        if go_result_bit(used.register()) & live == 0 {
            continue;
        }
        match used.access() {
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                return None;
            }
            OpAccess::Write => after &= !go_overwritten_bit(used.register()),
            _ => {}
        }
    }
    Some(after)
}

/// The bit of a register the walk follows.
fn result_bit(register: Register) -> u8 {
    if register.is_st() {
        return ST0;
    }
    match register.full_register() {
        Register::RAX => RAX,
        Register::RDX => RDX,
        Register::ZMM0 => XMM0,
        Register::ZMM1 => XMM1,
        _ => 0,
    }
}

/// The bit a write of `register` clears: a write of the whole register, or
/// of its low 32 bits (which zero the rest), or of a whole vector register.
fn overwritten_bit(register: Register) -> u8 {
    match register {
        Register::RAX | Register::EAX => RAX,
        Register::RDX | Register::EDX => RDX,
        Register::XMM0 | Register::YMM0 | Register::ZMM0 => XMM0,
        Register::XMM1 | Register::YMM1 | Register::ZMM1 => XMM1,
        _ => 0,
    }
}

/// The calls the code after the calls of one function reaches with RDX
/// untouched ([`CallerIndex::second_result_with_calls`]).
#[derive(Default)]
struct Reached {
    calls: Vec<super::pair_results::ReachedCall>,
    /// A call through a register or a computed address is reached, or
    /// more calls than are listed.
    unresolved: bool,
    /// What the bodies of the image's own callees do with RDX.
    reads: HashMap<u64, Option<bool>>,
}

/// Reached calls kept while the callers of one function are followed; the
/// answer lists `pair_results::MAX_REACHED_CALLS` of them.
const MAX_REACHED: usize = 64;

/// What the code after a call does with RDX ([`CallerIndex::second_result`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdxUse {
    Read,
    Overwritten,
    Unknown,
}

/// Generation 7 extension of [`RdxUse`] distinguishing a dominated read from a
/// read reached past a non-dominated branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdxUsePrecise {
    Read,
    ReadPastBranch,
    Overwritten,
    Unknown,
}

/// What one instruction does with RDX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RdxAccess {
    /// It reads the register's value.
    Read,
    /// It writes RDX or EDX (which zeroes the rest) without reading it.
    Write,
    /// It may read it (a conditional read, a system call).
    Unknown,
    /// It does neither, or writes only part of it.
    None,
}

/// [`RdxAccess`] of one instruction. A zeroing idiom (`xor edx, edx`,
/// `sub edx, edx`), `sbb edx, edx`, `or rdx, -1` and `and edx, 0` give a
/// value that does not depend on RDX: a write. A write of part of RDX
/// (`setg dl`, `mov dx, ax`) is unknown: a later read of the whole register
/// may use only the part written, as `setg dl; or eax, edx; mov [m], al`
/// does.
fn rdx_access(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> RdxAccess {
    rdx_access_under(factory, instruction, false)
}

fn rdx_access_under(
    factory: &mut InstructionInfoFactory,
    instruction: &Instruction,
    checked: bool,
) -> RdxAccess {
    let mnemonic = instruction.mnemonic();
    if matches!(mnemonic, Mnemonic::Nop) {
        return RdxAccess::None;
    }
    if matches!(
        mnemonic,
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into
    ) {
        return RdxAccess::Unknown;
    }
    if matches!(mnemonic, Mnemonic::Xor | Mnemonic::Sub | Mnemonic::Sbb)
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register() == instruction.op1_register()
        && instruction.op0_register().full_register() == Register::RDX
    {
        return match instruction.op0_register() {
            Register::RDX | Register::EDX => RdxAccess::Write,
            _ if checked => RdxAccess::Unknown,
            _ => RdxAccess::None,
        };
    }
    if matches!(mnemonic, Mnemonic::Or | Mnemonic::And)
        && instruction.op_count() == 2
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().full_register() == Register::RDX
        && matches!(
            instruction.op1_kind(),
            OpKind::Immediate8
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        )
    {
        let register = instruction.op0_register();
        let ones = match register {
            Register::RDX => u64::MAX,
            Register::EDX => u64::from(u32::MAX),
            _ => 0,
        };
        let immediate = instruction.immediate(1) & if ones == 0 { 0 } else { ones };
        let constant = match mnemonic {
            Mnemonic::Or => ones != 0 && immediate == ones,
            _ => ones != 0 && immediate == 0,
        };
        if constant {
            return RdxAccess::Write;
        }
    }
    let info = factory.info(instruction);
    let (mut read, mut maybe, mut written, mut part) = (false, false, false, false);
    for used in info.used_registers() {
        if used.register().full_register() != Register::RDX {
            continue;
        }
        match used.access() {
            OpAccess::Read | OpAccess::ReadWrite | OpAccess::ReadCondWrite => read = true,
            OpAccess::CondRead => maybe = true,
            OpAccess::Write => {
                let whole = matches!(used.register(), Register::RDX | Register::EDX);
                written |= whole;
                part |= !whole;
            }
            OpAccess::CondWrite => part = true,
            _ => {}
        }
    }
    if part && !read {
        return RdxAccess::Unknown;
    }
    if read {
        RdxAccess::Read
    } else if maybe {
        RdxAccess::Unknown
    } else if written {
        RdxAccess::Write
    } else {
        RdxAccess::None
    }
}

/// The result registers still live after one instruction; `None` when it
/// reads one of them, or may.
fn step(factory: &mut InstructionInfoFactory, instruction: &Instruction, live: u8) -> Option<u8> {
    let mnemonic = instruction.mnemonic();
    // A `nop` with a memory operand accesses nothing.
    if matches!(mnemonic, Mnemonic::Nop) {
        return Some(live);
    }
    // The system call number is in RAX; whatever `syscall` reads, it is a
    // use.
    if matches!(
        mnemonic,
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into
    ) {
        return None;
    }
    let info = factory.info(instruction);
    let mut after = live;
    for used in info.used_registers() {
        // A write of RAX ends what is known of AL (`AL_ZERO`, which
        // `al_after` sets again for an instruction that zeroes it).
        if live & AL_KNOWN != 0
            && used.register().full_register() == Register::RAX
            && !matches!(
                used.access(),
                OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess | OpAccess::None
            )
        {
            after &= !AL_KNOWN;
        }
        if result_bit(used.register()) & live == 0 {
            continue;
        }
        match used.access() {
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                return None;
            }
            OpAccess::Write => after &= !overwritten_bit(used.register()),
            _ => {}
        }
    }
    Some(after)
}

/// For partial native listings only. Suppress the scalar observation at
/// ordinary exits, leaving the instructions that produced it in the body.
/// A second bank or an unknown exit makes even the display ambiguous.
pub(super) fn omit_uncertain_scalar(function: &mut Function) -> bool {
    let mut scalar = false;
    let mut forwarded = false;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                // An untouched vector register can still be present in
                // the IR. Only an observed lane can compete with RAX.
                if values.iter().any(|(loc, _)| {
                    matches!(loc, RetLoc::Second(_))
                        || (matches!(loc, RetLoc::Vector(_))
                            && function.float_passthrough_lane.is_some())
                }) {
                    return false;
                }
                match super::emit::returned_at(function, values) {
                    Some((RetLoc::Integer(_), _)) => scalar = true,
                    Some(_) => return false,
                    None => {}
                }
            }
            // The emitter obtains a tail call's return type from the
            // summary, even when the function has no local RET.
            Terminator::TailCall { .. } => forwarded = true,
            Terminator::Unrecovered { .. } => return false,
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return false,
            _ => {}
        }
    }
    if scalar {
        for block in &mut function.blocks {
            if let Terminator::Return { values, .. } = &mut block.term {
                values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_)));
            }
        }
        function.recount();
    }
    scalar || forwarded
}

/// The layer's change to a built function, before it is summarised:
/// when every caller in the image ignores the function's result
/// (`CalleeSource::unread_result`), its returns show no value. Returns the
/// evidence when it applied; nothing changes otherwise. `view` is what the
/// profile reads of the callers' evidence ([`UnreadView`]).
///
/// A function some return of which shows no value already, and whose tail
/// calls (if any) are its only other exits, is left to the layers before.
/// So is a function whose own prototype the image documents.
#[allow(clippy::too_many_arguments)]
pub(crate) fn forget_unread_result(
    ir: &FunctionIr,
    function: &mut Function,
    callees: &dyn CalleeSource,
    profile: &super::profile::SemanticProfile,
    pair_plan: Option<&super::pair_results::Plan>,
    float_kept: Option<&[super::xmm_results::Hidden]>,
) -> Option<UnreadResult> {
    let handed_on = profile.has_source_structure();
    let call_boundaries = profile.has_call_boundaries();
    let go_return_recovery = profile.has_return_recovery();
    let strict = profile.strict_returns();
    if strict
        && pair_plan.is_some_and(|plan| plan.evidence != super::pair_results::Evidence::Unknown)
    {
        return None;
    }
    let mut shows = false;
    let mut shows_pair = false;
    let mut shows_vector = false;
    for block in &function.blocks {
        match &block.term {
            Terminator::Return { values, .. } => {
                shows |= super::emit::returned(function, values).is_some();
                shows_vector |= values
                    .iter()
                    .any(|(loc, _)| matches!(loc, RetLoc::Vector(_)));
                shows_pair |= values
                    .iter()
                    .any(|(loc, _)| matches!(loc, RetLoc::Second(_)));
            }
            Terminator::TailCall { .. } => shows = true,
            // An exit the function does not recover may return anything.
            Terminator::Unrecovered { .. } => return None,
            Terminator::IndirectJump { targets, .. } if targets.is_empty() => return None,
            _ => {}
        }
    }
    if !shows
        || callees
            .prototype(&Callee::Address(function.entry))
            .is_some()
    {
        return None;
    }
    // Under the source-structure layer a caller that returns the result to
    // callers that all ignore it does not read it either.
    // The handed-on answer holds whenever the plain one does; a source that
    // gives only the plain one keeps it.
    let use_go_unread = go_return_recovery
        && callees.go_compiled_entry(function.entry)
        && callees.go_return(function.entry).is_none();
    let queries = super::callees::ResultQueries::new(callees, profile);
    let proofs = queries.source(strict);
    let view = profile.unread_view();
    let answer = |view: UnreadView| {
        if handed_on {
            unread_result_handed_on_for(callees, function.entry, view)
                .or_else(|| unread_result_for(callees, function.entry, view))
        } else {
            unread_result_for(callees, function.entry, view)
        }
    };
    let unread = if !strict && view != UnreadView::default() {
        answer(view.without_float_calls())?
    } else if use_go_unread {
        proofs.unread_result_go(function.entry, strict)?
    } else if handed_on {
        proofs
            .unread_result_handed_on(function.entry, strict)
            .or_else(|| proofs.unread_result(function.entry, strict))?
    } else {
        proofs.unread_result(function.entry, strict)?
    };
    // The call-boundaries layer: a function the image exports, or one a
    // caller that exports itself hands the result on to, has callers the
    // image does not show.
    if strict
        && (callees.exported_entry(function.entry)
            || unread
                .handed_on
                .iter()
                .any(|&pc| callees.exported_entry(pc))
            || shows_pair)
    {
        return None;
    }
    if !strict
        && call_boundaries
        && (called_outside_with(callees, function.entry, &unread.handed_on, use_go_unread)
            || (shows_pair && rdx_forwarded_outside(callees, function.entry)))
    {
        return None;
    }
    // A Cortex-M exception handler's evidence is read from IR schema 61
    // (row 85, sweep v134) only, as AAPCS32 is.
    if unread.vector.is_some() && ir.schema_version < crate::ir::ARM32_INDIRECT_IR_SCHEMA_VERSION {
        return None;
    }
    // A caller that returns while XMM0 or ST0 still hold what the function
    // left there would hand on a floating-point result the function made.
    if strict {
        if unread.float_handed_on && (shows_vector || writes_float_result(ir)) {
            return None;
        }
    } else {
        let left = (view.float_calls && writes_float_result(ir))
            .then(|| float_left(ir, function, float_kept));
        if left == Some(FloatLeft::BesideAResult) {
            for block in &mut function.blocks {
                if let Terminator::Return { values, .. } = &mut block.term {
                    values.retain(|(loc, _)| !matches!(loc, RetLoc::Vector(_)));
                }
            }
            return None;
        }
        if writes_float_result(ir)
            && (unread.float_handed_on
                || (view.float_calls
                    && match left.unwrap_or(FloatLeft::Value) {
                        FloatLeft::Nothing => false,
                        FloatLeft::BesideAResult => true,
                        FloatLeft::Cleared => answer(view).is_none_or(|reaching| {
                            float_reaches_a_reader(callees, &reaching.reached_calls.visible(view))
                        }),
                        FloatLeft::Value => answer(view).is_none_or(|reaching| {
                            float_reaches_a_taker(callees, &reaching.reached_calls.visible(view))
                        }),
                    }))
        {
            return None;
        }
        // From semantic profile bit 92: a caller that reaches a call with RDX
        // untouched may pass on the second half of a pair, which the
        // pair-results layer shows (or reports) at the returns: the first half
    }
    // A jump to the entry must be the function's own.
    if shows_pair && unread.reached_calls.visible(view).second {
        return None;
    }
    if !unread
        .jumps
        .iter()
        .all(|jump| function.insns.iter().any(|i| i.address == *jump))
    {
        return None;
    }
    for block in &mut function.blocks {
        if let Terminator::Return { values, .. } = &mut block.term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Vector(_)));
        }
    }
    function.recount();
    Some(UnreadResult::clone(&unread))
}

/// The call-boundaries layer (`stack_arguments`): whether a table the
/// loader reads exports the function at `entry`, or one of the functions
/// that hand its result on to their own callers (`handed_on`), to other
/// modules. Their callers outside the image may read the result, so the
/// call sites the image shows are not evidence that it is unread.
pub(crate) fn called_outside(callees: &dyn CalleeSource, entry: u64, handed_on: &[u64]) -> bool {
    called_outside_with(callees, entry, handed_on, false)
}

pub(crate) fn called_outside_with(
    callees: &dyn CalleeSource,
    entry: u64,
    handed_on: &[u64],
    go_return_recovery: bool,
) -> bool {
    let mut remaining = MAX_EXPORT_CHECKS;
    callees.exported_entry(entry)
        || exported_above(
            callees,
            handed_on,
            RAX,
            MAX_HANDED_ON_DEPTH,
            &mut remaining,
            go_return_recovery,
        )
}

const RDX_FORWARDING: SecondResultView = SecondResultView {
    strict: false,
    extended_search: false,
    call_boundaries: true,
    past_branches: false,
    extensions: false,
    call_reads: false,
    x64_precision: false,
    rdx_calls: false,
};

/// The ordinary unread-result walk follows RAX. A caller can replace
/// just that half and still hand RDX on to an export or another reader.
pub(crate) fn rdx_forwarded_outside(callees: &dyn CalleeSource, entry: u64) -> bool {
    let mut remaining = MAX_EXPORT_CHECKS;
    matches!(
        callees.second_result(entry, RDX_FORWARDING).as_deref(),
        Some(SecondResult::Forwarded { callers })
            if exported_above(callees, callers, RDX, MAX_HANDED_ON_DEPTH, &mut remaining, false)
    )
}

/// Bound the total fan-out as well as the length of a forwarding chain.
const MAX_EXPORT_CHECKS: usize = MAX_CALL_SITES * MAX_HANDED_ON_DEPTH;

/// Follow the cached answers under bit 52 only. Keeping each answer's
/// direct callers intact preserves earlier profiles' evidence and text.
/// At a limit, keep the possible result.
fn exported_above(
    callees: &dyn CalleeSource,
    callers: &[u64],
    register: u8,
    depth: usize,
    remaining: &mut usize,
    go_return_recovery: bool,
) -> bool {
    callers.iter().any(|&caller| {
        if depth == 0 || *remaining == 0 || callees.exported_entry(caller) {
            return true;
        }
        *remaining -= 1;
        let mut above = |next: &[u64]| {
            exported_above(
                callees,
                next,
                register,
                depth - 1,
                remaining,
                go_return_recovery,
            )
        };
        if register == RDX {
            match callees.second_result(caller, RDX_FORWARDING).as_deref() {
                // A local read takes priority over any other callers
                // forwarding RDX and itself rules out ignoring the value.
                Some(SecondResult::Read { .. }) => true,
                Some(SecondResult::Forwarded { callers }) => above(callers),
                _ => false,
            }
        } else if go_return_recovery {
            if callees.go_return(caller) == Some(crate::go_pclntab::GoReturn::Void) {
                return false;
            }
            callees
                .unread_result_go(caller, false)
                .is_none_or(|answer| above(&answer.handed_on))
        } else {
            callees
                .unread_result_handed_on(caller, false)
                .is_none_or(|answer| above(&answer.handed_on))
        }
    })
}

/// Whether the floating-point layer (`xmm_results`) finds a value in the
/// floating-point return register at a return of `function`: one the text
/// shows there, or one of `kept`, the values it reports as not shown.
/// Without `kept` which values it reports is not known, and one may be.
fn float_at_a_return(function: &Function, kept: Option<&[super::xmm_results::Hidden]>) -> bool {
    function.blocks.iter().any(|block| {
        matches!(&block.term, Terminator::Return { values, .. }
            if values.iter().any(|(loc, _)| matches!(loc, RetLoc::Vector(_))))
    }) || kept.is_none_or(|kept| {
        kept.iter()
            .any(|entry| entry.kind == super::hir::IssueKind::FloatReturnNotRendered)
    })
}

/// What the function may leave in a floating-point result register for a
/// call one of its callers reaches (semantic profile bit 91).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloatLeft {
    /// No scalar: the floating-point layer finds no value at a return, and
    /// every write of the registers loads a block of memory.
    Nothing,
    /// A zero written with the registers that return nothing: a
    /// register-clearing run ends every return
    /// ([`cleared_before_returns`]), or the function is as
    /// [`FloatLeft::Nothing`] but for instructions of such runs.
    Cleared,
    /// The same zero, from runs one of which clears other general-purpose
    /// registers and leaves RAX alone: the compiler keeps a result there.
    BesideAResult,
    /// A value the function may have made.
    Value,
}

/// A function every `ret` of which ends a register-clearing run
/// ([`cleared_before_returns`]) returns with the run's zero in XMM0
/// whatever else it wrote there: a `double` it computed and stored is gone
/// by then. The run also says what the function returns: a compiler
/// clears XMM0 only in a function that returns nothing there, so what a
/// callee the function ends in by a tail call leaves in XMM0 is no result
/// of the function either.
///
/// What such a run leaves alone says as much. A compiler that clears every
/// call-used register leaves out only those the function returns a value
/// in, so a run that clears other general-purpose registers and not RAX
/// stands in a function the compiler returns a value from in RAX (a
/// `return 0` of such a function looks like a run that clears RAX too, so
/// one run that leaves it is enough). The callers that drop that value do
/// not make the function `void`: [`FloatLeft::BesideAResult`].
///
/// Otherwise every instruction of the function that writes XMM0 (YMM0,
/// ZMM0) or an x87 register is looked at. A whole-register move from
/// memory (`movups`, `movaps`, `movdqu`, `movdqa` and their VEX and EVEX
/// forms) loads sixteen bytes or more, which no compiler loads a `float`
/// or a `double` with: a compiler copies a block of memory through the
/// register. An instruction of a clearing run leaves a zero. Any other may
/// make a value, and so may a function the floating-point layer finds a
/// value at a return of ([`float_at_a_return`]).
fn float_left(
    ir: &FunctionIr,
    function: &Function,
    kept: Option<&[super::xmm_results::Hidden]>,
) -> FloatLeft {
    let runs = cleared_before_returns(ir);
    if runs.every_return {
        return if runs.keeps_rax {
            FloatLeft::BesideAResult
        } else {
            FloatLeft::Cleared
        };
    }
    let mut cleared = false;
    for insn in ir.blocks.iter().flat_map(|block| &block.instructions) {
        let Some(bytes) = crate::ir::decode_hex(insn.bytes.as_str()) else {
            return FloatLeft::Value;
        };
        if !bytes_write_float(insn.address, &bytes) || loads_block(insn.address, &bytes) {
            continue;
        }
        if !runs.clears.contains(&insn.address) {
            return FloatLeft::Value;
        }
        cleared = true;
    }
    if float_at_a_return(function, kept) {
        FloatLeft::Value
    } else if cleared {
        FloatLeft::Cleared
    } else {
        FloatLeft::Nothing
    }
}

/// What one instruction of a register-clearing run does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Clear {
    /// `xor r, r`: a general-purpose register is zero.
    General,
    /// `pxor x, x`, `xorps x, x`, `xorpd x, x` and their VEX forms: the
    /// vector register of this number is zero.
    Vector(u32),
    /// `fldz`: a zero is pushed on the x87 stack.
    X87Push,
    /// `fstp st(0)`: the top of the x87 stack is popped and stored nowhere.
    X87Pop,
}

fn clear_of(instruction: &Instruction) -> Option<Clear> {
    let same_registers = |count: u32| {
        instruction.op_count() == count
            && (0..count).all(|op| {
                instruction.op_kind(op) == OpKind::Register
                    && instruction.op_register(op) == instruction.op0_register()
            })
            && !instruction.has_op_mask()
    };
    match instruction.mnemonic() {
        Mnemonic::Xor if same_registers(2) && instruction.op0_register().is_gpr() => {
            Some(Clear::General)
        }
        Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd
            if same_registers(2) && instruction.op0_register().is_xmm() =>
        {
            Some(Clear::Vector(instruction.op0_register().number() as u32))
        }
        Mnemonic::Vpxor | Mnemonic::Vxorps | Mnemonic::Vxorpd
            if same_registers(3) && instruction.op0_register().is_vector_register() =>
        {
            Some(Clear::Vector(instruction.op0_register().number() as u32))
        }
        Mnemonic::Fldz => Some(Clear::X87Push),
        Mnemonic::Fstp
            if instruction.op_count() == 1
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == Register::ST0 =>
        {
            Some(Clear::X87Pop)
        }
        _ => None,
    }
}

/// The instructions of the function that write XMM0 or the x87 stack
/// only to clear them before a return: a compiler asked to zero the
/// registers a function may have used (GCC's `-fzero-call-used-regs`)
/// ends every return with a run of `xor r, r`, `pxor x, x` and, for the
/// x87 stack, as many `fldz` as `fstp st(0)`. It never clears a register
/// the function returns a value in, and it clears the general-purpose
/// registers before the vector ones, so a `pxor xmm0, xmm0` that makes a
/// returned `0.0` stands before the run, not in it.
///
/// A run counts when it is the instructions directly before a `ret`, one
/// after another in the image, each a clear; the x87 pushes and pops in it
/// leave the stack as deep as it was and never pop what the run did not
/// push; XMM0 is cleared in it after a general-purpose register; and a
/// vector register that returns nothing under either x86-64 convention
/// (XMM2 and up) is cleared in it too: a write no instruction can read,
/// which only clearing explains.
fn cleared_before_returns(ir: &FunctionIr) -> ClearingRuns {
    let mut instructions: Vec<(u64, Instruction)> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(|insn| {
            let bytes = crate::ir::decode_hex(insn.bytes.as_str())?;
            let mut decoder = Decoder::with_ip(64, &bytes, insn.address, DecoderOptions::NONE);
            let instruction = decoder.decode();
            (instruction.code() != iced_x86::Code::INVALID).then_some((insn.address, instruction))
        })
        .collect();
    instructions.sort_unstable_by_key(|(address, _)| *address);
    instructions.dedup_by_key(|(address, _)| *address);
    let mut clears = HashSet::new();
    let mut returns = 0usize;
    let mut cleared_returns = 0usize;
    let mut keeps_rax = false;
    for (end, (_, instruction)) in instructions.iter().enumerate() {
        if instruction.flow_control() != FlowControl::Return {
            continue;
        }
        returns += 1;
        // The clears directly before the return, last first.
        let mut start = end;
        while start > 0 {
            let (address, before) = &instructions[start - 1];
            if before.next_ip() != instructions[start].0
                || *address != before.ip()
                || clear_of(before).is_none()
            {
                break;
            }
            start -= 1;
        }
        let run = &instructions[start..end];
        let mut depth = 0usize;
        // No instruction of the run rules it out.
        let mut balanced = true;
        let mut general = false;
        let mut first = false;
        let mut unreturned = false;
        let mut rax = false;
        for (_, instruction) in run {
            match clear_of(instruction) {
                Some(Clear::General) => {
                    general = true;
                    rax |= instruction.op0_register().full_register() == Register::RAX;
                }
                // A clear of XMM0 before any general-purpose register may
                // be a returned `0.0`.
                Some(Clear::Vector(0)) if !general => balanced = false,
                Some(Clear::Vector(0)) => first = true,
                Some(Clear::Vector(1)) => {}
                Some(Clear::Vector(_)) => unreturned = true,
                Some(Clear::X87Push) => depth += 1,
                Some(Clear::X87Pop) if depth > 0 => depth -= 1,
                Some(Clear::X87Pop) | None => balanced = false,
            }
        }
        if !(balanced && depth == 0 && first && unreturned) {
            continue;
        }
        cleared_returns += 1;
        keeps_rax |= !rax;
        clears.extend(run.iter().filter_map(|(address, instruction)| {
            matches!(
                clear_of(instruction),
                Some(Clear::Vector(0) | Clear::X87Push | Clear::X87Pop)
            )
            .then_some(*address)
        }));
    }
    ClearingRuns {
        clears,
        every_return: returns > 0 && cleared_returns == returns,
        keeps_rax,
    }
}

/// The register-clearing runs of a function ([`cleared_before_returns`]).
struct ClearingRuns {
    /// The addresses of the runs' clears of XMM0 and of their x87
    /// instructions.
    clears: HashSet<u64>,
    /// Every `ret` of the function ends such a run, and there is one: at
    /// each, XMM0 holds the run's zero and the x87 stack what it held
    /// before the run.
    every_return: bool,
    /// One of the runs clears no part of RAX (each clears some
    /// general-purpose register: XMM0 is cleared after one).
    keeps_rax: bool,
}

fn loads_block(address: u64, bytes: &[u8]) -> bool {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    matches!(
        instruction.mnemonic(),
        Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movdqu
            | Mnemonic::Movdqa
            | Mnemonic::Vmovups
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu8
            | Mnemonic::Vmovdqu16
            | Mnemonic::Vmovdqu32
            | Mnemonic::Vmovdqu64
            | Mnemonic::Vmovdqa32
            | Mnemonic::Vmovdqa64
    ) && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Memory
        && !instruction.has_op_mask()
}

/// Whether an instruction of the function writes XMM0 (or YMM0, ZMM0) or
/// an x87 register: where a floating-point result is returned. An
/// instruction whose bytes do not decode counts.
pub(crate) fn writes_float_result(ir: &FunctionIr) -> bool {
    ir.blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|insn| match crate::ir::decode_hex(insn.bytes.as_str()) {
            Some(bytes) => bytes_write_float(insn.address, &bytes),
            None => true,
        })
}

/// Whether the instruction `bytes` at `address` decode to writes XMM0 (or
/// YMM0, ZMM0) or an x87 register, or push or pop the x87 stack; bytes
/// that do not decode count.
pub(crate) fn bytes_write_float(address: u64, bytes: &[u8]) -> bool {
    let mut decoder = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let instruction = decoder.decode();
    if instruction.code() == iced_x86::Code::INVALID {
        return true;
    }
    // A push or pop of the x87 stack changes ST0 without naming it.
    if instruction.fpu_stack_increment_info().increment() != 0 {
        return true;
    }
    let mut factory = InstructionInfoFactory::new();
    factory
        .info(&instruction)
        .used_registers()
        .iter()
        .any(|used| {
            let register = used.register();
            (register.is_st() || register.full_register() == Register::ZMM0)
                && matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
        })
}

#[cfg(test)]
#[path = "return_uses_tests.rs"]
mod tests;
