// Changed in the AlpaGit/zword fork. See "About this fork" in README.md.
//! Generation 8. Raw byte hits select candidates only. Unknown control
//! flow invalidates a negative proof and cannot supply a positive one.
use super::*;
mod exits;
mod operands;

pub(super) enum Follow<'a> {
    Plain,
    Native,
    Float,
    Go(&'a dyn Fn(u64) -> bool, &'a dyn Fn(u64) -> bool),
}

const EXTRA_XMM: u32 = ((1 << 14) - 1) << 11;
const GO_ALL: u32 = GO_INT_ALL as u32 | GO_XMM0 as u32 | EXTRA_XMM;

// Copy the convention down the bounded stack of direct calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Bank {
    Native,
    Go,
    Single,
}

fn go_bit(reg: Register, write: bool) -> u32 {
    let full = reg.full_register();
    if (Register::ZMM1..=Register::ZMM14).contains(&full) {
        return 1 << (11 + full.number() - 1);
    }
    u32::from(if write {
        go_overwritten_bit(reg)
    } else {
        go_result_bit(reg)
    })
}

fn advance(
    factory: &mut InstructionInfoFactory,
    ins: &Instruction,
    live: u32,
    go: bool,
) -> Option<u32> {
    if !go {
        return step(factory, ins, live.try_into().ok()?).map(u32::from);
    }
    match ins.mnemonic() {
        Mnemonic::Nop => return Some(live),
        Mnemonic::Syscall | Mnemonic::Sysenter | Mnemonic::Int | Mnemonic::Into => return None,
        _ => {}
    }
    let mut after = live;
    for u in factory.info(ins).used_registers() {
        if go_bit(u.register(), false) & live == 0 {
            continue;
        }
        match u.access() {
            OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                return None;
            }
            OpAccess::Write => after &= !go_bit(u.register(), true),
            _ => {}
        }
    }
    Some(after)
}

impl CallerIndex {
    /// A failed exhaustive proof leaves the scalar on display. A narrower
    /// observation of a discard, or a possible RDX consumer beyond a fork,
    /// should then raise a warning. Neither can prove a result or erase one.
    pub(crate) fn uncertain_result(
        &self,
        entry: u64,
        callees: &dyn CalleeSource,
    ) -> Option<crate::decompile::calls::ResultRisk> {
        use crate::decompile::calls::ResultRisk;
        if self.arm32.is_some() || self.calls.targeting(entry).is_empty() {
            return None;
        }
        // The narrow walks need a path stack, and Go reuses a map of split
        // summaries across sites. The empty buffers allocate only on demand.
        // A Go image also contains assembly routines without an ABIInternal
        // contract. Match the convention selected by forget_unread_result.
        if self.functions_from_go && callees.go_compiled_entry(entry) {
            use crate::go_pclntab::GoReturn;
            return self
                .unread_go_handed_on(
                    entry,
                    GO_LIVE_ALL,
                    &mut Vec::new(),
                    &mut FastHashMap::default(),
                    &|pc| callees.go_return(pc) == Some(GoReturn::Void),
                    &|pc| callees.go_return(pc) == Some(GoReturn::NonVoid),
                )
                .map(|_| ResultRisk::Discard);
        }
        let mut factory = InstructionInfoFactory::new();
        if self
            .calls
            .targeting(entry)
            .iter()
            .take(MAX_CALL_SITES)
            .any(|(_, next)| self.possible_second_use(next, entry, &mut factory))
        {
            return Some(ResultRisk::SecondRegister);
        }
        self.unread_handed_on_with_mask(entry, RAX, &mut Vec::new(), false)
            .map(|_| ResultRisk::Discard)
    }

    /// The caller graph may be open, for example after an indirect branch.
    /// A missing edge cannot prove a consumer impossible. Check the decoded
    /// continuation for an ambiguity only. It never supplies a Read answer.
    fn possible_second_use(
        &self,
        next: u64,
        target: u64,
        factory: &mut InstructionInfoFactory,
    ) -> bool {
        let site = next - 5;
        let Some(call) = self.decode_at(site) else {
            return false;
        };
        if call.flow_control() != FlowControl::Call
            || near_target(&call) != Some(target)
            || call.next_ip() != next
        {
            return false;
        }
        let mut at = next;
        for _ in 0..32 {
            let Some(ins) = self.decode_at(at) else {
                return false;
            };
            match rdx_access_under(factory, &ins, self.checked) {
                RdxAccess::Read => return !self.inside_instruction(site),
                RdxAccess::None => {}
                _ => return false,
            }
            if !matches!(
                ins.flow_control(),
                FlowControl::Next | FlowControl::ConditionalBranch
            ) {
                return false;
            }
            at = ins.next_ip();
        }
        false
    }

    /// Rule out byte matches inside a decoded operand. Once control flow
    /// forks, missing ownership blocks a positive proof but cannot show
    /// that an apparent reader is dead.
    fn inside_instruction(&self, site: u64) -> bool {
        let Some((mut at, _)) = self.range_bounds(site) else {
            return false;
        };
        for _ in 0..MAX_STEPS {
            if at >= site {
                break;
            }
            let Some(ins) = self.decode_at(at) else { break };
            if ins.next_ip() > site {
                return true;
            }
            if !matches!(
                ins.flow_control(),
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall
            ) {
                break;
            }
            at = ins.next_ip();
        }
        false
    }

    #[cfg(test)]
    pub(super) fn exact_vtables(
        &mut self,
        rows: &[(u64, u64)],
        leas: &[(u64, u64)],
        data: &[Range<u64>],
        immutable: impl Fn(u64) -> bool,
    ) {
        self.exact_indirect_calls(rows, leas, Vec::new(), data, immutable);
    }

    pub(super) fn exact_indirect_calls(
        &mut self,
        rows: &[(u64, u64)],
        leas: &[(u64, u64)],
        mut slots: Vec<u64>,
        data: &[Range<u64>],
        immutable: impl Fn(u64) -> bool,
    ) {
        let load = |addr: u64| -> Option<u64> {
            let end = addr.checked_add(8)?;
            if !addr.is_multiple_of(8)
                || !data.iter().any(|r| r.start <= addr && end <= r.end)
                || !immutable(addr)
            {
                return None;
            }
            let i = rows.partition_point(|&(s, _)| s < addr);
            let &(s, target) = rows.get(i)?;
            if s != addr
                || target == 0
                || (i > 0 && addr - rows[i - 1].0 < 8)
                || rows.get(i + 1).is_some_and(|r| r.0 < end)
            {
                return None;
            }
            Some(target)
        };
        // A raw FF 15 is only a candidate. Require one owned call,
        // a unique immutable relocation and a straight use before any
        // branch, other call or definition. Keep no neighbouring slots.
        let mut factory = InstructionInfoFactory::new();
        slots.retain_mut(|pc| {
            let Some((owner, call)) = self.owned(*pc) else {
                return false;
            };
            if call.flow_control() != FlowControl::IndirectCall
                || call.memory_base() != Register::RIP
                || call.segment_prefix() != Register::None
                || call.len() != 6
            {
                return false;
            }
            let Some(target) = load(call.ip_rel_memory_address()) else {
                return false;
            };
            *pc = target;
            self.function_of(target) == Some(target)
                && self.linear_use(call.next_ip(), owner, &mut factory, true) == RdxAccess::Read
        });
        slots.sort_unstable();
        slots.dedup();
        slots.shrink_to_fit();
        self.slot_rdx_reads = slots;
        // A copy is one machine word and the level of indirection.
        #[derive(Clone, Copy)]
        enum Pointer {
            Field(u64),
            Table(u64),
        }
        for &(base, pc) in leas {
            if !rows
                .get(rows.partition_point(|&(s, _)| s < base))
                .is_some_and(|r| r.0.saturating_sub(base) < 4096)
            {
                continue;
            }
            let Some((owner, lea)) = self.owned(pc) else {
                continue;
            };
            if lea.mnemonic() != Mnemonic::Lea
                || !lea.is_ip_rel_memory_operand()
                || lea.ip_rel_memory_address() != base
                || !lea.op0_register().is_gpr64()
            {
                continue;
            }
            let mut regs = [None; 16];
            regs[lea.op0_register().number()] = Some(Pointer::Field(base));
            let mut spill = None;
            let mut at = lea.next_ip();
            // Prove only concrete loads on this straight prefix. No back
            // edge, unknown transformation or untracked store is crossed.
            for _ in 0..64 {
                if self.function_of(at) != Some(owner) || !self.jumps.targeting(at).is_empty() {
                    break;
                }
                let Some(ins) = self.decode_at(at) else {
                    break;
                };
                if self.function_of(ins.next_ip() - 1) != Some(owner)
                    || ins.memory_index() != Register::None
                    || ins.segment_prefix() != Register::None
                {
                    break;
                }
                let b = ins.memory_base();
                let d = ins.memory_displacement64();
                let reg = ins.op0_register();
                let src = ins.op1_register();
                let mem = |ptr: Pointer| match ptr {
                    Pointer::Field(p) => Some(Pointer::Table(load(p.checked_add(d)?)?)),
                    _ => None,
                };
                let call = at;
                at = ins.next_ip();
                match ins.mnemonic() {
                    Mnemonic::Nop => {}
                    Mnemonic::Mov if reg.is_gpr64() && reg != Register::RSP => {
                        regs[reg.number()] = if src.is_gpr64() {
                            regs[src.number()]
                        } else if b == Register::RSP {
                            spill.filter(|&(offset, _)| offset == d).map(|(_, ptr)| ptr)
                        } else if b.is_gpr64() {
                            regs[b.number()].and_then(mem)
                        } else {
                            None
                        };
                    }
                    Mnemonic::Mov
                        if ins.op0_kind() == OpKind::Memory
                            && src.is_gpr64()
                            && b == Register::RSP
                            && d <= 4096
                            && d.is_multiple_of(8) =>
                    {
                        spill = regs[src.number()].map(|ptr| (d, ptr));
                    }
                    Mnemonic::Call => {
                        let dest = if ins.flow_control() == FlowControl::IndirectCall
                            && b.is_gpr64()
                        {
                            let Some(Pointer::Table(table)) = regs[b.number()] else {
                                break;
                            };
                            let Some(dest) = table.checked_add(d).and_then(load) else {
                                break;
                            };
                            if self.function_of(dest) != Some(dest) {
                                break;
                            }
                            if self.linear_use(at, owner, &mut factory, false) == RdxAccess::Read {
                                // The immutable index owns a single witness per target after deduplication.
                                self.vtable_rdx_reads.push((dest, call));
                            }
                            dest
                        } else if let Some(dest) = near_target(&ins) {
                            dest
                        } else {
                            break;
                        };
                        regs.fill(None);
                        if spill.is_none() || !self.leaf_preserves_stack(dest, &mut factory) {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
        self.vtable_rdx_reads.sort_unstable();
        self.vtable_rdx_reads.dedup_by_key(|r| r.0);
    }

    fn leaf_preserves_stack(&self, mut pc: u64, factory: &mut InstructionInfoFactory) -> bool {
        let Some((start, end)) = self.range_bounds(pc) else {
            return false;
        };
        if start != pc {
            return false;
        }
        for _ in 0..32 {
            let Some(ins) = self.decode_at(pc) else {
                return false;
            };
            if ins.next_ip() > end {
                return false;
            }
            if ins.mnemonic() == Mnemonic::Ret && ins.op_count() == 0 {
                return true;
            }
            if ins.flow_control() != FlowControl::Next {
                return false;
            }
            let info = factory.info(&ins);
            if !info.used_memory().is_empty()
                || info
                    .used_registers()
                    .iter()
                    .any(|r| r.register().full_register() == Register::RSP)
            {
                return false;
            }
            pc = ins.next_ip();
        }
        false
    }

    pub(super) fn strict_second(
        &self,
        entry: u64,
        depth: usize,
        budget: &mut Option<usize>,
    ) -> Option<SecondResult> {
        let sites = self.calls.targeting(entry);
        let mut overwritten = !sites.is_empty() && sites.len() <= MAX_CALL_SITES;
        let mut factory = InstructionInfoFactory::new();
        // Generation 8 checked up to 64 per function, including wrappers.
        // Generation 9 charges every candidate to the original question.
        let limit = budget.unwrap_or(MAX_CALL_SITES);
        let mut incomplete = budget.is_some() && sites.len() > limit;
        if let Some(left) = budget {
            *left -= sites.len().min(limit);
        }
        for (_, next) in sites.iter().take(limit) {
            let Some(owner) = self.call_owner(next, entry) else {
                overwritten = false;
                continue;
            };
            match self.linear_use(next, owner, &mut factory, false) {
                RdxAccess::Read => return Some(SecondResult::Read { call: next - 5 }),
                RdxAccess::Write => {}
                _ => overwritten = false,
            }
        }
        if let Ok(i) = self
            .vtable_rdx_reads
            .binary_search_by_key(&entry, |&(f, _)| f)
        {
            return Some(SecondResult::ReadViaVtable {
                call: self.vtable_rdx_reads[i].1,
            });
        }
        if depth < 2 {
            for (_, pc) in self.tail_jumps_to(entry).take(MAX_JUMPS) {
                if let Some((owner, ins)) = self.owned(pc)
                    && owner != entry
                    && ins.flow_control() == FlowControl::UnconditionalBranch
                    && near_target(&ins) == Some(entry)
                    && ins.len() == 5
                {
                    match self.strict_second(owner, depth + 1, budget) {
                        Some(
                            result @ (SecondResult::Read { .. }
                            | SecondResult::ReadViaVtable { .. }),
                        ) => return Some(result),
                        Some(SecondResult::SearchIncomplete) => incomplete = true,
                        _ => {}
                    }
                }
            }
        }
        if incomplete {
            return Some(SecondResult::SearchIncomplete);
        }
        if depth != 0
            || !overwritten
            || self.taken.binary_search(&entry).is_ok()
            || !self.local_jumps(entry)
        {
            return None;
        }
        // The journal owns the exact sites after the index borrow ends.
        Some(SecondResult::Unread {
            calls: sites.iter().map(|(_, n)| n - 5).collect(),
            jumps: Vec::new(),
        })
    }

    pub(super) fn preserves_rdx(&self, target: u64, factory: &mut InstructionInfoFactory) -> bool {
        self.linear_use(target, target, factory, true) == RdxAccess::None
    }

    /// None means an actual RET with the input intact, never a limit.
    fn linear_use(
        &self,
        mut pc: u64,
        owner: u64,
        factory: &mut InstructionInfoFactory,
        callee: bool,
    ) -> RdxAccess {
        let Some((start, end)) = self.range_bounds(owner) else {
            return RdxAccess::Unknown;
        };
        if start != owner {
            return RdxAccess::Unknown;
        }
        for _ in 0..MAX_STEPS {
            if pc >= end || (pc != owner && !self.jumps.targeting(pc).is_empty()) {
                break;
            }
            let Some(ins) = self.decode_at(pc) else {
                break;
            };
            if ins.next_ip() > end {
                break;
            }
            match rdx_access_under(factory, &ins, self.checked) {
                RdxAccess::None => {}
                RdxAccess::Read if ins.mnemonic() == Mnemonic::Push => break,
                access => return access,
            }
            match ins.flow_control() {
                FlowControl::Next => {}
                FlowControl::Return if ins.mnemonic() == Mnemonic::Ret => return RdxAccess::None,
                FlowControl::Call if !callee => {
                    let Some(target) = near_target(&ins) else {
                        break;
                    };
                    match self.linear_use(target, target, factory, true) {
                        RdxAccess::None => {}
                        answer => return answer,
                    }
                }
                _ => break,
            }
            pc = ins.next_ip();
        }
        RdxAccess::Unknown
    }

    #[cfg(test)]
    pub(crate) fn use_strict_rules(&mut self) {
        self.strict = true;
    }

    /// The entry block and its unique straight continuation suffice. A
    /// conditional predecessor needs a feasibility proof we do not have.
    fn owned(&self, pc: u64) -> Option<(u64, Instruction)> {
        self.decode_prefix(pc, !self.checked)
    }

    // A previous call might never return. Crossing it is sound only when
    // adding obligations to a universal proof, or replaying an older plan.
    fn decode_prefix(&self, pc: u64, cross_calls: bool) -> Option<(u64, Instruction)> {
        let (owner, end) = self.range_bounds(pc)?;
        let mut at = owner;
        for _ in 0..MAX_STEPS {
            if at > pc {
                break;
            }
            let ins = self.decode_at(at)?;
            if ins.next_ip() > end {
                break;
            }
            if at == pc {
                return Some((owner, ins));
            }
            match ins.flow_control() {
                FlowControl::Next => {}
                FlowControl::Call | FlowControl::IndirectCall if cross_calls => {}
                _ => break,
            }
            at = ins.next_ip();
        }
        None
    }

    fn call_owner(&self, next: u64, target: u64) -> Option<u64> {
        let (owner, ins) = self.owned(next.checked_sub(5)?)?;
        (ins.flow_control() == FlowControl::Call
            && ins.next_ip() == next
            && near_target(&ins) == Some(target))
        .then_some(owner)
    }

    fn local_jumps(&self, entry: u64) -> bool {
        let jumps = self.jumps.targeting(entry);
        jumps.len() <= MAX_JUMPS
            && jumps.iter().all(|(_, site)| {
                self.decode_prefix(site, true).is_some_and(|(owner, ins)| {
                    owner == entry
                        && matches!(
                            ins.flow_control(),
                            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                        )
                        && near_target(&ins) == Some(entry)
                })
            })
    }

    pub(super) fn strict_unread(&self, entry: u64, follow: Follow<'_>) -> Option<UnreadResult> {
        let go = matches!(follow, Follow::Go(..));
        if self.functions_from_go != go {
            return None;
        }
        let mask = if go { GO_ALL } else { u32::from(LIVE_ALL) };
        let mut factory = InstructionInfoFactory::new();
        // These are the only owned lists needed for the recorded answer.
        let mut out = UnreadResult {
            calls: Vec::new(),
            jumps: Vec::new(),
            handed_on: Vec::new(),
            float_handed_on: false,
            vector: None,
            reached_calls: Default::default(),
        };
        let mut remaining = MAX_EXPORT_CHECKS;
        self.check_callers(
            entry,
            mask,
            &follow,
            0,
            &mut remaining,
            &mut factory,
            &mut out,
        )?;
        out.handed_on.sort_unstable();
        out.handed_on.dedup();
        Some(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn check_callers(
        &self,
        entry: u64,
        mask: u32,
        follow: &Follow<'_>,
        depth: usize,
        remaining: &mut usize,
        factory: &mut InstructionInfoFactory,
        out: &mut UnreadResult,
    ) -> Option<()> {
        let go = matches!(follow, Follow::Go(..));
        let sites = self.calls.targeting(entry);
        if depth > MAX_HANDED_ON_DEPTH
            || self.taken.binary_search(&entry).is_ok()
            || !self.local_jumps(entry)
            || sites.is_empty()
            || sites.len()
                > if go {
                    MAX_GO_CALL_SITES
                } else {
                    MAX_CALL_SITES
                }
        {
            return None;
        }
        if let Follow::Go(_, nonvoid) = follow
            && nonvoid(entry)
        {
            return None;
        }
        *remaining = remaining.checked_sub(sites.len())?;
        if depth == 0 {
            out.calls.reserve(sites.len());
        }
        for (_, next) in sites.iter() {
            let (owner, call) = self.decode_prefix(next.checked_sub(5)?, true)?;
            if call.flow_control() != FlowControl::Call
                || call.next_ip() != next
                || near_target(&call) != Some(entry)
            {
                return None;
            }
            let mut steps = MAX_STEPS;
            let bank = if go { Bank::Go } else { Bank::Native };
            let kept = self.walk_live(next, owner, mask, bank, 0, &mut steps, factory)?;
            if depth == 0 {
                out.calls.push(next - 5);
            }
            let handed = if go {
                kept
            } else {
                out.float_handed_on |= kept & u32::from(XMM0 | XMM1 | ST0) != 0;
                if matches!(follow, Follow::Float) {
                    kept
                } else {
                    kept & u32::from(RAX | RDX)
                }
            };
            if handed == 0 {
                continue;
            }
            if matches!(follow, Follow::Plain) || owner == entry {
                return None;
            }
            out.handed_on.push(owner);
            if let Follow::Go(void, nonvoid) = follow
                && void(owner)
                && !nonvoid(owner)
            {
                continue;
            }
            self.check_callers(owner, handed, follow, depth + 1, remaining, factory, out)?;
        }
        Some(())
    }

    /// Keep a relocated reader separate from the negative proofs. A
    /// caller may use the low half while killing RDX, or use integers
    /// while killing XMM0. No answer erases the entire result.
    pub(crate) fn register_proof(
        &self,
        entry: u64,
        proof: crate::decompile::calls::ResultProof,
        callees: &dyn CalleeSource,
    ) -> bool {
        use crate::decompile::calls::ResultProof;
        if !self.strict || self.functions_from_go || self.arm32.is_some() {
            return false;
        }
        let bit = match proof {
            ResultProof::UnreadRdx => RDX,
            ResultProof::UnreadXmm0 => XMM0,
            ResultProof::UnreadXmm0ByExits => {
                return self.checked && self.unread_by_exits(entry, XMM0, callees);
            }
            ResultProof::ReadRdxViaSlot => {
                return self.slot_rdx_reads.binary_search(&entry).is_ok();
            }
            ResultProof::ReadRdxViaChain => {
                return self.checked && self.chain_rdx_reads.binary_search(&entry).is_ok();
            }
            ResultProof::ReadLowXmm0F32 | ResultProof::ReadLowXmm0F64 => {
                return self.checked && self.scalar_store(entry) == Some(proof);
            }
            ResultProof::LocalScalarDiscard => {
                // Use the ordinary scalar walk on the existing index. No
                // second image scan. The path stack grows only on forwarding.
                return self.checked
                    && !callees.exported_entry(entry)
                    && self
                        .unread_handed_on_with_mask(entry, RAX, &mut Vec::new(), false)
                        .is_some_and(|seen| {
                            seen.jumps.is_empty()
                                && !seen.handed_on.iter().any(|&pc| callees.exported_entry(pc))
                        });
            }
            ResultProof::GoMapInitializer => return false,
        };
        // Reuse iced's operand scratch for every site of this root.
        let mut budget = MAX_EXPORT_CHECKS;
        self.all_kill(
            entry,
            u32::from(bit),
            callees,
            0,
            &mut budget,
            &mut InstructionInfoFactory::new(),
        )
    }

    fn all_kill(
        &self,
        entry: u64,
        bit: u32,
        callees: &dyn CalleeSource,
        depth: usize,
        budget: &mut usize,
        factory: &mut InstructionInfoFactory,
    ) -> bool {
        let sites = self.calls.targeting(entry);
        if depth > MAX_HANDED_ON_DEPTH
            || sites.is_empty()
            || sites.len() > MAX_CALL_SITES.min(*budget)
            || self.taken.binary_search(&entry).is_ok()
            || !self.local_jumps(entry)
            || callees.exported_entry(entry)
        {
            return false;
        }
        *budget -= sites.len();
        sites.iter().all(|(_, next)| {
            let Some(owner) = self.discard_owner(next, entry) else {
                return false;
            };
            let mut steps = MAX_STEPS;
            match self.walk_live(next, owner, bit, Bank::Single, 0, &mut steps, factory) {
                Some(0) => true,
                Some(_) if owner != entry => {
                    self.all_kill(owner, bit, callees, depth + 1, budget, factory)
                }
                _ => false,
            }
        })
    }

    // Over-approximate by including even an infeasible fallthrough.
    // Every raw hit must still decode from the owning entry and pass
    // the all-path check. This cannot witness a positive read.
    fn discard_owner(&self, next: u64, target: u64) -> Option<u64> {
        let site = next.checked_sub(5)?;
        let (owner, end) = self.range_bounds(site)?;
        if next > end {
            return None;
        }
        let mut pc = owner;
        for _ in 0..MAX_STEPS {
            if pc > site {
                break;
            }
            let ins = self.decode_at(pc)?;
            if pc == site {
                return (ins.flow_control() == FlowControl::Call
                    && ins.next_ip() == next
                    && near_target(&ins) == Some(target))
                .then_some(owner);
            }
            match ins.flow_control() {
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {}
                FlowControl::ConditionalBranch if (owner..end).contains(&near_target(&ins)?) => {}
                _ => break,
            }
            pc = ins.next_ip();
        }
        None
    }

    /// Return the union of live bits actually reaching RET. The next
    /// call may read any of them or leave them intact. Spend one budget
    /// across all branches and nested calls, including cycles.
    #[allow(clippy::too_many_arguments)]
    fn walk_live(
        &self,
        start: u64,
        owner: u64,
        initial: u32,
        bank: Bank,
        depth: usize,
        steps: &mut usize,
        factory: &mut InstructionInfoFactory,
    ) -> Option<u32> {
        let go = bank == Bank::Go;
        let (lo, hi) = self.range_bounds(owner)?;
        if lo != owner {
            return None;
        }
        let mut work = [(start, initial); 32];
        let mut size = 1;
        let mut kept = 0;
        while size > 0 {
            size -= 1;
            let (mut at, mut live) = work[size];
            while live != 0 {
                *steps = steps.checked_sub(1)?;
                if !(lo..hi).contains(&at) {
                    return None;
                }
                let ins = self.decode_at(at)?;
                if ins.next_ip() > hi {
                    return None;
                }
                // XSAVE and its relatives access implicit register banks.
                // Only an ordinary near return can hand our bit back.
                if (self.checked || bank == Bank::Single)
                    && (ins.is_save_restore_instruction()
                        || (ins.flow_control() == FlowControl::Return
                            && ins.mnemonic() != Mnemonic::Ret))
                {
                    return None;
                }
                live = advance(factory, &ins, live, go)?;
                at = ins.next_ip();
                match ins.flow_control() {
                    FlowControl::Next => {}
                    FlowControl::ConditionalBranch => {
                        *work.get_mut(size)? = (near_target(&ins)?, live);
                        size += 1;
                    }
                    FlowControl::UnconditionalBranch => at = near_target(&ins)?,
                    FlowControl::Call if depth < MAX_CALL_DEPTH => {
                        let target = near_target(&ins)?;
                        let normal = if go {
                            // morestack may only be skipped as part of a
                            // fully matched spill, restore and retry path.
                            if self.stack_growth.contains(&Some(target)) {
                                return None;
                            }
                            self.split_normal(target).unwrap_or(target)
                        } else {
                            target
                        };
                        live =
                            self.walk_live(normal, target, live, bank, depth + 1, steps, factory)?;
                    }
                    FlowControl::Return => {
                        kept |= live;
                        break;
                    }
                    FlowControl::Exception if bank != Bank::Single => break,
                    _ => return None,
                }
            }
        }
        Some(kept)
    }

    // The compiler outlines a map constructor into a helper called from
    // the package init task. Do not infer this from an ignored value alone.
    pub(crate) fn map_initializer(&self, entry: u64, table: &crate::go_pclntab::GoTable) -> bool {
        let sites = self.calls.targeting(entry);
        if !self.functions_from_go
            || sites.len() != 1
            || self.taken.binary_search(&entry).is_ok()
            || !self.local_jumps(entry)
        {
            return false;
        }
        let Some((_, next)) = sites.iter().next() else {
            return false;
        };
        let Some(owner) = next.checked_sub(5).and_then(|pc| self.go_function_of(pc)) else {
            return false;
        };
        if !table.package_initializes(owner, entry)
            || self.first_go_call(owner) != Some((entry, next))
        {
            return false;
        }
        let Some((constructor, _)) = self.first_go_call(entry) else {
            return false;
        };
        if !matches!(
            table.exact_name(constructor),
            Some("runtime.makemap" | "runtime.makemap_small" | "runtime.makemap64")
        ) {
            return false;
        }
        // A proven void init may leave registers live at RET. No read is
        // allowed before that point, including in the following callee.
        let mut steps = MAX_STEPS;
        self.walk_live(
            next,
            owner,
            GO_ALL,
            Bank::Go,
            0,
            &mut steps,
            &mut InstructionInfoFactory::new(),
        )
        .is_some()
    }

    fn first_go_call(&self, owner: u64) -> Option<(u64, u64)> {
        let mut at = self.split_normal(owner).unwrap_or(owner);
        let (_, end) = self.range_bounds(owner)?;
        for _ in 0..MAX_STEPS {
            let ins = self.decode_at(at)?;
            if ins.next_ip() > end {
                return None;
            }
            match ins.flow_control() {
                FlowControl::Next => at = ins.next_ip(),
                FlowControl::Call if ins.len() == 5 => {
                    return Some((near_target(&ins)?, ins.next_ip()));
                }
                _ => return None,
            }
        }
        None
    }

    /// A verified stack-growth path restores the saved arguments and
    /// retries. It does not kill any bit. Inspect the ordinary path.
    fn split_normal(&self, target: u64) -> Option<u64> {
        let cmp = self.decode_at(target)?;
        if cmp.mnemonic() != Mnemonic::Cmp
            || cmp.op0_register() != Register::RSP
            || cmp.op1_kind() != OpKind::Memory
            || cmp.memory_base() != Register::R14
            || cmp.memory_index() != Register::None
            || cmp.segment_prefix() != Register::None
            || cmp.memory_displacement64() != 16
        {
            return None;
        }
        let jbe = self.decode_at(cmp.next_ip())?;
        if jbe.mnemonic() != Mnemonic::Jbe || self.go_function_of(jbe.next_ip()) != Some(target) {
            return None;
        }
        let mut pc = near_target(&jbe)?;
        let mut saved = [None; 24];
        let mut called = false;
        for _ in 0..52 {
            if self.go_function_of(pc) != Some(target) {
                return None;
            }
            let ins = self.decode_at(pc)?;
            pc = ins.next_ip();
            if self.go_function_of(pc - 1) != Some(target) {
                return None;
            }
            match ins.flow_control() {
                FlowControl::Next if ins.mnemonic() == Mnemonic::Nop => {}
                FlowControl::Next if matches!(ins.mnemonic(), Mnemonic::Mov | Mnemonic::Movsd) => {
                    let r = u32::from(!called);
                    if ins.op_kind(1 - r) != OpKind::Memory
                        || ins.op_kind(r) != OpKind::Register
                        || ins.memory_base() != Register::RSP
                        || ins.memory_index() != Register::None
                        || ins.segment_prefix() != Register::None
                    {
                        return None;
                    }
                    let reg = ins.op_register(r);
                    let disp = ins.memory_displacement64();
                    if disp == 0
                        || disp > 2048
                        || disp % 8 != 0
                        || go_bit(reg, true) == 0
                        || !(reg.is_gpr64() || reg.is_xmm())
                    {
                        return None;
                    }
                    let key = Some((reg, disp, ins.mnemonic()));
                    if called {
                        *saved.iter_mut().find(|x| **x == key)? = None;
                    } else {
                        if saved
                            .iter()
                            .flatten()
                            .any(|&(a, b, _)| a == reg || b == disp)
                        {
                            return None;
                        }
                        *saved.iter_mut().find(|x| x.is_none())? = key;
                    }
                }
                FlowControl::Call
                    if !called && self.stack_growth.contains(&Some(near_target(&ins)?)) =>
                {
                    called = true
                }
                FlowControl::UnconditionalBranch
                    if called
                        && saved.iter().all(Option::is_none)
                        && near_target(&ins) == Some(target) =>
                {
                    return Some(jbe.next_ip());
                }
                _ => return None,
            }
        }
        None
    }
}
