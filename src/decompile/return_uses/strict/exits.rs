// Changed in the AlpaGit/zword fork. See "About this fork" in README.md.
//! Register facts from a PC to each ordinary exit. A bit represents the
//! original contents of one register. A partial write cannot kill it.
use super::*;

const BODIES: usize = 32;
const VISITS: usize = 8192;

// Three bytes copied by value at a fork. A known normal path is a separate
// least fixed point: a call cycle alone cannot manufacture a return.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Flow {
    may_read: u8,
    may_pass_through: u8,
    normal: bool,
}

impl Flow {
    const UNKNOWN: Self = Self {
        may_read: LIVE_ALL,
        may_pass_through: LIVE_ALL,
        normal: false,
    };
    const ENTRY: Self = Self {
        may_read: 0,
        may_pass_through: LIVE_ALL,
        normal: true,
    };

    // Not stored separately. Union of may-pass is intersection of must-kill.
    fn must_kill(self) -> u8 {
        LIVE_ALL & !self.may_pass_through
    }

    fn join(&mut self, other: Self) {
        self.may_read |= other.may_read;
        self.may_pass_through |= other.may_pass_through;
        self.normal |= other.normal;
    }

    fn then(&mut self, next: Self) {
        self.may_read |= self.may_pass_through & next.may_read;
        self.may_pass_through &= !next.must_kill();
        self.normal &= next.normal;
    }

    fn instruction(
        &mut self,
        ins: &Instruction,
        factory: &mut InstructionInfoFactory,
    ) -> Option<()> {
        if ins.is_save_restore_instruction() {
            return None;
        }
        if ins.mnemonic() == Mnemonic::Nop {
            return Some(());
        }
        let incoming = self.may_pass_through;
        for reg in factory.info(ins).used_registers() {
            match reg.access() {
                OpAccess::Read
                | OpAccess::ReadWrite
                | OpAccess::CondRead
                | OpAccess::ReadCondWrite => {
                    self.may_read |= incoming & result_bit(reg.register());
                }
                OpAccess::Write => self.may_pass_through &= !overwritten_bit(reg.register()),
                _ => {}
            }
        }
        Some(())
    }
}

struct Body {
    start: u64,
    owner: u64,
    flow: Flow,
}

// All scratch belongs to one root. Reuse it across functions and callers.
// Only reachable PCs need storage, never the entire span of a sparse FDE.
#[derive(Default)]
struct Scratch {
    bodies: Vec<Body>,
    states: FastHashMap<u64, Flow>,
    pending: Vec<u64>,
    observed: u8,
}

impl Scratch {
    // A direct site behind a jump is still an obligation, even if a
    // preceding call might not return. Never use this for positive evidence.
    fn owner(
        &mut self,
        idx: &CallerIndex,
        next: u64,
        target: u64,
        fuel: &mut usize,
    ) -> Option<u64> {
        if let Some(owner) = idx.discard_owner(next, target) {
            return Some(owner);
        }
        let site = next.checked_sub(5)?;
        let (lo, hi) = idx.range_bounds(site)?;
        self.states.clear();
        self.arrive(lo, Flow::ENTRY);
        while let Some(pc) = self.pending.pop() {
            *fuel = fuel.checked_sub(1)?;
            if !(lo..hi).contains(&pc) {
                continue;
            }
            let ins = idx.decode_at(pc)?;
            if ins.next_ip() > hi {
                return None;
            }
            if pc == site {
                self.pending.clear();
                return (ins.flow_control() == FlowControl::Call
                    && ins.next_ip() == next
                    && near_target(&ins) == Some(target))
                .then_some(lo);
            }
            match ins.flow_control() {
                FlowControl::Next | FlowControl::Call | FlowControl::IndirectCall => {}
                FlowControl::ConditionalBranch => self.arrive(near_target(&ins)?, Flow::ENTRY),
                FlowControl::UnconditionalBranch => {
                    self.arrive(near_target(&ins)?, Flow::ENTRY);
                    continue;
                }
                _ => continue,
            }
            self.arrive(ins.next_ip(), Flow::ENTRY);
        }
        None
    }

    fn arrive(&mut self, pc: u64, flow: Flow) {
        use std::collections::hash_map::Entry;
        match self.states.entry(pc) {
            Entry::Occupied(mut slot) => {
                let old = *slot.get();
                slot.get_mut().join(flow);
                if old == *slot.get() {
                    return;
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(flow);
            }
        }
        self.pending.push(pc);
    }

    fn target(&mut self, idx: &CallerIndex, pc: u64) -> Option<Flow> {
        if let Some(body) = self.bodies.iter().find(|b| b.start == pc && b.owner == pc) {
            return Some(body.flow);
        }
        if self.bodies.len() == BODIES
            || idx.range_of(pc) != Some(pc)
            || idx.taken.binary_search(&pc).is_ok()
            || !idx.local_jumps(pc)
        {
            return None;
        }
        self.bodies.push(Body {
            start: pc,
            owner: pc,
            flow: Flow::UNKNOWN,
        });
        Some(Flow::UNKNOWN)
    }

    fn evaluate(
        &mut self,
        idx: &CallerIndex,
        i: usize,
        fuel: &mut usize,
        factory: &mut InstructionInfoFactory,
    ) -> Option<Flow> {
        let Body { start, owner, .. } = self.bodies[i];
        let (lo, hi) = idx.range_bounds(owner)?;
        if lo != owner {
            return None;
        }
        self.states.clear();
        self.arrive(start, Flow::ENTRY);
        let mut exits = Flow {
            may_read: 0,
            may_pass_through: 0,
            normal: false,
        };
        while let Some(pc) = self.pending.pop() {
            *fuel = fuel.checked_sub(1)?;
            if !(lo..hi).contains(&pc) {
                return None;
            }
            let ins = idx.decode_at(pc)?;
            let next = ins.next_ip();
            if next > hi {
                return None;
            }
            let mut state = *self.states.get(&pc)?;
            state.instruction(&ins, factory)?;
            match ins.flow_control() {
                // In the caller continuation the obligation ends at a
                // definite overwrite. Callee summaries still require all
                // normal exits, including the code after any overwrite.
                FlowControl::Next if i == 0 && state.must_kill() & self.observed != 0 => {
                    exits.join(state);
                }
                FlowControl::Next => self.arrive(next, state),
                FlowControl::ConditionalBranch => {
                    self.arrive(near_target(&ins)?, state);
                    self.arrive(next, state);
                }
                FlowControl::UnconditionalBranch => {
                    let target = near_target(&ins)?;
                    if (lo..hi).contains(&target) {
                        self.arrive(target, state);
                    } else {
                        state.then(self.target(idx, target)?);
                        exits.join(state);
                    }
                }
                FlowControl::Call if ins.mnemonic() == Mnemonic::Call => {
                    state.then(self.target(idx, near_target(&ins)?)?);
                    self.arrive(next, state);
                }
                FlowControl::Return if ins.code() == iced_x86::Code::Retnq => exits.join(state),
                _ => return None,
            }
            // Even a path trapped in a loop can have observed the value.
            exits.may_read |= state.may_read;
        }
        Some(exits)
    }

    fn solve(
        &mut self,
        idx: &CallerIndex,
        start: u64,
        owner: u64,
        fuel: &mut usize,
        factory: &mut InstructionInfoFactory,
    ) -> Option<Flow> {
        self.bodies.clear();
        self.bodies.push(Body {
            start,
            owner,
            flow: Flow::UNKNOWN,
        });
        loop {
            let count = self.bodies.len();
            let mut changed = false;
            for i in (0..count).rev() {
                let next = self.evaluate(idx, i, fuel, factory)?;
                changed |= next != self.bodies[i].flow;
                self.bodies[i].flow = next;
            }
            if !changed && count == self.bodies.len() {
                return self
                    .bodies
                    .iter()
                    .all(|b| b.flow.normal)
                    .then_some(self.bodies[0].flow);
            }
        }
    }
}

impl CallerIndex {
    pub(super) fn unread_by_exits(&self, entry: u64, bit: u8, callees: &dyn CalleeSource) -> bool {
        // The first unresolved site rejects the entire universal claim.
        // Reuse a single work list for returned values, with a fixed cap.
        let mut owners = [entry; MAX_EXPORT_CHECKS];
        let mut len = 1;
        let mut cursor = 0;
        let mut sites_left = MAX_EXPORT_CHECKS;
        let mut fuel = VISITS;
        let mut scratch = Scratch {
            observed: bit,
            ..Scratch::default()
        };
        let mut factory = InstructionInfoFactory::new();
        while cursor < len {
            let target = owners[cursor];
            cursor += 1;
            let sites = self.calls.targeting(target);
            if sites.is_empty()
                || sites.len() > sites_left.min(MAX_CALL_SITES)
                || self.taken.binary_search(&target).is_ok()
                || callees.exported_entry(target)
                || !self.local_jumps(target)
            {
                return false;
            }
            sites_left -= sites.len();
            for (_, next) in sites.iter() {
                let Some(owner) = scratch.owner(self, next, target, &mut fuel) else {
                    return false;
                };
                let Some(flow) = scratch.solve(self, next, owner, &mut fuel, &mut factory) else {
                    return false;
                };
                if flow.may_read & bit != 0
                    || scratch
                        .bodies
                        .iter()
                        .skip(1)
                        .any(|body| callees.exported_entry(body.owner))
                {
                    return false;
                }
                if flow.must_kill() & bit == 0 {
                    // A circular chain of pass-throughs is not a discard.
                    if len == owners.len() || owners[..cursor].contains(&owner) {
                        return false;
                    }
                    if !owners[cursor..len].contains(&owner) {
                        owners[len] = owner;
                        len += 1;
                    }
                }
            }
        }
        true
    }
}
