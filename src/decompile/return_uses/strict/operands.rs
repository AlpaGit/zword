// Changed in the AlpaGit/zword fork. See "About this fork" in README.md.
//! Generation 14. Positive evidence on a single owned entry prefix.
use super::*;
use crate::decompile::calls::ResultProof;

// An address calculation can select a field but cannot certify its contents.
// Copy a single value and its provenance when the instruction copies 64 bits.
#[derive(Clone, Copy)]
enum Pointer {
    Address(u64),
    Loaded(u64),
}

fn field(ins: &Instruction, regs: &[Option<Pointer>; 16]) -> Option<u64> {
    if ins.memory_index() != Register::None || ins.segment_prefix() != Register::None {
        return None;
    }
    let b = ins.memory_base();
    if b == Register::RIP {
        return Some(ins.ip_rel_memory_address());
    }
    if !b.is_gpr64() {
        return None;
    }
    let (Pointer::Address(base) | Pointer::Loaded(base)) = regs[b.number()]?;
    // iced sign-extends the displacement for 64-bit addressing.
    base.checked_add_signed(ins.memory_displacement64().cast_signed())
}

// The dynamic relocation pass already invalidated competing non-relative
// writes. Check both relative neighbours at every hop, including the root.
fn word(image: &Image, rows: &[(u64, u64)], pc: u64) -> Option<u64> {
    let end = pc.checked_add(8)?;
    if !pc.is_multiple_of(8) {
        return None;
    }
    let i = rows.partition_point(|r| r.0 < pc);
    let &(slot, value) = rows.get(i)?;
    if slot != pc
        || value == 0
        || (i > 0 && pc - rows[i - 1].0 < 8)
        || rows.get(i + 1).is_some_and(|r| r.0 < end)
    {
        return None;
    }
    let mut found = false;
    for s in &image.info.segments {
        if s.memory_size == 0 || s.address >= end || s.address.checked_add(s.memory_size)? <= pc {
            continue;
        }
        if found
            || s.executable
            || s.address > pc
            || s.address.checked_add(s.file_size.min(s.memory_size))? < end
        {
            return None;
        }
        found = true;
    }
    (found && image.is_elf_relro_or_readonly(pc)).then_some(value)
}

// No calls, traps, state saves, vector aliases or implicit control flow.
fn ordinary(ins: &Instruction) -> bool {
    ins.flow_control() == FlowControl::Next
        && matches!(
            ins.mnemonic(),
            Mnemonic::Mov
                | Mnemonic::Lea
                | Mnemonic::Nop
                | Mnemonic::Endbr64
                | Mnemonic::Push
                | Mnemonic::Pop
                | Mnemonic::Test
                | Mnemonic::Cmp
                | Mnemonic::Add
                | Mnemonic::Sub
                | Mnemonic::Xor
                | Mnemonic::And
                | Mnemonic::Or
        )
}

impl CallerIndex {
    pub(in crate::decompile::return_uses) fn index_chains(
        &mut self,
        image: &Image,
        rows: &[(u64, u64)],
        mut hits: Vec<u64>,
    ) {
        // One reusable operand buffer for the entire scan. A false byte hit
        // can only nominate an owner. Decode its first call exactly once.
        let mut factory = InstructionInfoFactory::new();
        let mut previous = None;
        hits.retain_mut(|hit| {
            let Some((owner, end)) = self.range_bounds(*hit) else {
                return false;
            };
            if previous.replace(owner) == Some(owner) {
                return false;
            }
            let Some(target) =
                self.chain_target(owner, end, &mut factory, |addr| word(image, rows, addr))
            else {
                return false;
            };
            *hit = target;
            true
        });
        hits.sort_unstable();
        hits.dedup();
        hits.shrink_to_fit();
        self.chain_rdx_reads = hits;
    }

    fn chain_target(
        &self,
        owner: u64,
        end: u64,
        factory: &mut InstructionInfoFactory,
        load: impl Fn(u64) -> Option<u64>,
    ) -> Option<u64> {
        let mut regs = [None; 16];
        let mut pc = owner;
        for _ in 0..96 {
            if pc >= end || (pc != owner && !self.jumps.targeting(pc).is_empty()) {
                return None;
            }
            let ins = self.decode_at(pc)?;
            pc = ins.next_ip();
            if pc > end {
                return None;
            }
            let dst = ins.op0_register();
            if ins.code() == iced_x86::Code::Call_rm64 {
                let target = match ins.op0_kind() {
                    OpKind::Register if dst.is_gpr64() => {
                        let Pointer::Loaded(to) = regs[dst.number()]? else {
                            return None;
                        };
                        to
                    }
                    OpKind::Memory if ins.memory_base().is_gpr64() => load(field(&ins, &regs)?)?,
                    _ => return None,
                };
                return (self.function_of(target) == Some(target)
                    && self.chain_reader(pc, end, factory))
                .then_some(target);
            }
            if !ordinary(&ins) {
                return None;
            }
            let src = ins.op1_register();
            let value = match ins.mnemonic() {
                Mnemonic::Mov if src.is_gpr64() => regs[src.number()],
                Mnemonic::Mov if dst.is_gpr64() && ins.op1_kind() == OpKind::Memory => {
                    field(&ins, &regs).and_then(&load).map(Pointer::Loaded)
                }
                Mnemonic::Lea if dst.is_gpr64() => field(&ins, &regs).map(Pointer::Address),
                _ => None,
            };
            // Kill aliases even for conditional, partial or implicit writes.
            for u in factory.info(&ins).used_registers() {
                let r = u.register().full_register();
                if r.is_gpr64() && !matches!(u.access(), OpAccess::Read | OpAccess::CondRead) {
                    regs[r.number()] = None;
                }
            }
            if dst.is_gpr64() && dst != Register::RSP && value.is_some() {
                regs[dst.number()] = value;
            }
        }
        None
    }

    // A copy to a different register observes at least the low 32 bits.
    // The pair builder independently checks all 64 bits on every exit.
    fn chain_reader(&self, mut pc: u64, end: u64, factory: &mut InstructionInfoFactory) -> bool {
        for _ in 0..32 {
            if pc >= end || !self.jumps.targeting(pc).is_empty() {
                return false;
            }
            let Some(ins) = self.decode_at(pc) else {
                return false;
            };
            pc = ins.next_ip();
            if pc > end || !ordinary(&ins) {
                return false;
            }
            match rdx_access_under(factory, &ins, true) {
                RdxAccess::None => {}
                RdxAccess::Read => {
                    return ins.mnemonic() == Mnemonic::Mov
                        && ins.op0_register().is_gpr()
                        && ins.op0_register().full_register() != Register::RDX
                        && matches!(ins.op1_register(), Register::EDX | Register::RDX);
                }
                _ => return false,
            }
        }
        false
    }

    // A scalar store consumes exactly the low lane. An earlier access of
    // any width, a save of implicit state or a branch leaves no answer.
    pub(super) fn scalar_store(&self, entry: u64) -> Option<ResultProof> {
        let (owner, end) = self.range_bounds(entry)?;
        if owner != entry {
            return None;
        }
        let mut pc = entry;
        for _ in 0..32 {
            if pc >= end || (pc != entry && !self.jumps.targeting(pc).is_empty()) {
                return None;
            }
            let ins = self.decode_at(pc)?;
            pc = ins.next_ip();
            if pc > end
                || ins.flow_control() != FlowControl::Next
                || ins.is_save_restore_instruction()
            {
                return None;
            }
            if ins.op0_kind() == OpKind::Memory
                && ins.op1_register() == Register::XMM0
                && ins.op_mask() == Register::None
            {
                return match ins.mnemonic() {
                    Mnemonic::Movss | Mnemonic::Vmovss => Some(ResultProof::ReadLowXmm0F32),
                    Mnemonic::Movsd | Mnemonic::Vmovsd => Some(ResultProof::ReadLowXmm0F64),
                    _ => None,
                };
            }
            if !ordinary(&ins) {
                return None;
            }
        }
        None
    }
}
