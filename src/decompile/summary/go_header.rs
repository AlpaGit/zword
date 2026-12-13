// Changed in the AlpaGit/zword fork. See README.md.
//! Bind a complete compiler trace to independently observed entry values.
use super::*;
use crate::decompile::calls::{ArgPlace, CalleeSource};
use crate::go_pclntab::{GoGroups, GoHeader};

const ABI: CallConvention = CallConvention::GoInternalAmd64;

pub(in crate::decompile) fn bind_header(
    f: &Function,
    calls: &mut CallTable,
    source: &dyn CalleeSource,
    used: &mut [bool],
) -> Option<()> {
    let header = GoHeader::decode(source.go_header(f.entry)?.encode())?;
    let words = match header {
        GoHeader::Receiver(_) => 1,
        GoHeader::Registers(raw) => GoHeader::words(raw),
    };
    let saved = source.go_spilled_inputs(f.entry);
    let frame = source.go_bounded_frame(f.entry);
    if saved.is_some_and(|n| usize::from(n) != words)
        || frame.is_some_and(|frame| {
            !matches!(frame, crate::go_pclntab::GoFrame::Spills(n) if usize::from(n)==words)
        })
    {
        return None;
    }
    let mut mask = 0u16;
    // Keep the summary unchanged until every surplus input is accounted for.
    let mut scratch = [0; 24];
    let mut count = 0;
    for (i, (v, &live)) in f.values.iter().zip(used.iter()).enumerate() {
        if !live {
            continue;
        }
        let Op::LiveIn(var) = v.op else { continue };
        let Variable::Register { root } = &f.vars[usize::from(var)].variable else {
            continue;
        };
        if let Some(pos) = argument_registers(ABI).iter().position(|&s| s == root) {
            if pos < words {
                mask |= 1 << pos;
                continue;
            }
        } else if !float_argument_registers(ABI).contains(&root.as_str()) {
            continue;
        }
        let mut budget = 16;
        if !preserved_only(
            f,
            calls,
            source,
            used,
            u32::try_from(i).ok()?,
            0,
            &mut budget,
        ) {
            return None;
        }
        *scratch.get_mut(count)? = i;
        count += 1;
    }
    if mask != (1 << words) - 1 {
        return None;
    }
    match header {
        GoHeader::Registers(raw) => {
            // Without a restart, incoming stack reads could instead be
            // array arguments. A register home alone is not a use.
            if saved.is_none() && frame.is_none() && let Some(sp)=register(f,"rsp")
                && f.values.iter().any(|v| {
                    matches!(v.op, Op::Load{addr,..} if entry_stack_offset(f,addr,sp).is_some_and(|at|at>=8))
                }) {
                return None;
            }
            calls.go_input_groups = GoGroups::from_mask(raw & 511);
        }
        GoHeader::Receiver(bytes) => {
            let sp = register(f, "rsp")?;
            check_stack_uses(f, sp, i64::from(bytes), source, None)?;
            let end = 8 + i64::from(bytes);
            let mut observed = false;
            for (index, v) in f.values.iter().enumerate() {
                let (addr, bits, load) = match v.op {
                    Op::Load { addr, .. } => (addr, v.bits, true),
                    Op::Store { addr, v, .. } => (addr, f.value(v).bits, false),
                    _ => continue,
                };
                let Some(at) = entry_stack_offset(f, addr, sp) else {
                    continue;
                };
                let stop = at.checked_add(i64::from(bits.div_ceil(8)))?;
                if stop <= 8 {
                    continue;
                }
                if !load || at < 8 || stop > end {
                    return None;
                }
                observed |= used[index];
            }
            if !observed {
                return None;
            }
            calls.go_receiver = Some((sp, bytes));
        }
    }
    for &id in &scratch[..count] {
        used[id] = false;
    }
    Some(())
}

// Follow the surviving bits through merges. A cycle, an unmodelled user
// or an unproved call width keeps the input. No SSA value is rewritten.
fn preserved_only(
    f: &Function,
    calls: &CallTable,
    source: &dyn CalleeSource,
    used: &[bool],
    id: ValueId,
    low: u16,
    budget: &mut u8,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    for block in &f.blocks {
        let mut read = false;
        block.term.for_each_operand(|v| read |= v == id);
        if read {
            return false;
        }
    }
    let mut seen = false;
    for (index, (v, &live)) in f.values.iter().zip(used).enumerate() {
        if !live {
            continue;
        }
        let mut reads = false;
        v.op.for_each_operand(|x| reads |= x == id);
        if !reads {
            continue;
        }
        // SSA records every candidate register. Only an argument actually
        // recovered for this call supplies demand, just as in real_uses.
        seen |= !matches!(v.op, Op::Call(_));
        let Ok(next) = u32::try_from(index) else {
            return false;
        };
        let first = match &v.op {
            Op::Phi { .. } => low,
            Op::Insert { into, lo: 0, v } if *into == id && *v != id => low.max(f.value(*v).bits),
            Op::Extract { lo, .. }
                if u16::from(*lo)
                    .checked_add(v.bits)
                    .is_some_and(|end| end <= low) =>
            {
                continue;
            }
            Op::Call(site) => {
                if !matches!(site.target, super::super::hir::Target::Direct { .. })
                    || site.mem == id
                {
                    return false;
                }
                let Some(call) = calls.of_value(next) else {
                    return false;
                };
                if call.convention != Some(ABI) || call.hide_arguments || call.incomplete_arguments
                {
                    return false;
                }
                for arg in call.args.iter().filter(|a| a.value == id) {
                    seen = true;
                    let width = if let Some(lane) = arg.float {
                        lane.bits()
                    } else {
                        let ArgPlace::Register(var) = arg.place else {
                            return false;
                        };
                        let Some(pos) = argument_registers(ABI)
                            .iter()
                            .position(|s| f.var_is(var, s))
                        else {
                            return false;
                        };
                        let Some(GoHeader::Registers(raw)) =
                            call.target.and_then(|pc| source.go_header(pc))
                        else {
                            return false;
                        };
                        // The trace has widths, not register classes. Require
                        // the complete integer bank prefix independently.
                        if call.args.len()!=GoHeader::words(raw)
                            || !call.args.iter().zip(argument_registers(ABI)).all(|(a,root)| {
                                matches!(a.place,ArgPlace::Register(r) if f.var_is(r,root))
                            })
                        {
                            return false;
                        }
                        GoHeader::width(raw, pos)
                    };
                    if width > low {
                        return false;
                    }
                }
                continue;
            }
            Op::Intrinsic { name, args } => {
                let Some(IntrinsicDef::Effect { effect, writes, .. }) =
                    f.intrinsics.get(*name as usize)
                else {
                    return false;
                };
                let crate::ir::Effect::X86Float { register, bits, .. } = effect.as_ref() else {
                    return false;
                };
                if args.iter().filter(|&&a| a == id).count() != 1
                    || !lane_preserving_use(f, id, &v.op, &register.root)
                {
                    return false;
                }
                let Some(slot) = writes.iter().position(|&var| f.var_is(var, &register.root))
                else {
                    return false;
                };
                for (j, result) in f.values.iter().enumerate() {
                    if !used[j]
                        || !matches!(result.op, Op::Result{of,index} if of==next && usize::from(index)==slot)
                    {
                        continue;
                    }
                    let Ok(result_id) = ValueId::try_from(j) else {
                        return false;
                    };
                    if !preserved_only(f, calls, source, used, result_id, low.max(*bits), budget) {
                        return false;
                    }
                }
                continue;
            }
            _ => return false,
        };
        if !preserved_only(f, calls, source, used, next, first, budget) {
            return false;
        }
    }
    seen
}
