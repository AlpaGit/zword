//! Go 1.26 amd64 runtime.panicBounds uses PCDATA slot 4 in its caller.
//! runtime/asm_amd64.s saves the registers. runtime/panic.go selects the
//! operands at return PC minus one, using internal/abi/bounds.go.

use super::{GoPclnLayout, GoTable, inline_release, pc_varint, u32_at};
use std::sync::Arc;

#[derive(Debug)]
pub(crate) struct Index {
    base: u64,
    target: u64,
    ranges: Box<[Span]>,
}

#[derive(Debug)]
struct Span {
    start: u32,
    end: u32,
    encoded: u16,
}

impl Index {
    pub(crate) fn lookup(&self, pc: u64, target: u64) -> Option<u16> {
        if target != self.target {
            return None;
        }
        let start = u32::try_from(pc.checked_sub(self.base)?).ok()?;
        let i = self.ranges.partition_point(|r| r.end <= start);
        let span = self.ranges.get(i)?;
        (span.start <= start && span.end - start >= 5).then_some(span.encoded)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Operand {
    Register(&'static str),
    Constant(u16),
}

pub(crate) fn decode(encoded: u16) -> Option<[Operand; 2]> {
    // The remainder selects one of nine error codes. Bit 2 of a register
    // index selects signed reporting and is retained in the raw evidence.
    let bits = encoded / 9;
    let reg = |id: u16| {
        let name = *[
            "rax", "rcx", "rdx", "rbx", "", "", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
            "r13", "", "r15",
        ]
        .get(usize::from(id))?;
        (!name.is_empty()).then_some(Operand::Register(name))
    };
    let x = if bits & 1 != 0 {
        reg((bits >> 3) & 15)?
    } else {
        Operand::Constant((bits >> 2) & 31)
    };
    let y = if bits & 2 != 0 {
        reg(bits >> 7)?
    } else {
        let y = bits >> 7;
        if y > 31 {
            return None;
        }
        Operand::Constant(y)
    };
    Some([x, y])
}

/// Called only on the complete validated table and its original bytes.
pub(crate) fn index(table: &GoTable, bytes: &[u8], info: &[u8]) -> Option<Arc<Index>> {
    if table.truncated
        || table.layout != GoPclnLayout::Go120
        || bytes.get(6..8) != Some(&[1, 8])
        || inline_release(info, 8)?.1 != 26
    {
        return None;
    }
    let mut entries = table
        .entries
        .iter()
        .filter(|f| f.name.as_deref() == Some("runtime.panicBounds"));
    let target = entries.next()?;
    // FuncFlagAsm, no wrapper ID, no ordinary argument area.
    if entries.next().is_some()
        || target.flag != 4
        || target.func_id != 0
        || target.args_size != Some(0)
    {
        return None;
    }
    let offset =
        |at| usize::try_from(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)).ok();
    let pc = bytes.get(offset(56)?..offset(64)?)?;
    let names = bytes.get(offset(32)?..offset(40)?)?;
    // One temporary bit per byte bounds shared streams without sorting
    // or retaining an offset for each reference in every function.
    // Dropped before this function returns.
    let mut starts = vec![0u8; pc.len().div_ceil(8)];
    let record = |f: &super::GoFunction| {
        let at = usize::try_from(f.func_id_offset).ok()?.checked_sub(40)?;
        bytes.get(at..)
    };
    for f in &table.entries {
        let row = record(f)?;
        // A long unrelated name can exhaust the name budget. Check for
        // a second reference to the runtime name even on omitted rows.
        if f.name.is_none()
            && names
                .get(u32_at(row, 4) as usize..)
                .is_some_and(|s| s.starts_with(b"runtime.panicBounds\0"))
        {
            return None;
        }
        let n = usize::try_from(u32_at(row, 28)).ok()?;
        for at in (16..28).step_by(4).chain((44..44 + 4 * n).step_by(4)) {
            let at = u32_at(row, at) as usize;
            if at != 0 {
                *starts.get_mut(at / 8)? |= 1 << (at % 8);
            }
        }
    }
    // Keep positive ranges only. Bound repeated decoding of shared streams
    // as well as the size of the retained index.
    let mut ranges = Vec::new();
    let mut budget = pc.len();
    let base = target
        .address
        .checked_sub(u64::from(u32_at(record(target)?, 0)))?;
    for f in &table.entries {
        let row = record(f)?;
        if u32_at(row, 28) <= 4 {
            continue;
        }
        let at = u32_at(row, 60) as usize;
        if at == 0 {
            continue;
        }
        let start = u32_at(row, 0);
        let end = start.checked_add(u32::try_from(f.end - f.address).ok()?)?;
        let first = ranges.len();
        let mut tail = pc.get(at..)?;
        let valid = stream(&mut tail, start, end, &mut ranges, &mut budget);
        let next = pc.len() - tail.len();
        if valid.is_none() || (at + 1..next).any(|p| starts[p / 8] & (1 << (p % 8)) != 0) {
            ranges.truncate(first);
        }
        if budget == 0 || ranges.len() >= 1 << 20 {
            return None;
        }
    }
    drop(starts);
    if ranges.is_empty() {
        return None;
    }
    // Call recovery on worker threads shares one immutable sparse index.
    Some(Arc::new(Index {
        base,
        target: target.address,
        ranges: ranges.into_boxed_slice(),
    }))
}

fn stream(
    bytes: &mut &[u8],
    mut pc: u32,
    end: u32,
    rows: &mut Vec<Span>,
    budget: &mut usize,
) -> Option<()> {
    let mut value = -1i32;
    let mut first = true;
    loop {
        *budget = budget.checked_sub(1)?;
        let delta = pc_varint(bytes)?;
        if delta == 0 && !first {
            return Some(());
        }
        first = false;
        let signed = i32::try_from(delta >> 1).ok()? ^ -i32::from(delta & 1 != 0);
        value = value.checked_add(signed)?;
        let next = pc.checked_add(pc_varint(bytes)?)?;
        if next <= pc || next > end {
            return None;
        }
        if value != -1 {
            let encoded = u16::try_from(value).ok()?;
            decode(encoded)?;
            if rows.len() >= 1 << 20 {
                return None;
            }
            rows.push(Span {
                start: pc,
                end: next,
                encoded,
            });
        }
        pc = next;
    }
}
