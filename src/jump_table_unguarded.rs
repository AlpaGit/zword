// Added in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Unguarded x86-64 dispatch tables of PE images, as compilers emit them for
//! a `match` on a value whose range the language guarantees (a Rust enum
//! discriminant loaded from memory), with no bounds check before the jump:
//!
//! ```text
//! lea    rB, [rip + table]
//! movsxd rJ, dword ptr [rB + rX*4]
//! add    rJ, rB
//! jmp    rJ
//! ```
//!
//! Without a guard the table has no proved row count. Its rows are read in
//! order while each destination stays inside the function extent the
//! exception directory declares for the function's own entry, and stop at
//! the first row that leaves it, at the address of another table the
//! function addresses, or after [`MAX_ROWS`]. The evidence says so in its
//! assumptions, and has no default destination.
//!
//! On ELF x86-64 under [`UnguardedRows::Proved`] (sweep v150), two more
//! rules hold. A selector the setup last writes with `and` to a 32- or
//! 64-bit register (`and eax, 3`) is at most the mask: the table has at most
//! the mask plus one rows, and when all of them are read it is bounded
//! without assumption. And rows stop at the first whose destination lies
//! inside an instruction the function's graph decodes: the rows of the
//! table lead to instruction starts, and the bytes after it, read as rows,
//! mostly do not. The analysis reads the table again on the graph its first
//! rows give, so that rows past the table that reach into the cases'
//! instructions end it there.
//!
//! Under [`UnguardedRows::Bounded`] (ELF x86-64 sweep v151), rows a mask
//! does not bound also stop at the next table the image's code addresses
//! (any RIP-relative `lea` target of its code), a destination outside the
//! extent is a case when it lies in a part of the function (an instruction
//! its graph decodes, or a range the unwind table enters in another
//! function's frame, a GCC `.cold` part), and it ends the rows when it is
//! not code. Rows that end any other way (a destination in other code or
//! inside an instruction, or the most rows read) prove nothing about the
//! table's end: its assumption then starts with [`UNBOUNDED_ROWS`], and its
//! switch is not taken as exhaustive.
//!
//! With [`UnguardedRows::Strict`], a reference can point inside the table.
//! It only limits speculative reads. No such stop proves the row count.

use std::collections::BTreeSet;
use std::ops::Range;

use iced_x86::{Code, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register};

use super::{
    Dispatch, JumpTableEntry, JumpTableEvidence, UNBOUNDED_ROWS, UnguardedRows, decode_any,
};
use crate::analysis::{Block, FunctionGraph};
use crate::image::Image;

/// Largest table this recovery reads.
const MAX_ROWS: usize = 512;
/// Rows read at once; a read the image refuses is retried row by row.
const CHUNK_ROWS: usize = 32;
/// Longest setup, in instructions, before the jump.
const MAX_SETUP: usize = 12;

/// What the backward walk from the jump looks for next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Add,
    Load,
    Lea,
}

pub(super) fn infer(
    image: &Image,
    graph: &FunctionGraph,
    block: &Block,
    facts: Option<&super::general::Facts>,
    lea_targets: &mut Option<BTreeSet<u64>>,
    rows_rule: UnguardedRows,
) -> Option<Dispatch> {
    let [setup @ .., before_jump, jump_record] = block.instructions.as_slice() else {
        return None;
    };
    if jump_record.flow != "indirect_branch" {
        return None;
    }
    let jump = decode_any(jump_record)?;
    if jump.code() != Code::Jmp_rm64 || jump.op0_kind() != OpKind::Register {
        return None;
    }
    let (extent, extent_source) = verified_function_extent(image, graph.entry)?;
    if !extent.contains(&jump.ip()) {
        return None;
    }
    let destination = jump.op0_register().full_register();
    let mut info = InstructionInfoFactory::new();
    let mut step = Step::Add;
    let mut base = Register::None;
    let mut selector = Register::None;
    let mut load_address = 0;
    let mut load_idx = None;
    let mut table = None;
    let mut base_assumed = false;
    let window = setup.len().saturating_sub(MAX_SETUP - 1);
    for (idx, record) in std::iter::once((setup.len(), before_jump)).chain(
        setup[window..]
            .iter()
            .enumerate()
            .rev()
            .map(|(offset, record)| (window + offset, record)),
    ) {
        let instruction = decode_any(record)?;
        match step {
            Step::Add if is_add(&instruction, destination) => {
                base = instruction.op1_register().full_register();
                step = Step::Load;
                continue;
            }
            Step::Load if is_row_load(&instruction, destination, base) => {
                // An FS/GS base or 32-bit address calculation changes the table.
                super::decode(record)?;
                selector = instruction.memory_index().full_register();
                load_address = instruction.ip();
                load_idx = Some(idx);
                step = Step::Lea;
                continue;
            }
            Step::Lea
                if instruction.code() == Code::Lea_r64_m
                    && instruction.op0_register().full_register() == base
                    && instruction.memory_base() == Register::RIP =>
            {
                table = Some(instruction.memory_displacement64());
                break;
            }
            _ => {}
        }
        // Between the steps, nothing may change a register still traced.
        let traced: &[Register] = match step {
            Step::Add => &[destination],
            Step::Load => &[destination, base],
            Step::Lea => &[base],
        };
        if writes_any(&mut info, &instruction, traced) {
            return None;
        }
    }
    if table.is_none()
        && step == Step::Lea
        && let Some(idx) = load_idx
        && let Some((address, assumed)) =
            facts.and_then(|facts| facts.address_at(&image.info.format, block, idx, base))
    {
        table = Some(address);
        base_assumed = assumed;
    }
    let table = table?;
    let elf = image.info.format == "elf";
    let strict = rows_rule == UnguardedRows::Strict && elf;
    let bounded = strict || (rows_rule == UnguardedRows::Bounded && elf);
    let proved = bounded || (rows_rule == UnguardedRows::Proved && elf);
    let mask = if proved {
        masked_selector_rows(setup.get(..load_idx?)?, selector, &mut info, strict)?
    } else {
        None
    };
    let masked_rows = mask.map(|(rows, _)| rows);
    let max_rows = masked_rows.unwrap_or(MAX_ROWS);
    let guard = mask.filter(|_| strict).map(|(_, ip)| ip);
    let aligned = |address: &u64| (address - table).is_multiple_of(4);
    // A masked selector needs every admitted row. Avoid building either
    // index in that case. The nearest aligned reference caps each chunk.
    let next_function_table = if strict && masked_rows.is_some() {
        None
    } else {
        lea_targets
            .get_or_insert_with(|| rip_relative_lea_targets(graph))
            .range((std::ops::Bound::Excluded(table), std::ops::Bound::Unbounded))
            .copied()
            .find(aligned)
    };
    // Under the bounded rules, rows no mask bounds also stop at the next
    // table any code of the image addresses.
    let next_image_table = (bounded && masked_rows.is_none())
        .then(|| {
            let tables = image.code_lea_targets();
            let last_row = table.saturating_add(4 * MAX_ROWS as u64);
            tables[tables.partition_point(|&address| address <= table)..]
                .iter()
                .copied()
                .take_while(|&address| address < last_row)
                .find(aligned)
        })
        .flatten();
    let next_aligned_target = [next_function_table, next_image_table]
        .into_iter()
        .flatten()
        .min();
    let jump_end = jump.next_ip();
    let mut entries = Vec::new();
    let mut table_file_offset = None;
    let mut row_address = table;
    // Whether the rows ended at a bound: another table, the end of the
    // data the image keeps as it is, or a row that leads outside code.
    let mut ends_at_bound = false;
    'rows: while entries.len() < max_rows {
        let mut rows = CHUNK_ROWS.min(max_rows - entries.len());
        if let Some(stop) = next_aligned_target {
            if row_address >= stop {
                ends_at_bound = true;
                break;
            }
            let remaining = ((stop - row_address) / 4) as usize;
            rows = rows.min(remaining);
            if rows == 0 {
                ends_at_bound = true;
                break;
            }
        }
        let chunk = match image.read_static_dispatch_table(row_address, rows * 4) {
            Ok(chunk) => chunk,
            // The chunk may run past the table into bytes the image does not
            // keep as they are; its first rows may still be readable alone.
            Err(_) => match image.read_static_dispatch_table(row_address, 4) {
                Ok(row) => row,
                Err(_) => {
                    ends_at_bound = true;
                    break;
                }
            },
        };
        let (offset, bytes) = chunk;
        table_file_offset.get_or_insert(offset);
        for (index, row) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let entry_address = row_address + (index * 4) as u64;
            let word = i32::from_le_bytes(*row);
            let target_address = table.checked_add_signed(i64::from(word))?;
            let outside = !extent.contains(&target_address);
            if bounded && outside && !image.is_executable_code_address(target_address) {
                // No case of a table leads outside code.
                ends_at_bound = true;
                break 'rows;
            }
            if (outside && !(bounded && in_function_part(image, graph, target_address)))
                || (jump.ip()..jump_end).contains(&target_address)
                || (proved && inside_instruction(graph, target_address))
            {
                break 'rows;
            }
            entries.push(JumpTableEntry {
                index: entries.len() as u32,
                entry_address,
                file_offset: offset + (index * 4) as u64,
                bytes: format!("{:02x}{:02x}{:02x}{:02x}", row[0], row[1], row[2], row[3]),
                target_address,
            });
        }
        row_address += bytes.len() as u64;
    }
    if entries.len() < 2 {
        return None;
    }
    let mut assumptions = match masked_rows {
        // Every row the mask admits was read: nothing is assumed of the
        // selector.
        Some(rows) if entries.len() == rows => Vec::new(),
        // Fewer rows than the mask admits: the selector may reach past them.
        Some(_) => return None,
        None if strict => vec![format!(
            "{UNBOUNDED_ROWS}: scanning within the extent {extent_source} declares and its \
             cold parts is heuristic, including stops at interior lea references"
        )],
        None if bounded && ends_at_bound => vec![format!(
            "no guard bounds the selector: rows are read while their destinations stay \
             inside the function extent {extent_source} declares or in a part of the \
             function outside it, none inside an instruction the function decodes, up to \
             the next table the image's code addresses, the end of the readable data or a \
             row that leads outside code"
        )],
        None if bounded => vec![format!(
            "{UNBOUNDED_ROWS}: they stop at the first destination outside the function \
             extent {extent_source} declares and the function's parts, or inside an \
             instruction it decodes, which rows past the table need not reach"
        )],
        None if proved => vec![format!(
            "no guard bounds the selector: rows are read while their destinations stay \
             inside the function extent {extent_source} declares and none lies inside \
             an instruction the function decodes, up to another table the function \
             addresses"
        )],
        None => vec![format!(
            "no guard bounds the selector: rows are read while their destinations stay \
             inside the function extent {extent_source} declares, up to another \
             table the function addresses"
        )],
    };
    if base_assumed {
        assumptions.push(format!(
            "{} keeps its value across a call, as the {} calling convention requires",
            format!("{base:?}").to_ascii_lowercase(),
            if image.info.format == "pe" {
                "Microsoft x64"
            } else {
                "System V AMD64"
            }
        ));
    }
    Some(Dispatch {
        jump_address: jump.ip(),
        protected_start: guard.map_or(jump.ip(), |ip| ip + 1),
        compare_address: guard.unwrap_or(before_jump.address),
        evidence: JumpTableEvidence {
            encoding: "x86_64_rip_relative_i32".to_owned(),
            selector: format!("{selector:?}").to_ascii_lowercase(),
            guard_address: guard.unwrap_or(load_address),
            alternate_guard_address: None,
            extra_guard_addresses: Vec::new(),
            reentry_guards: Vec::new(),
            default_address: None,
            table_address: table,
            table_file_offset: table_file_offset?,
            target_base: None,
            index_remap: None,
            selector_proof: None,
            entries,
            assumptions,
        },
    })
}

/// The rows a selector admits when the last write to it in `before` (the
/// setup ahead of the row load) is `and` with an immediate to its 32- or
/// 64-bit register: at most the mask plus one, as a 32-bit destination also
/// clears the upper half (Intel SDM volume 1, section 3.4.1.1).
fn masked_selector_rows(
    before: &[crate::analysis::InstructionRecord],
    selector: Register,
    info: &mut InstructionInfoFactory,
    strict: bool,
) -> Option<Option<(usize, u64)>> {
    // A masked selector must use a contiguous low-bit mask at its last write.
    // Keep scanning for evidence of a discarded mask only in the setup window.
    let mut overwritten = false;
    let mut discarded = false;
    let mut replaced = Register::None;
    for (distance, record) in before.iter().rev().enumerate() {
        let instruction = decode_any(record)?;
        let writes = !overwritten && writes_any(info, &instruction, &[selector]);
        let masked = matches!(
            instruction.code(),
            Code::And_rm32_imm8
                | Code::And_rm32_imm32
                | Code::And_EAX_imm32
                | Code::And_rm64_imm8
                | Code::And_rm64_imm32
                | Code::And_RAX_imm32
        ) && instruction.op0_kind() == OpKind::Register
            && instruction.op0_register().full_register() == selector;
        // A byte write alone leaves the high bits live. An immediately following
        // zero extension of that exact byte defines the entire index.
        let byte_mask = if strict
            && writes
            && matches!(
                instruction.code(),
                Code::Movzx_r32_rm8 | Code::Movzx_r64_rm8
            )
            && instruction.op1_kind() == OpKind::Register
        {
            before
                .len()
                .checked_sub(distance + 2)
                .and_then(|i| decode_any(&before[i]))
                .filter(|mask| {
                    mask.next_ip() == instruction.ip()
                        && matches!(mask.code(), Code::And_AL_imm8 | Code::And_rm8_imm8)
                        && mask.op0_kind() == OpKind::Register
                        && mask.op0_register() == instruction.op1_register()
                })
        } else {
            None
        };
        if (writes && masked) || byte_mask.is_some() {
            let instruction = byte_mask.as_ref().unwrap_or(&instruction);
            let rows = usize::try_from(instruction.immediate(1))
                .ok()
                .filter(|&mask| mask < MAX_ROWS)
                .map(|mask| mask + 1);
            if strict && !rows.is_some_and(|n| n >= 2 && n.is_power_of_two()) {
                // A zero extension defines a fresh index even when its byte
                // has holes. Leave that table speculative, with no bound.
                return byte_mask.is_some().then_some(None);
            }
            return Some(rows.map(|count| (count, instruction.ip())));
        }
        if strict
            && distance < MAX_SETUP
            && instruction.mnemonic() == iced_x86::Mnemonic::And
            && instruction.op0_kind() == OpKind::Register
            && matches!(
                instruction.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64
            )
        {
            // A partial write leaves high bits in the index. Also refuse
            // a dead mask immediately overwritten by a register copy or
            // RIP-relative LEA. Arithmetic on another live value supplies
            // no evidence either way, even right before the table setup.
            discarded |= writes || instruction.op0_register().full_register() == replaced;
        }
        replaced = if (instruction.code() == Code::Lea_r64_m
            && instruction.memory_base() == Register::RIP)
            || (matches!(
                instruction.code(),
                Code::Mov_r32_rm32 | Code::Mov_rm32_r32 | Code::Mov_r64_rm64 | Code::Mov_rm64_r64
            ) && instruction.op0_kind() == OpKind::Register
                && instruction.op1_kind() == OpKind::Register
                && instruction.op0_register().full_register()
                    != instruction.op1_register().full_register())
        {
            instruction.op0_register().full_register()
        } else {
            Register::None
        };
        overwritten |= writes;
        if overwritten && (!strict || distance + 1 >= MAX_SETUP) {
            break;
        }
    }
    (!discarded).then_some(None)
}

/// Whether `address`, outside the function's declared extent, lies in a
/// part of it: an instruction its graph decodes starts there, or the unwind
/// table describes a range holding it as code entered in another function's
/// frame (a compiler-split cold part, [`crate::unwind_fragments`]).
fn in_function_part(image: &Image, graph: &FunctionGraph, address: u64) -> bool {
    let after = graph.blocks.partition_point(|block| block.start <= address);
    graph.blocks[..after].iter().rev().take(4).any(|block| {
        block
            .instructions
            .binary_search_by_key(&address, |record| record.address)
            .is_ok()
    }) || image
        .unwind_facts()
        .fragments
        .range(..=address)
        .next_back()
        .is_some_and(|(_, &end)| address < end)
}

/// Whether `address` lies inside, not at the start of, an instruction of
/// the graph. Blocks are sorted by start; the instruction holding the
/// address starts in one of the last blocks that start at or below it.
fn inside_instruction(graph: &FunctionGraph, address: u64) -> bool {
    let after = graph.blocks.partition_point(|block| block.start <= address);
    graph.blocks[..after].iter().rev().take(4).any(|block| {
        let at = block
            .instructions
            .partition_point(|record| record.address < address);
        at.checked_sub(1)
            .and_then(|at| block.instructions.get(at))
            .is_some_and(|record| address < record.address.saturating_add(u64::from(record.size)))
    })
}

fn verified_function_extent(image: &Image, entry: u64) -> Option<(Range<u64>, &'static str)> {
    const MAX_ELF_UNGUARDED_EXTENT: u64 = 256 * 1024;
    if image.info.format == "pe" {
        return image
            .pe_x64_unwind_owner_extent(entry)
            .map(|extent| (extent, "the exception directory"));
    }
    if image.info.format == "elf" && image.info.architecture == "x86_64" {
        let extents = image.function_extents();
        let explicit_end = *extents.get(&entry)?;
        let segment_end = image
            .info
            .segments
            .iter()
            .filter(|seg| seg.executable)
            .find_map(|seg| {
                let end = seg.address.checked_add(seg.memory_size)?;
                (entry >= seg.address && entry < end).then_some(end)
            })?;
        let end = explicit_end
            .or_else(|| {
                extents
                    .range(entry.saturating_add(1)..)
                    .next()
                    .map(|(&next, _)| next)
            })
            .unwrap_or(segment_end)
            .min(segment_end);
        if end > entry && end - entry <= MAX_ELF_UNGUARDED_EXTENT {
            return Some((entry..end, "the ELF function table"));
        }
    }
    None
}

fn is_add(instruction: &Instruction, destination: Register) -> bool {
    matches!(instruction.code(), Code::Add_rm64_r64 | Code::Add_r64_rm64)
        && instruction.op0_kind() == OpKind::Register
        && instruction.op1_kind() == OpKind::Register
        && instruction.op0_register().full_register() == destination
        && instruction.op1_register().full_register() != destination
}

fn is_row_load(instruction: &Instruction, destination: Register, base: Register) -> bool {
    instruction.code() == Code::Movsxd_r64_rm32
        && instruction.op0_register().full_register() == destination
        && instruction.op1_kind() == OpKind::Memory
        && instruction.memory_base().full_register() == base
        && instruction.memory_index() != Register::None
        && instruction.memory_index_scale() == 4
        && instruction.memory_displacement64() == 0
}

/// Recheck an extent scan without changing the saved graph. Only local
/// definitions on the unbroken path to this load can bound its index.
pub(crate) fn bounded_dispatch(
    graph: &FunctionGraph,
    jump: u64,
    table: &JumpTableEvidence,
) -> bool {
    let [assumption] = table.assumptions.as_slice() else {
        return false;
    };
    if !assumption.starts_with(UNBOUNDED_ROWS)
        || table.encoding != "x86_64_rip_relative_i32"
        || table.default_address.is_some()
        || table.index_remap.is_some()
        || table.target_base.is_some()
        || !(2..=MAX_ROWS).contains(&table.entries.len())
    {
        return false;
    }
    let after = graph.blocks.partition_point(|b| b.start <= jump);
    let Some(block) = graph.blocks[..after].last() else {
        return false;
    };
    if local_rows(block, jump, table) != Some(table.entries.len()) {
        return false;
    }
    // A block start cannot certify a target inside another decode. Check
    // the whole partition once, even with many short overlapping blocks.
    if !graph.blocks.windows(2).all(|pair| {
        pair[0].instructions.last().is_some_and(|r| {
            r.address
                .checked_add(u64::from(r.size))
                .is_some_and(|end| end <= pair[1].start)
        })
    }) {
        return false;
    }
    table.entries.iter().enumerate().all(|(i, row)| {
        let offset = i as u64 * 4;
        let pc = row.target_address;
        row.index as usize == i
            && table.table_address.checked_add(offset) == Some(row.entry_address)
            && table.table_file_offset.checked_add(offset) == Some(row.file_offset)
            && row.bytes.len() == 8
            && graph
                .blocks
                .binary_search_by_key(&pc, |b| b.start)
                .ok()
                .is_some_and(|j| {
                    graph.blocks[j]
                        .instructions
                        .first()
                        .is_some_and(|r| r.address == pc)
                })
    })
}

fn local_rows(block: &Block, jump: u64, table: &JumpTableEvidence) -> Option<usize> {
    let (last, before) = block.instructions.split_last()?;
    let branch = super::decode_jump(last)?;
    if last.address != jump
        || branch.code() != Code::Jmp_rm64
        || branch.op0_kind() != OpKind::Register
    {
        return None;
    }
    let dest = branch.op0_register();
    let mut add = false;
    let mut base = Register::None;
    let mut selector = Register::None;
    let mut lea = false;
    let mut shift = 0;
    let mut previous = jump;
    let mut info = InstructionInfoFactory::new();
    for r in before.iter().rev().take(24) {
        let i = super::decode(r)?;
        if i.next_ip() != previous || i.flow_control() != iced_x86::FlowControl::Next {
            return None;
        }
        previous = i.ip();
        if !add {
            if is_add(&i, dest) {
                base = i.op1_register();
                add = true;
            } else if writes_any(&mut info, &i, &[dest]) {
                return None;
            }
            continue;
        }
        if selector == Register::None {
            if is_row_load(&i, dest, base) && i.ip() == table.guard_address {
                selector = i.memory_index();
                if selector == base || !selector.is_gpr64() {
                    return None;
                }
            } else if writes_any(&mut info, &i, &[base, dest]) {
                return None;
            }
            continue;
        }
        if !lea && writes_any(&mut info, &i, &[base]) {
            if i.code() != Code::Lea_r64_m
                || i.memory_base() != Register::RIP
                || i.op0_register() != base
            {
                return None;
            }
            let (bytes, n) = super::record_bytes(r)?;
            let displacement = i64::from(i32::from_le_bytes(
                bytes.get(n.checked_sub(4)?..n)?.try_into().ok()?,
            ));
            if i.next_ip().checked_add_signed(displacement)? != table.table_address {
                return None;
            }
            lea = true;
        }
        if !writes_any(&mut info, &i, &[selector]) {
            continue;
        }
        if i.op0_kind() != OpKind::Register || i.op0_register().full_register() != selector {
            return None;
        }
        match i.code() {
            Code::Movzx_r32_rm8 | Code::Movzx_r64_rm8 if lea && shift < 8 => {
                return Some(256 >> shift);
            }
            Code::Shr_rm32_imm8 | Code::Shr_rm64_imm8 if lea && shift == 0 => {
                let bits = if i.op0_register().is_gpr64() { 64 } else { 32 };
                shift = i.immediate8();
                if shift == 0 || shift >= bits {
                    return None;
                }
                if bits - shift <= 9 {
                    return Some(1usize << (bits - shift));
                }
            }
            Code::Mov_r32_rm32 | Code::Mov_rm32_r32 | Code::Mov_r64_rm64 | Code::Mov_rm64_r64
                if i.op1_kind() == OpKind::Register =>
            {
                selector = i.op1_register().full_register()
            }
            _ => return None,
        }
    }
    None
}

fn writes_any(
    info: &mut InstructionInfoFactory,
    instruction: &Instruction,
    registers: &[Register],
) -> bool {
    info.info(instruction).used_registers().iter().any(|used| {
        matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) && registers.contains(&used.register().full_register())
    })
}

/// Every RIP-relative `lea` destination addressed by the function.
fn rip_relative_lea_targets(graph: &FunctionGraph) -> BTreeSet<u64> {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter_map(decode_any)
        .filter(|instruction| {
            instruction.code() == Code::Lea_r64_m && instruction.memory_base() == Register::RIP
        })
        .map(|instruction| instruction.memory_displacement64())
        .collect()
}

#[cfg(test)]
mod tests {
    use object::pe;

    use crate::analysis::{Limits, analyze_function};
    use crate::image::Image;

    const BASE: u64 = 0x1_4000_0000;
    const TABLE: u64 = BASE + 0x2080;

    fn build_pe(function: &[u8], unwind_end: u32, cases: &[u64]) -> Vec<u8> {
        const OPTIONAL: usize = 0x98;
        const DIRECTORIES: usize = OPTIONAL + 112;
        const SECTIONS: usize = DIRECTORIES + 16 * 8;
        let mut bytes = vec![0_u8; 0x800];
        let put16 = |buffer: &mut [u8], offset: usize, value: u16| {
            buffer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        };
        let put32 = |buffer: &mut [u8], offset: usize, value: u32| {
            buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        bytes[..2].copy_from_slice(b"MZ");
        put32(&mut bytes, 0x3c, 0x80);
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        put16(&mut bytes, 0x84, pe::IMAGE_FILE_MACHINE_AMD64.0);
        put16(&mut bytes, 0x86, 2);
        put16(&mut bytes, 0x94, 240);
        put16(&mut bytes, 0x96, pe::IMAGE_FILE_EXECUTABLE_IMAGE.0);
        put16(&mut bytes, OPTIONAL, pe::IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        bytes[OPTIONAL + 24..OPTIONAL + 32].copy_from_slice(&BASE.to_le_bytes());
        put32(&mut bytes, OPTIONAL + 32, 0x1000);
        put32(&mut bytes, OPTIONAL + 36, 0x200);
        put32(&mut bytes, OPTIONAL + 56, 0x3000);
        put32(&mut bytes, OPTIONAL + 60, 0x400);
        put32(&mut bytes, OPTIONAL + 108, 16);
        let exception = DIRECTORIES + 8 * pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION;
        put32(&mut bytes, exception, 0x2000);
        put32(&mut bytes, exception + 4, 12);
        let code = pe::IMAGE_SCN_CNT_CODE | pe::IMAGE_SCN_MEM_READ | pe::IMAGE_SCN_MEM_EXECUTE;
        let data = pe::IMAGE_SCN_CNT_INITIALIZED_DATA | pe::IMAGE_SCN_MEM_READ;
        for (header, rva, raw, flags) in [
            (SECTIONS, 0x1000, 0x400, code),
            (SECTIONS + 40, 0x2000, 0x600, data),
        ] {
            put32(&mut bytes, header + 8, 0x200);
            put32(&mut bytes, header + 12, rva);
            put32(&mut bytes, header + 16, 0x200);
            put32(&mut bytes, header + 20, raw);
            put32(&mut bytes, header + 36, flags.0);
        }
        bytes[0x400..0x400 + function.len()].copy_from_slice(function);
        // .pdata row and its V1 unwind header (no codes).
        put32(&mut bytes, 0x600, 0x1000);
        put32(&mut bytes, 0x604, unwind_end);
        put32(&mut bytes, 0x608, 0x2040);
        bytes[0x640] = 1;
        for (row, &case) in cases.iter().enumerate() {
            let offset = (BASE + case).wrapping_sub(TABLE) as u32;
            put32(&mut bytes, 0x680 + row * 4, offset);
        }
        bytes
    }

    /// A function at RVA 0x1000 whose exception row covers its three cases,
    /// dispatched through an unguarded table of three rows at RVA 0x2080. The
    /// fourth row (zero) names the table itself, outside the function.
    fn image_bytes() -> Vec<u8> {
        #[rustfmt::skip]
        let function = [
            0x48, 0x8d, 0x0d, 0x79, 0x10, 0x00, 0x00, // lea rcx, [rip + 0x1079] (TABLE)
            0x48, 0x63, 0x04, 0x91,                   // movsxd rax, dword ptr [rcx + rdx*4]
            0x48, 0x01, 0xc8,                         // add rax, rcx
            0xff, 0xe0,                               // jmp rax
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x1010: mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x1016: mov eax, 2; ret
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x101c: mov eax, 3; ret
        ];
        build_pe(&function, 0x1022, &[0x1010, 0x1016, 0x101c])
    }

    #[test]
    fn an_unguarded_rip_relative_table_is_read_within_the_declared_extent() -> anyhow::Result<()> {
        let path =
            std::env::temp_dir().join(format!("zword-unguarded-switch-{}", std::process::id()));
        std::fs::write(&path, image_bytes())?;
        let result = (|| -> anyhow::Result<()> {
            let image = Image::open(&path)?;
            let limits = Limits {
                max_instructions: 256,
                max_blocks: 64,
            };
            let graph = analyze_function(&image, BASE + 0x1000, limits)?;
            let jump = graph
                .blocks
                .iter()
                .filter_map(|block| block.instructions.last())
                .find(|record| record.address == BASE + 0x100e)
                .expect("the dispatch jump");
            let table = jump.jump_table.as_ref().expect("a recovered table");
            let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
            assert_eq!(targets, [BASE + 0x1010, BASE + 0x1016, BASE + 0x101c]);
            assert_eq!(table.table_address, TABLE);
            assert_eq!(table.default_address, None);
            assert!(!table.assumptions.is_empty());
            for case in [0x1010, 0x1016, 0x101c] {
                assert!(graph.blocks.iter().any(|block| block.start == BASE + case));
            }
            assert!(
                graph
                    .warnings
                    .iter()
                    .all(|warning| !warning.starts_with("unresolved indirect branch"))
            );
            Ok(())
        })();
        std::fs::remove_file(&path)?;
        result
    }

    #[test]
    fn guarded_switch_keeps_its_proved_bound_over_unguarded_recovery() -> anyhow::Result<()> {
        // Guard checks rdx <= 1 (2 entries), even though the table in .rdata
        // has a third in-extent offset right after row 1. Guarded recovery must
        // win and keep both the default destination and the 2-row bound.
        #[rustfmt::skip]
        let function = [
            0x48, 0x83, 0xfa, 0x01,                   // 0x1000: cmp rdx, 1
            0x77, 0x10,                               // 0x1004: ja  0x1016 (default)
            0x48, 0x8d, 0x0d, 0x73, 0x10, 0x00, 0x00, // 0x1006: lea rcx, [rip + 0x1073] (TABLE)
            0x48, 0x63, 0x04, 0x91,                   // 0x100d: movsxd rax, dword ptr [rcx + rdx*4]
            0x48, 0x01, 0xc8,                         // 0x1011: add rax, rcx
            0xff, 0xe0,                               // 0x1014: jmp rax
            0xb8, 0, 0, 0, 0, 0xc3,                   // 0x1016: default: mov eax, 0; ret
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x101c: case 0: mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x1022: case 1: mov eax, 2; ret
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x1028: extra in-extent code
        ];
        let path = std::env::temp_dir().join(format!(
            "zword-guarded-over-unguarded-{}",
            std::process::id()
        ));
        std::fs::write(
            &path,
            build_pe(&function, 0x102e, &[0x101c, 0x1022, 0x1028]),
        )?;
        let result = (|| -> anyhow::Result<()> {
            let image = Image::open(&path)?;
            let limits = Limits {
                max_instructions: 256,
                max_blocks: 64,
            };
            let graph = analyze_function(&image, BASE + 0x1000, limits)?;
            let jump = graph
                .blocks
                .iter()
                .filter_map(|block| block.instructions.last())
                .find(|record| record.address == BASE + 0x1014)
                .expect("the dispatch jump");
            let table = jump.jump_table.as_ref().expect("a recovered table");
            let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
            assert_eq!(targets, [BASE + 0x101c, BASE + 0x1022]);
            assert_eq!(table.default_address, Some(BASE + 0x1016));
            Ok(())
        })();
        std::fs::remove_file(&path)?;
        result
    }

    /// An ELF x86-64 executable with `code` at `TEXT_VA` (one function
    /// symbol over all of it) and `rodata` at `RODATA_VA`.
    fn build_elf(code: &[u8], rodata: &[u8]) -> Vec<u8> {
        build_elf_sized(code, rodata, code.len() as u64)
    }

    /// As [`build_elf`], the function symbol over the first `fn_len` bytes
    /// of `code` only: the rest is code outside the function's extent.
    pub(super) fn build_elf_sized(code: &[u8], rodata: &[u8], fn_len: u64) -> Vec<u8> {
        const TEXT_VA: u64 = 0x40_1000;
        const RODATA_VA: u64 = 0x40_2000;
        let strtab = b"\0switch_fn\0";
        let mut symtab = vec![0u8; 48];
        symtab[24..28].copy_from_slice(&1u32.to_le_bytes());
        symtab[28] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
        symtab[32..40].copy_from_slice(&TEXT_VA.to_le_bytes());
        symtab[40..48].copy_from_slice(&fn_len.to_le_bytes());
        let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";

        let text_off = 0x1000usize;
        let rodata_off = 0x2000usize;
        let symtab_off = 0x2100usize;
        let strtab_off = 0x2140usize;
        let shstrtab_off = 0x2160usize;
        let shdr_off = 0x2200usize;
        let mut elf = vec![0u8; shdr_off + 6 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&TEXT_VA.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&6u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&5u16.to_le_bytes()); // e_shstrndx
        // PT_LOAD .text (r-x)
        let ph0 = &mut elf[64..120];
        ph0[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph0[4..8].copy_from_slice(&5u32.to_le_bytes());
        ph0[8..16].copy_from_slice(&(text_off as u64).to_le_bytes());
        ph0[16..24].copy_from_slice(&TEXT_VA.to_le_bytes());
        ph0[24..32].copy_from_slice(&TEXT_VA.to_le_bytes());
        ph0[32..40].copy_from_slice(&(code.len() as u64).to_le_bytes());
        ph0[40..48].copy_from_slice(&(code.len() as u64).to_le_bytes());
        ph0[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        // PT_LOAD .rodata (r--)
        let ph1 = &mut elf[120..176];
        ph1[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph1[4..8].copy_from_slice(&4u32.to_le_bytes());
        ph1[8..16].copy_from_slice(&(rodata_off as u64).to_le_bytes());
        ph1[16..24].copy_from_slice(&RODATA_VA.to_le_bytes());
        ph1[24..32].copy_from_slice(&RODATA_VA.to_le_bytes());
        ph1[32..40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        ph1[40..48].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        ph1[48..56].copy_from_slice(&0x1000u64.to_le_bytes());

        elf[text_off..text_off + code.len()].copy_from_slice(code);
        elf[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
        elf[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
        elf[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);
        elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        let write_sh = |buf: &mut [u8],
                        idx: usize,
                        name: u32,
                        ty: u32,
                        flags: u64,
                        va: u64,
                        off: usize,
                        sz: usize,
                        link: u32,
                        info: u32,
                        ent: u64| {
            let s = &mut buf[shdr_off + idx * 64..shdr_off + (idx + 1) * 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&ty.to_le_bytes());
            s[8..16].copy_from_slice(&flags.to_le_bytes());
            s[16..24].copy_from_slice(&va.to_le_bytes());
            s[24..32].copy_from_slice(&(off as u64).to_le_bytes());
            s[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[44..48].copy_from_slice(&info.to_le_bytes());
            s[48..56].copy_from_slice(&8u64.to_le_bytes());
            s[56..64].copy_from_slice(&ent.to_le_bytes());
        };
        write_sh(&mut elf, 1, 1, 1, 6, TEXT_VA, text_off, code.len(), 0, 0, 0);
        write_sh(
            &mut elf,
            2,
            7,
            1,
            2,
            RODATA_VA,
            rodata_off,
            rodata.len(),
            0,
            0,
            0,
        );
        write_sh(&mut elf, 3, 15, 2, 0, 0, symtab_off, symtab.len(), 4, 1, 24);
        write_sh(&mut elf, 4, 23, 3, 0, 0, strtab_off, strtab.len(), 0, 0, 0);
        write_sh(
            &mut elf,
            5,
            31,
            3,
            0,
            0,
            shstrtab_off,
            shstrtab.len(),
            0,
            0,
            0,
        );
        elf
    }

    #[test]
    fn recovers_unguarded_signed_i32_table_in_elf_x64() -> anyhow::Result<()> {
        const TEXT_VA: u64 = 0x40_1000;
        const RODATA_VA: u64 = 0x40_2000;
        const TABLE_VA: u64 = RODATA_VA;
        // Function at 0x401000:
        //   0x401000: lea rcx, [rip + 0xff9]  (0x401007 + 0xff9 = 0x402000)
        //   0x401007: movsxd rdx, dword ptr [rcx + rax*4]
        //   0x40100b: add rdx, rcx
        //   0x40100e: jmp rdx
        //   0x401010: mov eax, 1; ret
        //   0x401016: mov eax, 2; ret
        //   0x40101c: mov eax, 3; ret
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00,
            0x48, 0x63, 0x14, 0x81,
            0x48, 0x01, 0xca,
            0xff, 0xe2,
            0xb8, 1, 0, 0, 0, 0xc3,
            0xb8, 2, 0, 0, 0, 0xc3,
            0xb8, 3, 0, 0, 0, 0xc3,
        ];
        // Signed 32-bit offsets from TABLE_VA (0x402000) back into .text (0x401010..0x40101c)
        // followed by a sentinel outside the function extent.
        let mut rodata = Vec::new();
        for target in [
            TEXT_VA + 0x10,
            TEXT_VA + 0x16,
            TEXT_VA + 0x1c,
            TEXT_VA + 0x200,
        ] {
            let disp = (target as i64 - TABLE_VA as i64) as i32;
            rodata.extend_from_slice(&disp.to_le_bytes());
        }
        let elf = build_elf(&code, &rodata);
        let path =
            std::env::temp_dir().join(format!("zword-elf-unguarded-jt-{}", std::process::id()));
        std::fs::write(&path, elf)?;
        let result = (|| -> anyhow::Result<()> {
            let image = Image::open(&path)?;
            let graph = analyze_function(
                &image,
                TEXT_VA,
                Limits {
                    max_instructions: 256,
                    max_blocks: 64,
                },
            )?;
            let jump = graph
                .blocks
                .iter()
                .filter_map(|block| block.instructions.last())
                .find(|record| record.address == TEXT_VA + 0x0e)
                .expect("the dispatch jump");
            let table = jump.jump_table.as_ref().expect("recovered ELF table");
            let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
            assert_eq!(targets, [TEXT_VA + 0x10, TEXT_VA + 0x16, TEXT_VA + 0x1c]);
            Ok(())
        })();
        std::fs::remove_file(&path)?;
        result
    }

    /// Analyze the function at `TEXT_VA` of an ELF made of `code` and
    /// `rodata` under `profile`, and return the table of its jump at
    /// `jump`, if one was recovered.
    fn elf_table_under(
        code: &[u8],
        rodata: &[u8],
        jump: u64,
        profile: crate::analysis::AnalysisProfile,
        name: &str,
    ) -> anyhow::Result<Option<crate::jump_table::JumpTableEvidence>> {
        elf_table_sized(code, code.len() as u64, rodata, jump, profile, name)
    }

    /// As [`elf_table_under`], the function's extent the first `fn_len`
    /// bytes of `code`.
    fn elf_table_sized(
        code: &[u8],
        fn_len: u64,
        rodata: &[u8],
        jump: u64,
        profile: crate::analysis::AnalysisProfile,
        name: &str,
    ) -> anyhow::Result<Option<crate::jump_table::JumpTableEvidence>> {
        let path =
            std::env::temp_dir().join(format!("zword-elf-unguarded-{name}-{}", std::process::id()));
        std::fs::write(&path, build_elf_sized(code, rodata, fn_len))?;
        let result = (|| -> anyhow::Result<_> {
            let image = Image::open(&path)?;
            let graph = crate::analysis::analyze_function_with_profile(
                &image,
                0x40_1000,
                Limits {
                    max_instructions: 256,
                    max_blocks: 64,
                },
                profile,
                None,
            )?;
            Ok(graph
                .blocks
                .iter()
                .filter_map(|block| block.instructions.last())
                .find(|record| record.address == jump)
                .and_then(|record| record.jump_table.as_deref().cloned()))
        })();
        std::fs::remove_file(&path)?;
        result
    }

    /// Rows of an i32 table at 0x402000 relative to it.
    pub(super) fn rows_to(targets: &[u64]) -> Vec<u8> {
        targets
            .iter()
            .flat_map(|&target| ((target as i64 - 0x40_2000) as i32).to_le_bytes())
            .collect()
    }

    #[test]
    fn audit71_masked_table_requires_plain_addressing() -> anyhow::Result<()> {
        for prefix in [0x90, 0x64, 0x65, 0x67] {
            let code = [
                0x89, 0xf8, 0x83, 0xe0, 3, 0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0, 0, prefix, 0x48, 0x63,
                0x14, 0x81, 0x48, 1, 0xca, 0xff, 0xe2, 0xc3, 0xc3, 0xc3, 0xc3,
            ];
            let rows = rows_to(&[0x401016, 0x401017, 0x401018, 0x401019]);
            let table = elf_table_under(
                &code,
                &rows,
                0x401014,
                crate::analysis::AnalysisProfile::Current,
                "address",
            )?;
            assert_eq!(table.is_some(), prefix == 0x90, "prefix {prefix:x}");
        }
        Ok(())
    }

    #[test]
    fn a_selector_masked_with_and_bounds_an_elf_table_without_assumption() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0x83, 0xe0, 0x03,                         // 0x401002 and eax, 3
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // 0x401005 lea rcx, [rip + 0xff4]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100c movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401010 add rdx, rcx
            0xff, 0xe2,                               // 0x401013 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401015 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101b
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401021
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x401027
        ];
        // The four rows the mask admits, then bytes that read as a row into
        // the middle of the first case's `mov`.
        let rodata = rows_to(&[0x40_1015, 0x40_101b, 0x40_1021, 0x40_1027, 0x40_1016]);
        let table = elf_table_under(&code, &rodata, 0x40_1013, AnalysisProfile::Current, "mask")?
            .expect("the masked table is recovered");
        let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
        assert_eq!(targets, [0x40_1015, 0x40_101b, 0x40_1021, 0x40_1027]);
        assert!(table.assumptions.is_empty(), "{:?}", table.assumptions);
        // v148 reads the fifth row too, and its graph then rejects the table.
        let v148 = elf_table_under(
            &code,
            &rodata,
            0x40_1013,
            AnalysisProfile::PreRustTables,
            "mask-v148",
        )?;
        assert!(v148.is_none());
        Ok(())
    }

    /// A masked selector with fewer readable rows than the mask admits may
    /// reach past them: the table is refused, where the extent rule of
    /// v148 kept its three rows.
    #[test]
    fn a_mask_with_fewer_rows_than_it_admits_refuses_the_table() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0x83, 0xe0, 0x03,                         // 0x401002 and eax, 3
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // 0x401005 lea rcx, [rip + 0xff4]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100c movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401010 add rdx, rcx
            0xff, 0xe2,                               // 0x401013 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401015 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101b
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401021
        ];
        // Three rows, then one outside the image's code.
        let rodata = rows_to(&[0x40_1015, 0x40_101b, 0x40_1021, 0x50_0000]);
        let masked = elf_table_under(&code, &rodata, 0x40_1013, AnalysisProfile::Current, "short")?;
        assert!(masked.is_none(), "{masked:?}");
        let v148 = elf_table_under(
            &code,
            &rodata,
            0x40_1013,
            AnalysisProfile::PreRustTables,
            "short-v148",
        )?
        .expect("v148 keeps the rows it reads");
        assert_eq!(v148.entries.len(), 3);
        Ok(())
    }

    /// `and rax, -16` sign-extends its immediate: it keeps the selector's
    /// high bits and bounds nothing, so the rows are read as for any
    /// unguarded table and keep their assumption.
    #[test]
    fn a_negative_mask_bounds_no_table() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0x48, 0x83, 0xe0, 0xf0,                   // 0x401002 and rax, -16
            0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00, // 0x401006 lea rcx, [rip + 0xff3]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100d movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401011 add rdx, rcx
            0xff, 0xe2,                               // 0x401014 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401016 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101c
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401022
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x401028
        ];
        let rodata = rows_to(&[0x40_1016, 0x40_101c, 0x40_1022, 0x40_1028, 0x50_0000]);
        let table = elf_table_under(
            &code,
            &rodata,
            0x40_1014,
            AnalysisProfile::PreStrictTables,
            "negative",
        )?
        .expect("the rows are read as for any unguarded table");
        assert_eq!(table.entries.len(), 4);
        assert!(
            elf_table_under(
                &code,
                &rodata,
                0x40_1014,
                AnalysisProfile::Current,
                "negative-current"
            )?
            .is_none()
        );
        assert!(!table.assumptions.is_empty());
        Ok(())
    }

    /// The graph of a callee for the preserved-register proof is built
    /// under the profile its tag names, not under the rules of the build
    /// that runs: the extent rule of `PreRustTables` (tags 1 to 10) rejects
    /// this masked table, which the rules of sweep v150 (`PreRowBounds`,
    /// the strict tags) read.
    #[test]
    fn a_callee_graph_follows_the_frozen_profile_not_the_current_rules() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x89, 0xf8, 0x83, 0xe0, 0x03,
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00,
            0x48, 0x63, 0x14, 0x81, 0x48, 0x01, 0xca, 0xff, 0xe2,
            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
            0xb8, 3, 0, 0, 0, 0xc3, 0xb8, 4, 0, 0, 0, 0xc3,
        ];
        let rodata = rows_to(&[0x40_1015, 0x40_101b, 0x40_1021, 0x40_1027, 0x40_1016]);
        let path =
            std::env::temp_dir().join(format!("zword-elf-frozen-callee-{}", std::process::id()));
        std::fs::write(&path, build_elf(&code, &rodata))?;
        let result = (|| -> anyhow::Result<()> {
            let image = Image::open(&path)?;
            let limits = Limits {
                max_instructions: 256,
                max_blocks: 64,
            };
            let table = |profile| -> anyhow::Result<bool> {
                let graph = crate::analysis::analyze_for_preserved_summary(
                    &image, 0x40_1000, limits, profile,
                )?;
                Ok(graph
                    .blocks
                    .iter()
                    .filter_map(|block| block.instructions.last())
                    .any(|record| record.jump_table.is_some()))
            };
            use crate::callee_effects::PreservedAbi;
            assert!(table(AnalysisProfile::Current)?);
            assert!(!table(PreservedAbi::SysvAmd64CalleeSaved.graph_profile())?);
            assert!(table(
                PreservedAbi::SysvAmd64CalleeSavedStrict.graph_profile()
            )?);
            Ok(())
        })();
        std::fs::remove_file(&path)?;
        result
    }

    #[test]
    fn unbounded_rows_stop_at_the_first_destination_inside_a_decoded_instruction()
    -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x0f, 0xb6, 0x07,                         // 0x401000 movzx eax, byte [rdi]
            0x48, 0x8d, 0x0d, 0xf6, 0x0f, 0x00, 0x00, // 0x401003 lea rcx, [rip + 0xff6]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100a movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x40100e add rdx, rcx
            0xff, 0xe2,                               // 0x401011 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401013 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x401019
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x40101f
        ];
        // Three rows, then one into the first case's `mov`, one to a case
        // start, and one outside the function.
        let rodata = rows_to(&[
            0x40_1013, 0x40_1019, 0x40_101f, 0x40_1014, 0x40_101f, 0x40_1200,
        ]);
        let table = elf_table_under(
            &code,
            &rodata,
            0x40_1011,
            AnalysisProfile::PreRowBounds,
            "stop-v150",
        )?
        .expect("the table is recovered up to the row inside an instruction");
        let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
        assert_eq!(targets, [0x40_1013, 0x40_1019, 0x40_101f]);
        assert_eq!(table.assumptions.len(), 1);
        assert!(
            table.assumptions[0].contains("none lies inside an instruction the function decodes"),
            "{:?}",
            table.assumptions
        );
        // v151: no other table follows, so nothing bounds these rows; the
        // table is kept, its switch not exhaustive.
        let table = elf_table_under(&code, &rodata, 0x40_1011, AnalysisProfile::Current, "stop")?
            .expect("the table is recovered up to the row inside an instruction");
        let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
        assert_eq!(targets, [0x40_1013, 0x40_1019, 0x40_101f]);
        assert_eq!(table.assumptions.len(), 1);
        assert!(
            table.assumptions[0].starts_with(super::UNBOUNDED_ROWS),
            "{:?}",
            table.assumptions
        );
        let v148 = elf_table_under(
            &code,
            &rodata,
            0x40_1011,
            AnalysisProfile::PreRustTables,
            "stop-v148",
        )?;
        assert!(v148.is_none());
        Ok(())
    }

    fn interior_lea(masked: bool, name: &str) -> anyhow::Result<()> {
        use crate::decompile::{DecompilationStatus, pipeline};
        // Same offsets for both selectors. The second lea takes the address
        // of row 3, which is also a valid index in this eight-way dispatch.
        #[rustfmt::skip]
        let mut code = [
            0x89, 0xf8,                               // mov eax, edi
            0x0f, 0x1f, 0x00,                         // nop or and eax, 7
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // lea rcx, [0x402000]
            0x4c, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea r8, [0x40200c]
            0x48, 0x63, 0x04, 0x81,                   // movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xc8, 0xff, 0xe0,             // add rax, rcx then jmp rax
            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
            0xb8, 3, 0, 0, 0, 0xc3, 0xb8, 4, 0, 0, 0, 0xc3,
            0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 6, 0, 0, 0, 0xc3,
            0xb8, 7, 0, 0, 0, 0xc3, 0xb8, 8, 0, 0, 0, 0xc3,
        ];
        if masked {
            code[2..5].copy_from_slice(&[0x83, 0xe0, 7]);
        }
        let targets: [u64; 8] = std::array::from_fn(|i| 0x40_101c + i as u64 * 6);
        let path = std::env::temp_dir().join(format!("zword-{name}-{}", std::process::id()));
        std::fs::write(&path, build_elf(&code, &rows_to(&targets)))?;
        let image = Image::open(&path);
        std::fs::remove_file(path)?;
        let graph = crate::analysis::analyze_function_with_profile(
            &image?,
            0x40_1000,
            Limits {
                max_instructions: 256,
                max_blocks: 64,
            },
            crate::analysis::AnalysisProfile::Current,
            None,
        )?;
        let output = pipeline::run(&graph, &pipeline::Context::current());
        let table = graph
            .blocks
            .iter()
            .filter_map(|b| b.instructions.last())
            .find_map(|r| r.jump_table.as_deref())
            .expect("table");
        let doc = output.decompilation;
        if masked {
            assert!(table.entries.iter().map(|r| r.target_address).eq(targets));
            assert!(table.assumptions.is_empty());
            assert_eq!(
                doc.status,
                DecompilationStatus::Complete,
                "{:?}",
                doc.unknowns
            );
        } else {
            assert_eq!(
                doc.status,
                DecompilationStatus::Partial,
                "{:?}",
                table.entries
            );
            assert!(table.assumptions[0].starts_with(super::UNBOUNDED_ROWS));
        }
        Ok(())
    }

    #[test]
    fn interior_lea_is_not_an_exhaustive_bound() -> anyhow::Result<()> {
        interior_lea(false, "lea-only")
    }

    #[test]
    fn interior_lea_cannot_truncate_a_masked_dispatch() -> anyhow::Result<()> {
        interior_lea(true, "lea-masked")
    }

    /// Rows past a table that lead to instruction starts of the function are
    /// not cases: v150 reads them up to a row inside an instruction, v151
    /// stops at the next table the image's code addresses, here one a `lea`
    /// the function never runs names.
    #[test]
    fn rows_stop_at_the_next_table_the_image_addresses() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x48, 0x8d, 0x0d, 0xf9, 0x0f, 0x00, 0x00, // 0x401000 lea rcx, [rip + 0xff9]
            0x48, 0x63, 0x14, 0x81,                   // 0x401007 movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x40100b add rdx, rcx
            0xff, 0xe2,                               // 0x40100e jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401010 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x401016
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x40101c
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x401022
            0x48, 0x8d, 0x05, 0xdd, 0x0f, 0x00, 0x00, // 0x401028 lea rax, [rip + 0xfdd]: 0x40200c
            0xc3,                                     // 0x40102f ret
        ];
        // The table's three rows, then the next table's first row, which
        // read from this base leads to the start of 0x401022, then a row
        // outside the function.
        let rodata = rows_to(&[0x40_1010, 0x40_1016, 0x40_101c, 0x40_1022, 0x40_1200]);
        let rows = |profile, name| -> anyhow::Result<(Vec<u64>, Vec<String>)> {
            let table = elf_table_under(&code, &rodata, 0x40_100e, profile, name)?
                .expect("the table is recovered");
            Ok((
                table.entries.iter().map(|row| row.target_address).collect(),
                table.assumptions,
            ))
        };
        let (v150, _) = rows(AnalysisProfile::PreRowBounds, "next-table-v150")?;
        assert_eq!(v150, [0x40_1010, 0x40_1016, 0x40_101c, 0x40_1022]);
        let (v151, assumptions) = rows(AnalysisProfile::PreStrictTables, "next-table")?;
        assert_eq!(v151, [0x40_1010, 0x40_1016, 0x40_101c]);
        assert!(
            assumptions[0].contains("up to the next table the image's code addresses"),
            "{assumptions:?}"
        );
        Ok(())
    }

    /// A row that leads into code outside the function's extent ends the
    /// table under v150. Under v151 it is a case when the function's graph
    /// decodes that code (a GCC `.cold` part it jumps to), and the rows
    /// continue to the next table; when nothing ties that code to the
    /// function, the rows have no bound and the switch is not exhaustive,
    /// never two cases taken for all of them.
    #[test]
    fn a_row_into_a_cold_part_of_the_function_is_a_case() -> anyhow::Result<()> {
        use crate::analysis::AnalysisProfile;
        #[rustfmt::skip]
        let mut code: Vec<u8> = vec![
            0x85, 0xff,                               // 0x401000 test edi, edi
            0x0f, 0x85, 0x38, 0x00, 0x00, 0x00,       // 0x401002 jne 0x401040 (the cold part)
            0x48, 0x8d, 0x0d, 0xf1, 0x0f, 0x00, 0x00, // 0x401008 lea rcx, [rip + 0xff1]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100f movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401013 add rdx, rcx
            0xff, 0xe2,                               // 0x401016 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401018 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101e
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401024
            0x48, 0x8d, 0x05, 0xdf, 0x0f, 0x00, 0x00, // 0x40102a lea rax, [rip + 0xfdf]: 0x402010
            0xc3,                                     // 0x401031 ret
        ];
        code.resize(0x40, 0xcc);
        code.extend([0xb8, 4, 0, 0, 0, 0xc3]); // 0x401040 mov eax, 4; ret: the cold part
        // Four rows, the third into the cold part, then the next table.
        let rodata = rows_to(&[0x40_1018, 0x40_101e, 0x40_1040, 0x40_1024, 0x40_1018]);
        let table = |code: &[u8], profile, name| {
            elf_table_sized(code, 0x40, &rodata, 0x40_1016, profile, name)
        };
        let v150 = table(&code, AnalysisProfile::PreRowBounds, "cold-v150")?.expect("v150 table");
        assert_eq!(v150.entries.len(), 2);
        let v151 = table(&code, AnalysisProfile::PreStrictTables, "cold")?.expect("v151 table");
        let targets: Vec<u64> = v151.entries.iter().map(|row| row.target_address).collect();
        assert_eq!(targets, [0x40_1018, 0x40_101e, 0x40_1040, 0x40_1024]);
        assert!(!v151.assumptions[0].starts_with(super::UNBOUNDED_ROWS));
        let current = table(&code, AnalysisProfile::Current, "cold-current")?.expect("cold part");
        assert!(
            current
                .entries
                .iter()
                .map(|row| row.target_address)
                .eq(targets)
        );
        assert!(current.assumptions[0].starts_with(super::UNBOUNDED_ROWS));
        // Without the jump, nothing ties the code at 0x401040 to the
        // function: two rows, which no bound ends.
        code[2..8].copy_from_slice(&[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00]);
        let loose = table(&code, AnalysisProfile::Current, "cold-loose")?.expect("v151 table");
        assert_eq!(loose.entries.len(), 2);
        assert!(
            loose.assumptions[0].starts_with(super::UNBOUNDED_ROWS),
            "{:?}",
            loose.assumptions
        );
        Ok(())
    }

    #[test]
    fn recovers_elf_unguarded_switch_with_hoisted_base_register() -> anyhow::Result<()> {
        const TEXT_VA: u64 = 0x1000;
        const RODATA_VA: u64 = 0x2000;
        // Entry block hoists `lea rbx, [rip + table]`, branches over a
        // short block, then dispatches via `movsxd rax, dword ptr [rbx+rax*4];
        // add rax, rbx; jmp rax` in a separate block without a local `lea`.
        let mut code = Vec::new();
        // 0x1000: lea rbx, [rip + (0x2000 - 0x1007)] (7 bytes)
        let disp = (RODATA_VA as i64 - (TEXT_VA + 7) as i64) as i32;
        code.extend_from_slice(&[0x48, 0x8d, 0x1d]);
        code.extend_from_slice(&disp.to_le_bytes());
        // 0x1007: test edi, edi; je 0x100d (4 bytes: 85 ff 74 02)
        code.extend_from_slice(&[0x85, 0xff, 0x74, 0x02]);
        // 0x100b: xor edi, edi (2 bytes) -> falls through to 0x100d
        code.extend_from_slice(&[0x31, 0xff]);
        // 0x100d (separate block!): movsxd rax, dword ptr [rbx + rax*4] (4 bytes)
        code.extend_from_slice(&[0x48, 0x63, 0x04, 0x83]);
        // 0x1011: add rax, rbx (3 bytes)
        code.extend_from_slice(&[0x48, 0x01, 0xd8]);
        // 0x1014: jmp rax (2 bytes)
        code.extend_from_slice(&[0xff, 0xe0]);
        // 0x1016: case 0 (6 bytes)
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
        // 0x101c: case 1 (6 bytes)
        code.extend_from_slice(&[0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3]);
        // 0x1022: case 2 (6 bytes)
        code.extend_from_slice(&[0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3]);
        let func_size = code.len() as u64;

        let mut rodata = Vec::new();
        for target in [TEXT_VA + 0x16, TEXT_VA + 0x1c, TEXT_VA + 0x22] {
            let rel = (target as i64 - RODATA_VA as i64) as i32;
            rodata.extend_from_slice(&rel.to_le_bytes());
        }
        rodata.extend_from_slice(&0i32.to_le_bytes());

        let strtab = b"\0hoisted_sw\0";
        let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
        let mut symtab = vec![0u8; 48];
        symtab[24..28].copy_from_slice(&1u32.to_le_bytes());
        symtab[28] = (1 << 4) | 2;
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());
        symtab[32..40].copy_from_slice(&TEXT_VA.to_le_bytes());
        symtab[40..48].copy_from_slice(&func_size.to_le_bytes());

        let text_off = 0x100usize;
        let rodata_off = 0x200usize;
        let symtab_off = 0x300usize;
        let strtab_off = 0x340usize;
        let shstrtab_off = 0x380usize;
        let shdr_off = 0x400usize;
        let mut elf = vec![0u8; shdr_off + 6 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes());
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&6u16.to_le_bytes());
        elf[62..64].copy_from_slice(&5u16.to_le_bytes());

        let write_ph = |buf: &mut [u8], idx: usize, flags: u32, off: usize, va: u64, sz: usize| {
            let p = &mut buf[64 + idx * 56..64 + (idx + 1) * 56];
            p[0..4].copy_from_slice(&1u32.to_le_bytes());
            p[4..8].copy_from_slice(&flags.to_le_bytes());
            p[8..16].copy_from_slice(&(off as u64).to_le_bytes());
            p[16..24].copy_from_slice(&va.to_le_bytes());
            p[24..32].copy_from_slice(&va.to_le_bytes());
            p[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
            p[40..48].copy_from_slice(&(sz as u64).to_le_bytes());
            p[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        write_ph(&mut elf, 0, 5, text_off, TEXT_VA, code.len());
        write_ph(&mut elf, 1, 4, rodata_off, RODATA_VA, rodata.len());
        elf[text_off..text_off + code.len()].copy_from_slice(&code);
        elf[rodata_off..rodata_off + rodata.len()].copy_from_slice(&rodata);
        elf[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
        elf[strtab_off..strtab_off + strtab.len()].copy_from_slice(strtab);
        elf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(shstrtab);

        let write_sh = |buf: &mut [u8],
                        idx: usize,
                        name: u32,
                        ty: u32,
                        flags: u64,
                        va: u64,
                        off: usize,
                        sz: usize,
                        link: u32,
                        info: u32,
                        ent: u64| {
            let s = &mut buf[shdr_off + idx * 64..shdr_off + (idx + 1) * 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&ty.to_le_bytes());
            s[8..16].copy_from_slice(&flags.to_le_bytes());
            s[16..24].copy_from_slice(&va.to_le_bytes());
            s[24..32].copy_from_slice(&(off as u64).to_le_bytes());
            s[32..40].copy_from_slice(&(sz as u64).to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[44..48].copy_from_slice(&info.to_le_bytes());
            s[48..56].copy_from_slice(&8u64.to_le_bytes());
            s[56..64].copy_from_slice(&ent.to_le_bytes());
        };
        write_sh(&mut elf, 1, 1, 1, 6, TEXT_VA, text_off, code.len(), 0, 0, 0);
        write_sh(
            &mut elf,
            2,
            7,
            1,
            2,
            RODATA_VA,
            rodata_off,
            rodata.len(),
            0,
            0,
            0,
        );
        write_sh(&mut elf, 3, 15, 2, 0, 0, symtab_off, symtab.len(), 4, 1, 24);
        write_sh(&mut elf, 4, 23, 3, 0, 0, strtab_off, strtab.len(), 0, 0, 0);
        write_sh(
            &mut elf,
            5,
            31,
            3,
            0,
            0,
            shstrtab_off,
            shstrtab.len(),
            0,
            0,
            0,
        );

        let path = std::env::temp_dir().join(format!(
            "zword-elf-unguarded-hoisted-jt-{}",
            std::process::id()
        ));
        std::fs::write(&path, elf)?;
        let result = (|| -> anyhow::Result<()> {
            let image = Image::open(&path)?;
            let graph = analyze_function(
                &image,
                TEXT_VA,
                Limits {
                    max_instructions: 256,
                    max_blocks: 64,
                },
            )?;
            let jump = graph
                .blocks
                .iter()
                .filter_map(|block| block.instructions.last())
                .find(|record| record.address == TEXT_VA + 0x14)
                .expect("the hoisted-base dispatch jump");
            let table = jump
                .jump_table
                .as_ref()
                .expect("recovered ELF table with hoisted base");
            let targets: Vec<u64> = table.entries.iter().map(|row| row.target_address).collect();
            assert_eq!(targets, [TEXT_VA + 0x16, TEXT_VA + 0x1c, TEXT_VA + 0x22]);
            Ok(())
        })();
        std::fs::remove_file(&path)?;
        result
    }
}

#[cfg(test)]
pub(super) mod mask_tests {
    use crate::analysis::{AnalysisProfile, FunctionGraph, Limits, analyze_function_with_profile};
    use crate::image::Image;
    use crate::jump_table::JumpTableEvidence;

    const TEXT: u64 = 0x40_1000;
    const RODATA: u64 = 0x40_2000;

    /// The graph of the function at `TEXT` of the image `bytes` under
    /// `profile`, and the table of its jump at `jump`, if one was read.
    fn analyzed(
        bytes: &[u8],
        jump: u64,
        profile: AnalysisProfile,
        name: &str,
    ) -> anyhow::Result<(FunctionGraph, Option<JumpTableEvidence>)> {
        let path = std::env::temp_dir().join(format!(
            "zword-unguarded-{name}-{:?}-{}",
            std::thread::current().id(),
            std::process::id()
        ));
        std::fs::write(&path, bytes)?;
        let image = Image::open(&path);
        std::fs::remove_file(&path)?;
        let limits = Limits {
            max_instructions: 256,
            max_blocks: 64,
        };
        let graph = analyze_function_with_profile(&image?, TEXT, limits, profile, None)?;
        let table = graph
            .blocks
            .iter()
            .filter_map(|block| block.instructions.last())
            .find(|record| record.address == jump)
            .and_then(|record| record.jump_table.as_deref().cloned());
        Ok((graph, table))
    }

    fn targets(table: &JumpTableEvidence) -> Vec<u64> {
        table.entries.iter().map(|row| row.target_address).collect()
    }

    fn build_elf(code: &[u8], function_size: u64, rodata: &[u8]) -> Vec<u8> {
        super::tests::build_elf_sized(code, rodata, function_size)
    }

    use super::tests::rows_to;
    fn masked_code(mask: [u8; 3]) -> Vec<u8> {
        #[rustfmt::skip]
        let mut code = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0, 0, 0,                                  // 0x401002 the mask
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // 0x401005 lea rcx, [rip + 0xff4]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100c movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401010 add rdx, rcx
            0xff, 0xe2,                               // 0x401013 jmp rdx
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401015 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101b
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401021
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x401027
        ];
        code[2..5].copy_from_slice(&mask);
        code
    }

    /// The four cases of [`masked_code`].
    const CASES: [u64; 4] = [0x40_1015, 0x40_101b, 0x40_1021, 0x40_1027];

    /// An image whose function at 0x401000 masks its selector with
    /// `and eax, 3` and jumps at 0x401013 through a table of the four rows
    /// the mask admits, then a row into the first case's `mov`.
    pub(crate) fn elf_fixture() -> Vec<u8> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        let mut cases = CASES.to_vec();
        cases.push(0x40_1016);
        build_elf(&code, code.len() as u64, &rows_to(&cases))
    }

    #[test]
    fn a_selector_masked_with_and_bounds_its_table_without_assumption() -> anyhow::Result<()> {
        let image = elf_fixture();
        let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, "mask")?;
        let table = table.expect("the masked table");
        // The fifth row, which the mask leaves out, is not read.
        assert_eq!(targets(&table), CASES);
        assert_eq!(table.default_address, None);
        assert!(table.assumptions.is_empty(), "{:?}", table.assumptions);
        // Sweep v186 keeps the jump unresolved.
        let (_, frozen) = analyzed(
            &image,
            0x40_1013,
            AnalysisProfile::PreUnguardedTables,
            "mask-frozen",
        )?;
        assert!(frozen.is_none());
        Ok(())
    }

    #[test]
    fn an_interleaved_mask_or_an_extended_byte_bounds_the_index() -> anyhow::Result<()> {
        for (setup, name) in [
            ([0x83, 0xe0, 3, 0x83, 0xe6, 7], "independent"), // and eax,3; and esi,7
            ([0x80, 0xe2, 3, 0x0f, 0xb6, 0xc2], "extended"), // and dl,3; movzx eax,dl
        ] {
            let mut code = masked_code([0; 3]);
            code[8] -= 1;
            code.splice(..5, setup);
            let cases = CASES.map(|pc| pc + 1);
            let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
            let (_, table) = analyzed(&image, 0x40_1014, AnalysisProfile::Current, name)?;
            let table = table.expect("four proven cases");
            assert_eq!(targets(&table), cases);
            assert_eq!(table.guard_address, 0x40_1000);
            assert!(table.assumptions.is_empty());
        }
        Ok(())
    }

    #[test]
    fn an_unrelated_live_mask_leaves_the_dispatch_speculative() -> anyhow::Result<()> {
        // and esi,3 leaves EAX unchanged. Its position before the LEA
        // does not turn it into a guard or suppress the four destinations.
        let code = masked_code([0x83, 0xe6, 3]);
        let image = build_elf(&code, code.len() as u64, &rows_to(&CASES));
        let (_, table) = analyzed(
            &image,
            0x40_1013,
            AnalysisProfile::Current,
            "independent-live",
        )?;
        let table = table.expect("speculative dispatch");
        assert_eq!(targets(&table), CASES);
        assert!(
            table
                .assumptions
                .iter()
                .any(|s| s.starts_with(super::UNBOUNDED_ROWS))
        );
        Ok(())
    }

    #[test]
    fn a_mask_admitting_more_rows_than_lead_to_cases_refuses_the_table() -> anyhow::Result<()> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        // Three rows, then one outside the image's code; then three rows and
        // one into the first case's `mov`.
        for (rows, name) in [
            ([0x40_1015, 0x40_101b, 0x40_1021, 0x50_0000], "outside"),
            ([0x40_1015, 0x40_101b, 0x40_1021, 0x40_1016], "inside"),
        ] {
            let image = build_elf(&code, code.len() as u64, &rows_to(&rows));
            let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, name)?;
            assert!(table.is_none(), "{name}: {table:?}");
        }
        Ok(())
    }

    /// A second `lea` names row 3 of an eight-row table: it does not shorten
    /// the rows the mask bounds, and the function is complete, its dispatch
    /// a switch with a case for each of them.
    #[test]
    fn a_reference_into_the_rows_does_not_shorten_a_masked_table() -> anyhow::Result<()> {
        use crate::decompile::{DecompilationStatus, pipeline};
        #[rustfmt::skip]
        let code = [
            0x89, 0xf8,                               // mov eax, edi
            0x83, 0xe0, 0x07,                         // and eax, 7
            0x48, 0x8d, 0x0d, 0xf4, 0x0f, 0x00, 0x00, // lea rcx, [0x402000]
            0x4c, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, // lea r8, [0x40200c]
            0x48, 0x63, 0x04, 0x81,                   // movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xc8, 0xff, 0xe0,             // add rax, rcx; jmp rax
            0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3,
            0xb8, 3, 0, 0, 0, 0xc3, 0xb8, 4, 0, 0, 0, 0xc3,
            0xb8, 5, 0, 0, 0, 0xc3, 0xb8, 6, 0, 0, 0, 0xc3,
            0xb8, 7, 0, 0, 0, 0xc3, 0xb8, 8, 0, 0, 0, 0xc3,
        ];
        let cases: [u64; 8] = std::array::from_fn(|i| 0x40_101c + i as u64 * 6);
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (graph, table) = analyzed(&image, 0x40_101a, AnalysisProfile::Current, "lea")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert!(table.assumptions.is_empty());
        let document = pipeline::run(&graph, &pipeline::Context::current()).decompilation;
        let text: String = document
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert!(
            text.contains("switch (") && text.contains("case 7:"),
            "{text}"
        );
        assert_eq!(document.status, DecompilationStatus::Complete, "{text}");
        Ok(())
    }

    /// The base a block before the dispatch sets is read from the
    /// function's register facts.
    #[test]
    fn a_table_base_set_in_an_earlier_block_is_followed() -> anyhow::Result<()> {
        #[rustfmt::skip]
        let code = [
            0x48, 0x8d, 0x1d, 0xf9, 0x0f, 0x00, 0x00, // 0x401000 lea rbx, [rip + 0xff9]
            0x85, 0xff, 0x74, 0x02,                   // 0x401007 test edi, edi; je 0x40100d
            0x31, 0xff,                               // 0x40100b xor edi, edi
            0x83, 0xe0, 0x03,                         // 0x40100d and eax, 3
            0x48, 0x63, 0x04, 0x83,                   // 0x401010 movsxd rax, [rbx + rax*4]
            0x48, 0x01, 0xd8,                         // 0x401014 add rax, rbx
            0xff, 0xe0,                               // 0x401017 jmp rax
            0xb8, 1, 0, 0, 0, 0xc3,                   // 0x401019 mov eax, 1; ret
            0xb8, 2, 0, 0, 0, 0xc3,                   // 0x40101f
            0xb8, 3, 0, 0, 0, 0xc3,                   // 0x401025
            0xb8, 4, 0, 0, 0, 0xc3,                   // 0x40102b
        ];
        let cases = [0x40_1019, 0x40_101f, 0x40_1025, 0x40_102b];
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (_, table) = analyzed(&image, 0x40_1017, AnalysisProfile::Current, "hoisted")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert_eq!(table.table_address, RODATA);
        assert!(table.assumptions.is_empty());
        Ok(())
    }

    /// A mask that does not bound the index register, or that leaves values
    /// with no row of their own, or a later write to the index, or a 32-bit
    /// address, bounds no table: the jump stays unresolved.
    #[test]
    fn a_mask_that_does_not_bound_the_index_reads_no_table() -> anyhow::Result<()> {
        let four = rows_to(&CASES);
        let six = rows_to(&[CASES[0], CASES[1], CASES[2], CASES[3], CASES[0], CASES[1]]);
        let mut later = masked_code([0, 0, 0]);
        // and eax, 3; mov eax, edi: the mask is not the last write.
        later[..5].copy_from_slice(&[0x83, 0xe0, 0x03, 0x89, 0xf8]);
        let mut narrow = masked_code([0x83, 0xe0, 0x03]);
        // movsxd rdx, dword ptr [ecx + eax*4]: one byte longer.
        narrow.splice(12..16, [0x67, 0x48, 0x63, 0x14, 0x81]);
        let shifted = rows_to(&CASES.map(|case| case + 1));
        for (code, rows, jump, name) in [
            // and ecx, 3: another register than the index.
            (masked_code([0x83, 0xe1, 0x03]), &four, 0x40_1013, "other"),
            // and eax, 5 leaves 0, 1, 4 and 5, which no switch of six rows
            // shows.
            (masked_code([0x83, 0xe0, 0x05]), &six, 0x40_1013, "sparse"),
            // and al, 3; nop: the upper bits stay.
            (masked_code([0x24, 0x03, 0x90]), &four, 0x40_1013, "byte"),
            (later, &four, 0x40_1013, "later"),
            (narrow, &shifted, 0x40_1014, "address32"),
        ] {
            let image = build_elf(&code, code.len() as u64, rows);
            let (_, table) = analyzed(&image, jump, AnalysisProfile::Current, name)?;
            assert!(table.is_none(), "{name}: {table:?}");
        }
        Ok(())
    }

    /// `and rax, 7` bounds an eight-row table as `and eax, 7` does.
    #[test]
    fn a_64_bit_mask_bounds_its_table() -> anyhow::Result<()> {
        #[rustfmt::skip]
        let mut code = vec![
            0x89, 0xf8,                               // 0x401000 mov eax, edi
            0x48, 0x83, 0xe0, 0x07,                   // 0x401002 and rax, 7
            0x48, 0x8d, 0x0d, 0xf3, 0x0f, 0x00, 0x00, // 0x401006 lea rcx, [rip + 0xff3]
            0x48, 0x63, 0x14, 0x81,                   // 0x40100d movsxd rdx, [rcx + rax*4]
            0x48, 0x01, 0xca,                         // 0x401011 add rdx, rcx
            0xff, 0xe2,                               // 0x401014 jmp rdx
        ];
        let cases: [u64; 8] = std::array::from_fn(|i| 0x40_1016 + i as u64 * 6);
        for value in 1..=8 {
            code.extend([0xb8, value, 0, 0, 0, 0xc3]);
        }
        let image = build_elf(&code, code.len() as u64, &rows_to(&cases));
        let (_, table) = analyzed(&image, 0x40_1014, AnalysisProfile::Current, "wide")?;
        let table = table.expect("the table");
        assert_eq!(targets(&table), cases);
        assert_eq!(table.guard_address, 0x40_1002);
        Ok(())
    }

    /// A row that enters the dispatch after the mask would reach the row
    /// load with a selector no mask bounds: the table is dropped.
    #[test]
    fn a_row_into_the_dispatch_after_the_mask_drops_the_table() -> anyhow::Result<()> {
        let code = masked_code([0x83, 0xe0, 0x03]);
        // The last row is the row load at 0x40100c, after the mask.
        let rows = rows_to(&[CASES[0], CASES[1], CASES[2], 0x40_100c]);
        let image = build_elf(&code, code.len() as u64, &rows);
        let (_, table) = analyzed(&image, 0x40_1013, AnalysisProfile::Current, "reenter")?;
        assert!(table.is_none(), "{table:?}");
        Ok(())
    }
}
