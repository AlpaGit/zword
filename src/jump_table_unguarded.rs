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

use std::collections::BTreeSet;

use iced_x86::{Code, Instruction, InstructionInfoFactory, OpAccess, OpKind, Register};

use super::{Dispatch, JumpTableEntry, JumpTableEvidence, decode_any};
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
    lea_targets: &mut Option<BTreeSet<u64>>,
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
    let extent = image.pe_x64_unwind_owner_extent(graph.entry)?;
    if !extent.contains(&jump.ip()) {
        return None;
    }
    let destination = jump.op0_register().full_register();
    let mut info = InstructionInfoFactory::new();
    let mut step = Step::Add;
    let mut base = Register::None;
    let mut selector = Register::None;
    let mut load_address = 0;
    let mut table = None;
    let window = setup.len().saturating_sub(MAX_SETUP - 1);
    for record in std::iter::once(before_jump).chain(setup[window..].iter().rev()) {
        let instruction = decode_any(record)?;
        match step {
            Step::Add if is_add(&instruction, destination) => {
                base = instruction.op1_register().full_register();
                step = Step::Load;
                continue;
            }
            Step::Load if is_row_load(&instruction, destination, base) => {
                selector = instruction.memory_index().full_register();
                load_address = instruction.ip();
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
    let table = table?;
    // Built once per function on the first candidate whose setup matches.
    let others = lea_targets.get_or_insert_with(|| rip_relative_lea_targets(graph));
    let next_aligned_target = others
        .range((table + 1)..)
        .copied()
        .find(|&address| (address - table).is_multiple_of(4));
    let jump_end = jump.next_ip();
    let mut entries = Vec::new();
    let mut table_file_offset = None;
    let mut row_address = table;
    'rows: while entries.len() < MAX_ROWS {
        let mut rows = CHUNK_ROWS.min(MAX_ROWS - entries.len());
        if let Some(stop) = next_aligned_target {
            if row_address >= stop {
                break;
            }
            let remaining = ((stop - row_address) / 4) as usize;
            rows = rows.min(remaining);
            if rows == 0 {
                break;
            }
        }
        let chunk = match image.read_static_dispatch_table(row_address, rows * 4) {
            Ok(chunk) => chunk,
            // The chunk may run past the table into bytes the image does not
            // keep as they are; its first rows may still be readable alone.
            Err(_) => match image.read_static_dispatch_table(row_address, 4) {
                Ok(row) => row,
                Err(_) => break,
            },
        };
        let (offset, bytes) = chunk;
        table_file_offset.get_or_insert(offset);
        for (index, row) in bytes.as_chunks::<4>().0.iter().enumerate() {
            let entry_address = row_address + (index * 4) as u64;
            if entry_address != table && others.contains(&entry_address) {
                break 'rows;
            }
            let word = i32::from_le_bytes(*row);
            let target_address = table.checked_add_signed(i64::from(word))?;
            if !extent.contains(&target_address) || (jump.ip()..jump_end).contains(&target_address)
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
    Some(Dispatch {
        jump_address: jump.ip(),
        protected_start: jump.ip(),
        compare_address: before_jump.address,
        evidence: JumpTableEvidence {
            encoding: "x86_64_rip_relative_i32".to_owned(),
            selector: format!("{selector:?}").to_ascii_lowercase(),
            guard_address: load_address,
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
            assumptions: vec![
                "no guard bounds the selector: rows are read while their destinations stay \
                 inside the function extent the exception directory declares, up to another \
                 table the function addresses"
                    .to_owned(),
            ],
        },
    })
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
}
