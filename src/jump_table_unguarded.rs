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
use std::ops::Range;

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
    facts: Option<&super::general::Facts>,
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
    let mut assumptions = vec![format!(
        "no guard bounds the selector: rows are read while their destinations stay \
         inside the function extent {extent_source} declares, up to another \
         table the function addresses"
    )];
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
            assumptions,
        },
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
        let fn_len = code.len() as u64;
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
