// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! Go amd64 ABIInternal register inputs from the compiler's stack split.
//! Each full word saved and reloaded accounts for eight bytes of _func.args.
//! Requiring the entire area rules out gaps, stack inputs and FP slots.
//! A multiword source parameter can still occupy several registers.

use crate::go_pclntab::{GoFunction, GoTable};
use crate::image::Image;

// REX and ModRM for AX, BX, CX, DI, SI, R8, R9, R10, R11 at disp8(SP).
const MOV: [(u8, u8); 9] = [
    (0x48, 0x44),
    (0x48, 0x5c),
    (0x48, 0x4c),
    (0x48, 0x7c),
    (0x48, 0x74),
    (0x4c, 0x44),
    (0x4c, 0x4c),
    (0x4c, 0x54),
    (0x4c, 0x5c),
];

pub(super) fn count(image: &Image, table: &GoTable, f: &GoFunction) -> Option<u8> {
    let size = u8::try_from(f.args_size?).ok()?;
    if f.flag != 0 || f.func_id != 0 || size == 0 || size > 72 || !size.is_multiple_of(8) {
        return None;
    }
    let count = size / 8;
    let mut prefix = [0; 10];
    let code = image.read_code_into(f.address, &mut prefix).ok()?;
    let split = stack_branch(f.address, code)?;
    // Two five-byte moves per register, a call, a jump and up to two
    // alignment bytes. Read only within this pclntab entry.
    let mut buffer = [0; 10 * MOV.len() + 12];
    let len = usize::try_from(f.end.checked_sub(split)?)
        .ok()?
        .min(10 * usize::from(count) + 12);
    let path = image.read_code_into(split, &mut buffer[..len]).ok()?;
    let target = restart(f.address, split, path, count)?;
    let index = table
        .entries
        .binary_search_by_key(&target, |entry| entry.address)
        .ok()?;
    let helper = &table.entries[index];
    (helper.flag & 4 != 0 && helper.is_stack_growth()).then_some(count)
}

fn stack_branch(entry: u64, code: &[u8]) -> Option<u64> {
    // CMPQ SP, g.stackguard0(R14) followed by a forward JBE.
    let (len, displacement) = match code.strip_prefix(&[0x49, 0x3b, 0x66, 0x10])? {
        [0x76, d, ..] if *d < 128 => (6, u64::from(*d)),
        [0x0f, 0x86, a, b, c, d, ..] => (
            10,
            u64::try_from(i32::from_le_bytes([*a, *b, *c, *d])).ok()?,
        ),
        _ => return None,
    };
    (displacement > 0).then_some(())?;
    entry.checked_add(len + displacement)
}

fn restart(entry: u64, split: u64, path: &[u8], count: u8) -> Option<u64> {
    let moves = MOV.get(..usize::from(count))?;
    let mut rest = path;
    for ((rex, mode), slot) in moves.iter().zip(1u8..) {
        rest = rest.strip_prefix(&[*rex, 0x89, *mode, 0x24, slot * 8])?;
    }
    let [0xe8, a, b, c, d, loads @ ..] = rest
        .strip_prefix(&[0x66, 0x90])
        .or_else(|| rest.strip_prefix(&[0x90]))
        .unwrap_or(rest)
    else {
        return None;
    };
    let next = split.checked_add((path.len() - loads.len()) as u64)?;
    let target = next.checked_add_signed(i64::from(i32::from_le_bytes([*a, *b, *c, *d])))?;
    rest = loads;
    for ((rex, mode), slot) in moves.iter().zip(1u8..) {
        rest = rest.strip_prefix(&[*rex, 0x8b, *mode, 0x24, slot * 8])?;
    }
    let jump = next.checked_add((loads.len() - rest.len()) as u64)?;
    let back = match rest {
        [0xeb, d, ..] => jump
            .checked_add(2)?
            .checked_add_signed(i64::from(i8::from_le_bytes([*d])))?,
        [0xe9, a, b, c, d, ..] => jump
            .checked_add(5)?
            .checked_add_signed(i64::from(i32::from_le_bytes([*a, *b, *c, *d])))?,
        _ => return None,
    };
    (back == entry).then_some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_matching_round_trip_to_the_entry_accounts_for_every_word() {
        let start = 0x1000;
        let split = stack_branch(start, &[0x49, 0x3b, 0x66, 0x10, 0x76, 0x1a]).unwrap();
        let mut path = [
            0x48, 0x89, 0x44, 0x24, 8, 0x48, 0x89, 0x5c, 0x24, 16, 0xe8, 1, 0, 0, 0, 0x48, 0x8b,
            0x44, 0x24, 8, 0x48, 0x8b, 0x5c, 0x24, 16, 0xeb, 0xc5,
        ];
        assert_eq!(restart(start, split, &path, 2), Some(0x1030));
        assert_eq!(restart(start, split, &path, 3), None);
        assert_eq!(restart(start, split, &path[..26], 2), None);
        assert_eq!(restart(start + 1, split, &path, 2), None);
        path[24] = 8;
        assert_eq!(restart(start, split, &path, 2), None);
    }
}
