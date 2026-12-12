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

pub(super) fn count(image: &Image, table: &GoTable, f: &GoFunction) -> Option<(u8, bool)> {
    let size = u8::try_from(f.args_size?).ok()?;
    if f.flag != 0 || f.func_id != 0 || size == 0 || size > 72 || !size.is_multiple_of(8) {
        return None;
    }
    let count = size / 8;
    let mut prefix = [0; 18];
    let code = image.read_code_into(f.address, &mut prefix).ok()?;
    // Displaced guards only inform grouping in the new signature layer.
    // Do not change physical call arguments or historical answers.
    let displaced = code.first() == Some(&0x4c);
    if displaced && f.input_groups.is_none() {
        return None;
    }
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
    (helper.flag & 4 != 0 && helper.is_stack_growth()).then_some((count, displaced))
}

fn stack_branch(entry: u64, code: &[u8]) -> Option<u64> {
    // Medium frames compare SP minus the excess over StackSmall in R12.
    // The JBE displacement is relative to the end of the entire prefix.
    let after_cmp = match code {
        [0x49, 0x3b, 0x66, 0x10, rest @ ..] => rest,
        [0x4c, 0x8d, 0x64, 0x24, d, 0x4d, 0x3b, 0x66, 0x10, rest @ ..]
            if *d >= 128 && d.is_multiple_of(8) =>
        {
            rest
        }
        [
            0x4c,
            0x8d,
            0xa4,
            0x24,
            a,
            b,
            c,
            d,
            0x4d,
            0x3b,
            0x66,
            0x10,
            rest @ ..,
        ] if a.is_multiple_of(8)
            && (-3968..-128).contains(&i32::from_le_bytes([*a, *b, *c, *d])) =>
        {
            rest
        }
        _ => return None,
    };
    let (len, displacement) = match after_cmp {
        [0x76, d, ..] if *d < 128 => (2, u64::from(*d)),
        [0x0f, 0x86, a, b, c, d, ..] => {
            (6, u64::try_from(i32::from_le_bytes([*a, *b, *c, *d])).ok()?)
        }
        _ => return None,
    };
    (displacement > 0).then_some(())?;
    entry.checked_add((code.len() - after_cmp.len()) as u64 + len + displacement)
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
    fn go_frame_displaced_guard_branches_from_the_end_of_the_compare() {
        let guard = [
            0x4c, 0x8d, 0x64, 0x24, 0xc8, 0x4d, 0x3b, 0x66, 0x10, 0x76, 0x15,
        ];
        assert_eq!(stack_branch(0x1000, &guard), Some(0x1020));
        assert_eq!(stack_branch(0x1000, &guard[..10]), None);
        let wide = [
            0x4c, 0x8d, 0xa4, 0x24, 0x58, 0xff, 0xff, 0xff, 0x4d, 0x3b, 0x66, 0x10, 0x0f, 0x86,
            0x20, 1, 0, 0,
        ];
        assert_eq!(stack_branch(0x1000, &wide), Some(0x1132));
        let mut wrong = guard;
        wrong[4] = 8;
        assert_eq!(stack_branch(0x1000, &wrong), None);
    }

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
