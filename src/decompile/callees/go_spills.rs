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

/// Mutually exclusive evidence, copied out of a borrowed name entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Proof {
    Physical(u8),
    Displaced(u8),
    Padded(u8),
    Stack(u8),
}

impl Proof {
    pub(super) fn frame(self, allow_padding: bool) -> Option<crate::go_pclntab::GoFrame> {
        use crate::go_pclntab::GoFrame;
        match self {
            Self::Displaced(n) => Some(GoFrame::Spills(n)),
            Self::Padded(n) if allow_padding => Some(GoFrame::Spills(n)),
            Self::Stack(n) => Some(GoFrame::Stack(n)),
            _ => None,
        }
    }
}

pub(super) fn count(image: &Image, table: &GoTable, f: &GoFunction) -> Option<Proof> {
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
    // Two five-byte moves per register, a call, a jump and up to five
    // alignment bytes. Read only within this pclntab entry.
    let mut buffer = [0; 10 * MOV.len() + 15];
    let len = usize::try_from(f.end.checked_sub(split)?)
        .ok()?
        .min(10 * usize::from(count) + 15);
    let path = image.read_code_into(split, &mut buffer[..len]).ok()?;
    let (target, proof) = restart(f.address, split, path, count, displaced)?;
    if matches!(proof, Proof::Padded(_)) && f.input_groups.is_none() {
        return None;
    }
    let index = table
        .entries
        .binary_search_by_key(&target, |entry| entry.address)
        .ok()?;
    let helper = &table.entries[index];
    (helper.flag & 4 != 0 && helper.is_stack_growth()).then_some(proof)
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

fn restart(
    entry: u64,
    split: u64,
    path: &[u8],
    count: u8,
    displaced: bool,
) -> Option<(u64, Proof)> {
    let moves = MOV.get(..usize::from(count))?;
    let mut rest = path;
    for ((rex, mode), slot) in moves.iter().zip(1u8..) {
        rest = rest.strip_prefix(&[*rex, 0x89, *mode, 0x24, slot * 8])?;
    }
    // cmd/internal/obj/x86 pads a near call at a 32-byte boundary.
    // Match a single exact NOP. Keep the old 0..=2 byte cases distinct
    // because they already supply physical arguments to callers.
    let (rest, padded) = match rest {
        [0x90, tail @ ..] | [0x66, 0x90, tail @ ..] => (tail, false),
        [0x0f, 0x1f, 0, tail @ ..]
        | [0x0f, 0x1f, 0x40, 0, tail @ ..]
        | [0x0f, 0x1f, 0x44, 0, 0, tail @ ..] => (tail, true),
        _ => (rest, false),
    };
    let [0xe8, a, b, c, d, loads @ ..] = rest else {
        return None;
    };
    let call = split.checked_add((path.len() - rest.len()) as u64)?;
    let proof = if padded {
        if !call.is_multiple_of(32) {
            return None;
        }
        Proof::Padded(count)
    } else if displaced {
        Proof::Displaced(count)
    } else {
        Proof::Physical(count)
    };
    let next = call.checked_add(5)?;
    let target = next.checked_add_signed(i64::from(i32::from_le_bytes([*a, *b, *c, *d])))?;
    let mut rest = loads;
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
    (back == entry).then_some((target, proof))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_spills_accept_compiler_padding_only_before_the_growth_call() {
        let mut path = [
            0x48, 0x89, 0x44, 0x24, 8, 0x48, 0x89, 0x5c, 0x24, 16, 0x0f, 0x1f, 0x40, 0x00, 0xe8, 1,
            0, 0, 0, 0x48, 0x8b, 0x44, 0x24, 8, 0x48, 0x8b, 0x5c, 0x24, 16, 0xeb, 0xcf,
        ];
        assert_eq!(
            restart(0x1000, 0x1012, &path, 2, false),
            Some((0x1026, Proof::Padded(2)))
        );
        assert!(restart(0x1001, 0x1013, &path, 2, false).is_none());
        assert_eq!(Proof::Padded(2).frame(false), None);
        assert_eq!(
            Proof::Padded(2).frame(true),
            Proof::Displaced(2).frame(false)
        );
        path[11] = 0x10;
        assert!(restart(0x1000, 0x1012, &path, 2, true).is_none());
        path[11] = 0x1f;
        path[28] = 8;
        assert!(restart(0x1000, 0x1012, &path, 2, false).is_none());
    }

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
        assert_eq!(
            restart(start, split, &path, 2, false),
            Some((0x1030, Proof::Physical(2)))
        );
        assert_eq!(
            restart(start, split, &path, 2, true),
            Some((0x1030, Proof::Displaced(2)))
        );
        assert_eq!(restart(start, split, &path, 3, false), None);
        assert_eq!(restart(start, split, &path[..26], 2, false), None);
        assert_eq!(restart(start + 1, split, &path, 2, false), None);
        path[24] = 8;
        assert_eq!(restart(start, split, &path, 2, false), None);
    }
}
