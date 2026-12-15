//! The unwind-parts layer on an x86-64 ELF image built here from the
//! published layouts (ELF gABI, LSB "Exception Frames", the Itanium C++ ABI
//! exception tables), in the shapes the review found:
//!
//! | address  | code                                                        |
//! |----------|-------------------------------------------------------------|
//! | 0x401000 | `guarded`: `push rbx; call helper; pop rbx; ret`, then its  |
//! |          | landing pad `mov rdi, rax; call resume; int3` at 0x401008   |
//! | 0x401020 | `check_range`: `push rbp; mov rbp, rsp; test edi, edi;`     |
//! |          | `js 0x401030; lea eax, [rdi+rdi]; pop rbp; ret`             |
//! | 0x401030 | its `.cold` part: `mov eax, -1; jmp 0x40102b`, whose FDE    |
//! |          | starts with `DW_CFA_def_cfa rbp+16` (GCC's shape)           |
//! | 0x401040 | `helper`: `ret`                                             |
//! | 0x401044 | `resume`: `ret`                                             |
//! | 0x401048 | `split`: `push rax; call helper; pop rax; ret`, whose table |
//! |          | names LPStart 0x401050 and the pad 0x401051 (LLVM's shape)  |
//! | 0x401050 | its cold part: `nop`, then the pad `mov rdi, rax; call      |
//! |          | resume; int3`, whose FDE starts with `DW_CFA_def_cfa rsp+16`|
//! | 0x40105c | `load`: `fld tbyte ptr [rdi]; ret`, a `long double` result   |

use std::sync::Arc;

use super::*;
use crate::decompile::pipeline::{self, Context};
use crate::decompile::{DecompilationStatus, profile};

pub(crate) const GUARDED: u64 = 0x40_1000;
pub(crate) const GUARDED_PAD: u64 = 0x40_1008;
pub(crate) const CHECK_RANGE: u64 = 0x40_1020;
pub(crate) const CHECK_RANGE_COLD: u64 = 0x40_1030;
const HELPER: u64 = 0x40_1040;
const RESUME: u64 = 0x40_1044;
pub(crate) const SPLIT: u64 = 0x40_1048;
pub(crate) const SPLIT_COLD: u64 = 0x40_1050;
const SPLIT_PAD: u64 = 0x40_1051;
pub(crate) const LOAD: u64 = 0x40_105c;

const TEXT: u64 = 0x40_1000;
const TEXT_OFFSET: usize = 0x1000;
const TEXT_SIZE: usize = 0x60;
const DATA: u64 = 0x40_2000;
const DATA_OFFSET: usize = 0x2000;
const EH_FRAME: u64 = DATA + 0x100;
const EXCEPT: u64 = DATA + 0x300;

fn code() -> Vec<u8> {
    let mut code = vec![0xcc_u8; TEXT_SIZE];
    let mut put = |at: u64, bytes: &[u8]| {
        let at = (at - TEXT) as usize;
        code[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(
        GUARDED,
        &[
            0x53, 0xe8, 0x3a, 0, 0, 0, 0x5b, 0xc3, 0x48, 0x89, 0xc7, 0xe8, 0x34, 0, 0, 0, 0xcc,
        ],
    );
    put(
        CHECK_RANGE,
        &[
            0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x78, 0x08, 0x8d, 0x04, 0x3f, 0x5d, 0xc3,
        ],
    );
    put(
        CHECK_RANGE_COLD,
        &[0xb8, 0xff, 0xff, 0xff, 0xff, 0xeb, 0xf4],
    );
    put(HELPER, &[0xc3]);
    put(LOAD, &[0xdb, 0x2f, 0xc3]);
    put(RESUME, &[0xc3]);
    put(SPLIT, &[0x50, 0xe8, 0xf2, 0xff, 0xff, 0xff, 0x58, 0xc3]);
    put(
        SPLIT_COLD,
        &[0x90, 0x48, 0x89, 0xc7, 0xe8, 0xeb, 0xff, 0xff, 0xff, 0xcc],
    );
    code
}

/// `.eh_frame` under construction at [`EH_FRAME`].
struct Frames(Vec<u8>);

impl Frames {
    fn at(&self) -> u64 {
        EH_FRAME + self.0.len() as u64
    }

    fn entry(&mut self, mut body: Vec<u8>) {
        while (body.len() + 4) % 8 != 0 {
            body.push(0); // DW_CFA_nop
        }
        self.0.extend((body.len() as u32).to_le_bytes());
        self.0.extend(body);
    }

    /// A version 1 CIE, "zR" or (with an LSDA) "zPLR", with the entry
    /// state `DW_CFA_def_cfa rsp+8; DW_CFA_offset rip at cfa-8`.
    fn cie(&mut self, lsda: bool) -> u64 {
        let at = self.at();
        let mut body = vec![0, 0, 0, 0, 1];
        body.extend_from_slice(if lsda { b"zPLR\0" } else { b"zR\0" });
        body.extend([1, 0x78, 16]);
        if lsda {
            body.extend([7, 0x9b, 0, 0, 0, 0, 0x1b, 0x1b]);
        } else {
            body.extend([1, 0x1b]);
        }
        body.extend([0x0c, 7, 8, 0x90, 1]);
        self.entry(body);
        at
    }

    /// An FDE for `[begin, end)` under `cie`, PC-relative pointers.
    fn fde(&mut self, cie: u64, begin: u64, end: u64, lsda: Option<u64>, rules: &[u8]) -> u64 {
        let at = self.at();
        let mut body = ((at + 4 - cie) as u32).to_le_bytes().to_vec();
        body.extend(((begin as i64 - (at + 8) as i64) as i32).to_le_bytes());
        body.extend(((end - begin) as u32).to_le_bytes());
        match lsda {
            Some(lsda) => {
                body.push(4);
                let field = at + 4 + body.len() as u64;
                body.extend(((lsda as i64 - field as i64) as i32).to_le_bytes());
            }
            None => body.push(0),
        }
        body.extend_from_slice(rules);
        self.entry(body);
        at
    }
}

/// The exception tables at [`EXCEPT`]: `guarded`'s (one cleanup row), and
/// `split`'s in LLVM's layout, whose call-site length runs over its cold
/// part's header to the shared action table.
fn tables() -> (Vec<u8>, u64, u64, u64) {
    let guarded = EXCEPT;
    let mut bytes = vec![0xff, 0xff, 0x01, 0x04, 0x01, 0x05, 0x08, 0x00];
    let split = EXCEPT + bytes.len() as u64;
    bytes.push(0x10);
    bytes.extend((SPLIT_COLD as i64 - (split + 1) as i64).to_le_bytes());
    bytes.extend([0xff, 0x01, 20, 0x01, 0x05, 0x01, 0x00]);
    let cold = EXCEPT + bytes.len() as u64;
    bytes.push(0x10);
    bytes.extend((SPLIT_COLD as i64 - (cold + 1) as i64).to_le_bytes());
    bytes.extend([0xff, 0x01, 0x04, 0x00, 0x0a, 0x00, 0x00]);
    (bytes, guarded, split, cold)
}

/// The image of the module documentation, symbols for every function but
/// the two cold parts.
pub(crate) fn elf_with_parts() -> Vec<u8> {
    let (except, guarded_lsda, split_lsda, cold_lsda) = tables();
    let mut frames = Frames(Vec::new());
    let plain = frames.cie(false);
    let handled = frames.cie(true);
    let mut rows = Vec::new();
    let mut row = |frames: &mut Frames, cie, begin, end, lsda, rules: &[u8]| {
        let fde = frames.fde(cie, begin, end, lsda, rules);
        rows.push((begin, fde));
    };
    // guarded: push rbx (advance 1, def_cfa_offset 16, rbx at cfa-16).
    row(
        &mut frames,
        handled,
        GUARDED,
        GUARDED + 0x11,
        Some(guarded_lsda),
        &[0x41, 0x0e, 16, 0x83, 2],
    );
    row(
        &mut frames,
        plain,
        CHECK_RANGE,
        CHECK_RANGE + 0x0d,
        None,
        &[0x41, 0x0e, 16, 0x86, 2, 0x43, 0x0d, 6],
    );
    row(
        &mut frames,
        plain,
        CHECK_RANGE_COLD,
        CHECK_RANGE_COLD + 7,
        None,
        &[0x0c, 6, 16, 0x86, 2],
    );
    row(&mut frames, plain, HELPER, HELPER + 1, None, &[]);
    row(&mut frames, plain, RESUME, RESUME + 1, None, &[]);
    row(
        &mut frames,
        handled,
        SPLIT,
        SPLIT + 8,
        Some(split_lsda),
        &[0x41, 0x0e, 16],
    );
    row(
        &mut frames,
        handled,
        SPLIT_COLD,
        SPLIT_COLD + 0x0a,
        Some(cold_lsda),
        &[0x0c, 7, 16],
    );
    frames.0.extend([0, 0, 0, 0]);
    // .eh_frame_hdr: version 1, eh_frame_ptr pcrel sdata4, count udata4,
    // table datarel sdata4.
    let mut header = vec![1, 0x1b, 0x03, 0x3b];
    header.extend(((EH_FRAME as i64 - (DATA + 4) as i64) as i32).to_le_bytes());
    header.extend((rows.len() as u32).to_le_bytes());
    for (begin, fde) in &rows {
        header.extend(((*begin as i64 - DATA as i64) as i32).to_le_bytes());
        header.extend(((*fde as i64 - DATA as i64) as i32).to_le_bytes());
    }

    let mut b = vec![0_u8; 0x2800];
    let put =
        |b: &mut Vec<u8>, at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let le16 = |b: &mut Vec<u8>, at: usize, value: u16| put(b, at, &value.to_le_bytes());
    let le32 = |b: &mut Vec<u8>, at: usize, value: u32| put(b, at, &value.to_le_bytes());
    let le64 = |b: &mut Vec<u8>, at: usize, value: u64| put(b, at, &value.to_le_bytes());
    put(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 24, GUARDED);
    le64(&mut b, 32, 0x40); // e_phoff
    le64(&mut b, 40, 0x2600); // e_shoff
    le16(&mut b, 52, 64);
    le16(&mut b, 54, 56);
    le16(&mut b, 56, 3);
    le16(&mut b, 58, 64);
    le16(&mut b, 60, 8);
    le16(&mut b, 62, 7);
    // PT_LOAD R+X over the headers and the code, PT_LOAD R over the unwind
    // data, PT_GNU_EH_FRAME over the header.
    for (index, (kind, flags, offset, address, size)) in [
        (
            1_u32,
            5_u32,
            0_u64,
            0x40_0000_u64,
            (TEXT_OFFSET + TEXT_SIZE) as u64,
        ),
        (1, 4, DATA_OFFSET as u64, DATA, 0x400),
        (
            0x6474_e550,
            4,
            DATA_OFFSET as u64,
            DATA,
            header.len() as u64,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x40 + index * 56;
        le32(&mut b, at, kind);
        le32(&mut b, at + 4, flags);
        le64(&mut b, at + 8, offset);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, address);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 40, size);
        le64(&mut b, at + 48, if kind == 1 { 0x1000 } else { 4 });
    }
    put(&mut b, TEXT_OFFSET, &code());
    put(&mut b, DATA_OFFSET, &header);
    put(&mut b, DATA_OFFSET + 0x100, &frames.0);
    put(&mut b, DATA_OFFSET + 0x300, &except);
    // .symtab and .strtab: the named functions, global.
    let mut strtab = vec![0_u8];
    let mut symtab = vec![0_u8; 24];
    for (name, address, size) in [
        ("guarded", GUARDED, 0x11_u64),
        ("check_range", CHECK_RANGE, 0x0d),
        ("helper", HELPER, 1),
        ("resume", RESUME, 1),
        ("split", SPLIT, 8),
        ("load", LOAD, 3),
    ] {
        let mut symbol = [0_u8; 24];
        symbol[..4].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
        symbol[4] = 0x12; // STB_GLOBAL, STT_FUNC
        symbol[6..8].copy_from_slice(&1_u16.to_le_bytes());
        symbol[8..16].copy_from_slice(&address.to_le_bytes());
        symbol[16..24].copy_from_slice(&size.to_le_bytes());
        symtab.extend(symbol);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    put(&mut b, 0x2400, &symtab);
    put(&mut b, 0x2500, &strtab);
    let names = [
        "",
        ".text",
        ".eh_frame_hdr",
        ".eh_frame",
        ".gcc_except_table",
        ".symtab",
        ".strtab",
        ".shstrtab",
    ];
    let mut shstrtab = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    put(&mut b, 0x2580, &shstrtab);
    // sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info,
    // sh_entsize.
    let sections: [(u32, u64, u64, u64, u64, u32, u32, u64); 8] = [
        (0, 0, 0, 0, 0, 0, 0, 0),
        (1, 6, TEXT, TEXT_OFFSET as u64, TEXT_SIZE as u64, 0, 0, 0),
        (1, 2, DATA, DATA_OFFSET as u64, header.len() as u64, 0, 0, 0),
        (
            1,
            2,
            EH_FRAME,
            DATA_OFFSET as u64 + 0x100,
            frames.0.len() as u64,
            0,
            0,
            0,
        ),
        (
            1,
            2,
            EXCEPT,
            DATA_OFFSET as u64 + 0x300,
            except.len() as u64,
            0,
            0,
            0,
        ),
        (2, 0, 0, 0x2400, symtab.len() as u64, 6, 1, 24),
        (3, 0, 0, 0x2500, strtab.len() as u64, 0, 0, 0),
        (3, 0, 0, 0x2580, shstrtab.len() as u64, 0, 0, 0),
    ];
    for (index, (kind, flags, address, offset, size, link, info, entry)) in
        sections.into_iter().enumerate()
    {
        let at = 0x2600 + index * 64;
        le32(&mut b, at, offsets[index]);
        le32(&mut b, at + 4, kind);
        le64(&mut b, at + 8, flags);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, offset);
        le64(&mut b, at + 32, size);
        le32(&mut b, at + 40, link);
        le32(&mut b, at + 44, info);
        le64(&mut b, at + 48, 1);
        le64(&mut b, at + 56, entry);
    }
    b.truncate(0x2600 + 8 * 64);
    b
}

fn open() -> (crate::strings::fixtures::Scratch, Image) {
    let scratch = crate::strings::fixtures::Scratch::new("unwind-parts");
    let path = crate::strings::fixtures::write(&scratch.0, &elf_with_parts());
    let image = Image::open(&path).expect("open the fixture");
    (scratch, image)
}

#[test]
fn elf_unwind_index_coalesces_repeated_starts() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    bytes.copy_within(first..first + 8, first + 8);
    let scratch = crate::strings::fixtures::Scratch::new("repeated-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let starts = [GUARDED, CHECK_RANGE_COLD, HELPER, RESUME, SPLIT, SPLIT_COLD];
    assert_eq!(image.unwind_function_starts().unwrap(), starts);
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected an ELF index");
    };
    assert_eq!(elf.rows.len(), starts.len());
    assert!(elf.rows.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let guarded = index.entry(&image, GUARDED).unwrap();
    assert_eq!(guarded.exceptions.unwrap().pads[0].address, GUARDED_PAD);
}

#[test]
fn elf_unwind_index_validates_folded_aliases_and_keeps_the_first_fde() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    // Two distinct FDEs start at the same address after code folding.
    // Only the first has an exception table.
    bytes.copy_within(first..first + 4, first + 8);
    let second = first + 12;
    let offset = u32::from_le_bytes(bytes[second..second + 4].try_into().unwrap());
    let begin = DATA_OFFSET + offset as usize + 8;
    let relative = GUARDED as i64 - (DATA + u64::from(offset) + 8) as i64;
    bytes[begin..begin + 4].copy_from_slice(&(relative as i32).to_le_bytes());
    let scratch = crate::strings::fixtures::Scratch::new("folded-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let guarded = index.entry(&image, GUARDED).unwrap();
    assert_eq!(guarded.exceptions.unwrap().pads[0].address, GUARDED_PAD);

    // A handler on a later alias must still count for exception coverage,
    // and neither description alone proves an unambiguous code range.
    bytes[first..first + 16].rotate_left(8);
    let aliased = crate::strings::fixtures::Scratch::new("folded-handler");
    let path = crate::strings::fixtures::write(&aliased.0, &bytes);
    let image = Image::open(&path).unwrap();
    let cover = image.unwind_cover().unwrap();
    assert!(!cover.handler_free(GUARDED));
    assert_eq!(cover.range(GUARDED), None);
    assert_eq!(image.unwind_facts().ranges[&GUARDED], GUARDED + 0x11);

    // Even a skipped alias needs a valid FDE pointer.
    bytes[second..second + 4].fill(0);
    let bad = crate::strings::fixtures::Scratch::new("invalid-folded-fde");
    let image = Image::open(&crate::strings::fixtures::write(&bad.0, &bytes)).unwrap();
    assert!(image.unwind_index_rows().is_err());
}

#[test]
fn elf_unwind_index_rejects_decreasing_starts() {
    let mut bytes = elf_with_parts();
    let first = DATA_OFFSET + 12;
    bytes[first..first + 16].rotate_left(8);
    let scratch = crate::strings::fixtures::Scratch::new("decreasing-unwind-start");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    assert!(image.unwind_index_rows().is_err());
}

#[test]
fn cancelled_elf_pad_scan_is_not_cached() {
    use crate::decompile::cancel;

    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected an ELF index");
    };
    let token = cancel::CancelToken::new();
    token.cancel();
    cancel::scoped(Some(token.id()), || {
        let _ = index.entry(&image, SPLIT_COLD);
        assert!(
            elf.pad_owners
                .iter()
                .all(|cache| cache.lock().unwrap().is_none())
        );
        assert!(UnwindIndex::build(&image).is_none());
    });
    let part = index.entry(&image, SPLIT_COLD).unwrap().part;
    assert!(matches!(
        part,
        Some(PartEvidence::ElfMidFrame {
            pad_owner: Some(PadOwner { start: SPLIT, .. }),
            ..
        })
    ));
}

#[test]
fn an_unread_owner_table_rules_out_even_a_unique_jump_owner() {
    for (at, value, reason) in [
        (0, 0x07, "unsupported LPStart encoding"),
        (8 + 11, 19, OWNER_TABLE_STOP), // cold header has a different action table
    ] {
        let mut bytes = elf_with_parts();
        bytes[DATA_OFFSET + 0x300 + at] = value;
        let scratch = crate::strings::fixtures::Scratch::new("unread-owner");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            index: UnwindIndex::build(&image).unwrap(),
            image: &image,
            pads: false,
        };
        let graph =
            crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
        // Earlier plans disregarded a unique jump even when the bad
        // table's known LPStart ruled out this part.
        let entry = answers
            .index
            .entry_for(&image, CHECK_RANGE_COLD, false, false)
            .unwrap();
        let mut report = Report::default();
        from_unwind_entry(&mut report, &entry, &graph, &answers, false, false);
        let header = Header::read(report.lines.iter().map(String::as_str));
        assert_eq!(header.part_of, Some(None), "{report:?}");
        assert!(
            report.lines.iter().any(|line| line.contains(reason)),
            "{report:?}"
        );
        assert!(report.unknowns.iter().any(|(_, why)| why.contains(reason)));
        let UnwindIndex::Elf(elf) = &answers.index else {
            unreachable!()
        };
        assert!(elf.pad_owners[0].lock().unwrap().as_ref().unwrap().is_err());
        assert!(elf.pad_owners[1].lock().unwrap().is_none());
    }
}

#[test]
fn bad_sibling_lsda_only_blocks_owners_the_missing_offsets_could_reach() {
    for (base, site, unread) in [
        (SPLIT_COLD + 10, 0x01, None),
        (SPLIT_COLD, 0x01, Some(unwind_fragments::LSDA_BYTE_LIMIT)),
        (
            SPLIT_COLD + 10,
            0x0b,
            Some(unwind_fragments::LSDA_BYTE_LIMIT),
        ),
        (
            SPLIT_COLD + 10,
            0x07,
            Some("unsupported call-site encoding"),
        ),
    ] {
        let mut bytes = elf_with_parts();
        // A call-site span over 64 KiB. Only unsigned site encodings
        // prove an unread offset cannot reach below the given LPStart.
        let at = DATA_OFFSET + 0x300;
        let relative = (base as i64 - (EXCEPT + 1) as i64) as i16;
        bytes[at] = 0x1a;
        bytes[at + 1..at + 3].copy_from_slice(&relative.to_le_bytes());
        bytes[at + 3..at + 8].copy_from_slice(&[0xff, site, 0x81, 0x80, 4]);
        let scratch = crate::strings::fixtures::Scratch::new("bad-sibling-lsda");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let index = UnwindIndex::build(&image).unwrap();
        let part = index.entry(&image, SPLIT_COLD).unwrap().part;
        let Some(PartEvidence::ElfMidFrame {
            pad_owner,
            pad_owner_unread,
            ..
        }) = part
        else {
            panic!("expected the cold part");
        };
        assert_eq!(pad_owner_unread.as_deref(), unread);
        if unread.is_none() {
            assert_eq!(pad_owner.map(|owner| owner.start), Some(SPLIT));
        } else {
            assert!(pad_owner.is_none());
        }
    }
}

#[test]
fn a_single_table_row_or_chain_limit_does_not_discard_other_tables() {
    for reason in [
        unwind_fragments::LSDA_ROW_LIMIT,
        unwind_fragments::LSDA_CHAIN_LIMIT,
    ] {
        let mut bytes = elf_with_parts();
        let lsda = DATA + (bytes.len() - DATA_OFFSET) as u64;
        bytes.push(0x00);
        bytes.extend((SPLIT_COLD + 10).to_le_bytes());
        bytes.extend([0xff, 0x01]);
        if reason == unwind_fragments::LSDA_ROW_LIMIT {
            bytes.extend([0x84, 0x80, 0x01]); // 4097 rows of four bytes
            bytes.resize(bytes.len() + 4097 * 4, 0);
        } else {
            bytes.extend([4, 0, 1, 1, 1]);
            bytes.extend([0, 1].repeat(64)); // no terminating action
        }
        let size = (bytes.len() - DATA_OFFSET) as u64;
        for field in [32, 40] {
            let at = 0x40 + 56 + field;
            bytes[at..at + 8].copy_from_slice(&size.to_le_bytes());
        }
        let scratch = crate::strings::fixtures::Scratch::new("local-lsda-limit");
        let image = Image::open(&crate::strings::fixtures::write(&scratch.0, &bytes)).unwrap();
        let UnwindIndex::Elf(mut elf) = UnwindIndex::build(&image).unwrap() else {
            panic!("expected ELF");
        };
        elf.owner_tables[0] = lsda;
        let scan = elf.pad_owners(&image, true, false).unwrap();
        assert_eq!(scan.missing_from, Some((SPLIT_COLD + 11, reason)));
        assert_eq!(scan.owners.len(), 1);
        assert_eq!(scan.owners[0].start, SPLIT);
    }
}

#[test]
fn malformed_owner_scan_is_cached_after_the_first_lookup() {
    let mut bytes = elf_with_parts();
    bytes[DATA_OFFSET + 0x300] = 0x07; // unsupported LPStart
    let scratch = crate::strings::fixtures::Scratch::new("cached-bad-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let UnwindIndex::Elf(elf) = &index else {
        panic!("expected ELF");
    };
    for start in [CHECK_RANGE_COLD, SPLIT_COLD] {
        let part = index.entry(&image, start).unwrap().part;
        assert!(matches!(
            part,
            Some(PartEvidence::ElfMidFrame {
                pad_owner: None,
                pad_owner_unread: Some(_),
                ..
            })
        ));
        assert!(elf.pad_owners[1].lock().unwrap().is_some());
    }
}

#[test]
fn omitted_lpstart_does_not_spend_the_explicit_owner_budget() {
    let (_scratch, image) = open();
    let rows = image.unwind_index_rows().unwrap();
    let row = |start| *rows.iter().find(|r| r.0 == start).unwrap();
    // Repeat a known local-only table to exercise the scan independently
    // of the parser's input ordering checks.
    let mut many = vec![row(GUARDED); MAX_OWNER_FDES + 1];
    many.extend([row(SPLIT), row(SPLIT_COLD)]);
    let elf = ElfRows::read(&image, many).unwrap();
    assert_eq!(
        elf.scan_pad_owners(&image, MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS, false, false),
        Err(OWNER_READ_LIMIT)
    );
    let owners = &elf
        .scan_pad_owners(&image, MAX_OWNER_LSDA_BYTES, MAX_OWNER_STEPS, true, false)
        .unwrap()
        .owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0].start, SPLIT);
}

#[test]
fn short_explicit_lsda_fits_its_actual_read_budget() {
    let (_scratch, image) = open();
    let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
        panic!("expected ELF");
    };
    let owners = &elf
        .scan_pad_owners(&image, 64, MAX_OWNER_STEPS, true, false)
        .unwrap()
        .owners;
    assert_eq!(owners.len(), 1);
    assert_eq!(owners[0].start, SPLIT);
    assert_eq!(
        elf.scan_pad_owners(&image, 16, MAX_OWNER_STEPS, true, false),
        Err(OWNER_READ_LIMIT)
    );
}

#[test]
fn owner_scan_grows_the_shared_table_for_a_cold_only_action() {
    let mut bytes = elf_with_parts();
    let (_, _, hot_lsda, cold_lsda) = tables();
    let hot = DATA_OFFSET + (hot_lsda - DATA) as usize;
    let cold = DATA_OFFSET + (cold_lsda - DATA) as usize;
    bytes[cold + 15] = 65; // action 65 starts 64 bytes into the shared action table
    bytes[hot + 96..hot + 98].copy_from_slice(&[0, 0]);
    let scratch = crate::strings::fixtures::Scratch::new("shared-cold-action");
    let image = Image::open(&crate::strings::fixtures::write(&scratch.0, &bytes)).unwrap();
    let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
        panic!("expected ELF");
    };
    // One local probe, then a 64-byte prefix and only its missing suffix.
    assert_eq!(
        elf.scan_pad_owners(&image, 65, MAX_OWNER_STEPS, true, false),
        Err(OWNER_READ_LIMIT)
    );
    let scan = elf
        .scan_pad_owners(&image, 129, MAX_OWNER_STEPS, true, false)
        .unwrap();
    assert_eq!(scan.missing_from, None);
    assert_eq!(scan.owners.len(), 1);
    assert_eq!(scan.owners[0].start, SPLIT);
}

#[test]
fn llvm_split_header_can_point_to_pads_in_the_hot_fragment() {
    let mut bytes = elf_with_parts();
    let (_, _, hot_lsda, cold_lsda) = tables();
    for address in [hot_lsda, cold_lsda] {
        let at = DATA_OFFSET + (address + 1 - DATA) as usize;
        let relative = SPLIT as i64 - (address + 1) as i64;
        bytes[at..at + 8].copy_from_slice(&relative.to_le_bytes());
    }
    let scratch = crate::strings::fixtures::Scratch::new("llvm-hot-pad");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    assert!(
        !index
            .entry_for(&image, SPLIT, false, false)
            .unwrap()
            .exceptions
            .unwrap()
            .split_header
    );
    let table = index.entry(&image, SPLIT).unwrap().exceptions.unwrap();
    assert_eq!(table.pads[0].address, SPLIT + 1);
    assert_eq!(table.stopped_at, Some(cold_lsda));
    assert!(table.split_header);
    assert!(matches!(
        index.entry(&image, CHECK_RANGE_COLD).unwrap().part,
        Some(PartEvidence::ElfMidFrame {
            pad_owner_unread: None,
            ..
        })
    ));
    let graph = crate::analysis::analyze_function(&image, SPLIT, PAD_LIMITS).unwrap();
    let answers = Answers {
        image: &image,
        index,
        pads: false,
    };
    for (context, missing) in [
        (
            Context::for_profile(profile::before_x64_call_evidence()),
            true,
        ),
        (Context::current(), false),
    ] {
        let result = pipeline::run_with(&graph, &context, &answers).decompilation;
        assert_eq!(
            result.unknowns.iter().any(|gap| gap.address == Some(cold_lsda)
                && gap.reason.contains("exception table")),
            missing,
            "{:?}", result.unknowns,
        );
    }
}

#[test]
fn shared_lsdas_reuse_pads_only_for_matching_fde_lengths() {
    for length in [8_u32, 1] {
        let mut bytes = elf_with_parts();
        // Point guarded's FDE at split's table. For equal lengths both
        // own its pad. With a shorter FDE, guarded's row is clipped.
        let (_, _, split_lsda, _) = tables();
        let row = DATA_OFFSET + 16;
        let offset = u32::from_le_bytes(bytes[row..row + 4].try_into().unwrap());
        let fde = DATA_OFFSET + offset as usize;
        bytes[fde + 12..fde + 16].copy_from_slice(&length.to_le_bytes());
        let pointer = split_lsda as i64 - (DATA + u64::from(offset) + 17) as i64;
        bytes[fde + 17..fde + 21].copy_from_slice(&(pointer as i32).to_le_bytes());
        let scratch = crate::strings::fixtures::Scratch::new("lsda-cache");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let UnwindIndex::Elf(elf) = UnwindIndex::build(&image).unwrap() else {
            panic!("expected an ELF index");
        };
        let single_read = elf.scan_pad_owners(&image, READ_CHUNK, MAX_OWNER_STEPS, false, false);
        if length == 8 {
            let owners = single_read.unwrap();
            assert_eq!(owners.owners.len(), 2);
            assert_eq!(
                (owners.owners[0].start, owners.owners[1].start),
                (GUARDED, SPLIT)
            );
            // Two rows (including the stop), one row in the shared cold
            // header and two visits to the pad, including the cache hit.
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 3, false, false),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 4, false, false),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(
                elf.scan_pad_owners(&image, READ_CHUNK, 5, false, false)
                    .unwrap(),
                owners
            );
            assert_eq!(
                elf.scan_pad_owners(&image, 64, 4, true, false),
                Err(unwind_fragments::LSDA_WORK_LIMIT)
            );
            assert_eq!(
                elf.scan_pad_owners(&image, 64, 5, true, false).unwrap(),
                owners
            );
            let part = SPLIT_COLD..SPLIT_COLD + 10;
            assert_eq!(elf.pad_owner(&image, part.clone(), false, false), Ok(None));
            assert_eq!(
                elf.pad_owner(&image, part, true, false),
                Err(OWNER_AMBIGUOUS)
            );
        } else {
            assert_eq!(single_read, Err(OWNER_READ_LIMIT));
            let owners = elf
                .scan_pad_owners(&image, 2 * READ_CHUNK, MAX_OWNER_STEPS, false, false)
                .unwrap();
            assert_eq!(owners.owners.len(), 1);
            assert_eq!(owners.owners[0].start, SPLIT);
            assert_eq!(
                elf.scan_pad_owners(&image, 128, MAX_OWNER_STEPS, true, false)
                    .unwrap(),
                owners
            );
        }
    }
}

/// Several distinct FDEs share a table with an explicit LPStart. No
/// prefix of the owners is evidence that just one row names a pad.
#[test]
fn an_elf_pad_owner_limit_keeps_the_reason_in_partial_output() {
    let mut bytes = elf_with_parts();
    let mut frames = Frames(Vec::new());
    let handled = frames.cie(true);
    let plain = frames.cie(false);
    let lsda = DATA + (bytes.len() - DATA_OFFSET) as u64;
    let count = MAX_PAD_OWNERS / unwind_fragments::MAX_LSDA_ROWS + 1;
    let mut rows = Vec::new();
    for i in 0..count {
        let start = GUARDED + i as u64;
        let fde = frames.fde(handled, start, start + 1, Some(lsda), &[]);
        rows.push((start, fde));
    }
    let cold = frames.fde(plain, SPLIT_COLD, SPLIT_COLD + 10, None, &[0x0c, 7, 16]);
    rows.push((SPLIT_COLD, cold));
    assert!(frames.0.len() <= 0x200);
    bytes[DATA_OFFSET + 0x100..][..frames.0.len()].copy_from_slice(&frames.0);
    let mut header = (rows.len() as u32).to_le_bytes().to_vec();
    for (start, fde) in rows {
        header.extend(((start as i64 - DATA as i64) as i32).to_le_bytes());
        header.extend(((fde - DATA) as i32).to_le_bytes());
    }
    bytes[DATA_OFFSET + 8..][..header.len()].copy_from_slice(&header);

    bytes.push(0x00); // absolute LPStart, udata2 call-site fields
    bytes.extend(SPLIT_COLD.to_le_bytes());
    bytes.extend([0xff, 0x02, 0x80, 0xe0, 0x01]); // 4096 * 7 bytes
    for pad in 1..=4096_u16 {
        bytes.extend([0, 0, 0, 0]);
        bytes.extend(pad.to_le_bytes());
        bytes.push(0);
    }
    // Extend the PT_LOAD and PT_GNU_EH_FRAME extents.
    for (index, size) in [(1, bytes.len() - DATA_OFFSET), (2, 8 + header.len())] {
        for field in [32, 40] {
            let at = 0x40 + index * 56 + field;
            bytes[at..at + 8].copy_from_slice(&(size as u64).to_le_bytes());
        }
    }
    let scratch = crate::strings::fixtures::Scratch::new("shared-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT_COLD, PAD_LIMITS).unwrap();
    let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    assert_eq!(output.status, DecompilationStatus::Partial);
    assert!(output.text().contains("landing pad owner limit"));
    assert!(
        output
            .unknowns
            .iter()
            .any(|unknown| unknown.reason.contains("landing pad owner limit"))
    );
}

#[test]
fn the_index_reads_landing_pads_parts_and_the_rows_they_belong_to() {
    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).expect("an unwind index");
    // guarded: its table's one row lands at the cleanup pad.
    let guarded = index.entry(&image, GUARDED).expect("guarded has a pad");
    assert_eq!((guarded.start, guarded.end), (GUARDED, GUARDED + 0x11));
    assert!(guarded.part.is_none());
    let table = guarded.exceptions.expect("an exception table");
    assert_eq!(table.lsda, Some(EXCEPT));
    assert_eq!(table.unread, None);
    assert_eq!(table.rows, 1);
    assert_eq!(
        table.pads,
        vec![LandingPad {
            address: GUARDED_PAD,
            sites: vec![(GUARDED + 1, GUARDED + 6)],
            more_sites: 0,
            cleanup: true,
            catches: 0,
            catch_all: false,
            filters: 0,
            abi: PadAbi::Itanium,
        }]
    );
    // The cold part: its first rule, and no table names a pad in it.
    let cold = index.entry(&image, CHECK_RANGE_COLD).expect("a part");
    assert_eq!(
        cold.part,
        Some(PartEvidence::ElfMidFrame {
            rule: "DW_CFA_def_cfa rbp+16".to_owned(),
            pad_owner: None,
            pad_owner_unread: None,
            branch_owner: None,
            branch_owner_unread: None,
        })
    );
    assert!(cold.exceptions.is_none());
    // The row its jump reaches is check_range's; a part is no owner.
    let owner = index.owner(&image, 0x40_102b).expect("check_range's row");
    assert_eq!((owner.start, owner.end), (CHECK_RANGE, CHECK_RANGE + 0x0d));
    assert_eq!(index.owner(&image, CHECK_RANGE_COLD + 1), None);
    assert_eq!(index.owner(&image, 0x40_1100), None);
    // split: the pad lies in its cold part, through the LPStart; the rows
    // end at the cold part's header.
    let split = index.entry(&image, SPLIT).expect("split has a pad");
    let table = split.exceptions.expect("an exception table");
    assert_eq!(table.pads.len(), 1);
    assert_eq!(table.pads[0].address, SPLIT_PAD);
    assert_eq!(table.stopped_at, Some(EXCEPT + 8 + 16));
    // The cold part: split's table names a pad inside it.
    let cold = index.entry(&image, SPLIT_COLD).expect("a part");
    let Some(PartEvidence::ElfMidFrame {
        rule,
        pad_owner,
        pad_owner_unread: None,
        branch_owner: None,
        branch_owner_unread: None,
    }) = cold.part
    else {
        panic!("{cold:?}");
    };
    assert_eq!(rule, "DW_CFA_def_cfa rsp+16");
    let pad_owner = pad_owner.expect("split names the pad");
    assert_eq!((pad_owner.start, pad_owner.pad), (SPLIT, SPLIT_PAD));
    // Its own table has a row without a pad: nothing to show.
    assert!(cold.exceptions.is_none());
    // A function without a table or a part has nothing to say.
    assert_eq!(index.entry(&image, HELPER), None);
    assert_eq!(index.entry(&image, CHECK_RANGE), None);
    // Not a row's start.
    assert_eq!(index.entry(&image, GUARDED + 1), None);
}

/// A callee source that answers the layer's questions from the image.
struct Answers<'a> {
    image: &'a Image,
    index: UnwindIndex,
    /// Whether it decodes landing pads (`landing_pad_graph`).
    pads: bool,
}

impl CalleeSource for Answers<'_> {
    fn unwind_entry(&self, entry: u64) -> Option<Arc<UnwindEntry>> {
        self.index.entry(self.image, entry).map(Arc::new)
    }

    fn unwind_entry_for(
        &self,
        entry: u64,
        x64_evidence: bool,
        dotnet_eh: bool,
    ) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_for(self.image, entry, x64_evidence, dotnet_eh)
            .map(Arc::new)
    }

    fn linked_unwind_entry(&self, entry: u64, branch_owner: bool) -> Option<Arc<UnwindEntry>> {
        self.index
            .linked_entry(self.image, entry, branch_owner)
            .map(Arc::new)
    }

    fn unwind_entry_with(
        &self,
        entry: u64,
        x64_evidence: bool,
        branch_owner: bool,
    ) -> Option<Arc<UnwindEntry>> {
        self.index
            .entry_with(self.image, entry, x64_evidence, false, branch_owner)
            .map(Arc::new)
    }

    fn unwind_owner(&self, address: u64) -> Option<OwnerRow> {
        self.index.owner(self.image, address)
    }

    fn landing_pad_graph(&self, pad: u64) -> Option<Arc<crate::analysis::FunctionGraph>> {
        self.pads
            .then(|| crate::analysis::analyze_function(self.image, pad, PAD_LIMITS).ok())
            .flatten()
            .map(Arc::new)
    }

    fn name(&self, address: u64) -> Option<String> {
        match address {
            CHECK_RANGE => Some("check_range".to_owned()),
            SPLIT => Some("split".to_owned()),
            _ => None,
        }
    }
}

#[test]
fn cold_sweep_reads_landing_pad_tokens_and_documents() {
    use crate::decomp_store::{self as store, SemanticDocument as Doc};
    let (scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: true,
    };
    let root = &scratch.0;
    let binary = "a".repeat(64);
    let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
    let saved = crate::store::save_function(root, &binary, &graph).unwrap();
    let context = Context::for_profile(profile::current());
    let recording = store::Recording::for_profile(&answers, context.profile);
    let mut output = pipeline::run_owned_with(graph, &context, &recording);
    // Exercise the optional separate HIR slot too. The emitter normally
    // stores only provenance in the SSA slot.
    output.hir = output.ssa.hir().cloned();
    assert!(output.hir.is_some());
    let log = recording.into_log();
    let pin = store::save_output_for_sweep(root, &binary, &saved.artifact_id, &output, Some(&log))
        .unwrap()
        .artifact_id;
    let plain =
        store::read_decompilation_page_with_tokens(root, &binary, GUARDED, &pin, 0, 128, false)
            .unwrap();
    assert!(
        plain
            .lines
            .iter()
            .any(|line| line.text.contains("landing_pad_401008("))
    );
    store::clear_derived_documents();
    let tokens = store::read_decompilation_page(root, &binary, GUARDED, &pin, 0, 128);
    let documents = [Doc::Ssa, Doc::Ir, Doc::Hir].map(|kind| {
        store::clear_derived_documents();
        store::read_semantic_document_page(root, &binary, GUARDED, &pin, kind, 0, 128)
    });
    assert!(
        tokens.is_ok() && documents.iter().all(Result::is_ok),
        "tokens {tokens:?}, SSA, IR and HIR {documents:?}"
    );
    let page = tokens.unwrap();
    assert_eq!(page.lines.len(), output.decompilation.lines.len());
    assert!(page.lines.iter().any(|line| !line.tokens.is_empty()));
    for (read, written) in page.lines.iter().zip(&output.decompilation.lines) {
        assert_eq!(read.text, written.text);
        assert_eq!(read.tokens, written.tokens);
    }
    for doc in documents {
        assert_eq!(doc.unwrap().page_bytes, 128);
    }
    // The old writer kept only the serializable answers.
    let old = store::CalleeLog::decode(&log.encode_v2(GUARDED).unwrap(), GUARDED).unwrap();
    let legacy =
        store::save_output_for_sweep(root, &binary, &saved.artifact_id, &output, Some(&old))
            .unwrap();
    let err = store::read_decompilation_page(root, &binary, GUARDED, &legacy.artifact_id, 0, 128)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot replay landing pad routines"),
        "{err:#}"
    );
}

/// Under the layer each shape is partial with its header in front of the
/// text the profile before the layer prints, which is unchanged; here no
/// landing pad's code is decoded, so none is shown.
#[test]
fn the_layer_adds_a_header_and_a_reason_and_the_profile_before_keeps_its_text() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let before = Context::for_profile(profile::before_unwind_parts());
    // The layers over unwind parts but the floats-and-saves layer, which
    // hides the alignment push of the split function's body.
    let now = Context::for_profile(profile::before_floats_and_saves());
    assert!(now.profile.has_unwind_parts() && !before.profile.has_unwind_parts());
    for (entry, first, part) in [
        (GUARDED, PADS_NOTE, false),
        (CHECK_RANGE_COLD, PART_NOTE, true),
        (SPLIT, PADS_NOTE, false),
        (SPLIT_COLD, PART_NOTE, true),
    ] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        let new = pipeline::run_with(&graph, &now, &answers).decompilation;
        let old_text: Vec<&str> = old.lines.iter().map(|line| line.text.as_str()).collect();
        let new_text: Vec<&str> = new.lines.iter().map(|line| line.text.as_str()).collect();
        let header = new_text.len() - old_text.len();
        assert!(header >= 2, "0x{entry:x}: {new_text:#?}");
        assert!(new_text[0].starts_with(first), "0x{entry:x}: {new_text:#?}");
        assert!(
            new_text[..header]
                .iter()
                .all(|line| line.starts_with("// ")),
            "{new_text:#?}"
        );
        // The rest of the text is the text of the profile before the layer.
        assert_eq!(new_text[header..], old_text[..]);
        assert_eq!(old.status, DecompilationStatus::Complete, "{old_text:#?}");
        assert_eq!(new.status, DecompilationStatus::Partial, "0x{entry:x}");
        assert_eq!(new.unknowns.len(), old.unknowns.len() + 1);
        let reason = &new.unknowns.last().unwrap().reason;
        let min = new.confidence.as_ref().map(|confidence| confidence.min);
        if part {
            assert!(reason.starts_with("unwind part of "), "{reason}");
            assert_eq!(min, Some(Confidence::Low));
            let row = new_text[..header]
                .iter()
                .find(|line| line.starts_with("// observed: the FDE"))
                .unwrap();
            assert!(row.contains("DW_CFA_def_cfa"), "{row}");
            assert!(!row.contains("a frame entered elsewhere"), "{row}");
            assert!(
                new_text[..header]
                    .iter()
                    .any(|line| { line.starts_with("// inferred:") && line.contains("frame") })
            );
        } else {
            assert!(reason.starts_with("1 landing pad not shown"), "{reason}");
            assert_eq!(
                min,
                old.confidence.as_ref().map(|confidence| confidence.min)
            );
        }
    }
    // The owner each part names: by its jump, by the table that names a
    // pad in it.
    let header = |entry| {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let text = pipeline::run_with(&graph, &now, &answers)
            .decompilation
            .text();
        Header::read(text.lines())
    };
    assert_eq!(header(CHECK_RANGE_COLD).part_of, Some(Some(CHECK_RANGE)));
    assert_eq!(header(SPLIT_COLD).part_of, Some(Some(SPLIT)));
    assert_eq!(header(GUARDED).pads, Some(Some(1)));
    assert_eq!(header(HELPER), Header::default());
}

#[test]
fn elf_landing_pad_live_ins_are_checked_against_the_unwind_entry_state() {
    // The pad writes to [rbx] and returns. RDX is the selector, but RCX
    // is undefined unless the pad itself sets it first.
    for (code, undefined) in [
        (&[0x48, 0x89, 0x13, 0x5b, 0xc3][..], false), // mov [rbx], rdx
        (&[0x48, 0x89, 0xc1, 0x48, 0x89, 0x0b, 0x5b, 0xc3], false), // mov rcx, rax; mov [rbx], rcx
        (&[0x48, 0x89, 0x0b, 0x5b, 0xc3], true),      // mov [rbx], rcx
    ] {
        let mut bytes = elf_with_parts();
        let at = TEXT_OFFSET + (GUARDED_PAD - TEXT) as usize;
        bytes[at..at + code.len()].copy_from_slice(code);
        let scratch = crate::strings::fixtures::Scratch::new("elf-pad-live-ins");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            image: &image,
            index: UnwindIndex::build(&image).unwrap(),
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let before = Context::for_profile(profile::before_unwind_parts());
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        assert_eq!(old.status, DecompilationStatus::Complete);
        assert!(!old.text().contains("landing_pad_"));
        let now = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        assert!(now.text().contains("landing_pad_401008("), "{}", now.text());
        if undefined {
            assert_eq!(now.status, DecompilationStatus::Partial, "{}", now.text());
            assert!(
                now.unknowns.iter().any(|unknown| {
                    unknown.address == Some(GUARDED_PAD)
                        && unknown.reason.contains("reads rcx before writing it")
                }),
                "{:?}",
                now.unknowns
            );
        } else {
            assert_eq!(now.status, DecompilationStatus::Complete, "{now:?}");
            assert!(now.unknowns.is_empty());
        }
    }
}

#[test]
fn an_elf_landing_pad_can_read_mxcsr_control_during_scalar_arithmetic() {
    // The pad reads only RBX, the frame and the floating-point controls.
    // An XMM register it did not set itself would still be undefined.
    for (source, undefined) in [(0xc0, false), (0xc1, true)] {
        let mut bytes = elf_with_parts();
        let at = TEXT_OFFSET + (GUARDED_PAD - TEXT) as usize;
        bytes[at..at + 9].copy_from_slice(&[
            0x0f, 0x10, 0x03, // movups xmm0, [rbx]
            0xf3, 0x0f, 0x58, source, // addss xmm0, xmm0 or xmm1
            0x5b, 0xc3, // pop rbx; ret
        ]);
        let scratch = crate::strings::fixtures::Scratch::new("elf-pad-mxcsr");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            image: &image,
            index: UnwindIndex::build(&image).unwrap(),
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let before = Context::for_profile(profile::before_x64_call_evidence());
        let old = pipeline::run_with(&graph, &before, &answers).decompilation;
        assert_eq!(old.status, DecompilationStatus::Partial);
        assert!(old.unknowns.iter().any(|unknown| {
            unknown.address == Some(GUARDED_PAD)
                && unknown.reason.contains("reads mxcsr before writing it")
        }));
        let now = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = now.text();
        assert!(text.contains("landing_pad_401008("), "{text}");
        assert!(text.contains("mxcsr=mxcsr"), "{text}");
        let reads = |register| {
            now.unknowns.iter().any(|unknown| {
                unknown.address == Some(GUARDED_PAD)
                    && unknown
                        .reason
                        .contains(&format!("reads {register} before writing it"))
            })
        };
        assert!(!reads("mxcsr"), "{text}\n{:?}", now.unknowns);
        assert_eq!(reads("xmm1"), undefined, "{text}\n{:?}", now.unknowns);
        let expected = if undefined {
            DecompilationStatus::Partial
        } else {
            DecompilationStatus::Complete
        };
        assert_eq!(now.status, expected, "{text}\n{:?}", now.unknowns);
    }
}

/// With the pads' code decoded, each landing pad is a routine of its own
/// after the body, under lines that name the call-site ranges and the
/// entry state; the body's text is the text before the layer.
#[test]
fn landing_pads_are_shown_after_the_body_as_routines_of_their_own() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: true,
    };
    let before = Context::for_profile(profile::before_unwind_parts());
    // The layers over unwind parts but the floats-and-saves layer, which
    // hides the alignment push of the split function's body.
    let now = Context::for_profile(profile::before_floats_and_saves());
    for (entry, pad) in [(GUARDED, GUARDED_PAD), (SPLIT, SPLIT_PAD)] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        let old = pipeline::run_with(&graph, &before, &answers);
        let new = pipeline::run_with(&graph, &now, &answers);
        let text: Vec<&str> = new
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        let old_text: Vec<&str> = old
            .decompilation
            .lines
            .iter()
            .map(|line| line.text.as_str())
            .collect();
        assert!(text[0].starts_with(SHOWN_NOTE), "{text:#?}");
        assert!(
            text[0].starts_with(&format!("{SHOWN_NOTE}1 (0x{pad:x} ")),
            "{text:#?}"
        );
        assert!(text[1].starts_with("// observed: the exception table"));
        // The body follows the header, as before the layer.
        assert_eq!(text[2..2 + old_text.len()], old_text[..], "{text:#?}");
        let routine = &text[2 + old_text.len()..];
        assert_eq!(
            routine[0],
            format!(
                "{ROUTINE_NOTE}0x{pad:x}: code of this function that only the unwinder enters, shown as a routine of its own"
            )
        );
        assert!(routine[1].starts_with("// observed: the exception table at 0x"));
        assert!(routine[2].contains("rax = the exception object"));
        assert!(
            routine
                .iter()
                .any(|line| line.contains(&format!("landing_pad_{pad:x}("))),
            "{routine:#?}"
        );
        // Nothing is left unshown, and the reader of the header agrees.
        assert!(
            new.decompilation
                .unknowns
                .iter()
                .all(|unknown| !unknown.reason.contains("landing pad")
                    || unknown.reason.starts_with("in a landing pad")),
            "{:?}",
            new.decompilation.unknowns
        );
        let header = Header::read(text.iter().copied());
        assert_eq!((header.pads, header.shown), (None, Some(1)));
        // The signature reads the text as the layer found it.
        assert_eq!(
            new.before_unwind_parts.map(|before| before.0),
            Some(old.decompilation.status)
        );
        assert_eq!(
            crate::decompile::callee_reads::signature_of_output(&new, entry, "elf", "x86_64"),
            crate::decompile::callee_reads::signature_of_output(&old, entry, "elf", "x86_64"),
        );
    }
}

/// The x87 stack depth each instruction leaves, from its bytes.
#[test]
fn x87_instructions_push_and_pop_the_register_stack() {
    for (bytes, change) in [
        (&[0xdb, 0x2f][..], Some(1)),         // fld tbyte [rdi]
        (&[0xdd, 0x07], Some(1)),             // fld qword [rdi]
        (&[0xd9, 0xee], Some(1)),             // fldz
        (&[0xd9, 0xc1], Some(1)),             // fld st(1)
        (&[0xdf, 0x2f], Some(1)),             // fild qword [rdi]
        (&[0xdb, 0x3f], Some(-1)),            // fstp tbyte [rdi]
        (&[0xdd, 0xd8], Some(-1)),            // fstp st(0)
        (&[0xde, 0xc1], Some(-1)),            // faddp
        (&[0xde, 0xd9], Some(-2)),            // fcompp
        (&[0xdf, 0xe9], Some(-1)),            // fucomip
        (&[0xd9, 0xc9], Some(0)),             // fxch
        (&[0xd9, 0xe0], Some(0)),             // fchs
        (&[0xdb, 0xe3], None),                // fninit
        (&[0xdd, 0x27], None),                // frstor
        (&[0x66, 0x0f, 0x28, 0xc1], Some(0)), // movapd
        (&[0xc3], Some(0)),                   // ret
    ] {
        assert_eq!(x87_change(bytes), change, "{bytes:02x?}");
    }
}

/// `load` returns its `long double` in st(0), which the text does not
/// show: under the layer the function says so; before it, it did not.
#[test]
fn a_long_double_left_in_st0_at_the_return_is_a_reason() {
    let (_scratch, image) = open();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: false,
    };
    let graph = crate::analysis::analyze_function(
        &image,
        LOAD,
        crate::analysis::Limits {
            max_instructions: 1000,
            max_blocks: 100,
        },
    )
    .unwrap();
    assert_eq!(x87_result(&graph), Some((LOAD + 2, 1)));
    let old = pipeline::run_with(
        &graph,
        &Context::for_profile(profile::before_unwind_parts()),
        &answers,
    )
    .decompilation;
    let new = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    let text: Vec<&str> = new.lines.iter().map(|line| line.text.as_str()).collect();
    assert_eq!(
        text[0],
        format!(
            "{RESULT_NOTE}the return at 0x{:x} leaves 1 value on the x87 register stack: a long double result in st(0) under the System V x86-64 ABI, which this text does not show",
            LOAD + 2
        )
    );
    assert_eq!(
        text[1..],
        old.lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()[..]
    );
    assert_eq!(new.status, DecompilationStatus::Partial);
    assert!(
        new.unknowns
            .iter()
            .any(|unknown| unknown.reason.starts_with("the long double result")),
        "{:?}",
        new.unknowns
    );
    assert_eq!(
        Header::read(text.iter().copied()).x87_result,
        Some(LOAD + 2)
    );
    // A function whose x87 values are all stored before it returns, or
    // that holds none, has nothing to say.
    for entry in [GUARDED, HELPER] {
        let graph = crate::analysis::analyze_function(
            &image,
            entry,
            crate::analysis::Limits {
                max_instructions: 1000,
                max_blocks: 100,
            },
        )
        .unwrap();
        assert_eq!(x87_result(&graph), None);
    }
}

/// The header lines as the reply reads them.
#[test]
fn the_reply_reads_the_header() {
    let header = Header::read(
        [
            "// unwind part: code split from the function at 0x1b4c (check_range), decompiled alone from 0x1b5d: partial, it runs in that function's frame",
            "// observed: the FDE at 0x8b8 covers 0x1b5d..0x1b67",
            "// landing pads not shown: 3 (0x1 cleanup; 0x2 catch; 0x3 catch), entered by the unwinder",
            "// landing pads shown after the body: 2 (0x4 cleanup; 0x5 catch), routines of their own",
            "uint64_t sub_1b5d() {",
            "// landing pads not shown: 9 (not read: below the header)",
        ]
        .into_iter(),
    );
    assert_eq!(header.part_of, Some(Some(0x1b4c)));
    assert_eq!(header.pads, Some(Some(3)));
    assert_eq!(header.shown, Some(2));
    let header = Header::read(
        [
            "// unwind part: code split from a function this text does not identify, decompiled alone from 0x1a3c: partial",
            "// exception table not read: the exception table at 0x728: unsupported call-site encoding; landing pads it may name are not shown",
        ]
        .into_iter(),
    );
    assert_eq!(header.part_of, Some(None));
    assert_eq!(header.pads, Some(None));
    assert_eq!(
        Header::read(["// assumes: x", "void f() {"].into_iter()),
        Header::default()
    );
}

#[test]
fn broken_pe_chains_are_parts_without_an_identified_primary() {
    use crate::strings::fixtures;

    // A .pdata entry for each ret, followed by its .xdata. The last
    // CHAININFO ends at the mapping boundary, before its chained record.
    let mut data = vec![0; 0x400];
    let mut row = |at: usize, begin: u32, unwind: u32| {
        for (i, word) in [begin, begin + 1, unwind].into_iter().enumerate() {
            data[at + i * 4..at + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    };
    for (i, info) in [
        0x2080, 0x2090, 0x20a0, 0x20b0, 0x20c0, 0x2100, 0x23fc, 0x2001,
    ]
    .into_iter()
    .enumerate()
    {
        row(i * 12, 0x1000 + i as u32, info);
    }
    row(0x94, 0x1000, 0x2080); // valid
    row(0xa4, 0x1002, 0x2080); // returns to its own begin
    row(0xb4, 0x1000, 0x20b0); // cycle
    row(0xc4, 0x1000, 0x9000); // primary header outside the image
    for i in 0..MAX_CHAIN {
        row(0x104 + 16 * i, 0x1010 + i as u32, 0x2110 + 16 * i as u32);
    }
    data[0x80] = 1;
    for at in [0x90, 0xa0, 0xb0, 0xc0, 0x3fc]
        .into_iter()
        .chain((0..MAX_CHAIN).map(|i| 0x100 + 16 * i))
    {
        data[at] = 1 | (4 << 3);
    }
    let mut bytes = fixtures::pe64_sections(&[0xc3; 0x40], &data);
    let directory = 0x98 + 112 + 24;
    bytes[directory..directory + 4].copy_from_slice(&0x2000_u32.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&(8 * 12_u32).to_le_bytes());
    let scratch = fixtures::Scratch::new("pe-chains");
    let image = Image::open(&fixtures::write(&scratch.0, &bytes)).unwrap();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let base = 0x1_4000_1000;
    assert!(answers.unwind_entry(base).is_none());
    for i in 1..8 {
        let graph = crate::analysis::analyze_function(&image, base + i, PAD_LIMITS).unwrap();
        let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = output.text();
        let owner = Header::read(text.lines()).part_of;
        assert_eq!(
            owner,
            Some(matches!(i, 1 | 7).then_some(base)),
            "row {i}: {text}"
        );
        assert_eq!(output.status, DecompilationStatus::Partial);
        if i == 7 {
            assert!(text.contains("indirect record"), "{text}");
            assert!(!text.contains("UNW_FLAG_CHAININFO"), "{text}");
        } else if i == 1 {
            assert!(text.contains("UNW_FLAG_CHAININFO"), "{text}");
        } else {
            assert!(
                output
                    .unknowns
                    .iter()
                    .any(|u| u.reason.contains("chain not followed")),
                "{text}"
            );
        }
    }
}

#[test]
fn an_early_stop_in_a_call_site_table_is_partial_even_before_the_first_pad() {
    for after_pad in [false, true] {
        let mut bytes = elf_with_parts();
        let at = DATA_OFFSET + 0x300;
        if after_pad {
            bytes[at + 3] = 8;
            bytes[at + 8..at + 12].copy_from_slice(&[2, 1, 8, 0]); // overlaps row one
        } else {
            bytes[at + 4] = 0x20; // outside guarded
        }
        let scratch = crate::strings::fixtures::Scratch::new("stopped-lsda");
        let path = crate::strings::fixtures::write(&scratch.0, &bytes);
        let image = Image::open(&path).unwrap();
        let answers = Answers {
            index: UnwindIndex::build(&image).unwrap(),
            image: &image,
            pads: true,
        };
        let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
        let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
        let text = output.text();
        assert_eq!(output.status, DecompilationStatus::Partial, "{text}");
        assert!(
            output
                .unknowns
                .iter()
                .any(|u| u.reason.contains("exception table")
                    && u.address == Some(EXCEPT + if after_pad { 8 } else { 4 })),
            "{text}"
        );
        assert_eq!(text.contains("landing_pad_401008("), after_pad, "{text}");
    }
}

#[test]
fn an_llvm_split_header_is_not_a_missing_call_site() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: true,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT, PAD_LIMITS).unwrap();
    let output = pipeline::run_with(&graph, &Context::current(), &answers).decompilation;
    assert!(
        !output
            .unknowns
            .iter()
            .any(|u| u.reason.contains("exception table"))
    );
}

#[test]
fn a_cold_header_with_a_different_action_table_does_not_excuse_a_stop() {
    let mut bytes = elf_with_parts();
    bytes[DATA_OFFSET + 0x300 + 8 + 11] = 19; // declared span one byte short
    let scratch = crate::strings::fixtures::Scratch::new("unshared-lsda");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let table = index.entry(&image, SPLIT).unwrap().exceptions.unwrap();
    assert_eq!(table.stopped_at, Some(EXCEPT + 8 + 16));
    assert!(!table.split_header);
}

#[test]
fn a_part_with_more_exits_than_checked_has_no_identified_owner() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let mut graph =
        crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
    // The first sixteen distinct targets all lead to guarded. The
    // seventeenth leads to a different row.
    for extra in [GUARDED, HELPER] {
        graph
            .blocks
            .iter_mut()
            .find(|block| block.start == CHECK_RANGE_COLD)
            .unwrap()
            .instructions
            .last_mut()
            .unwrap()
            .successors = (GUARDED..GUARDED + MAX_EXITS as u64)
            .chain([extra])
            .collect();
        let entry = answers.unwind_entry(CHECK_RANGE_COLD).unwrap();
        let mut report = Report::default();
        from_unwind_entry(&mut report, &entry, &graph, &answers, false, false);
        let header = Header::read(report.lines.iter().map(String::as_str));
        assert_eq!(header.part_of, Some((extra == GUARDED).then_some(GUARDED)));
        if extra == HELPER {
            assert!(report.lines.iter().any(|line| line.contains("exit limit")));
        }
    }
}

/// Under the unwind-owners rules the function whose jumps enter the part
/// owns it also when the part has more exits than are read, unless an
/// exit that was read reaches another function's row.
#[test]
fn a_part_with_more_exits_than_checked_takes_its_branch_owner_when_no_exit_disagrees() {
    let (_scratch, image) = open();
    let answers = Answers {
        index: UnwindIndex::build(&image).unwrap(),
        image: &image,
        pads: false,
    };
    let mut graph =
        crate::analysis::analyze_function(&image, CHECK_RANGE_COLD, PAD_LIMITS).unwrap();
    // Exits into check_range, whose `js` enters the part, and to
    // addresses no row covers; or with one into the middle of guarded.
    let own = (CHECK_RANGE + 1..CHECK_RANGE + 12).chain(0x40_1100..0x40_1108);
    for (other, owner) in [(None, Some(CHECK_RANGE)), (Some(GUARDED + 1), None)] {
        graph
            .blocks
            .iter_mut()
            .find(|block| block.start == CHECK_RANGE_COLD)
            .unwrap()
            .instructions
            .last_mut()
            .unwrap()
            .successors = other.into_iter().chain(own.clone()).collect();
        for owners in [false, true] {
            let entry = answers
                .unwind_entry_with(CHECK_RANGE_COLD, true, owners)
                .unwrap();
            let mut report = Report::default();
            from_unwind_entry(&mut report, &entry, &graph, &answers, false, owners);
            let header = Header::read(report.lines.iter().map(String::as_str));
            assert_eq!(
                header.part_of,
                Some(owner.filter(|_| owners)),
                "{owners}: {report:?}"
            );
            let limit = report
                .lines
                .iter()
                .any(|line| line.contains("more than 16 distinct jump targets"));
            assert_eq!(limit, owners && owner.is_some(), "{report:?}");
            if !owners || owner.is_none() {
                assert!(report.lines.iter().any(|line| line.contains("exit limit")));
            }
        }
    }
}

#[test]
fn a_cut_short_pad_owner_index_is_no_evidence_for_one_owner() {
    let mut bytes = elf_with_parts();
    // Give split 32 different pads outside its row. Repeat that FDE in
    // the index to reach the image limit without a large fixture.
    let at = DATA_OFFSET + 0x300 + 8 + 11;
    bytes[at..at + 2].copy_from_slice(&[0x80, 1]); // 128-byte call-site table
    for i in 0..32 {
        bytes[at + 2 + i * 4..at + 6 + i * 4].copy_from_slice(&[0, 0, 1 + i as u8, 0]);
    }
    let scratch = crate::strings::fixtures::Scratch::new("many-pad-owners");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let rows = image.unwind_index_rows().unwrap();
    let row = |start| *rows.iter().find(|r| r.0 == start).unwrap();
    let mut repeated = vec![row(SPLIT); MAX_PAD_OWNERS / 32 + 1];
    repeated.push(row(SPLIT_COLD));
    let answers = Answers {
        index: UnwindIndex::Elf(Box::new(ElfRows::read(&image, repeated).unwrap())),
        image: &image,
        pads: false,
    };
    let graph = crate::analysis::analyze_function(&image, SPLIT_COLD, PAD_LIMITS).unwrap();
    let entry = answers.unwind_entry(SPLIT_COLD).unwrap();
    let mut report = Report::default();
    from_unwind_entry(&mut report, &entry, &graph, &answers, false, false);
    let header = Header::read(report.lines.iter().map(String::as_str));
    assert_eq!(header.part_of, Some(None), "{report:?}");
    assert!(
        report
            .lines
            .iter()
            .any(|line| line.contains("pad owner limit"))
    );
}

#[test]
fn the_observed_call_site_count_includes_ranges_omitted_per_pad() {
    let (_scratch, image) = open();
    let index = UnwindIndex::build(&image).unwrap();
    let entry = index.entry(&image, GUARDED).unwrap();
    let graph = crate::analysis::analyze_function(&image, GUARDED, PAD_LIMITS).unwrap();
    let mut table = entry.exceptions.clone().unwrap();
    table.rows = 6;
    table.pads[0].sites = (0..4).map(|n| (GUARDED + n, GUARDED + n + 1)).collect();
    table.pads[0].more_sites = 2;
    let mut report = Report::default();
    landing_pads(&mut report, &entry, &table, &graph);
    let observed = report.pads.unwrap().observed;
    assert!(observed.contains("and 2 more"), "{observed}");
}

/// Build a minimal NativeAOT ELF64 x86-64 image with `__modules`, `.rodata`
/// (ReadyToRun v16 header), `__managedcode`, `.dotnet_eh_table`, `.data`
/// (holding `__ehinfo`), `.eh_frame_hdr`, and `.eh_frame` (using a `zLR` CIE
/// without personality routine, matching UnixNativeCodeManager).
fn dotnet_aot_elf() -> (Vec<u8>, DotnetFixtureAddrs) {
    const CODE_VA: u64 = 0x40_1000;
    const CODE_OFF: usize = 0x1000;
    const CODE_SIZE: usize = 0x120;
    const RODATA_VA: u64 = 0x40_2000;
    const RODATA_OFF: usize = 0x2000;
    const EH_TABLE_VA: u64 = 0x40_2100;
    const EH_TABLE_OFF: usize = 0x2100;
    const EH_HDR_VA: u64 = 0x40_2200;
    const EH_HDR_OFF: usize = 0x2200;
    const EH_FRAME_VA: u64 = 0x40_2300;
    const EH_FRAME_OFF: usize = 0x2300;
    const DATA_VA: u64 = 0x40_3000;
    const DATA_OFF: usize = 0x3000;
    const MODULES_VA: u64 = 0x40_3100;
    const MODULES_OFF: usize = 0x3100;

    let addrs = DotnetFixtureAddrs {
        no_eh: CODE_VA,
        with_eh: CODE_VA + 0x20,
        catch_funclet: CODE_VA + 0x40,
        finally_funclet: CODE_VA + 0x50,
        filter_funclet: CODE_VA + 0x60,
        filter_handler: CODE_VA + 0x70,
        assoc_eh: CODE_VA + 0x80,
        assoc_funclet: CODE_VA + 0x90,
        false_complete: CODE_VA + 0xa0,
        false_complete_pad: CODE_VA + 0xb0,
        helper: CODE_VA + 0xc0,
        thunk: CODE_VA + 0xd0,
        check_cctor: CODE_VA + 0xe0,
        declared_init: CODE_VA + 0xf8,
        thunk_caller: CODE_VA + 0x100,
    };

    let mut code = vec![0xcc_u8; CODE_SIZE];
    let mut put = |at: u64, bytes: &[u8]| {
        let i = (at - CODE_VA) as usize;
        code[i..i + bytes.len()].copy_from_slice(bytes);
    };
    // no_eh: xor eax, eax; ret
    put(addrs.no_eh, &[0x31, 0xc0, 0xc3]);
    // with_eh: push rbp; mov rbp, rsp; call helper; xor eax, eax; pop rbp; ret
    let rel_helper = (addrs.helper as i64 - (addrs.with_eh + 4 + 5) as i64) as i32;
    let mut with_eh_code = vec![0x55, 0x48, 0x89, 0xe5, 0xe8];
    with_eh_code.extend(rel_helper.to_le_bytes());
    with_eh_code.extend([0x31, 0xc0, 0x5d, 0xc3]);
    put(addrs.with_eh, &with_eh_code);
    // catch_funclet: mov rax, rdi; ret (reads rdi = exception object)
    put(addrs.catch_funclet, &[0x48, 0x89, 0xf8, 0xc3]);
    // finally_funclet: push rax (stack-alignment push); mov qword ptr [rbp - 8], 0; add rsp, 8; ret
    put(
        addrs.finally_funclet,
        &[
            0x50, 0x48, 0xc7, 0x45, 0xf8, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x08, 0xc3,
        ],
    );
    // filter_funclet: mov eax, dword ptr [rdi]; xor eax, dword ptr [rbp - 8]; ret
    put(addrs.filter_funclet, &[0x8b, 0x07, 0x33, 0x45, 0xf8, 0xc3]);
    // filter_handler: mov rax, rdi; ret
    put(addrs.filter_handler, &[0x48, 0x89, 0xf8, 0xc3]);
    // assoc_eh: push rbp; mov rbp, rsp; nop; pop rbp; ret
    put(addrs.assoc_eh, &[0x55, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3]);
    // assoc_funclet: mov qword ptr [rbp - 8], 1; ret
    put(
        addrs.assoc_funclet,
        &[0x48, 0xc7, 0x45, 0xf8, 1, 0, 0, 0, 0xc3],
    );
    // false_complete: push rbp; mov rbp, rsp; pop rbp; ret (mirrors 0x171a90)
    put(addrs.false_complete, &[0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3]);
    // false_complete_pad: push rax; mov qword ptr [rbp - 8], rax; add rsp, 8; ret
    // (alignment push PLUS real read of undefined rax -> must stay partial!)
    put(
        addrs.false_complete_pad,
        &[0x50, 0x48, 0x89, 0x45, 0xf8, 0x48, 0x83, 0xc4, 0x08, 0xc3],
    );
    // helper: ret
    put(addrs.helper, &[0xc3]);
    // thunk (__GetGCStaticBase shape): mov edi, 1; mov esi, 2; jmp check_cctor
    let rel_cctor = (addrs.check_cctor as i64 - (addrs.thunk + 15) as i64) as i32;
    let mut thunk_code = vec![0xbf, 1, 0, 0, 0, 0xbe, 2, 0, 0, 0, 0xe9];
    thunk_code.extend(rel_cctor.to_le_bytes());
    put(addrs.thunk, &thunk_code);
    // check_cctor: push rbx; mov rbx, rsi; call declared_init; mov rax, rbx; pop rbx; ret
    let rel_decl = (addrs.declared_init as i64 - (addrs.check_cctor + 9) as i64) as i32;
    let mut cctor_code = vec![0x53, 0x48, 0x89, 0xf3, 0xe8];
    cctor_code.extend(rel_decl.to_le_bytes());
    cctor_code.extend([0x48, 0x89, 0xd8, 0x5b, 0xc3]);
    put(addrs.check_cctor, &cctor_code);
    // declared_init: call *%rdi; ret (unresolved indirect call in body,
    // so only the verified ManagedSignature void(rdi) proves exact arity)
    put(addrs.declared_init, &[0xff, 0xd7, 0xc3]);
    // thunk_caller: call thunk; ret
    let rel_thunk = (addrs.thunk as i64 - (addrs.thunk_caller + 5) as i64) as i32;
    let mut caller_code = vec![0xe8];
    caller_code.extend(rel_thunk.to_le_bytes());
    caller_code.push(0xc3);
    put(addrs.thunk_caller, &caller_code);

    // NativePrimitiveDecoder 1-byte unsigned helper (for values < 128).
    let enc_u = |v: u32| -> u8 {
        assert!(v < 128);
        (v << 1) as u8
    };

    // Build __ehinfo blobs in .data.
    let mut data_sec = Vec::new();
    // 1) with_eh: 3 clauses (catch, finally, filter)
    let with_eh_info_va = DATA_VA + data_sec.len() as u64;
    data_sec.push(enc_u(3));
    // clause 0: typed catch (kind=0), try 4..9, handler = catch_funclet - with_eh = 0x20
    data_sec.push(enc_u(4));
    data_sec.push(enc_u(5 << 2));
    data_sec.push(enc_u((addrs.catch_funclet - addrs.with_eh) as u32));
    data_sec.extend(0_i32.to_le_bytes()); // type ptr rel32
    // clause 1: fault/finally (kind=1), try 4..9, handler = finally_funclet - with_eh = 0x30
    data_sec.push(enc_u(4));
    data_sec.push(enc_u((5 << 2) | 1));
    data_sec.push(enc_u((addrs.finally_funclet - addrs.with_eh) as u32));
    // clause 2: filter (kind=2), try 4..9, handler = filter_handler - with_eh = 0x50, filter = filter_funclet - with_eh = 0x40
    data_sec.push(enc_u(4));
    data_sec.push(enc_u((5 << 2) | 2));
    data_sec.push(enc_u((addrs.filter_handler - addrs.with_eh) as u32));
    data_sec.push(enc_u((addrs.filter_funclet - addrs.with_eh) as u32));

    // 2) assoc_eh: 1 clause (finally)
    let assoc_eh_info_va = DATA_VA + data_sec.len() as u64;
    data_sec.push(enc_u(1));
    data_sec.push(enc_u(4));
    data_sec.push(enc_u((1 << 2) | 1));
    data_sec.push(enc_u((addrs.assoc_funclet - addrs.assoc_eh) as u32));

    // 3) false_complete: 1 clause (finally)
    let false_complete_eh_va = DATA_VA + data_sec.len() as u64;
    data_sec.push(enc_u(1));
    data_sec.push(enc_u(4));
    data_sec.push(enc_u((1 << 2) | 1));
    data_sec.push(enc_u(
        (addrs.false_complete_pad - addrs.false_complete) as u32,
    ));

    // Build .dotnet_eh_table entries.
    let mut eh_table = Vec::new();
    // no_eh: flags=0x00 + GCInfo bytes that fail Itanium LSDA ("unsupported call-site encoding")
    let lsda_no_eh = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend([0x00, 0x68, 0x00, 0x00, 0x26, 0x02]);
    // with_eh: flags=0x04 + rel32(with_eh_info_va)
    let lsda_with_eh = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x04);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((with_eh_info_va as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend([0x00, 0x01]);
    // catch_funclet: flags=0x01 + rel32(lsda_with_eh) + rel32(catch_funclet - with_eh)
    let lsda_catch = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x01);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_with_eh as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.catch_funclet - addrs.with_eh) as i32).to_le_bytes());
    // finally_funclet: flags=0x01
    let lsda_finally = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x01);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_with_eh as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.finally_funclet - addrs.with_eh) as i32).to_le_bytes());
    // filter_funclet: flags=0x02 (filter funclet!)
    let lsda_filter = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x02);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_with_eh as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.filter_funclet - addrs.with_eh) as i32).to_le_bytes());
    // filter_handler: flags=0x01
    let lsda_filter_h = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x01);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_with_eh as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.filter_handler - addrs.with_eh) as i32).to_le_bytes());
    // assoc_eh: flags=0x14 (HasAssociatedData | HasEHInfo) + 4-byte assoc rel32 + rel32(assoc_eh_info_va)
    let lsda_assoc_eh = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x14);
    eh_table.extend(0_i32.to_le_bytes()); // associated data rel32
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((assoc_eh_info_va as i64 - field as i64) as i32).to_le_bytes());
    // assoc_funclet: flags=0x01
    let lsda_assoc_f = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x01);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_assoc_eh as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.assoc_funclet - addrs.assoc_eh) as i32).to_le_bytes());
    // false_complete: flags=0x04 + rel32(false_complete_eh_va) + padding bytes so
    // Itanium parse_lsda (LPStart=udata8=0x04, 8-byte addr, TType=0xff, site=0x01, len=0)
    // accidentally parses 0 rows and marks it Complete without showing the handler!
    let lsda_false_complete = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x04);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((false_complete_eh_va as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend([0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00]);
    // false_complete_pad: flags=0x01
    let lsda_false_complete_pad = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.push(0x01);
    let field = EH_TABLE_VA + eh_table.len() as u64;
    eh_table.extend(((lsda_false_complete as i64 - field as i64) as i32).to_le_bytes());
    eh_table.extend(((addrs.false_complete_pad - addrs.false_complete) as i32).to_le_bytes());

    // Build .eh_frame at EH_FRAME_VA with CIE "zLR" (no personality 'P').
    let mut frames_bytes = Vec::new();
    let push_entry = |buf: &mut Vec<u8>, mut body: Vec<u8>| {
        while !(body.len() + 4).is_multiple_of(8) {
            body.push(0);
        }
        buf.extend((body.len() as u32).to_le_bytes());
        buf.extend(body);
    };
    let cie_va = EH_FRAME_VA;
    let mut cie_body = vec![0, 0, 0, 0, 1];
    cie_body.extend_from_slice(b"zLR\0");
    cie_body.extend([1, 0x78, 16, 2, 0x1b, 0x1b, 0x0c, 7, 8, 0x90, 1]);
    push_entry(&mut frames_bytes, cie_body);

    let mut rows = Vec::new();
    for (begin, len, lsda) in [
        (addrs.no_eh, 3_u64, lsda_no_eh),
        (addrs.with_eh, 13, lsda_with_eh),
        (addrs.catch_funclet, 4, lsda_catch),
        (addrs.finally_funclet, 14, lsda_finally),
        (addrs.filter_funclet, 6, lsda_filter),
        (addrs.filter_handler, 4, lsda_filter_h),
        (addrs.assoc_eh, 7, lsda_assoc_eh),
        (addrs.assoc_funclet, 9, lsda_assoc_f),
        (addrs.false_complete, 6, lsda_false_complete),
        (addrs.false_complete_pad, 10, lsda_false_complete_pad),
    ] {
        let at = EH_FRAME_VA + frames_bytes.len() as u64;
        let mut body = ((at + 4 - cie_va) as u32).to_le_bytes().to_vec();
        body.extend(((begin as i64 - (at + 8) as i64) as i32).to_le_bytes());
        body.extend((len as u32).to_le_bytes());
        body.push(4);
        let field = at + 4 + body.len() as u64;
        body.extend(((lsda as i64 - field as i64) as i32).to_le_bytes());
        push_entry(&mut frames_bytes, body);
        rows.push((begin, at));
    }
    frames_bytes.extend([0, 0, 0, 0]);

    // .eh_frame_hdr at EH_HDR_VA.
    let mut header = vec![1, 0x1b, 0x03, 0x3b];
    header.extend(((EH_FRAME_VA as i64 - (EH_HDR_VA + 4) as i64) as i32).to_le_bytes());
    header.extend((rows.len() as u32).to_le_bytes());
    for &(begin, fde) in &rows {
        header.extend(((begin as i64 - EH_HDR_VA as i64) as i32).to_le_bytes());
        header.extend(((fde as i64 - EH_HDR_VA as i64) as i32).to_le_bytes());
    }

    // Minimal ReadyToRun v16 header in .rodata at RODATA_VA, pointed to by __modules.
    let mut rodata = vec![0_u8; 0x40];
    rodata[..8].copy_from_slice(b"RTR\0\x10\0\0\0");
    rodata[14..16].copy_from_slice(&[24, 1]);

    let mut b = vec![0_u8; 0x3800];
    let put_b =
        |b: &mut Vec<u8>, at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
    let le16 = |b: &mut Vec<u8>, at: usize, v: u16| put_b(b, at, &v.to_le_bytes());
    let le32 = |b: &mut Vec<u8>, at: usize, v: u32| put_b(b, at, &v.to_le_bytes());
    let le64 = |b: &mut Vec<u8>, at: usize, v: u64| put_b(b, at, &v.to_le_bytes());
    put_b(&mut b, 0, b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2); // ET_EXEC
    le16(&mut b, 18, 62); // EM_X86_64
    le32(&mut b, 20, 1);
    le64(&mut b, 24, addrs.no_eh);
    le64(&mut b, 32, 0x40); // e_phoff
    le64(&mut b, 40, 0x3400); // e_shoff
    le16(&mut b, 52, 64);
    le16(&mut b, 54, 56);
    le16(&mut b, 56, 4); // 4 program headers
    le16(&mut b, 58, 64);
    le16(&mut b, 60, 9); // 9 section headers
    le16(&mut b, 62, 8); // shstrndx = 8
    for (index, (kind, flags, offset, address, size)) in [
        (
            1_u32,
            5_u32,
            0_u64,
            0x40_0000_u64,
            (CODE_OFF + CODE_SIZE) as u64,
        ),
        (1, 4, RODATA_OFF as u64, RODATA_VA, 0x600),
        (1, 6, DATA_OFF as u64, DATA_VA, 0x200),
        (
            0x6474_e550,
            4,
            EH_HDR_OFF as u64,
            EH_HDR_VA,
            header.len() as u64,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x40 + index * 56;
        le32(&mut b, at, kind);
        le32(&mut b, at + 4, flags);
        le64(&mut b, at + 8, offset);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, address);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 40, size);
        le64(&mut b, at + 48, if kind == 1 { 0x1000 } else { 4 });
    }
    put_b(&mut b, CODE_OFF, &code);
    put_b(&mut b, RODATA_OFF, &rodata);
    put_b(&mut b, EH_TABLE_OFF, &eh_table);
    put_b(&mut b, EH_HDR_OFF, &header);
    put_b(&mut b, EH_FRAME_OFF, &frames_bytes);
    put_b(&mut b, DATA_OFF, &data_sec);
    put_b(&mut b, MODULES_OFF, &RODATA_VA.to_le_bytes());

    let names = [
        "",
        "__managedcode",
        ".rodata",
        ".dotnet_eh_table",
        ".eh_frame_hdr",
        ".eh_frame",
        ".data",
        "__modules",
        ".shstrtab",
    ];
    let mut shstrtab = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }
    put_b(&mut b, 0x3300, &shstrtab);
    let sections: [(u32, u64, u64, u64, u64); 9] = [
        (0, 0, 0, 0, 0),
        (1, 6, CODE_VA, CODE_OFF as u64, CODE_SIZE as u64),
        (1, 2, RODATA_VA, RODATA_OFF as u64, rodata.len() as u64),
        (
            1,
            2,
            EH_TABLE_VA,
            EH_TABLE_OFF as u64,
            eh_table.len() as u64,
        ),
        (1, 2, EH_HDR_VA, EH_HDR_OFF as u64, header.len() as u64),
        (
            1,
            2,
            EH_FRAME_VA,
            EH_FRAME_OFF as u64,
            frames_bytes.len() as u64,
        ),
        (1, 3, DATA_VA, DATA_OFF as u64, data_sec.len() as u64),
        (1, 3, MODULES_VA, MODULES_OFF as u64, 8),
        (3, 0, 0, 0x3300, shstrtab.len() as u64),
    ];
    for (index, (kind, flags, address, offset, size)) in sections.into_iter().enumerate() {
        let at = 0x3400 + index * 64;
        le32(&mut b, at, offsets[index]);
        le32(&mut b, at + 4, kind);
        le64(&mut b, at + 8, flags);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, offset);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 48, 8);
    }
    (b, addrs)
}

#[derive(Clone, Copy)]
struct DotnetFixtureAddrs {
    no_eh: u64,
    with_eh: u64,
    catch_funclet: u64,
    finally_funclet: u64,
    filter_funclet: u64,
    filter_handler: u64,
    assoc_eh: u64,
    assoc_funclet: u64,
    false_complete: u64,
    false_complete_pad: u64,
    helper: u64,
    thunk: u64,
    check_cctor: u64,
    declared_init: u64,
    thunk_caller: u64,
}

#[test]
fn dotnet_eh_table_no_eh_main_method_is_complete() {
    let (bytes, addrs) = dotnet_aot_elf();
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-no-eh");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: true,
    };
    let graph = crate::analysis::analyze_function(&image, addrs.no_eh, PAD_LIMITS).unwrap();
    let output =
        pipeline::run_owned_with(graph, &Context::for_profile(profile::current()), &answers);
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "managed main method with HasEHInfo=0 must be complete; unknowns={:?}",
        output.decompilation.unknowns
    );
    assert!(output.decompilation.unknowns.is_empty());
}

#[test]
fn dotnet_eh_table_catch_finally_filter_and_funclet_parts() {
    let (bytes, addrs) = dotnet_aot_elf();
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-eh-clauses");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let answers = Answers {
        image: &image,
        index: UnwindIndex::build(&image).unwrap(),
        pads: true,
    };
    let ctx = Context::for_profile(profile::current());

    // 1. Main method with catch, finally, and filter clauses completes with all 4 pads shown.
    let g_with = crate::analysis::analyze_function(&image, addrs.with_eh, PAD_LIMITS).unwrap();
    let out_with = pipeline::run_owned_with(g_with, &ctx, &answers);
    let text_with = out_with.decompilation.text();
    assert_eq!(
        out_with.decompilation.status,
        DecompilationStatus::Complete,
        "with_eh should be complete; unknowns={:?}\n{text_with}",
        out_with.decompilation.unknowns
    );
    assert!(text_with.contains(SHOWN_NOTE), "{text_with}");
    for pad in [
        addrs.catch_funclet,
        addrs.finally_funclet,
        addrs.filter_funclet,
        addrs.filter_handler,
    ] {
        assert!(
            text_with.contains(&format!("landing_pad_{pad:x}")),
            "missing landing_pad_{pad:x} in:\n{text_with}"
        );
    }

    // 2. Main method with HasAssociatedData | HasEHInfo (flags=0x14) skips 4-byte assoc ptr.
    let g_assoc = crate::analysis::analyze_function(&image, addrs.assoc_eh, PAD_LIMITS).unwrap();
    let out_assoc = pipeline::run_owned_with(g_assoc, &ctx, &answers);
    assert_eq!(
        out_assoc.decompilation.status,
        DecompilationStatus::Complete,
        "assoc_eh should be complete; unknowns={:?}",
        out_assoc.decompilation.unknowns
    );
    assert!(
        out_assoc
            .decompilation
            .text()
            .contains(&format!("landing_pad_{:x}", addrs.assoc_funclet))
    );

    // 3. Standalone catch and filter funclets are unwind parts of with_eh (partial, low confidence).
    for funclet in [
        addrs.catch_funclet,
        addrs.filter_funclet,
        addrs.finally_funclet,
        addrs.filter_handler,
    ] {
        let g = crate::analysis::analyze_function(&image, funclet, PAD_LIMITS).unwrap();
        let out = pipeline::run_owned_with(g, &ctx, &answers);
        let text = out.decompilation.text();
        assert_eq!(out.decompilation.status, DecompilationStatus::Partial);
        assert!(text.contains(PART_NOTE), "{text}");
        assert!(
            text.contains(&format!(
                "landing pad 0x{funclet:x} protects 0x{:x}..0x{:x}",
                addrs.with_eh + 4,
                addrs.with_eh + 9
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!("0x{:x}", addrs.with_eh)),
            "funclet must name owner 0x{:x}:\n{text}",
            addrs.with_eh
        );
        assert!(!text.contains(TABLE_NOTE), "{text}");
    }

    // 4. Soundness: bytes that look like a 0-row Itanium LSDA must still show the NativeAOT handler,
    // and a real read of undefined rax after a stack-alignment push must still keep it partial.
    let g_fc = crate::analysis::analyze_function(&image, addrs.false_complete, PAD_LIMITS).unwrap();
    let out_fc = pipeline::run_owned_with(g_fc, &ctx, &answers);
    let text_fc = out_fc.decompilation.text();
    assert_eq!(out_fc.decompilation.status, DecompilationStatus::Partial);
    assert!(
        text_fc.contains(&format!("landing_pad_{:x}", addrs.false_complete_pad)),
        "false_complete must show its NativeAOT handler:\n{text_fc}"
    );
    assert!(
        out_fc
            .decompilation
            .unknowns
            .iter()
            .any(|u| u.reason.contains("reads rax before writing it")),
        "real read of undefined rax after push rax must stay partial: {:?}",
        out_fc.decompilation.unknowns
    );
}

#[test]
fn generation_three_native_aot_signature_propagates_exact_zero_arg_thunk() {
    use crate::decompile::calls::{ManagedSignature, managed::Class};
    let (bytes, addrs) = dotnet_aot_elf();
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-thunk");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let reads =
        crate::decompile::callee_reads::StoredReads::with_image(Image::open(&path).unwrap());
    struct ThunkCallees {
        reads: crate::decompile::callee_reads::StoredReads,
        addrs: DotnetFixtureAddrs,
    }
    impl CalleeSource for ThunkCallees {
        fn native_aot_signature(&self, address: u64) -> Option<ManagedSignature> {
            (address == self.addrs.declared_init)
                .then(|| ManagedSignature::new(Class::Void, false, &[Class::Integer]))
                .flatten()
        }
        fn input_arity(
            &self,
            address: u64,
            convention: crate::ir::CallConvention,
        ) -> Option<crate::decompile::callee_reads::CalleeArity> {
            self.reads.shown_arity_with(
                address,
                convention,
                self,
                true,
                crate::decompile::calls::TailInputs::BranchWrites,
                crate::decompile::callee_reads::BodyMode::Legacy,
            )
        }
        fn managed_input_arity(
            &self,
            address: u64,
            convention: crate::ir::CallConvention,
        ) -> Option<crate::decompile::callee_reads::CalleeArity> {
            self.reads.shown_arity_with(
                address,
                convention,
                self,
                true,
                crate::decompile::calls::TailInputs::BranchWrites,
                crate::decompile::callee_reads::BodyMode::Managed,
            )
        }
    }
    let callees = ThunkCallees { reads, addrs };
    let graph = crate::analysis::analyze_function(&image, addrs.thunk_caller, PAD_LIMITS).unwrap();
    let out = pipeline::run_owned_with(graph, &Context::for_profile(profile::current()), &callees);
    let text = out.decompilation.text();
    assert!(
        text.contains(&format!("sub_{:x}()", addrs.thunk)) && !text.contains("unknown arguments"),
        "zero-arg thunk over declared NativeAOT callee must render 0 args:\n{text}"
    );
}

#[test]
fn dotnet_eh_json_gated_to_generation_three() {
    let (bytes, addrs) = dotnet_aot_elf();
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-gen-gate");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let entry = index
        .entry_for(&image, addrs.with_eh, true, true)
        .expect("with_eh entry");
    let json = serde_json::to_string(&entry).unwrap();
    assert!(is_dotnet_eh_json(&json));
    let funclet = index
        .entry_for(&image, addrs.catch_funclet, true, true)
        .expect("catch_funclet entry");
    let funclet_json = serde_json::to_string(&funclet).unwrap();
    assert!(is_dotnet_eh_json(&funclet_json));
    // Under generation 2 (dotnet_eh = false), the table falls back to Itanium parsing.
    let legacy = index
        .entry_for(&image, addrs.with_eh, true, false)
        .expect("legacy entry");
    let legacy_json = serde_json::to_string(&legacy).unwrap();
    assert!(!is_dotnet_eh_json(&legacy_json));
}

#[test]
fn dotnet_eh_layout_rejects_non_v16_rtr_header() {
    let (mut bytes, _) = dotnet_aot_elf();
    // Mutate ReadyToRun major version from 16 (0x10) to 17 (0x11) at RODATA_OFF + 4.
    bytes[0x2004] = 17;
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-rtr-v17");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    assert!(
        image.elf_dotnet_eh_layout().is_none(),
        "elf_dotnet_eh_layout must require ReadyToRun v16 (major=16, minor=0)"
    );
}

#[test]
fn read_native_unsigned_rejects_non_0f_wide_tag() {
    // 0x0f precedes a valid 32-bit unsigned word; 0x1f is a 64-bit tag in NativeFormat
    // and must not be silently decoded as 32 bits.
    let valid_buf = [0x0f_u8, 0x78, 0x56, 0x34, 0x12];
    let mut valid = valid_buf.as_slice();
    assert_eq!(read_native_unsigned(&mut valid), Some(0x1234_5678));
    for bad_tag in [0x1f_u8, 0x3f, 0xff] {
        let buf = [bad_tag, 1, 0, 0, 0];
        let mut slice = buf.as_slice();
        assert_eq!(
            read_native_unsigned(&mut slice),
            None,
            "tag 0x{bad_tag:02x} must not decode as 32-bit unsigned"
        );
    }
}

#[test]
fn dotnet_eh_entry_rejects_unknown_flag_bit_and_funclet_extra_flags() {
    // 1. Reverse P/Invoke bit 0x08 on a main method (at EH_TABLE_OFF = 0x2100) adds no
    // header words and parses cleanly with no EH clauses.
    let (mut bytes_rev_pinvoke, addrs_rp) = dotnet_aot_elf();
    bytes_rev_pinvoke[0x2100] = 0x08;
    let scratch_rp = crate::strings::fixtures::Scratch::new("dotnet-flag-rev-pinvoke");
    let path_rp = crate::strings::fixtures::write(&scratch_rp.0, &bytes_rev_pinvoke);
    let image_rp = Image::open(&path_rp).unwrap();
    let index_rp = UnwindIndex::build(&image_rp).unwrap();
    assert!(
        index_rp
            .entry_for(&image_rp, addrs_rp.no_eh, true, true)
            .is_none(),
        "main method with HAS_REVERSE_PINVOKE_FRAME (0x08) and no EH must parse cleanly"
    );

    // 2. Unknown bit 0x20 on a main method entry (at EH_TABLE_OFF = 0x2100) must be rejected.
    let (mut bytes_bit20, addrs) = dotnet_aot_elf();
    bytes_bit20[0x2100] = 0x20;
    let scratch1 = crate::strings::fixtures::Scratch::new("dotnet-flag-bit20");
    let path1 = crate::strings::fixtures::write(&scratch1.0, &bytes_bit20);
    let image1 = Image::open(&path1).unwrap();
    let index1 = UnwindIndex::build(&image1).unwrap();
    let entry1 = index1.entry_for(&image1, addrs.no_eh, true, true);
    assert!(
        entry1
            .as_ref()
            .and_then(|e| e.exceptions.as_ref())
            .and_then(|t| t.unread.as_deref())
            .is_some(),
        "unknown bit 0x20 in .dotnet_eh_table flags must be rejected as unread: {entry1:?}"
    );

    // 3. Non-funclet flag bits (0x04 or 0x08) combined with funclet_kind=1 on catch_funclet.
    // catch_funclet LSDA starts after no_eh (6 bytes) + with_eh (7 bytes) = offset 13.
    for (label, bad_flag) in [("has-eh", 0x05_u8), ("rev-pinvoke", 0x09_u8)] {
        let (mut bytes_fextra, addrs2) = dotnet_aot_elf();
        assert_eq!(bytes_fextra[0x2100 + 13], 0x01);
        bytes_fextra[0x2100 + 13] = bad_flag;
        let scratch2 =
            crate::strings::fixtures::Scratch::new(&format!("dotnet-funclet-extra-{label}"));
        let path2 = crate::strings::fixtures::write(&scratch2.0, &bytes_fextra);
        let image2 = Image::open(&path2).unwrap();
        let index2 = UnwindIndex::build(&image2).unwrap();
        let entry2 = index2.entry_for(&image2, addrs2.catch_funclet, true, true);
        assert!(
            entry2
                .as_ref()
                .and_then(|e| e.exceptions.as_ref())
                .and_then(|t| t.unread.as_deref())
                .is_some(),
            "extra flag bit 0x{bad_flag:02x} on a NativeAOT funclet must be rejected as unread: {entry2:?}"
        );
    }
}

#[test]
fn dotnet_eh_funclet_with_nonstandard_cfa_still_decodes_as_dotnet_eh() {
    // Give catch_funclet's FDE an initial DW_CFA_def_cfa rbp+16 rule (0x0c, 6, 16)
    // in its 3 trailing alignment bytes, which sets mid_frame.is_some() (ROW_PART).
    // Under dotnet_eh=true, ElfRows::read must still mark ROW_DOTNET_EH so the
    // funclet decodes as PartEvidence::DotnetFunclet rather than an Itanium part.
    let (mut bytes, addrs) = dotnet_aot_elf();
    // CIE at EH_FRAME_OFF (0x2300) is 24 bytes (4 len + 20 body); each FDE is 24 bytes
    // (4 len + 17 body + 3 padding zeros). catch_funclet is FDE index 2 (after no_eh, with_eh).
    let catch_fde_pad = 0x2300 + 24 + 2 * 24 + 4 + 17;
    assert_eq!(&bytes[catch_fde_pad..catch_fde_pad + 3], &[0, 0, 0]);
    bytes[catch_fde_pad..catch_fde_pad + 3].copy_from_slice(&[0x0c, 6, 16]);
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-row-part-order");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let index = UnwindIndex::build(&image).unwrap();
    let entry = index
        .entry_for(&image, addrs.catch_funclet, true, true)
        .expect("catch_funclet entry");
    assert!(
        matches!(entry.part, Some(PartEvidence::DotnetFunclet { .. })),
        "NativeAOT funclet with mid-frame CFA must decode as DotnetFunclet, not Itanium part: {entry:?}"
    );
}

#[test]
fn audit68_nine_wrappers_keep_the_same_answer_and_log_in_both_orders() {
    use crate::decomp_store::Recording;
    use crate::decompile::callee_reads::StoredReads;
    use crate::decompile::calls::{CalleeSource, ManagedReturn};
    use crate::ir::CallConvention;
    struct Chain(StoredReads);
    impl CalleeSource for Chain {
        fn native_aot_return(&self, pc: u64) -> Option<ManagedReturn> {
            (pc == 0x4010b0).then_some(ManagedReturn::Integer)
        }
        fn non_float_return(&self, pc: u64, abi: CallConvention, strict: bool) -> bool {
            self.0.non_float_return(pc, abi, self, strict)
        }
    }
    let run = |first| {
        let (mut bytes, _) = dotnet_aot_elf();
        let offsets = [
            0x1000, 0x1020, 0x1040, 0x1050, 0x1060, 0x1070, 0x1080, 0x1090, 0x10a0, 0x10b0,
        ];
        for pair in offsets.windows(2) {
            let at = pair[0];
            bytes[at] = 0xe9;
            bytes[at + 1..at + 5]
                .copy_from_slice(&i32::try_from(pair[1] - at - 5).unwrap().to_le_bytes());
        }
        let image =
            Image::open_snapshot_bytes(std::path::Path::new("chain.elf"), bytes.into()).unwrap();
        let source = Chain(StoredReads::with_image(image));
        let id =
            (profile::current().id & !profile::GENERATION_FIELD) | profile::GENERATION_SEVEN_BITS;
        let ask = |pc| {
            let recorder = Recording::for_profile(&source, profile::profile(id).unwrap());
            let answer = recorder.non_float_return(pc, CallConvention::SysvAmd64, false);
            (answer, recorder.into_log().encode_v2(pc).unwrap())
        };
        let f0 = 0x401000;
        let f1 = 0x401020;
        if first {
            let result = ask(f0);
            assert!(ask(f1).0);
            result
        } else {
            assert!(ask(f1).0);
            ask(f0)
        }
    };
    let cold = run(true);
    assert!(!cold.0);
    assert_eq!(cold, run(false));
}

fn audit68_keep_suspect_funclet(edit: impl FnOnce(&mut [u8])) {
    let (mut bytes, addrs) = dotnet_aot_elf();
    edit(&mut bytes);
    let image =
        Image::open_snapshot_bytes(std::path::Path::new("suspect.elf"), bytes.into()).unwrap();
    let discovery = crate::discovery::discover(&image, Default::default());
    assert!(
        discovery
            .candidates
            .iter()
            .any(|c| c.address == addrs.catch_funclet)
    );
    let entry = UnwindIndex::build(&image)
        .unwrap()
        .entry_for(&image, addrs.catch_funclet, true, true)
        .unwrap();
    assert!(
        entry
            .exceptions
            .as_ref()
            .is_some_and(|e| e.unread.is_some())
    );
}

#[test]
fn audit71_duplicate_fde_owner_or_fragment_in_either_order() {
    // Replace a neighbouring row with a second FDE for the same start.
    // Keep its different LSDA and update its PC-relative initial location.
    for index in [1, 2] {
        for reverse in [false, true] {
            audit68_keep_suspect_funclet(|bytes| {
                let row = 0x220c + 8 * index;
                let other = if index == 1 { row - 8 } else { row + 8 };
                let rel = |p: usize| i32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
                let start = 0x2200 + rel(row);
                let fde = 0x2200 + rel(other + 4);
                let field = usize::try_from(fde + 8).unwrap();
                bytes[field..field + 4].copy_from_slice(&(start - fde - 8).to_le_bytes());
                bytes.copy_within(row..row + 4, other);
                let row = row.min(other);
                if reverse {
                    bytes[row..row + 16].rotate_left(8);
                }
            });
        }
    }
}

#[test]
fn audit71_only_fully_protected_words_are_immutable() {
    let le32 = |b: &mut [u8], at: usize, n: u32| b[at..at + 4].copy_from_slice(&n.to_le_bytes());
    let le64 = |b: &mut [u8], at: usize, n: u64| b[at..at + 8].copy_from_slice(&n.to_le_bytes());
    for (size, overlap, expected) in [
        (0x1000, false, true),
        (0x3c8, false, false),
        (0x1000, true, false),
    ] {
        let mut b = elf_with_parts();
        b[56] = if overlap { 5 } else { 4 };
        b[0x40 + 56 + 4] = 6;
        le64(&mut b, 0x40 + 56 + 40, 0x1000);
        let at = 0x40 + 3 * 56;
        le32(&mut b, at, 0x6474_e552);
        le64(&mut b, at + 16, DATA);
        le64(&mut b, at + 40, size);
        if overlap {
            b.copy_within(0x40 + 56..0x40 + 112, at + 56);
            b[at + 60] = 4;
        }
        let image =
            Image::open_snapshot_bytes(std::path::Path::new("relro.elf"), b.into()).unwrap();
        assert_eq!(image.is_elf_relro_or_readonly(DATA + 0x3c0), expected);
        assert!(!image.is_elf_relro_or_readonly(DATA + 0xff9));
    }
}

#[test]
fn audit68_truncated_funclet_is_a_candidate() {
    audit68_keep_suspect_funclet(|bytes| {
        bytes[0x34e0..0x34e8].copy_from_slice(&14u64.to_le_bytes())
    });
}

#[test]
fn audit68_self_referential_funclet_is_a_candidate() {
    audit68_keep_suspect_funclet(|bytes| {
        bytes[0x210e..0x2112].copy_from_slice(&(-1i32).to_le_bytes());
        bytes[0x2112..0x2116].fill(0);
    });
}

#[test]
fn audit68_wrong_owner_lsda_is_a_candidate() {
    // Both addresses are valid but belong to different main FDEs.
    audit68_keep_suspect_funclet(|bytes| {
        bytes[0x2112..0x2116].copy_from_slice(&0x40u32.to_le_bytes())
    });
}

#[test]
fn dotnet_aot_discovery_excludes_eh_funclets_but_keeps_main_methods() {
    let (bytes, addrs) = dotnet_aot_elf();
    let scratch = crate::strings::fixtures::Scratch::new("dotnet-discover-funclets");
    let path = crate::strings::fixtures::write(&scratch.0, &bytes);
    let image = Image::open(&path).unwrap();
    let discovery =
        crate::discovery::discover(&image, crate::discovery::DiscoveryLimits::default());
    let found: std::collections::BTreeSet<u64> =
        discovery.candidates.iter().map(|c| c.address).collect();
    for main in [
        addrs.no_eh,
        addrs.with_eh,
        addrs.assoc_eh,
        addrs.false_complete,
    ] {
        assert!(
            found.contains(&main),
            "main method 0x{main:x} must remain a discovery candidate"
        );
    }
    for funclet in [
        addrs.catch_funclet,
        addrs.finally_funclet,
        addrs.filter_funclet,
        addrs.filter_handler,
        addrs.assoc_funclet,
        addrs.false_complete_pad,
    ] {
        assert!(
            !found.contains(&funclet),
            "NativeAOT EH funclet 0x{funclet:x} must not be seeded as a standalone function candidate"
        );
    }
}
