// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
use super::*;

fn graph74_run(bytes: Vec<u8>, pc: u64) -> [(crate::decompile::Decompilation, Vec<u8>); 2] {
    use crate::decomp_store::{CalleeLog, Recording};
    use crate::decompile::{callee_reads::StoredReads, pipeline, profile, unwind_parts};
    let image = Image::open_snapshot_bytes(Path::new("graph.elf"), bytes.into()).unwrap();
    let graph = crate::analysis::analyze_function(&image, pc, unwind_parts::PAD_LIMITS).unwrap();
    let mut names = CalleeNames::build(&image, None);
    names.reads = Some(StoredReads::with_image(image));
    let old = (profile::current().id & !profile::GENERATION_FIELD) | (1 << 127) | (14 << 115);
    [profile::profile(old).unwrap(), profile::current()].map(|p| {
        let rec = Recording::for_profile(&names, p);
        let context = pipeline::Context::for_profile(p);
        let output = pipeline::run_with(&graph, &context, &rec);
        let log = rec.into_log();
        let wire = log.encode_v2(pc).unwrap();
        let log = CalleeLog::decode_for(&wire, pc, p).unwrap();
        if wire[0] == 64 {
            for n in 0..=14u128 {
                let id = (p.id & !profile::GENERATION_FIELD) | (1 << 127) | (n << 115);
                assert!(CalleeLog::decode_for(&wire, pc, profile::profile(id).unwrap()).is_err());
            }
            let mut older = wire.clone();
            older[0] = 62;
            assert!(CalleeLog::decode_for(&older, pc, p).is_err());
        }
        let replay = pipeline::run_with(&graph, &context, &log);
        assert_eq!(output.decompilation.text(), replay.decompilation.text());
        (output.decompilation, wire)
    })
}

fn graph74_table() -> Vec<u8> {
    let mut b = chain73_image(&[], 4, 0x4023b8);
    // Extend guarded to the next FDE. Disable its unrelated LSDA pad.
    let fde = 0x2000 + i32::from_le_bytes(b[0x2010..0x2014].try_into().unwrap()) as usize;
    b[fde + 12..fde + 16].copy_from_slice(&32u32.to_le_bytes());
    b[0x2428] = 32; // Match the symbol extent to the FDE.
    b[0x2306] = 0;
    // shr edi,30; lea rcx,[rip+table]; movsxd rax,[rcx+rdi*4]; add rax,rcx; jmp rax
    b[0x1000..0x1014].copy_from_slice(&[
        0xc1, 0xef, 30, 0x48, 0x8d, 0x0d, 0x96, 0x13, 0, 0, 0x90, 0x48, 0x63, 0x04, 0xb9, 0x48, 1,
        0xc8, 0xff, 0xe0,
    ]);
    for i in 0..4 {
        let at = 0x1014 + i * 3;
        b[at..at + 3].copy_from_slice(&[0x31, 0xc0, 0xc3]);
        let offset = i32::try_from(at).unwrap() - 0x23a0;
        b[0x23a0 + i * 4..0x23a4 + i * 4].copy_from_slice(&offset.to_le_bytes());
    }
    // Keep the dynamic relocations outside the four rows.
    b[0x2348..0x2350].copy_from_slice(&0x402380u64.to_le_bytes());
    b[0x2358..0x2360].copy_from_slice(&24u64.to_le_bytes());
    b
}

#[test]
fn graph74_shift_exhausts_only_the_four_immutable_rows() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    let [(old, _), (new, wire)] = graph74_run(graph74_table(), 0x401000);
    assert_eq!(old.status, Partial);
    assert!(
        old.unknowns
            .iter()
            .any(|u| u.reason.starts_with("indirect jump")),
        "{:?} {}",
        old.unknowns,
        old.text()
    );
    assert_eq!(new.status, Complete, "{:?}", new.unknowns);
    assert_eq!(wire[0], 64);
}

#[test]
fn graph74_short_prefixed_scaled_relocated_or_writable_dispatch_stays_open() {
    for (offset, byte) in [
        (0x1002, 29),
        (0x100a, 0x64),
        (0x100a, 0x65),
        (0x100a, 0x67),
        (0x100e, 0x79),
        (0x23ac, 0x5f), // one byte before the function
        (0x23ac, 0x75),
        (0x2380, 0x9f),
        (0x2380, 0xaf),
        (0x7c, 6),
    ] {
        let mut b = graph74_table();
        b[offset] = byte;
        let [_, (new, _)] = graph74_run(b, 0x401000);
        assert_eq!(
            new.status,
            crate::decompile::DecompilationStatus::Partial,
            "{offset:x} {byte:x}"
        );
    }
}

fn graph74_part() -> Vec<u8> {
    let mut b = crate::decompile::unwind_parts::tests::elf_with_parts();
    // The local handler copies the exception and jumps to a separate cold FDE.
    b[0x100b..0x1010].copy_from_slice(&[0xe9, 0x20, 0, 0, 0]);
    b[0x1030] = 0xc3;
    b
}

#[test]
fn graph74_lsda_and_jump_identify_a_cold_handler_but_leave_the_frame_partial() {
    let [(old, _), (new, wire)] = graph74_run(graph74_part(), 0x401030);
    assert!(old.text().contains("not identified"));
    assert!(
        new.text()
            .contains("code split from the function at 0x401000"),
        "{}",
        new.text()
    );
    assert!(new.text().contains("0x401008") && new.text().contains("0x40100b"));
    assert_eq!(new.status, crate::decompile::DecompilationStatus::Partial);
    assert_eq!(wire[0], 66);
}

#[test]
fn graph74_incoming_exception_edge_names_the_protected_range() {
    let b = crate::decompile::unwind_parts::tests::elf_with_parts();
    let [_, (new, _)] = graph74_run(b, 0x401050);
    assert!(new.text().contains("0x401049..0x40104e"), "{}", new.text());
    assert_eq!(new.status, crate::decompile::DecompilationStatus::Partial);
}

#[test]
fn graph74_pad_must_reach_the_exact_entry_and_agree_with_the_exits() {
    for (offset, bytes) in [
        (0x1008, &[0x64][..]),
        (0x100c, &[0x21]),
        (0x1030, &[0xeb, 0xf9]), // the exit reaches a different FDE
    ] {
        let mut b = graph74_part();
        b[offset..offset + bytes.len()].copy_from_slice(bytes);
        let [_, (new, _)] = graph74_run(b, 0x401030);
        assert_eq!(new.status, crate::decompile::DecompilationStatus::Partial);
        assert!(new.text().contains("not identified"), "{}", new.text());
    }
}

#[test]
fn graph74_duplicate_owner_or_part_defeats_both_fde_orders() {
    for (row, other) in [(0x200c, 0x2014), (0x201c, 0x2014)] {
        for reverse in [false, true] {
            let mut b = graph74_part();
            let rel = |at| i32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            let field = 0x2000 + rel(other + 4) + 8;
            let delta = 0x2000 + rel(row) - field;
            let field = usize::try_from(field).unwrap();
            b[field..field + 4].copy_from_slice(&delta.to_le_bytes());
            b.copy_within(row..row + 4, other);
            let first = row.min(other);
            if reverse {
                b[first..first + 16].rotate_left(8);
            }
            let [_, (new, _)] = graph74_run(b, 0x401030);
            assert_eq!(new.status, crate::decompile::DecompilationStatus::Partial);
            assert!(new.text().contains("ambiguous"), "{}", new.text());
        }
    }
}

// Two immutable words. The first names the second and the second names
// the subject. Changing the selected displacement must change the proof.
fn chain73_image(caller: &[u8], flags: u8, first: u64) -> Vec<u8> {
    use crate::decompile::unwind_parts::tests::{CHECK_RANGE, elf_with_parts};
    let mut b = elf_with_parts();
    b[56] = 4;
    b[0x40 + 56 + 4] = flags;
    let mut words = |at, values: &[u64]| {
        for (dst, n) in b[at..].as_chunks_mut::<8>().0.iter_mut().zip(values) {
            dst.copy_from_slice(&n.to_le_bytes());
        }
    };
    words(
        0x40 + 3 * 56,
        &[0x400000002, 0x2340, 0x402340, 0x402340, 64, 64, 8],
    );
    words(0x2340, &[7, 0x402380, 8, 48, 9, 24, 0, 0]);
    words(0x2380, &[first, 8, 0x4023b8, 0x4023c0, 8, CHECK_RANGE]);
    assert!(caller.len() <= 17);
    b[0x1000..0x1060].fill(0xcc);
    b[0x1000..0x1000 + caller.len()].copy_from_slice(caller);
    b[0x1020..0x102b].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0xc3]);
    b
}

#[test]
fn chain73_relocated_pointer_copy_field_and_register_call() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    for caller in [
        // mov rax,[rip+slot]; mov rcx,rax; call rcx; mov esi,edx
        &[
            0x48, 0x8b, 5, 0xb9, 0x13, 0, 0, 0x48, 0x89, 0xc1, 0xff, 0xd1, 0x89, 0xd6, 0xc3,
        ][..],
        // lea rax,[rip+object]; mov rcx,[rax+8]; call rcx
        &[
            0x48, 0x8d, 5, 0xb1, 0x13, 0, 0, 0x48, 0x8b, 0x48, 8, 0xff, 0xd1, 0x48, 0x89, 0xd6,
            0xc3,
        ],
        // mov rax,[rip+object]; call [rax+8]
        &[
            0x48, 0x8b, 5, 0xb1, 0x13, 0, 0, 0xff, 0x50, 8, 0x89, 0xd6, 0xc3,
        ],
    ] {
        let b = chain73_image(caller, 4, 0x4023b8);
        let forward = audit71_results(b.clone(), &[13, 0]);
        let reverse = audit71_results(b, &[0, 13]);
        for (i, want) in [Partial, Complete].into_iter().enumerate() {
            let (out, wire) = &forward[i];
            assert_eq!(out.status, want, "{caller:x?} {:?}", out.unknowns);
            assert_eq!(wire, &reverse[1 - i].1);
            assert_eq!(out.text(), reverse[1 - i].0.text());
        }
        assert!(forward[1].0.text().contains("uint128_t "));
    }
}

#[test]
fn chain73_rejects_aliases_other_slots_and_unreachable_consumers() {
    use crate::decompile::DecompilationStatus::Partial;
    for (flags, slot, prefix, tail) in [
        (6, 0x4023b8, 0x48, &[0xff, 0xd0, 0x89, 0xd6][..]),
        (4, 0x4023bc, 0x48, &[0xff, 0xd0, 0x89, 0xd6]),
        (4, 0x4023b8, 0x48, &[0xb0, 0, 0xff, 0xd0, 0x89, 0xd6]),
        (4, 0x4023b8, 0x48, &[0x74, 2, 0xff, 0xd0, 0x89, 0xd6]),
        (4, 0x4023b8, 0x48, &[0xff, 0xd7, 0xff, 0xd0, 0x89, 0xd6]),
        (
            4,
            0x4023b8,
            0x48,
            &[0xff, 0xd0, 0x30, 0xd2, 0x0f, 0xb6, 0xca],
        ),
        (4, 0x4023b8, 0x48, &[0xff, 0xd0, 0x74, 2, 0x89, 0xd6]),
        (4, 0x4023b8, 0x40, &[0xff, 0xd0, 0x89, 0xd6]),
    ] {
        let mut caller = vec![prefix, 0x8b, 5, 0xb9, 0x13, 0, 0];
        caller.extend_from_slice(tail);
        let b = chain73_image(&caller, flags, slot);
        assert_eq!(
            audit71_results(b, &[0, 13])[0].0.status,
            Partial,
            "{caller:x?}"
        );
    }
}

#[test]
fn chain73_mixed_call_keeps_independent_input_pointer() {
    use crate::decompile::{
        callee_reads::StoredReads, pipeline, profile, unwind_parts::tests::GUARDED,
    };
    // One arm forwards RDI to strlen. The other mixes banks.
    let graph = crate::decompile::system_float_values_tests::graph(
        "elf",
        "x86_64",
        GUARDED,
        &[
            (&[&[0x48, 0x85, 0xf6], &[0x74, 0x05]], &[1, 2]),
            (&[&[0xe9, 22, 0, 0, 0]], &[]),
            (
                &[
                    &[0x89, 0xf7],
                    &[0xf2, 0x0f, 0x10, 0x02],
                    &[0xe8, 51, 0, 0, 0],
                    &[0xc3],
                ],
                &[],
            ),
        ],
    );
    let mut b = chain73_image(&[], 4, 0x4023b8);
    b[0x1048..0x104e].copy_from_slice(&[0xf2, 0x0f, 0x11, 0x07, 0xff, 0xe1]);
    let image = Image::open_snapshot_bytes(Path::new("mixed.elf"), b.into()).unwrap();
    let mut names = CalleeNames::build(&image, None);
    names.reads = Some(StoredReads::with_image(image));
    names.functions.insert(
        0x401020,
        Entry::new("strlen", "strlen", None, NameSource::ImportStub),
    );
    let p = profile::current();
    let output = pipeline::run_with(&graph, &pipeline::Context::for_profile(p), &names);
    let body = &output.decompilation;
    assert!(body.text().contains("physical inputs"), "{}", body.text());
    let sig = pipeline::read_signature(graph, p, &names);
    assert!(
        sig.as_ref().is_some_and(|s| s.params[0]
            .as_ref()
            .is_some_and(|ty| ty.spelling() == "const char *")),
        "{sig:?} {:?} {}",
        body.unknowns,
        body.text()
    );
}

#[test]
fn chain73_scalar_transfer_keeps_source_order_unresolved() {
    use crate::decompile::DecompilationStatus::Partial;
    for (op, read, shown) in [
        (0xf2, 0xf2, true),
        (0xf3, 0xf3, true),
        (0xf2, 0xf3, false),
        (0xf3, 0xf2, false),
    ] {
        let mut b = chain73_image(&[], 4, 0x4023b8);
        // Integer and scalar banks coexist. The callee stores its low
        // lane, then transfers to an unknown body.
        b[0x1020..0x102c]
            .copy_from_slice(&[0x89, 0xf7, op, 0x0f, 0x10, 0x02, 0xe8, 29, 0, 0, 0, 0xc3]);
        b[0x1048..0x104e].copy_from_slice(&[read, 0x0f, 0x11, 0x07, 0xff, 0xe1]);
        let results = audit71_results(b, &[13, 0]);
        let (out, _) = &results[1];
        assert_eq!(out.status, Partial, "{}", out.text());
        assert_eq!(
            out.text().contains("physical inputs"),
            shown,
            "{}",
            out.text()
        );
        if shown {
            assert!(out.text().contains("xmm0"), "{}", out.text());
            assert!(
                out.unknowns
                    .iter()
                    .any(|u| u.reason.contains("source order"))
            );
        }
    }
}

#[test]
fn chain73_scalar_store_requires_an_untouched_lane_and_owned_site() {
    use crate::decompile::callee_reads::StoredReads;
    use crate::decompile::calls::{CalleeSource, ResultProof};
    for (prefix, known) in [
        (&[][..], true),
        (&[0x0f, 0x57, 0xc0], false),
        (&[0x74, 4], false),
        (&[0x0f, 0xae, 0x07], false),
        (&[0xff, 0xd1], false),
    ] {
        let mut bytes = chain73_image(&[], 4, 0x4023b8);
        let at = 0x1048 + prefix.len();
        bytes[0x1048..at].copy_from_slice(prefix);
        bytes[at..at + 4].copy_from_slice(&[0xf2, 0x0f, 0x11, 0x07]);
        let image = Image::open_snapshot_bytes(Path::new("lane.elf"), bytes.into()).unwrap();
        let mut names = CalleeNames::build(&image, None);
        names.reads = Some(StoredReads::with_image(image));
        assert_eq!(
            names.result_proof(0x401048, ResultProof::ReadLowXmm0F64),
            known
        );
        assert!(!names.result_proof(0x401048, ResultProof::ReadLowXmm0F32));
    }
}

#[test]
fn flow72_joined_continuations_are_independent_of_request_order() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    let mut bytes = crate::decompile::unwind_parts::tests::elf_with_parts();
    bytes[0x1000..0x1060].fill(0xcc);
    // CALL subject, CALL a leaf with a loop before the overwrite.
    bytes[0x1000..0x100b].copy_from_slice(&[0xe8, 27, 0, 0, 0, 0xe8, 62, 0, 0, 0, 0xc3]);
    bytes[0x1020..0x102b]
        .copy_from_slice(&[0x85, 0xff, 0x74, 6, 0x0f, 0x57, 0xc0, 0x0f, 0x11, 7, 0xc3]);
    let leaf = [0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x57, 0xc0, 0xc3];
    bytes[0x1048..0x1048 + leaf.len()].copy_from_slice(&leaf);
    let first = audit71_results(bytes.clone(), &[0, 12, 11, 0]);
    let second = audit71_results(bytes, &[11, 0, 0, 12]);
    for (a, b) in [(0, 1), (1, 3), (2, 0), (3, 2)] {
        let (x, l) = &first[a];
        let (y, r) = &second[b];
        assert_eq!((x.text(), x.status, l), (y.text(), y.status, r));
    }
    assert_eq!(first[1].0.status, Partial);
    assert_eq!(first[0].0.status, Complete, "{:?}", first[0].0.unknowns);
    assert_eq!(first[0].0.text(), first[1].0.text());
    assert_ne!(first[0].1, first[1].1);
}

#[test]
fn flow72_follow_a_local_jump_to_a_direct_call() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    // Both paths reach the same call. The preceding jump is not a call witness.
    let body = [0x85, 0xff, 0x74, 6, 0x0f, 0x57, 0xc0, 0x0f, 0x11, 7, 0xc3];
    let caller = [0x74, 2, 0xeb, 0, 0xe8, 23, 0, 0, 0, 0x0f, 0x57, 0xc0, 0xc3];
    assert_eq!(proof70_run(&caller, &body, &[], false).0.status, Complete);
    let mut read = caller;
    read[10] = 0x11;
    read[11] = 7;
    assert_eq!(proof70_run(&read, &body, &[], false).0.status, Partial);
}

#[test]
fn flow72_open_paths_do_not_prove_a_discard() {
    use crate::decompile::DecompilationStatus::Partial;
    let caller = [0xe8, 27, 0, 0, 0, 0xe8, 62, 0, 0, 0, 0xc3];
    let body = [0x85, 0xff, 0x74, 6, 0x0f, 0x57, 0xc0, 0x0f, 0x11, 7, 0xc3];
    for leaf in [
        &[0xe8, 0xfb, 0xff, 0xff, 0xff][..], // recursive without a proven exit
        &[0xff, 0xd1],
        &[0x0f, 0xae, 4, 0x24],
        &[0xcb],
        &[0xe2, 0xfe, 0x74, 3],
        &[0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x11, 7, 0xc3],
    ] {
        let next = [leaf, &[0x0f, 0x57, 0xc0, 0xc3]].concat();
        assert_eq!(proof70_run(&caller, &body, &next, false).0.status, Partial);
    }
    for opcode in 0xe0..=0xe3 {
        let next = [0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x57, 0xc0, 0xc3, opcode, 0xce];
        assert_eq!(proof70_run(&caller, &body, &next, false).0.status, Partial);
    }
    // A separate function loads the subject address.
    let escaped = [
        0xff, 0xc9, 0x75, 0xfc, 0x0f, 0x57, 0xc0, 0xc3, 0x48, 0x8d, 5, 0xc9, 0xff, 0xff, 0xff, 0xc3,
    ];
    assert_eq!(
        proof70_run(&caller, &body, &escaped, false).0.status,
        Partial
    );
}

#[test]
fn flow72_go_abi0_results_are_stores_not_rax() {
    use crate::decompile::{pipeline, profile};
    use crate::go_pclntab::assembly::Contract;
    struct Assembly(Contract);
    impl CalleeSource for Assembly {
        fn go_assembly(&self, address: u64) -> Option<Contract> {
            (address == 0x1000).then_some(self.0)
        }
    }
    let bytes = [
        0x48, 0x8b, 0x7c, 0x24, 16, 0x48, 0x8b, 0x74, 0x24, 24, 0x48, 0x8b, 0x54, 0x24, 32, 0x48,
        0x8b, 0x44, 0x24, 8, 0x0f, 5, 0x48, 0x89, 0x44, 0x24, 40, 0x48, 0x89, 0x54, 0x24, 48, 0xc3,
    ];
    let graph = crate::analysis::test_x64_graph(&bytes, 0x1000, 0x1000);
    let render = |kind| {
        pipeline::run_with(
            &graph,
            &pipeline::Context::for_profile(profile::current()),
            &Assembly(kind),
        )
        .decompilation
        .text()
    };
    let text = render(Contract::RawSyscall);
    assert!(
        text.contains("Go ABI0 results at entry_rsp + 0x28 and + 0x30"),
        "{text}"
    );
    assert!(text.contains("void sub_1000("), "{text}");
    assert!(!render(Contract::Nanotime).contains("Go ABI0 results"));
}

// Use the real image index and journal in both request orders.
fn proof70_run(
    caller: &[u8],
    body: &[u8],
    next: &[u8],
    reverse: bool,
) -> (crate::decompile::Decompilation, Vec<u8>) {
    let mut bytes = crate::decompile::unwind_parts::tests::elf_with_parts();
    bytes[0x1000..0x1060].fill(0xcc);
    bytes[0x1000..0x1000 + caller.len()].copy_from_slice(caller);
    bytes[0x1020..0x1020 + body.len()].copy_from_slice(body);
    bytes[0x1048..0x1048 + next.len()].copy_from_slice(next);
    proof70_image(bytes, reverse)
}

fn proof70_image(bytes: Vec<u8>, reverse: bool) -> (crate::decompile::Decompilation, Vec<u8>) {
    use crate::decomp_store::Recording;
    use crate::decompile::{callee_reads::StoredReads, pipeline, profile, unwind_parts};
    let image = Image::open_snapshot_bytes(Path::new("banks.elf"), bytes.into()).unwrap();
    let pc = unwind_parts::tests::CHECK_RANGE;
    let graph = crate::analysis::analyze_function(&image, pc, unwind_parts::PAD_LIMITS).unwrap();
    let mut names = CalleeNames::build(&image, None);
    names.reads = Some(StoredReads::with_image(image));
    let ask = |p| {
        let rec = Recording::for_profile(&names, p);
        let out = pipeline::run_with(&graph, &pipeline::Context::for_profile(p), &rec);
        (out.decompilation, rec.into_log().encode_v2(pc).unwrap())
    };
    let current = profile::current();
    let old =
        profile::profile((current.id & !profile::GENERATION_FIELD) | (1 << 127) | (10 << 115))
            .unwrap();
    let result = if reverse {
        let _ = ask(old);
        ask(current)
    } else {
        ask(current)
    };
    assert_eq!(
        ask(old).0.status,
        crate::decompile::DecompilationStatus::Partial
    );
    result
}

#[test]
fn audit71_select_keeps_both_origins_and_read_evidence() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    let caller = [0xe8, 27, 0, 0, 0, 0x89, 0xd1, 0xc3];
    for (body, expected) in [
        (
            &[
                0xff, 0xd7, 0x85, 0xc0, 0x48, 0x0f, 0x44, 0xc3, 0x49, 0x0f, 0x44, 0xd6, 0xc3,
            ][..],
            Partial,
        ),
        (
            &[0x89, 0xf2, 0x89, 0xf0, 0x85, 0xff, 0x0f, 0x44, 0xd7, 0xc3],
            Complete,
        ),
    ] {
        let mut b = crate::decompile::unwind_parts::tests::elf_with_parts();
        b[0x1000..0x1060].fill(0xcc);
        b[0x1000..0x1000 + caller.len()].copy_from_slice(&caller);
        b[0x1020..0x1020 + body.len()].copy_from_slice(body);
        let (out, _) = audit71_results(b, &[0]).pop().unwrap();
        assert_eq!(out.status, expected, "{} {:?}", out.text(), out.unknowns);
    }
}

fn audit71_results(
    bytes: Vec<u8>,
    generations: &[u128],
) -> Vec<(crate::decompile::Decompilation, Vec<u8>)> {
    use crate::decomp_store::Recording;
    use crate::decompile::{callee_reads::StoredReads, pipeline, profile, unwind_parts};
    let image = Image::open_snapshot_bytes(Path::new("order.elf"), bytes.into()).unwrap();
    let pc = unwind_parts::tests::CHECK_RANGE;
    let graph = crate::analysis::analyze_function(&image, pc, unwind_parts::PAD_LIMITS).unwrap();
    let mut names = CalleeNames::build(&image, None);
    names.reads = Some(StoredReads::with_image(image));
    generations
        .iter()
        .map(|&g| {
            let p = if g == 0 {
                profile::current()
            } else {
                profile::profile(
                    (profile::current().id & !profile::GENERATION_FIELD) | (1 << 127) | (g << 115),
                )
                .unwrap()
            };
            let rec = Recording::for_profile(&names, p);
            let out = pipeline::run_with(&graph, &pipeline::Context::for_profile(p), &rec);
            let log = rec.into_log();
            if generations.len() == 1 {
                use crate::decompile::pair_results::{SecondResult, SecondResultView};
                let view = SecondResultView {
                    strict: true,
                    extended_search: true,
                    ..Default::default()
                };
                assert_eq!(
                    log.second_result(pc, view).as_deref(),
                    Some(&SecondResult::Read { call: 0x401000 })
                );
            }
            (out.decompilation, log.encode_v2(pc).unwrap())
        })
        .collect()
}

#[test]
fn audit71_old_and_new_readers_are_independent_in_both_orders() {
    let mut bytes = crate::decompile::unwind_parts::tests::elf_with_parts();
    bytes[0x1000..0x1060].fill(0xcc);
    bytes[0x1000..0x100b].copy_from_slice(&[0xe8, 27, 0, 0, 0, 0x30, 0xd2, 0x0f, 0xb6, 0xca, 0xc3]);
    bytes[0x1020..0x102b].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0xc3]);
    let forward = audit71_results(bytes.clone(), &[8, 9, 10, 11, 0]);
    let backward = audit71_results(bytes, &[0, 11, 10, 9, 8]);
    for ((a, l), (b, r)) in forward.iter().zip(backward.iter().rev()) {
        assert_eq!((a.text(), a.status, l), (b.text(), b.status, r));
    }
    assert!(forward[3].0.text().contains("uint128_t "));
    assert_eq!(
        forward[4].0.status,
        crate::decompile::DecompilationStatus::Partial
    );
}

#[test]
fn audit71_map_name_alone_does_not_make_a_void_contract() {
    use crate::go_pclntab::{self, GoPclnLayout};
    let (bytes, _) = go_pclntab::tests::fixture(GoPclnLayout::Go120, 0, 8);
    let mut table = go_pclntab::parse(&bytes, 0x9000..0x9030, 2).unwrap();
    let f = &mut table.entries[0];
    f.flag = 0;
    f.func_id = 0;
    f.args_size = Some(0);
    f.name = Some("p.map.init.1".into());
    let index = go_pclntab::methods::returns(
        std::slice::from_ref(f),
        0,
        &[],
        0,
        None,
        None,
        None,
        None,
        Some(23),
    );
    let names = CalleeNames {
        go_returns: Some(Arc::new(index)),
        ..Default::default()
    };
    assert!(!names.result_proof(f.address, calls::ResultProof::GoMapInitializer));
    let graph = crate::analysis::test_x64_graph(&[0xb8, 7, 0, 0, 0, 0xc3], f.address, f.address);
    let profile = crate::decompile::profile::current();
    let rec = crate::decomp_store::Recording::for_profile(&names, profile);
    let out = crate::decompile::pipeline::run_with(
        &graph,
        &crate::decompile::pipeline::Context::for_profile(profile),
        &rec,
    );
    assert!(out.decompilation.text().contains("return 7"));
    assert_eq!(
        out.decompilation.status,
        crate::decompile::DecompilationStatus::Partial
    );
    assert_eq!(
        rec.uncertain_result(f.address),
        Some(calls::ResultRisk::Discard)
    );
    // A caller reads the body without a journal. Its frozen signature
    // must agree with the same function decompiled as a sweep candidate.
    let old = crate::decompile::profile::profile(
        (profile.id & !crate::decompile::profile::GENERATION_FIELD) | (1 << 127) | (11 << 115),
    )
    .unwrap();
    let recorded = crate::decomp_store::Recording::for_profile(&names, old);
    let direct = crate::decompile::pipeline::read_signature(graph.clone(), old, &names);
    let pinned = crate::decompile::pipeline::read_signature(graph, old, &recorded);
    assert!(pinned.is_some());
    assert_eq!(direct, pinned);
}

#[test]
fn proof70_xmm_overwrite_in_the_next_callee() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    // Both arms join at RET. One passes XMM0 through, the other stores zero.
    let body = [0x85, 0xff, 0x74, 6, 0x0f, 0x57, 0xc0, 0x0f, 0x11, 7, 0xc3];
    let caller = [0xe8, 27, 0, 0, 0, 0xe8, 62, 0, 0, 0, 0xc3];
    for (next, status) in [
        (&[0x0f, 0x11, 7, 0xc3][..], Partial),
        (&[0x85, 0xff, 0x74, 3, 0x0f, 0x57, 0xc0, 0xc3], Partial),
        (&[0x0f, 0x57, 0xc0, 0xc3], Complete),
    ] {
        let (out, log) = proof70_run(&caller, &body, next, false);
        assert_eq!(out.status, status, "{:?}", out.unknowns);
        assert_eq!(log, proof70_run(&caller, &body, next, true).1);
    }
}

#[test]
fn proof70_rdx_overwritten_on_both_branches() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    let body = [0xb8, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0xc3];
    for (op, status) in [(0x89, Partial), (0x31, Complete)] {
        // Consume EAX, then either xor edx,edx or mov edx,edx on the taken path.
        let caller = [
            0xe8, 27, 0, 0, 0, 0x85, 0xc0, 0x74, 3, 0x31, 0xd2, 0xc3, op, 0xd2, 0xc3,
        ];
        let (out, log) = proof70_run(&caller, &body, &[], false);
        assert_eq!(out.status, status, "{:?}", out.unknowns);
        assert_eq!(log, proof70_run(&caller, &body, &[], true).1);
    }
}

#[test]
fn proof70_rdx_read_through_one_immutable_slot() {
    use crate::decompile::DecompilationStatus::{Complete, Partial};
    use crate::decompile::unwind_parts::tests::{CHECK_RANGE, elf_with_parts};
    let run = |flags, second, before: &[u8], after: &[u8], reverse| {
        let mut b = elf_with_parts();
        b[56] = 4;
        b[0x40 + 56 + 4] = flags;
        let mut words = |at, values: &[u64]| {
            for (dst, n) in b[at..].as_chunks_mut::<8>().0.iter_mut().zip(values) {
                dst.copy_from_slice(&n.to_le_bytes());
            }
        };
        // PT_DYNAMIC and two RELATIVE slots in the data segment.
        words(
            0x40 + 3 * 56,
            &[0x400000002, 0x2340, 0x402340, 0x402340, 64, 64, 8],
        );
        words(0x2340, &[7, 0x402380, 8, 48, 9, 24, 0, 0]);
        words(
            0x2380,
            &[0x4023c0, 8, CHECK_RANGE, second, 8, CHECK_RANGE + 32],
        );
        let call = 0x1000 + before.len();
        b[0x1000..call].copy_from_slice(before);
        b[call..call + 2].copy_from_slice(&[0xff, 0x15]);
        b[call + 2..call + 6]
            .copy_from_slice(&u32::try_from(0x23c0 - call - 6).unwrap().to_le_bytes());
        b[call + 6..call + 6 + after.len()].copy_from_slice(after);
        b[0x1020..0x102b].copy_from_slice(&[0xb8, 1, 0, 0, 0, 0xba, 2, 0, 0, 0, 0xc3]);
        proof70_image(b, reverse)
    };
    let read = &[0x48, 0x89, 0xd1, 0xc3][..];
    for (flags, slot, before, after, status) in [
        (6, 0x4023c8, &[][..], read, Partial),
        (4, 0x4023c4, &[], read, Partial),
        (4, 0x4023c8, &[0x74, 6], read, Partial),
        (4, 0x4023c8, &[], &[0x31, 0xd2, 0x89, 0xd1, 0xc3], Partial),
        (4, 0x4023c8, &[], read, Complete),
    ] {
        let (out, log) = run(flags, slot, before, after, false);
        assert_eq!(out.status, status, "{:?}", out.unknowns);
        assert_eq!(log, run(flags, slot, before, after, true).1);
        if status == Complete {
            assert!(out.text().contains("uint128_t "), "{}", out.text());
        }
    }
}

#[test]
fn proof70_go_outlined_map_initializer() {
    use crate::decompile::{pipeline, profile, unwind_parts};
    use crate::go_pclntab::{self, GoPclnLayout};
    let (bytes, _) = go_pclntab::tests::fixture(GoPclnLayout::Go120, 0, 8);
    let mut table = go_pclntab::parse(&bytes, 0x9000..0x9030, 2).unwrap();
    let pc = unwind_parts::tests::CHECK_RANGE;
    let image = Image::open_snapshot_bytes(
        Path::new("map.elf"),
        unwind_parts::tests::elf_with_parts().into(),
    )
    .unwrap();
    let graph = crate::analysis::analyze_function(&image, pc, unwind_parts::PAD_LIMITS).unwrap();
    let f = &mut table.entries[0];
    f.address = pc;
    f.end = pc + 13;
    f.func_id = 0;
    f.flag = 0;
    for (name, size, release, void) in [
        ("p.map.init.01", 0, Some(23), false),
        ("p.map.init.1", 8, Some(23), false),
        ("p.map.init.1", 0, None, false),
        ("p.map.init.1", 0, Some(23), true),
        ("p.map.init.0", 0, Some(22), true),
    ] {
        f.name = Some(name.into());
        f.args_size = Some(size);
        let index = go_pclntab::methods::returns(
            std::slice::from_ref(f),
            0,
            &[],
            0,
            None,
            None,
            None,
            None,
            release,
        );
        let names = CalleeNames {
            go_returns: Some(Arc::new(index)),
            ..Default::default()
        };
        let run = |p| {
            let rec = crate::decomp_store::Recording::for_profile(&names, p);
            pipeline::run_with(&graph, &pipeline::Context::for_profile(p), &rec)
                .decompilation
                .text()
        };
        let now = profile::profile(
            (profile::current().id & !profile::GENERATION_FIELD) | (1 << 127) | (11 << 115),
        )
        .unwrap();
        let old =
            profile::profile((now.id & !profile::GENERATION_FIELD) | (1 << 127) | (10 << 115))
                .unwrap();
        assert!(run(old).contains("return "), "{}", run(old));
        assert_eq!(
            run(now).lines().any(|l| l.starts_with("void ")),
            void,
            "{}",
            run(now)
        );
    }
}

#[test]
fn go_assembly_without_contract_keeps_the_legacy_stack_pair() {
    use crate::go_pclntab::{self, GoPclnLayout};
    // Image owns the fixture bytes for its lifetime.
    let image = Image::open_snapshot_bytes(Path::new("go"), Arc::from(managed_fixture())).unwrap();
    let (bytes, _) = go_pclntab::tests::fixture(GoPclnLayout::Go120, 0, 8);
    let mut table = go_pclntab::parse(&bytes, 0x9000..0x9030, 2).unwrap();
    table.entries[0].flag = 4;
    table.entries[0].legacy_stack_pair = Some(8);
    assert_eq!(
        go_entry_proof(&image, &table, &table.entries[0]),
        Some(go_spills::Proof::Stack(8))
    );
}

// Two load segments, with file offsets distinct from virtual addresses.
pub(super) fn managed_fixture() -> [u8; 0x1010] {
    let mut elf = [0; 0x1010];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, word) in [
        (16, 0x003e_0002_u32),
        (20, 1),
        (24, 0x9000),
        (32, 64),
        (40, 0x500),
        (52, 0x0038_0040),
        (56, 0x0040_0002),
        (60, 0x0001_0005),
        (64, 1),
        (68, 4),
        (80, 0x8000),
        (96, 0x1000),
        (104, 0x1000),
        (120, 1),
        (124, 5),
        (128, 0x1000),
        (136, 0x9000),
        (152, 16),
        (160, 16),
    ] {
        elf[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let names = b"\0.shstrtab\0__modules\0__managedcode\0.rodata\0";
    elf[0x100..0x100 + names.len()].copy_from_slice(names);
    for (at, name, kind, flags, offset, len) in [
        (0x540, 1_u32, 3, 0, 0x100, 43),
        (0x580, 11, 1, 2, 0x180, 8),
        (0x5c0, 21, 1, 6, 0x1000, 16),
        (0x600, 35, 1, 2, 0x300, 0x120),
    ] {
        for (i, value) in [
            (0, name),
            (4, kind),
            (8, flags),
            (16, 0x8000 + offset),
            (24, offset),
            (32, len),
        ] {
            elf[at + i..at + i + 4].copy_from_slice(&value.to_le_bytes());
        }
    }
    for (at, value) in [
        (0x180, 0x8200_u32),
        (0x200, 0x0052_5452),
        (0x204, 16),
        (0x20c, 0x0118_0002),
        (0x210, 313),
        (0x214, 1),
        (0x218, 0x8300),
        (0x220, 0x83a0),
        (0x228, 327),
        (0x22c, 1),
        (0x230, 0x8400),
        (0x238, 0x8415),
        (0x300, 0xdead_dffd),
        (0x400, 2),
    ] {
        elf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    // TypeReference T in a namespace, and TypeDefinition System.Void
    // in the root namespace's System child in System.Private.CoreLib.
    elf[0x308..0x30b].copy_from_slice(&[0xc1, 0x28, 24]);
    elf[0x30c..0x30e].copy_from_slice(b"\x02T");
    elf[0x310..0x312].copy_from_slice(b"\x02F");
    elf[0x314..0x317].copy_from_slice(&[0xe5, 0x30, 0]);
    elf[0x318..0x31a].copy_from_slice(&[0, 24]);
    elf[0x320..0x324].copy_from_slice(&[2, 0, 96, 80]);
    elf[0x328..0x32d].copy_from_slice(b"\x08Void");
    elf[0x330..0x333].copy_from_slice(&[0xbd, 0x80, 104]);
    elf[0x334..0x33b].copy_from_slice(b"\x0cSystem");
    elf[0x340..0x343].copy_from_slice(&[0xe1, 0x90, 0]);
    elf[0x348..0x34a].copy_from_slice(&[0, 160]);
    elf[0x350..0x367].copy_from_slice(b"\x2cSystem.Private.CoreLib");
    // Equal machine bodies. Only the second declaration takes an input.
    elf[0x370..0x376].copy_from_slice(&[0, 0, 0xe9, 0x40, 0, 0]);
    elf[0x378..0x380].copy_from_slice(&[0, 0, 0xe9, 0x40, 2, 0xe9, 0x40, 0]);
    elf[0x404..0x40b].copy_from_slice(&[7, 8, 0, 0, 0x7a, 32, 224]);
    elf[0x40b..0x40f].copy_from_slice(&0xbf5_i32.to_le_bytes());
    elf[0x40f..0x411].copy_from_slice(&[4, 240]);
    elf[0x411..0x415].copy_from_slice(&0xbf7_i32.to_le_bytes());
    elf[0x1000] = 0xc3;
    elf[0x1008] = 0xc3;
    elf
}

#[test]
fn native_aot_declared_entry_keeps_unused_inputs_and_discards_void_residue() {
    use crate::decompile::calls::{ManagedSignature, managed::Class};
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{constant, instruction, straight_line, write};
    use crate::decompile::{pipeline, profile, ssa_build};
    use crate::ir::{Effect, LiftStatus};

    struct Declaration;
    impl CalleeSource for Declaration {
        fn native_aot_signature(&self, address: u64) -> Option<ManagedSignature> {
            assert_eq!(address, 0);
            ManagedSignature::new(Class::Void, true, &[Class::Double, Class::Integer])
        }
    }
    let ir = straight_line(vec![
        instruction(0, LiftStatus::Exact, vec![write("rax", constant(9))]),
        instruction(
            1,
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    let output = pipeline::native(
        ir,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &Declaration,
    );
    let rendered = text(&output);
    assert!(
        rendered.contains("void sub_0(uint64_t rdi, uint128_t xmm0, uint64_t rsi)"),
        "{rendered}"
    );
    assert!(!rendered.contains("return 9"), "{rendered}");
}

#[test]
fn native_aot_terminal_transfer_preserves_wrapper_inputs() {
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{block, branch, function, read, write};
    use crate::decompile::{pipeline, profile, ssa_build};

    // The last jump can be in a shared stub. Its destination's signature
    // does not declare the inputs of the entry leading into the stub.
    let bytes: Arc<[u8]> = Arc::from(managed_fixture());
    let image = Image::open_snapshot_bytes(Path::new("managed"), Arc::clone(&bytes)).unwrap();
    let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));
    let render = |p| {
        let ir = function(vec![
            block(
                0,
                &[4],
                vec![
                    write("rdx", read("rsi")),
                    write("rsi", read("rdi")),
                    branch(4, None),
                ],
            ),
            block(4, &[0x9000], vec![branch(0x9000, None)]),
        ]);
        let mut graph = side("elf", "x86_64");
        graph.tail_jumps = vec![4];
        let result = pipeline::native(
            ir,
            Some(graph),
            p,
            &ssa_build::BuildOptions::default(),
            &names,
        );
        text(&result)
    };
    let before = render(profile::profile((1_u128 << 106) - 0x4fab - (1 << 60)).unwrap());
    assert!(
        before.contains("rsi") && before.contains("sub_9000("),
        "{before}"
    );
    let gen4 = profile::profile(
        (profile::current().id & !profile::GENERATION_FIELD) | profile::GENERATION_FOUR_BITS,
    )
    .unwrap();
    assert_eq!(render(gen4), before);
    // Generation 5 recovers the void return of the tail-called NativeAOT target
    // while keeping the wrapper's own inputs intact.
    let current = render(profile::current());
    assert!(
        current.contains("void sub_0(uint64_t rdi, uint64_t rsi)")
            && current.contains("sub_9000(rdi, rdi, rsi)"),
        "{current}"
    );
}

#[test]
fn native_aot_direct_call_survives_only_identity_writes() {
    use crate::decompile::emit::tests::side;
    use crate::decompile::ssa_build::tests::{
        call, constant, instruction, read, straight_line, write,
    };
    use crate::decompile::{pipeline, profile, ssa_build};
    use crate::ir::{CallConvention, Effect, LiftStatus};

    // Share the fixture between the image and the source of declarations.
    let bytes: Arc<[u8]> = Arc::from(managed_fixture());
    let image = Image::open_snapshot_bytes(Path::new("managed"), Arc::clone(&bytes)).unwrap();
    let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));
    let render = |source, layer| {
        let ir = straight_line(vec![
            instruction(0, LiftStatus::Exact, vec![write("rdi", constant(9))]),
            instruction(
                1,
                LiftStatus::Partial,
                vec![
                    call(CallConvention::SysvAmd64, None),
                    write("rdi", read(source)),
                ],
            ),
            instruction(
                6,
                LiftStatus::Exact,
                vec![Effect::Return { stack_pop_bytes: 0 }],
            ),
        ]);
        let output = pipeline::native(
            ir,
            Some(side("elf", "x86_64")),
            layer,
            &ssa_build::BuildOptions::default(),
            &names,
        );
        let call = &output.emitted.as_ref().unwrap().calls.calls[0];
        (call.arity, call.args.len())
    };
    assert_eq!(
        render("rdi", profile::current()),
        (calls::Source::Prototype, 0)
    );
    assert_eq!(
        render("rsi", profile::current()),
        (calls::Source::Heuristic, 1)
    );
    assert_eq!(
        render(
            "rdi",
            profile::profile((1_u128 << 110) - 0x4fab - (1 << 60)).unwrap()
        ),
        (calls::Source::Heuristic, 1)
    );
}

#[test]
fn native_aot_declaration_distinguishes_empty_from_unused() {
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{call, constant, instruction, straight_line, write};
    use crate::decompile::{pipeline, profile, ssa_build};
    use crate::ir::{CallConvention, Effect, LiftStatus};
    let render = |elf: [u8; 0x1010], p, set_register| {
        // Image and section reader share one immutable synthetic snapshot.
        let bytes: Arc<[u8]> = Arc::from(elf);
        let image = Image::open_snapshot_bytes(Path::new("managed"), Arc::clone(&bytes)).unwrap();
        let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));
        // Each rendering consumes a separate IR with or without a live value.
        let first = if set_register {
            vec![write("rdi", constant(9))]
        } else {
            Vec::new()
        };
        let ir = straight_line(vec![
            instruction(0x1000, LiftStatus::Exact, first),
            instruction(
                0x1001,
                LiftStatus::Partial,
                vec![call(CallConvention::SysvAmd64, None)],
            ),
            instruction(
                0x1006,
                LiftStatus::Exact,
                vec![Effect::Return { stack_pop_bytes: 0 }],
            ),
        ]);
        let output = pipeline::native(
            ir,
            Some(side("elf", "x86_64")),
            p,
            &ssa_build::BuildOptions::default(),
            &names,
        );
        let call = &output.emitted.as_ref().unwrap().calls.calls[0];
        (call.arity, call.args.len(), text(&output))
    };
    let elf = managed_fixture();
    let (arity, count, rendered) = render(elf, profile::current(), true);
    assert_eq!((arity, count), (calls::Source::Prototype, 0), "{rendered}");
    assert!(rendered.contains("sub_9000()"), "{rendered}");
    let historic = profile::profile((1_u128 << 106) - 0x4fab - (1 << 60)).unwrap();
    let old = render(elf, historic, true);
    assert_eq!((old.0, old.1), (calls::Source::Heuristic, 1));
    let mut hidden = elf;
    hidden[0x404] |= 16;
    let unknown = render(hidden, historic, false).2;
    assert!(
        unknown.contains("sub_9000(/* unknown arguments */)"),
        "{unknown}"
    );
    let empty = render(hidden, profile::current(), false).2;
    assert!(empty.contains("sub_9000()"), "{empty}");
    // A reference type deriving from System.Object returns in a register.
    // A value type with the same name can require a hidden return buffer.
    let mut reference = elf;
    reference[0x320..0x326].copy_from_slice(&[2, 0xd3, 1, 2, 96, 82]);
    reference[0x328] = 0;
    reference[0x329..0x32e].copy_from_slice(b"\x08Item");
    reference[0x380..0x385].copy_from_slice(&[2, 0, 96, 0x29, 2]);
    reference[0x38a..0x391].copy_from_slice(b"\x0cObject");
    let prior = profile::profile((1_u128 << 108) - 0x4fab - (1 << 60)).unwrap();
    assert_eq!(render(reference, prior, true), old);
    assert_eq!(render(reference, profile::current(), false).2, empty);
    assert_eq!(render(reference, profile::current(), true).2, rendered);
    let mut value = reference;
    value[0x38a..0x394].copy_from_slice(b"\x12ValueType");
    assert_eq!(render(value, profile::current(), true), old);
    value[0x329..0x32f].copy_from_slice(b"\x0aInt32");
    assert_eq!(render(value, profile::current(), true).2, rendered);
    value[0x335] = b'X';
    assert_eq!(render(value, profile::current(), true), old);
    for (at, byte) in [(0x350, 0), (0x381, 2), (0x375, 2), (0x374, 2), (0x370, 128)] {
        let mut bad = reference;
        bad[at] = byte;
        assert_eq!(render(bad, profile::current(), true), old, "at {at:x}");
    }
    let mut instance = elf;
    instance[0x370] = 64; // compressed HasThis
    for id in [12, 14, 15] {
        let p = profile::profile((1_u128 << (95 + id)) - 0x4fab - (1 << 60)).unwrap();
        assert_eq!(render(instance, p, true), old);
    }
    let (arity, count, text) = render(instance, profile::current(), true);
    assert_eq!((arity, count), (calls::Source::Prototype, 1));
    assert!(text.contains("sub_9000(9)"), "{text}");
    for (at, byte) in [
        (0x40a, 240),
        (0x370, 128),
        (0x371, 2),
        (0x375, 2),
        (0x329, b'X'),
        (0x238, 0x14),
        (0x411, 0xef),
        (0x405, 0),
        (0x408, 0x7c),
        (0x404, 15),
        (0x404, 39),
        (0x204, 17),
        (0x238, 0x20),
    ] {
        let mut bad = elf;
        bad[at] = byte;
        assert_eq!(render(bad, profile::current(), true), old, "at {at:x}");
    }
}

#[test]
fn printed_names_are_c_identifiers() {
    assert_eq!(c_identifier("CreateFileW"), "CreateFileW");
    // Go spells packages, receivers and closures with punctuation.
    assert_eq!(
        c_identifier("runtime.morestack_noctxt"),
        "runtime_morestack_noctxt"
    );
    assert_eq!(c_identifier("fmt.(*pp).doPrintf"), "fmt_pp_doPrintf");
    assert_eq!(c_identifier("CFoo::~CFoo"), "CFoo::~CFoo");
    assert_eq!(c_identifier("ns::Outer::f"), "ns::Outer::f");
    // A comment terminator, a newline or a quote cannot pass.
    assert_eq!(c_identifier("a*/b\n\"c"), "a_b_c");
    assert_eq!(c_identifier("9lives"), "_9lives");
    assert_eq!(c_identifier(""), "_");
    assert_eq!(c_identifier("::"), "_");
    // Leading and trailing underscores the name itself has are kept.
    assert_eq!(c_identifier("__libc_start_main"), "__libc_start_main");
    assert_eq!(c_identifier("x_"), "x_");
    assert!(c_identifier(&"y".repeat(4000)).len() <= MAX_NAME_BYTES);
}

#[test]
fn only_verbatim_single_address_definitions_can_stand_for_a_value() {
    use super::super::literals::{FunctionValue, LiteralSource};
    let long = "a".repeat(MAX_NAME_BYTES + 1);
    let names = literal_fixture(
        &[
            (0x2000, "compare"),
            (0x2000, "compare"),
            (0x3000, "on_ready"),
            (0x4000, "alias"),
            (0x4000, "on.ready"),
            (0x5000, "on.failed"),
            (0x6000, &long),
            (0x7000, "sub_2000"),
            (0x8000, "select@ABI_2"),
        ],
        &[],
    );
    assert_eq!(names.function_value(0x2000), FunctionValue::Exact);
    assert_eq!(names.function_value(0x4000), FunctionValue::Exact);
    // The alias loses the tie at 0x4000 but still collides at 0x3000.
    for address in [0x3000, 0x5000, 0x6000, 0x7000, 0x8000] {
        assert_eq!(
            names.function_value(address),
            FunctionValue::Address,
            "{address:#x}"
        );
    }
    assert_eq!(names.name(0x5000).as_deref(), Some("on_failed"));
    assert_eq!(names.name(0x8000).as_deref(), Some("select"));

    let candidates = [
        (
            0x2000,
            NameSource::GoRuntime,
            "runtime.callback".to_owned(),
            None,
        ),
        (0x3000, NameSource::Symbol, "lookup".to_owned(), None),
        (0x4000, NameSource::Export, "alloc".to_owned(), None),
        (0x5000, NameSource::LocalSymbol, "release".to_owned(), None),
    ];
    let objects = [
        (0x3000, "lookup"),
        (0x7000, "alloc"),
        (0x8000, "release@ABI"),
    ];
    assert_eq!(
        exact_function_starts("elf", &candidates, objects.into_iter()),
        [0x3000]
    );
    let decorated = [(0x2000, NameSource::Symbol, "_compare".to_owned(), None)];
    assert!(exact_function_starts("macho", &decorated, std::iter::empty()).is_empty());
}

#[test]
fn the_names_of_an_image_print_each_table_row_once() {
    let image = Image::open_snapshot_bytes(
        Path::new("symbols.elf"),
        crate::strings::fixtures::elf64_code(&[0xc3]).into(),
    )
    .unwrap();
    let symbol = |address: u64, name: &str| (address, NameSource::Symbol, name.to_owned(), None);
    let builder = Builder {
        format: image.info.format.clone(),
        // `compare` is a verbatim identifier: the exact starts read every
        // row below.
        candidates: vec![
            symbol(0x2000, "compare"),
            symbol(0x2000, "compare_alias"),
            symbol(0x3000, "_ZN3foo3barEv"),
            (0x3000, NameSource::Export, "bar".to_owned(), None),
        ],
        slots: vec![
            (0x9008, "free".to_owned(), None),
            (0x9000, "malloc".to_owned(), None),
            (0x9000, "malloc".to_owned(), None),
        ],
        data: vec![(0x5000, "table".to_owned())],
        data_slots: vec![(0x9010, "environ".to_owned())],
        export_data: vec![(0x5100, "exported".to_owned())],
        untyped: vec![(0x6000, "absolute".to_owned())],
        ..Builder::default()
    };
    DISPLAYED.with(|count| count.set(0));
    let names = builder.finish(&image);
    // Eleven rows; demangling a row's name once is enough for both the
    // exact starts and the names kept.
    assert_eq!(DISPLAYED.with(|count| count.get()), 11);
    assert_eq!(
        names.function(0x2000),
        Some(("compare", NameSource::Symbol))
    );
    assert_eq!(
        names.function(0x3000).map(|(name, _)| name),
        Some("foo::bar")
    );
    assert_eq!(names.slot(0x9000), Some("malloc"));
    assert_eq!(names.slot(0x9008), Some("free"));
    assert_eq!(names.functions.len(), 2);
    assert_eq!(names.slots.len(), 2);
    assert_eq!(names.data.get(&0x5000).map(|name| &**name), Some("table"));
    assert_eq!(
        names.data_slots.get(&0x9010).map(|name| &**name),
        Some("environ")
    );
    assert_eq!(
        names.data_exports.get(&0x5100).map(|name| &**name),
        Some("exported")
    );
    assert_eq!(names.exact_starts, [0x2000]);
}

#[test]
fn go_names_map_each_character_to_one_identifier_character() {
    // Spelled by hand, one `_` per character outside [A-Za-z0-9_].
    assert_eq!(
        go_identifier("go/token.(*FileSet).file"),
        "go_token___FileSet__file"
    );
    assert_eq!(go_identifier("time.Time.Date"), "time_Time_Date");
    // A pointer and a value receiver of the same method stay apart.
    assert_ne!(go_identifier("p.(*T).m"), go_identifier("p.T.m"));
    assert_eq!(go_identifier("p.(*T).m"), "p___T__m");
    assert_eq!(go_identifier("p.T.m"), "p_T_m");
    // Trailing punctuation of a generic instantiation is kept as `_`.
    assert_eq!(
        go_identifier("internal/bytealg.LastIndexRabinKarp[go.shape.string]"),
        "internal_bytealg_LastIndexRabinKarp_go_shape_string_"
    );
    // A closure, an ABI suffix, a non-ASCII letter (one character, two
    // bytes in UTF-8) and a comment terminator.
    assert_eq!(go_identifier("main.main.func1"), "main_main_func1");
    assert_eq!(
        go_identifier("runtime.systemstack.abi0"),
        "runtime_systemstack_abi0"
    );
    assert_eq!(go_identifier("p.\u{e9}t\u{e9}"), "p__t_");
    assert_eq!(go_identifier("a*/b"), "a__b");
    assert_eq!(go_identifier(""), "_");
    assert_eq!(go_identifier("9"), "_9");
    assert!(go_identifier(&"y".repeat(4000)).chars().count() <= MAX_GO_NAME_CHARS + 1);
}

#[test]
fn a_go_name_takes_the_abi0_suffix_its_symbol_carries() {
    let go = |address: u64, name: &str| (address, NameSource::GoRuntime, name.to_owned(), None);
    let symbol = |address: u64, name: &str| (address, NameSource::Symbol, name.to_owned(), None);
    let mut candidates = vec![
        go(0x10, "runtime.fcntl"),
        symbol(0x10, "_runtime.fcntl.abi0"),
        go(0x20, "runtime.fcntl"),
        symbol(0x20, "_runtime.fcntl"),
        go(0x30, "main.f"),
        symbol(0x30, "_other.abi0"),
    ];
    candidates.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    go_abi_suffixes(&mut candidates, "macho");
    let go_names: Vec<(u64, &str)> = candidates
        .iter()
        .filter(|candidate| candidate.1 == NameSource::GoRuntime)
        .map(|candidate| (candidate.0, candidate.2.as_str()))
        .collect();
    // The assembly function and its register-convention wrapper differ;
    // a symbol that does not spell the Go name changes nothing.
    assert_eq!(
        go_names,
        [
            (0x10, "runtime.fcntl.abi0"),
            (0x20, "runtime.fcntl"),
            (0x30, "main.f")
        ]
    );
    // ELF symbols carry no leading underscore.
    let mut elf = vec![
        go(0x40, "runtime.morestack"),
        symbol(0x40, "runtime.morestack.abi0"),
    ];
    go_abi_suffixes(&mut elf, "elf");
    assert_eq!(elf[0].2, "runtime.morestack.abi0");
}

#[test]
fn display_names_follow_the_format_conventions() {
    // Mach-O prefixes C names with one underscore.
    assert_eq!(display_name("_objc_msgSend", "macho"), "objc_msgSend");
    assert_eq!(display_name("_objc_msgSend", "elf"), "_objc_msgSend");
    // An ELF symbol version names the version, not the function.
    assert_eq!(display_name("memcpy@GLIBC_2.14", "elf"), "memcpy");
    // Decorated C++ names are shown qualified.
    assert_eq!(
        display_name("?Release@CFoo@@UEAAKXZ", "pe"),
        "CFoo::Release"
    );
    assert_eq!(display_name("_ZN3foo3barEv", "elf"), "foo::bar");
    assert_eq!(display_name("__ZN3foo3barEv", "macho"), "foo::bar");
    // A decoration this module does not read stays recognisable.
    assert_eq!(display_name("??$Make@H@@YAXXZ", "pe"), "_Make_H_YAXXZ");
}

#[test]
fn x86_plt_entries_are_found_at_every_entry_point() {
    // endbr64; bnd jmp [rip+0x10] at 0x1000 (Intel SDM encodings): the
    // jump is at 0x1005 and ends at 0x100b, so the slot is 0x101b.
    let bytes = [
        0xf3, 0x0f, 0x1e, 0xfa, 0xf2, 0xff, 0x25, 0x10, 0x00, 0x00, 0x00, 0xcc,
    ];
    let mut found = x86_stub_entries(0x1000, &bytes);
    found.sort_unstable();
    assert_eq!(
        found,
        [(0x1000, 0x101b), (0x1004, 0x101b), (0x1005, 0x101b)]
    );
    // A negative displacement: jmp [rip-0x20] at 0x2000 reads 0x1fe6.
    assert_eq!(
        x86_stub_entries(0x2000, &[0xff, 0x25, 0xe0, 0xff, 0xff, 0xff]),
        [(0x2000, 0x1fe6)]
    );
}

#[test]
fn aarch64_plt_entries_resolve_their_slot() {
    // bti c; adrp x16, #1 page; ldr x17, [x16, #0x18]; add x16, x16, #0x18;
    // br x17 (encodings from the Arm ARM: ADRP 1 immlo 10000 immhi Rd,
    // LDR (unsigned offset) 0xf9400000 | imm12 << 10 | Rn << 5 | Rt).
    let words: [u32; 5] = [
        0xd503_245f,
        0xb000_0010,
        0xf940_0e11,
        0x9100_6210,
        0xd61f_0220,
    ];
    let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut found = aarch64_stub_entries(0x2000, &bytes);
    found.sort_unstable();
    // The page of 0x2004 is 0x2000; one page on is 0x3000; plus 0x18.
    assert_eq!(found, [(0x2000, 0x3018), (0x2004, 0x3018)]);
    // Without the branch it is not a stub.
    assert!(aarch64_stub_entries(0x2000, &bytes[..16]).is_empty());
}

#[test]
fn prototypes_give_counts_only_for_integer_register_parameters() {
    let find = |family, name| protos::lookup_exact(family, name).expect(name);
    // CreateFileW takes seven parameters (fileapi.h): four in registers and
    // three on the stack under the Microsoft x64 convention.
    let create = convert(find(Family::Windows, "CreateFileW"), "pe", "x86_64").unwrap();
    assert_eq!(create.parameters, 7);
    assert!(!create.variadic);
    // memcpy(void *, const void *, size_t) under System V.
    let copy = convert(find(Family::Posix, "memcpy"), "elf", "x86_64").unwrap();
    assert_eq!(copy.parameters, 3);
    // printf has one fixed parameter and is variadic.
    let print = convert(find(Family::Posix, "printf"), "elf", "x86_64").unwrap();
    assert_eq!((print.parameters, print.variadic), (1, true));
    // sqrt passes a double in a vector register: no integer count.
    assert_eq!(convert(find(Family::Posix, "sqrt"), "elf", "x86_64"), None);
}

#[test]
fn observed_libobjc_arc_imports_have_fixed_signatures_only_at_their_binding() {
    let mut names = CalleeNames {
        format: "macho".to_owned(),
        architecture: "aarch64".to_owned(),
        ..CalleeNames::default()
    };
    let entry = |raw: &str, library: Option<&str>, source| {
        Entry::new(
            &display_name(raw, "macho"),
            raw,
            library.map(Into::into),
            source,
        )
    };
    names.functions.insert(
        0x1000,
        entry(
            "_objc_claimAutoreleasedReturnValue",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.slots.insert(
        0x2000,
        entry(
            "_objc_storeStrong",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportSlot,
        ),
    );
    // A library-bearing Mach-O slot already had access to the embedded
    // POSIX prototype database before ARC contracts were added.
    names.slots.insert(
        0x7000,
        entry(
            "_malloc",
            Some("/usr/lib/libSystem.B.dylib"),
            NameSource::ImportSlot,
        ),
    );
    let malloc = names.prototype(&Callee::Slot(0x7000)).unwrap();
    assert_eq!(malloc.parameters, 1);
    assert_ne!(malloc.row, u32::MAX - 1);
    let claim = names.prototype(&Callee::Address(0x1000)).unwrap();
    assert_eq!(
        (claim.parameters, claim.variadic, claim.row),
        (1, false, u32::MAX - 1)
    );
    assert_eq!(
        names.prototype(&Callee::Slot(0x2000)).unwrap().parameters,
        2
    );
    // A call can go through the import pointer directly, without a
    // separately indexed Mach-O stub or slot. Its exact binding carries
    // the same ARC declaration.
    let direct_import = Callee::Import {
        library: "/usr/lib/libobjc.A.dylib",
        name: Some("_objc_retainAutoreleaseReturnValue"),
        ordinal: None,
    };
    assert_eq!(
        names.prototype(&direct_import),
        Some(Prototype {
            parameters: 1,
            variadic: false,
            row: u32::MAX - 1,
        })
    );
    for (library, name) in [
        ("/tmp/libobjc.A.dylib", "_objc_retainAutoreleaseReturnValue"),
        ("/usr/lib/libobjc.A.dylib", "_objc_msgSend"),
    ] {
        assert_eq!(
            names.prototype(&Callee::Import {
                library,
                name: Some(name),
                ordinal: None,
            }),
            None
        );
    }

    // A local lookalike or a binding to another image cannot inherit the
    // compiler/runtime contract from its spelling alone.
    names.functions.insert(
        0x3000,
        entry(
            "_objc_release",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::Symbol,
        ),
    );
    names.functions.insert(
        0x4000,
        entry(
            "_objc_release",
            Some("/tmp/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.functions.insert(
        0x5000,
        entry(
            "_objc_msgSend",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    names.functions.insert(
        0x6000,
        entry(
            "_objc_release",
            Some("/usr/lib/libobjc.A.dylib"),
            NameSource::ImportStub,
        ),
    );
    for address in [0x3000, 0x4000, 0x5000] {
        assert_eq!(names.prototype(&Callee::Address(address)), None);
        assert!(!names.returns_void(&Callee::Address(address)));
    }
    assert!(names.returns_void(&Callee::Address(0x6000)));
    assert!(!names.returns_void(&Callee::Address(0x1000)));
}

#[test]
fn arc_contract_digest_changes_only_for_opted_in_profiles() {
    use super::super::profile;
    for historical in [36, 54, 57] {
        assert_eq!(source_digest_for_profile(historical), source_digest());
        let upgraded = profile::with_objc_arc_contracts(profile::profile(historical).unwrap());
        assert_ne!(source_digest_for_profile(upgraded.id), source_digest());
    }
    // The existing stack-check salt remains stable for archived profiles.
    let archived = source_digest_for_profile(60);
    let upgraded = profile::with_objc_arc_contracts(profile::profile(60).unwrap());
    assert_ne!(source_digest_for_profile(upgraded.id), archived);
}

#[test]
fn darwin_runtime_declarations_require_exact_libsystem_imports() {
    let mut names = CalleeNames {
        format: "macho".to_owned(),
        architecture: "aarch64".to_owned(),
        ..CalleeNames::default()
    };
    let imported = |raw: &str, source| {
        Entry::new(
            &display_name(raw, "macho"),
            raw,
            Some("/usr/lib/libSystem.B.dylib".into()),
            source,
        )
    };
    names
        .functions
        .insert(0x1000, imported("___error", NameSource::ImportStub));
    names.slots.insert(
        0x2000,
        imported("_os_log_type_enabled", NameSource::ImportSlot),
    );
    assert_eq!(
        names.prototype(&Callee::Address(0x1000)),
        Some(Prototype {
            parameters: 0,
            variadic: false,
            row: u32::MAX - 2
        })
    );
    assert_eq!(
        names.prototype(&Callee::Slot(0x2000)),
        Some(Prototype {
            parameters: 2,
            variadic: false,
            row: u32::MAX - 2
        })
    );
    assert_eq!(
        names.prototype(&Callee::Import {
            library: "/usr/lib/libSystem.B.dylib",
            name: Some("___error"),
            ordinal: Some(15),
        }),
        names.prototype(&Callee::Address(0x1000))
    );
    for (library, raw) in [
        ("/tmp/libSystem.B.dylib", "___error"),
        ("/usr/lib/libSystem.B.dylib", "__error"),
        ("/tmp/libSystem.B.dylib", "_os_log_type_enabled"),
        ("/usr/lib/libSystem.B.dylib", "_os_log_type_enabled_private"),
    ] {
        assert_eq!(darwin_runtime_prototype(Some(library), raw), None);
    }
    names
        .functions
        .insert(0x3000, imported("___error", NameSource::Symbol));
    assert_eq!(names.prototype(&Callee::Address(0x3000)), None);
}

#[test]
fn indirect_symbol_library_join_rejects_conflicting_or_missing_ordinals() {
    let mut imports = HashMap::new();
    record_import_library(
        &mut imports,
        "_objc_retain",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    record_import_library(
        &mut imports,
        "_objc_retain",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    assert_eq!(
        imports.get("_objc_retain").and_then(Option::as_deref),
        Some("/usr/lib/libobjc.A.dylib")
    );
    record_import_library(&mut imports, "_objc_retain", Some("/tmp/libobjc.A.dylib"));
    assert_eq!(imports.get("_objc_retain"), Some(&None));
    record_import_library(&mut imports, "_objc_release", None);
    record_import_library(
        &mut imports,
        "_objc_release",
        Some("/usr/lib/libobjc.A.dylib"),
    );
    assert_eq!(imports.get("_objc_release"), Some(&None));
}

#[test]
fn a_binary_that_cannot_be_opened_is_not_remembered() {
    let root = std::env::temp_dir().join(format!(
        "zword-callees-missing-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let names = for_binary(&root, "no-such-binary", None);
    assert!(names.partial);
    assert!(names.is_empty());
    assert!(!names.warnings.is_empty());
    // A later call (after the binary is stored, say) reads the tables again
    // rather than reusing the failure.
    let key = format!("{}\0no-such-binary", root.display());
    let cache = cache().lock().unwrap();
    assert!(cache.iter().all(|(id, _)| *id != key));
}

#[test]
fn a_contradicting_stdcall_byte_count_rejects_the_row() {
    let names = CalleeNames {
        format: "pe".to_owned(),
        architecture: "x86_64".to_owned(),
        ..CalleeNames::default()
    };
    // CreateFileW's seven parameters take 28 bytes under i386 __stdcall
    // (fileapi.h: LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD,
    // HANDLE, four bytes each).
    assert_eq!(
        names
            .prototype_for(Some("KERNEL32.dll"), "CreateFileW@28")
            .map(|prototype| prototype.parameters),
        Some(7)
    );
    assert_eq!(
        names.prototype_for(Some("KERNEL32.dll"), "CreateFileW@12"),
        None
    );
}

#[test]
fn rip_relative_lea_targets_follow_the_intel_encoding() {
    // lea rax, [rip+0x100] at 0x1000: 48 8D 05 00 01 00 00 (SDM: REX.W,
    // 8D /r, ModRM mod=00 reg=000 r/m=101 is RIP+disp32). The next
    // instruction is at 0x1007, so the target is 0x1107.
    assert_eq!(
        rip_lea_targets(0x1000, &[0x48, 0x8d, 0x05, 0x00, 0x01, 0x00, 0x00]).collect::<Vec<_>>(),
        [0x1107]
    );
    // lea r9, [rip-0x10] at 0x2000: 4C 8D 0D F0 FF FF FF (REX.WR, reg=001):
    // 0x2007 - 0x10 = 0x1ff7.
    assert_eq!(
        rip_lea_targets(0x2000, &[0x4c, 0x8d, 0x0d, 0xf0, 0xff, 0xff, 0xff]).collect::<Vec<_>>(),
        [0x1ff7]
    );
    // lea rax, [rcx+8] (48 8D 41 08, mod=01) is not RIP-relative.
    assert_eq!(
        rip_lea_targets(0, &[0x48, 0x8d, 0x41, 0x08, 0, 0, 0]).next(),
        None
    );
    // Too short for a displacement.
    assert_eq!(
        rip_lea_targets(0, &[0x48, 0x8d, 0x05, 0, 0, 0]).next(),
        None
    );
}

/// Read-only data laid out by hand: pointers are little-endian u64.
fn data_at(address: u64, words: &[u64]) -> ReadOnlyData {
    ReadOnlyData {
        blocks: vec![(
            address,
            words.iter().flat_map(|word| word.to_le_bytes()).collect(),
        )],
    }
}

#[test]
fn vtable_slots_name_the_functions_they_point_to() {
    let code = [(0x1000, 0x2000)];
    // 0x5000: two code pointers, then a data word: one table of two slots.
    // 0x5018 and 0x5020 each hold one code pointer before the next address
    // code computes: fewer than two slots, no table. 0x5028: two code
    // pointers, then zero: a table.
    let data = data_at(
        0x5000,
        &[0x1100, 0x1200, 0x7777, 0x1300, 0x1400, 0x1500, 0x1600, 0],
    );
    let references = std::collections::BTreeSet::from([0x5000, 0x5018, 0x5020, 0x5028]);
    let found = find_vtables(&data, &code, &references, None);
    assert_eq!(
        found,
        [
            (0x1100, "vtable_5000::vfunc_0".to_owned()),
            (0x1200, "vtable_5000::vfunc_1".to_owned()),
            (0x1500, "vtable_5028::vfunc_0".to_owned()),
            (0x1600, "vtable_5028::vfunc_1".to_owned()),
        ]
    );
    // A function in two tables keeps the lower table's name.
    let shared = data_at(0x6000, &[0x1100, 0x1200, 0, 0x1200, 0x1300, 0]);
    let found = find_vtables(
        &shared,
        &code,
        &std::collections::BTreeSet::from([0x6000, 0x6018]),
        None,
    );
    assert_eq!(found[1], (0x1200, "vtable_6000::vfunc_1".to_owned()));
    assert_eq!(found[2], (0x1300, "vtable_6018::vfunc_1".to_owned()));
    // An unaligned or out-of-data reference is no table.
    assert!(
        find_vtables(
            &data,
            &code,
            &std::collections::BTreeSet::from([0x5004, 0x9000]),
            None
        )
        .is_empty()
    );
}

#[test]
fn an_rtti_locator_names_the_class() {
    // MSVC x64 RTTI (as laid out by the compiler, see the Microsoft C++ ABI
    // notes in clang's MicrosoftCXXABI.cpp): the word before the vtable
    // points to the complete object locator {signature 1, offset,
    // cd offset, type descriptor RVA, hierarchy RVA, self RVA}; the type
    // descriptor holds two pointers and then the decorated name.
    let base = 0x1_8000_0000_u64;
    let locator = base + 0x3000;
    let descriptor = base + 0x3100;
    let table = base + 0x3208;
    let mut bytes = vec![0_u8; 0x300];
    let put32 = |bytes: &mut Vec<u8>, at: u64, value: u32| {
        let at = (at - (base + 0x3000)) as usize;
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    put32(&mut bytes, locator, 1);
    put32(&mut bytes, locator + 12, 0x3100);
    put32(&mut bytes, locator + 20, 0x3000);
    let name = b".?AVCFolderView@Shell@@\0";
    let at = (descriptor + 16 - (base + 0x3000)) as usize;
    bytes[at..at + name.len()].copy_from_slice(name);
    let at = (table - 8 - (base + 0x3000)) as usize;
    bytes[at..at + 8].copy_from_slice(&locator.to_le_bytes());
    for (slot, function) in [base + 0x1010, base + 0x1020].into_iter().enumerate() {
        let at = (table + 8 * slot as u64 - (base + 0x3000)) as usize;
        bytes[at..at + 8].copy_from_slice(&function.to_le_bytes());
    }
    let data = ReadOnlyData {
        blocks: vec![(base + 0x3000, bytes.clone())],
    };
    assert_eq!(
        rtti_class(&data, base, table).as_deref(),
        Some("Shell::CFolderView")
    );
    let code = [(base + 0x1000, base + 0x2000)];
    let found = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([table]),
        Some(base),
    );
    assert_eq!(found[0].1, "Shell::CFolderView::vfunc_0");
    assert_eq!(found[1].1, "Shell::CFolderView::vfunc_1");
    // A locator whose self RVA is not its own is not trusted.
    let mut wrong = bytes;
    let at = 20;
    wrong[at..at + 4].copy_from_slice(&0x3004_u32.to_le_bytes());
    let data = ReadOnlyData {
        blocks: vec![(base + 0x3000, wrong)],
    };
    assert_eq!(rtti_class(&data, base, table), None);
    assert_eq!(
        find_vtables(
            &data,
            &code,
            &std::collections::BTreeSet::from([table]),
            Some(base)
        )[0]
        .1,
        format!("vtable_{table:x}::vfunc_0")
    );
}

/// A class that derives from two bases has two vtables, the second with a
/// locator whose offset is that base's offset in the object (8 here); both
/// locators name the same type descriptor and both tables number their
/// slots from 0. `CMulti::vfunc_0` would then name two different functions,
/// so those slots keep their table's address instead.
#[test]
fn two_tables_of_one_class_never_print_one_name_for_two_functions() {
    let base = 0x1_8000_0000_u64;
    let start = base + 0x3000;
    let mut bytes = vec![0_u8; 0x400];
    let put = |bytes: &mut Vec<u8>, at: u64, value: &[u8]| {
        let at = (at - start) as usize;
        bytes[at..at + value.len()].copy_from_slice(value);
    };
    let descriptor = base + 0x3100;
    put(&mut bytes, descriptor + 16, b".?AVCMulti@@\0");
    // Locators at 0x3000 (offset 0) and 0x3040 (offset 8).
    for (locator, offset) in [(base + 0x3000, 0_u32), (base + 0x3040, 8)] {
        put(&mut bytes, locator, &1_u32.to_le_bytes());
        put(&mut bytes, locator + 4, &offset.to_le_bytes());
        put(&mut bytes, locator + 12, &0x3100_u32.to_le_bytes());
        put(
            &mut bytes,
            locator + 20,
            &((locator - base) as u32).to_le_bytes(),
        );
    }
    // Primary table at 0x3208: f1, f2 (3 slots, the third f3); secondary at
    // 0x3308: f4, f5.
    let primary = base + 0x3208;
    let secondary = base + 0x3308;
    put(&mut bytes, primary - 8, &(base + 0x3000).to_le_bytes());
    put(&mut bytes, secondary - 8, &(base + 0x3040).to_le_bytes());
    let (f1, f2, f3, f4, f5) = (
        base + 0x1010,
        base + 0x1020,
        base + 0x1030,
        base + 0x1040,
        base + 0x1050,
    );
    for (slot, function) in [f1, f2, f3].into_iter().enumerate() {
        put(
            &mut bytes,
            primary + 8 * slot as u64,
            &function.to_le_bytes(),
        );
    }
    for (slot, function) in [f4, f5].into_iter().enumerate() {
        put(
            &mut bytes,
            secondary + 8 * slot as u64,
            &function.to_le_bytes(),
        );
    }
    let data = ReadOnlyData {
        blocks: vec![(start, bytes)],
    };
    assert_eq!(rtti_class(&data, base, primary).as_deref(), Some("CMulti"));
    assert_eq!(
        rtti_class(&data, base, secondary).as_deref(),
        Some("CMulti")
    );
    let code = [(base + 0x1000, base + 0x2000)];
    let found: HashMap<u64, String> = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([primary, secondary]),
        Some(base),
    )
    .into_iter()
    .collect();
    // Slots 0 and 1 exist in both tables: named by table address.
    assert_eq!(found[&f1], format!("vtable_{primary:x}::vfunc_0"));
    assert_eq!(found[&f2], format!("vtable_{primary:x}::vfunc_1"));
    assert_eq!(found[&f4], format!("vtable_{secondary:x}::vfunc_0"));
    assert_eq!(found[&f5], format!("vtable_{secondary:x}::vfunc_1"));
    // Slot 2 exists in one table only: the class name is unambiguous.
    assert_eq!(found[&f3], "CMulti::vfunc_2");
    let mut printed: Vec<&String> = found.values().collect();
    printed.sort();
    printed.dedup();
    assert_eq!(printed.len(), found.len());
}

/// Executable ranges given out of order and overlapping, and a table whose
/// slots would run past the end of the address space: lookups still answer
/// and nothing overflows.
#[test]
fn vtable_search_takes_unsorted_ranges_and_the_top_of_the_address_space() {
    let code = [(0x1800, 0x2000), (0x1000, 0x1900), (0x5000, 0x5000)];
    let data = data_at(0x5000, &[0x1100, 0x1f00, 0]);
    let found = find_vtables(
        &data,
        &code,
        &std::collections::BTreeSet::from([0x5000]),
        None,
    );
    assert_eq!(
        found,
        [
            (0x1100, "vtable_5000::vfunc_0".to_owned()),
            (0x1f00, "vtable_5000::vfunc_1".to_owned()),
        ]
    );
    let top = u64::MAX - 15;
    let data = data_at(top, &[0x1100, 0x1200]);
    let found = find_vtables(&data, &code, &std::collections::BTreeSet::from([top]), None);
    assert_eq!(found.len(), 2);
    assert_eq!(
        rip_lea_targets(u64::MAX - 3, &[0x48, 0x8d, 0x05, 0, 0, 0, 0]).collect::<Vec<_>>(),
        [3]
    );
}

#[test]
fn vtable_names_label_calls_only() {
    let mut names = CalleeNames::default();
    names.functions.insert(
        0x1100,
        Entry::new(
            "vtable_5000::vfunc_0",
            "vtable_5000::vfunc_0",
            None,
            NameSource::VtableSlot,
        ),
    );
    // Not a table name: no start for tail calls, no symbol name.
    assert_eq!(names.name(0x1100), None);
    assert_eq!(names.start(0x1100), None);
    assert_eq!(
        names.inferred_name(0x1100).as_deref(),
        Some("vtable_5000::vfunc_0")
    );
}

#[test]
fn a_string_section_names_strings_that_start_at_an_address() {
    // `.rodata` at 0x1000: "\0Refusing\0ab\0x\0" then the UTF-16 string
    // L"Shell" and a lone byte 0xff. Offsets by hand: "Refusing" at 1,
    // "ab" at 10, "x" at 13, L"Shell" at 16 (even), 0xff at 28.
    let mut bytes = b"\0Refusing\0ab\0x\0\0".to_vec();
    for unit in "Shell".encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 0xff, 0]);
    let sections = StringSections {
        blocks: vec![(0x1000, bytes)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(
        sections.string_at(0x1001),
        Some(("Refusing".to_owned(), false))
    );
    assert_eq!(sections.string_at(0x100a), Some(("ab".to_owned(), false)));
    // Inside a string: the byte before is not a NUL.
    assert_eq!(sections.string_at(0x1002), None);
    // One character is not taken for a string.
    assert_eq!(sections.string_at(0x100d), None);
    assert_eq!(sections.string_at(0x1010), Some(("Shell".to_owned(), true)));
    // A non-printable byte and an address outside every section.
    assert_eq!(sections.string_at(0x101c), None);
    assert_eq!(sections.string_at(0x2000), None);
    // A string longer than the literal bound is not printed as one.
    let long = [&[0u8][..], &[b'a'; MAX_LITERAL_CHARS + 1][..], &[0]].concat();
    let sections = StringSections {
        blocks: vec![(0x4000, long)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(sections.string_at(0x4001), None);
}

#[test]
fn byte_string_sections_hold_no_wide_strings() {
    // ELF `.rodata` at 0x1000: "\0\0r\0w\0\0\0ab\0", the one-letter strings "r"
    // and "w" at 2 and 4, two more zero bytes, then "ab" at 8. Read as
    // UTF-16 from 0x1002 (even address, second byte zero, two zero bytes
    // before it) the bytes spell L"rw"; ELF's `wchar_t` is 32 bits and
    // `.rodata` holds byte strings, so there nothing is printed for the
    // one-letter string at 0x1002.
    let bytes = b"\0\0r\0w\0\0\0ab\0".to_vec();
    let elf = StringSections {
        blocks: vec![(0x1000, bytes.clone())],
        wide: false,
        ..StringSections::default()
    };
    assert_eq!(elf.string_at(0x1002), None);
    assert_eq!(elf.string_at(0x1008), Some(("ab".to_owned(), false)));
    // Under PE rules the same bytes are the wide string (the reading
    // `string_at` takes there).
    let pe = StringSections {
        blocks: vec![(0x1000, bytes)],
        wide: true,
        ..StringSections::default()
    };
    assert_eq!(pe.string_at(0x1002), Some(("rw".to_owned(), true)));
}

#[test]
fn a_captured_string_section_answers_as_the_held_bytes_do() {
    use crate::image::input::{ImageInput, PagedSnapshot};
    use sha2::{Digest, Sha256};

    // Two sections, 0x40 bytes into a file and across a page boundary of
    // it: byte strings, wide strings, one-letter strings, a string at the
    // very start and one cut off by the end of its section, and literals
    // at, one below and one above the longest printed, byte and wide.
    let mut first = b"start\0\0Refusing\0ab\0x\0\0".to_vec();
    for unit in "Shell".encode_utf16() {
        first.extend_from_slice(&unit.to_le_bytes());
    }
    first.extend_from_slice(&[0, 0, 0xff, 0, 0, 0, b'r', 0, b'w', 0, 0, 0]);
    for chars in [
        MAX_LITERAL_CHARS - 1,
        MAX_LITERAL_CHARS,
        MAX_LITERAL_CHARS + 1,
    ] {
        first.extend(std::iter::repeat_n(b'a', chars));
        first.push(0);
        if first.len() % 2 == 1 {
            first.push(0);
        }
        first.extend(std::iter::repeat_n([b'w', 0], chars).flatten());
        first.extend_from_slice(&[0, 0]);
    }
    first.resize(4096 + 0x300, 0);
    first.extend_from_slice(b"\0tail string\0cut off at the end");
    let second = b"\0second section\0\0".to_vec();
    let mut file = vec![0xee_u8; 0x40];
    file.extend_from_slice(&first);
    let second_offset = file.len() as u64 + 0x10;
    file.resize(second_offset as usize, 0xee);
    file.extend_from_slice(&second);

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-string-sections-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, &file).unwrap();
    let pages = PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        file.len() as u64,
        &format!("{:x}", Sha256::digest(&file)),
        1,
    )
    .unwrap();
    let _ = std::fs::remove_file(&path);
    let capture = ImageInput::from_paged(pages).capture_reader();
    assert!(capture.is_some());

    for wide in [false, true] {
        let held = StringSections {
            blocks: vec![(0x1000, first.clone()), (0x9000, second.clone())],
            wide,
            ..StringSections::default()
        };
        let captured = StringSections {
            wide,
            captured: vec![
                (0x1000, 0x40, first.len()),
                (0x9000, second_offset, second.len()),
            ],
            capture: capture.clone(),
            ..StringSections::default()
        };
        let mut strings = 0;
        let addresses = (0xff0..0x1000 + first.len() as u64 + 0x10)
            .chain(0x8ff0..0x9000 + second.len() as u64 + 0x10);
        for address in addresses {
            let expected = held.string_at(address);
            strings += usize::from(expected.is_some());
            assert_eq!(captured.string_at(address), expected, "{address:#x} {wide}");
            // Asking only whether a byte string starts there agrees.
            let bytes = expected.is_some_and(|(_, wide)| !wide);
            assert_eq!(held.byte_string_at(address), bytes, "{address:#x} {wide}");
            assert_eq!(
                captured.byte_string_at(address),
                bytes,
                "{address:#x} {wide}"
            );
        }
        // Strings were among them, and wide ones under PE rules.
        assert!(strings >= 5, "{strings}");
        assert_eq!(
            captured.string_at(0x1016),
            wide.then(|| ("Shell".to_owned(), true))
        );
        assert_eq!(
            captured.string_at(0x1000),
            Some(("start".to_owned(), false))
        );
        assert_eq!(
            captured.string_at(0x9001),
            Some(("second section".to_owned(), false))
        );
    }
}

#[test]
fn a_captured_string_section_that_cannot_be_read_marks_its_capture() {
    use crate::image::input::{ImageInput, PagedSnapshot};
    use sha2::{Digest, Sha256};

    let file = b"\0first\0\0second\0".to_vec();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-string-sections-changed-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::write(&path, &file).unwrap();
    let capture = |path: &std::path::Path| {
        let pages = PagedSnapshot::capture(
            std::fs::File::open(path).unwrap(),
            file.len() as u64,
            &format!("{:x}", Sha256::digest(&file)),
            1,
        )
        .unwrap();
        StringSections {
            captured: vec![(0x1000, 0, file.len())],
            capture: ImageInput::from_paged(pages).capture_reader(),
            ..StringSections::default()
        }
    };
    let failure = |sections: &StringSections| {
        let capture = sections.capture.as_ref().unwrap();
        capture.failure().map(str::to_owned)
    };
    let intact = capture(&path);
    assert_eq!(intact.string_at(0x1001), Some(("first".to_owned(), false)));
    assert_eq!(failure(&intact), None);
    // An address outside every section is no read at all.
    assert_eq!(intact.string_at(0x2000), None);
    assert_eq!(failure(&intact), None);

    // The file changes after its verification and before the page is read:
    // the lookup has no answer, and its capture is marked as failed, which
    // is what keeps a sweep from recording text rendered without the string.
    let changed = capture(&path);
    let mut other = file.clone();
    other[8] = b'S';
    std::fs::write(&path, &other).unwrap();
    assert_eq!(changed.string_at(0x1001), None);
    let cause = failure(&changed).expect("the capture is marked");
    assert!(
        cause.contains("changed after its SHA-256 verification"),
        "{cause}"
    );
    // The other capture holds the page and keeps its verified bytes; one
    // capture's failure is not another's.
    assert_eq!(intact.string_at(0x1008), Some(("second".to_owned(), false)));
    assert_eq!(failure(&intact), None);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn an_elf_thread_local_symbol_names_no_address() {
    // STT_TLS values are offsets into the TLS template (ELF gABI), so a
    // constant argument equal to one is no pointer to the variable.
    assert!(!data_symbol(false, "tls", false));
    assert!(data_symbol(false, "object", false));
    assert!(!data_symbol(false, "function", true));
    // Mach-O: a section-defined symbol outside code is data.
    assert!(data_symbol(true, "section_defined", false));
    assert!(!data_symbol(true, "section_defined", true));
}

#[test]
fn an_internal_linkage_itanium_name_is_demangled() {
    // `_ZL12sUpdaterName`: `L` marks a file-local entity, 12 is the length
    // of `sUpdaterName`. Mach-O adds one leading underscore.
    assert_eq!(display_name("__ZL12sUpdaterName", "macho"), "sUpdaterName");
}

#[test]
fn a_dyld_cross_image_target_prints_under_its_symbol() {
    // `dyld_code::resolve_target` names a selector stub
    // `libobjc.A.dylib!_objc_msgSend$count`; the call is the stub's.
    assert_eq!(
        display_name("libobjc.A.dylib!_objc_msgSend$count", "macho"),
        "objc_msgSend_count"
    );
    // Other cross-image targets keep their image.
    assert_eq!(
        display_name("libsystem_kernel.dylib!_read", "macho"),
        "libsystem_kernel_dylib__read"
    );
    // Only Mach-O views use the form.
    assert_eq!(display_name("a!b", "elf"), "a_b");
}

/// Lists what `crate::libid` identifies in stored binaries, for the
/// precision checks in `benchmarks/results/names-batch7`: run with
/// `ZWORD_LIBID_STORE=<store> ZWORD_LIBID_BINARIES=<id>[,<id>...]` and
/// `--ignored --nocapture`. Each line is `<binary> <address> <name> <rule>`.
#[test]
#[ignore = "reads stored binaries named by environment variables"]
fn list_identified_routines() {
    let (Ok(store), Ok(binaries)) = (
        std::env::var("ZWORD_LIBID_STORE"),
        std::env::var("ZWORD_LIBID_BINARIES"),
    ) else {
        return;
    };
    for id in binaries.split(',').filter(|id| !id.is_empty()) {
        let names = for_binary(Path::new(&store), id, None);
        for (address, name, rule) in names.identified() {
            println!("libid {id} 0x{address:x} {name} {rule}");
        }
        println!("libid {id} total {}", names.identified().len());
    }
}

/// Constant data answers a little-endian value at the width asked, inside
/// a kept section only, and never a value that is an address of the image.
#[test]
fn constant_data_answers_only_what_no_rule_reads_as_an_address() {
    let data = ConstantData {
        blocks: vec![(
            0x2a_8840,
            vec![
                0x00, 0x01, 0x00, 0x04, 0x44, 0x33, 0x22, 0x11, // 0x1122334404000100
                0x50, 0x88, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x2a8850: in the image
                0x07, 0x00, 0x00, 0x00, // 7
            ],
        )],
        image: vec![(0, 0x42_0000)],
    };
    assert_eq!(data.value(0x2a_8840, 64), Some(0x1122_3344_0400_0100));
    assert_eq!(data.value(0x2a_8840, 32), Some(0x0400_0100));
    assert_eq!(data.value(0x2a_8840, 16), Some(0x0100));
    assert_eq!(data.value(0x2a_8841, 8), Some(1));
    // Below the lowest address a literal rule reads: a number.
    assert_eq!(data.value(0x2a_8850, 32), Some(7));
    // An address of the image is not answered, at any width: a narrow
    // value widened to 64 bits is a constant the names layer may read too.
    assert_eq!(data.value(0x2a_8848, 64), None);
    assert_eq!(data.value(0x2a_8848, 32), None);
    assert_eq!(data.value(0x2a_8848, 16), None);
    // Outside the section, across its end, and at another width.
    assert_eq!(data.value(0x2a_883f, 8), None);
    assert_eq!(data.value(0x2a_8852, 32), None);
    assert_eq!(data.value(0x2a_8854, 8), None);
    assert_eq!(data.value(0x2a_8840, 128), None);
    assert_eq!(ConstantData::default().value(0x2a_8840, 32), None);
}

#[test]
fn native_aot_generic_owner_recovers_void_and_noreturn_nonvoid() {
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{
        block, constant, function, instruction, straight_line, write,
    };
    use crate::decompile::{pipeline, profile, ssa_build};
    use crate::ir::{ControlTarget, Effect, LiftStatus};

    // Generic owner name "T`1" is rejected by simple_owner (table.managed = None),
    // but generation 5 still recovers return contracts from ReadyToRun metadata:
    // 0x9000 returns System.Void and 0x9008 returns TypeReference T`1 (NonVoid).
    let mut elf = managed_fixture();
    elf[0x30c..0x310].copy_from_slice(b"\x06T`1");
    // Method 0x9008 signature at 0x378: return handle (0x08 << 7 | 0x3d) = 0x43d -> (0x43d << 2) | 1 = 0x10f5.
    elf[0x37a..0x37c].copy_from_slice(&[0xf5, 0x10]);
    let bytes: Arc<[u8]> = Arc::from(elf);
    let image = Image::open_snapshot_bytes(Path::new("managed-gen"), Arc::clone(&bytes)).unwrap();
    let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));

    // 0x9000 writes rax = 9 before ret; System.Void must discard the leftover return.
    let mut ir_void = straight_line(vec![
        instruction(0x9000, LiftStatus::Exact, vec![write("rax", constant(9))]),
        instruction(
            0x9005,
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    ir_void.entry = 0x9000;
    ir_void.blocks[0].start = 0x9000;
    let out_void = pipeline::native(
        ir_void,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &names,
    );
    let txt_void = text(&out_void);
    assert!(
        txt_void.contains("void sub_9000()") && !txt_void.contains("return 9"),
        "{txt_void}"
    );

    // 0x9008 ends in a noreturn call; TypeReference return must render non-void header.
    let mut ir_throw = function(vec![block(
        0x9008,
        &[],
        vec![Effect::Call {
            target: ControlTarget::Direct { address: 0x8800 },
        }],
    )]);
    ir_throw.entry = 0x9008;
    let out_throw = pipeline::native(
        ir_throw,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &names,
    );
    let txt_throw = text(&out_throw);
    assert!(txt_throw.contains("uint64_t sub_9008()"), "{txt_throw}");
}

#[test]
fn native_aot_single_register_return_clears_rdx_partial() {
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{constant, instruction, straight_line, write};
    use crate::decompile::{DecompilationStatus, pipeline, profile, ssa_build};
    use crate::ir::{Effect, LiftStatus};

    // Generic owner "T`1" with method 0x9000 returning System.Object (single integer register).
    let mut elf = managed_fixture();
    elf[0x30c..0x310].copy_from_slice(b"\x06T`1");
    elf[0x328..0x32f].copy_from_slice(b"\x0cObject");
    let bytes: Arc<[u8]> = Arc::from(elf);
    let image = Image::open_snapshot_bytes(Path::new("managed-obj"), Arc::clone(&bytes)).unwrap();
    let names = CalleeNames::build_with_tables(&image, Some(CalleeTables::Compact(&bytes)));

    // Write rax = 7 and an unused value rdx = 9 (explicit destination `mov edx, 9`).
    let mut i0 = instruction(0x9000, LiftStatus::Exact, vec![write("rax", constant(7))]);
    i0.bytes = "b807000000".into();
    let mut i1 = instruction(0x9005, LiftStatus::Exact, vec![write("rdx", constant(9))]);
    i1.bytes = "ba09000000".into();
    let mut i2 = instruction(
        0x900a,
        LiftStatus::Exact,
        vec![Effect::Return { stack_pop_bytes: 0 }],
    );
    i2.bytes = "c3".into();
    let mut ir = straight_line(vec![i0, i1, i2]);
    ir.entry = 0x9000;
    ir.blocks[0].start = 0x9000;
    let out = pipeline::native(
        ir,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &names,
    );
    let rendered = text(&out);
    assert_eq!(
        out.decompilation.status,
        DecompilationStatus::Complete,
        "{rendered}"
    );
    assert!(
        rendered.contains("return 7") && !rendered.contains("left in rdx"),
        "{rendered}"
    );
}

#[test]
fn go_return_contracts_recover_void_nonvoid_and_caller_cascade() {
    use crate::decompile::emit::tests::{side, text};
    use crate::decompile::ssa_build::tests::{constant, instruction, straight_line, write};
    use crate::decompile::{pipeline, profile, ssa_build};
    use crate::go_pclntab::GoReturn;
    use crate::ir::{ControlTarget, Effect, LiftStatus};

    struct GoMeta;
    impl CalleeSource for GoMeta {
        fn name(&self, address: u64) -> Option<String> {
            match address {
                0x1000 => Some("pkg.VoidFn".to_owned()),
                0x2000 => Some("pkg.IdFn".to_owned()),
                0x3000 => Some("pkg.CallerFn".to_owned()),
                _ => None,
            }
        }
        fn go_return(&self, address: u64) -> Option<GoReturn> {
            match address {
                0x1000 => Some(GoReturn::Void),
                0x2000 => Some(GoReturn::NonVoid),
                _ => None,
            }
        }
    }

    // 1. GoReturn::Void discards leftover rax = 7.
    let mut ir_void = straight_line(vec![
        instruction(0x1000, LiftStatus::Exact, vec![write("rax", constant(7))]),
        instruction(
            0x1005,
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    ir_void.entry = 0x1000;
    ir_void.blocks[0].start = 0x1000;
    let out_void = pipeline::native(
        ir_void,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &GoMeta,
    );
    let txt_void = text(&out_void);
    assert!(
        txt_void.contains("void sub_1000()") && !txt_void.contains("return 7"),
        "{txt_void}"
    );

    // 2. GoReturn::NonVoid on identity `ret` (Returns::Nothing) renders non-void header.
    let mut ir_id = straight_line(vec![instruction(
        0x2000,
        LiftStatus::Exact,
        vec![Effect::Return { stack_pop_bytes: 0 }],
    )]);
    ir_id.entry = 0x2000;
    ir_id.blocks[0].start = 0x2000;
    let out_id = pipeline::native(
        ir_id,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &GoMeta,
    );
    let txt_id = text(&out_id);
    assert!(txt_id.contains("uint64_t sub_2000()"), "{txt_id}");

    // 3. Caller of GoReturn::Void forgets leftover rax from the void call.
    let mut ir_caller = straight_line(vec![
        instruction(
            0x3000,
            LiftStatus::Exact,
            vec![Effect::Call {
                target: ControlTarget::Direct { address: 0x1000 },
            }],
        ),
        instruction(
            0x3005,
            LiftStatus::Exact,
            vec![Effect::Return { stack_pop_bytes: 0 }],
        ),
    ]);
    ir_caller.entry = 0x3000;
    ir_caller.blocks[0].start = 0x3000;
    let out_caller = pipeline::native(
        ir_caller,
        Some(side("elf", "x86_64")),
        profile::current(),
        &ssa_build::BuildOptions::default(),
        &GoMeta,
    );
    let txt_caller = text(&out_caller);
    assert!(
        txt_caller.contains("void sub_3000()") && !txt_caller.contains("return "),
        "{txt_caller}"
    );
}
#[test]
fn profile_callees_answer_as_the_names_of_the_same_rows() {
    let image = Image::open_snapshot_bytes(
        Path::new("symbols.elf"),
        crate::strings::fixtures::elf64_code(&[0xc3]).into(),
    )
    .unwrap();
    let row = |address: u64, source, raw: &str| (address, source, raw.to_owned(), None);
    let stub = |address: u64, raw: &str| row(address, NameSource::ImportStub, raw);
    let contract = |raw: &str| ObjcArcRegister::from_symbol(raw).unwrap();
    const LIBSYSTEM: &str = darwin_stack_check::LIBSYSTEM;
    const CHKSTK: &str = darwin_stack_check::SYMBOL;
    // Verified ARC stubs and stack-check slots, and the rows that decide
    // whether the names keep them.
    let rows = || Builder {
        format: "macho".to_owned(),
        candidates: vec![
            // Kept: the stub is the only row.
            stub(0x1000, "_objc_release_x1"),
            // A defined symbol, local or not, or Go's table outranks it.
            stub(0x1010, "_objc_retain_x2"),
            row(0x1010, NameSource::Symbol, "_objc_retain_x2"),
            stub(0x1020, "_objc_retain_x2"),
            row(0x1020, NameSource::LocalSymbol, "_helper"),
            stub(0x1030, "_objc_retain_x2"),
            row(0x1030, NameSource::GoRuntime, "runtime.helper"),
            // Metadata ranks below the stub: kept.
            row(0x1040, NameSource::ObjcMetadata, "-[A b]"),
            stub(0x1040, "_objc_retain_x3"),
            // Two stub rows: the smaller spelling is kept, and it is
            // another entry than the one verified.
            stub(0x1050, "_objc_retain_x4"),
            stub(0x1050, "_objc_release_x4"),
            // The verified entry is the smaller spelling: kept.
            stub(0x1060, "_objc_retain_x5"),
            stub(0x1060, "_objc_retain_x6"),
            // No verified contract.
            stub(0x1070, "_objc_retain_x7"),
        ],
        objc_arc_registers: HashMap::from([
            (0x1000, contract("_objc_release_x1")),
            (0x1010, contract("_objc_retain_x2")),
            (0x1020, contract("_objc_retain_x2")),
            (0x1030, contract("_objc_retain_x2")),
            (0x1040, contract("_objc_retain_x3")),
            (0x1050, contract("_objc_retain_x4")),
            (0x1060, contract("_objc_retain_x5")),
            // A contract without a row at its address.
            (0x1080, contract("_objc_retain_x8")),
        ]),
        slots: vec![
            (0x9000, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (0x9008, CHKSTK.to_owned(), None),
            (0x9008, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (0x9010, "_other".to_owned(), None),
            (0x9010, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
            (
                0x9018,
                CHKSTK.to_owned(),
                Some("/usr/lib/libOther.dylib".to_owned()),
            ),
            (0x9028, CHKSTK.to_owned(), Some(LIBSYSTEM.to_owned())),
        ],
        darwin_stack_checks: BTreeSet::from([0x9000, 0x9008, 0x9010, 0x9018, 0x9020]),
        ..Builder::default()
    };
    let names = rows().finish(&image);
    DISPLAYED.with(|count| count.set(0));
    let selection = rows().profile_callees();
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    let kept: Vec<u64> = (0x1000..0x1090)
        .step_by(0x10)
        .filter(|&address| {
            let answer = selection.objc_arc_register(address);
            assert_eq!(answer, names.objc_arc_register(address), "{address:#x}");
            answer.is_some()
        })
        .collect();
    assert_eq!(kept, [0x1000, 0x1040, 0x1060]);
    let checks: Vec<u64> = (0x9000..0x9030)
        .step_by(8)
        .filter(|&slot| {
            let answer = selection.darwin_stack_check_slot(slot);
            assert_eq!(answer, names.darwin_stack_check_slot(slot), "{slot:#x}");
            answer
        })
        .collect();
    assert_eq!(checks, [0x9000, 0x9008, 0x9020]);
}

#[test]
fn a_stored_macho_graph_selects_its_profile_without_printing_a_name() {
    use crate::decompile::{pipeline, profile};

    let root = crate::strings::fixtures::Scratch::new("profile-callees");
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/macho_catch/lld-arm64-catch"),
    )
    .unwrap();
    let binary_id = crate::strings::import_fixture(&root.0, &bytes);
    // A Mach-O AArch64 graph with a call: its profile reads the callees.
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.call_targets = vec![graph.entry + 0x40];
    assert!(profile::has_macho_callee_candidates(&graph));
    DISPLAYED.with(|count| count.set(0));
    let selected = pipeline::current_profile_for_pinned_graph(&root.0, &binary_id, &graph);
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    // Only what the selection asks is read: the graph has a call but no
    // stack-check call, and the image verifies no ARC stub.
    let selection = for_profile(&root.0, &binary_id);
    assert_eq!(selection.objc_arc_register(graph.call_targets[0]), None);
    let ProfileSource::Parts { parts, .. } = &selection else {
        panic!("the names were built");
    };
    assert_eq!(parts.arc_stubs.get(), Some(&false));
    assert_eq!(parts.stack_checks.get(), None);
    assert!(parts.kept.get().is_none());
    assert_eq!(DISPLAYED.with(|count| count.get()), 0);
    // The image has names to print, and they select the same profile.
    let names = for_binary(&root.0, &binary_id, None);
    assert_ne!(DISPLAYED.with(|count| count.get()), 0);
    assert_eq!(
        selected,
        profile::for_graph_with_callees(profile::current(), &graph, names.as_ref())
    );
    // Once the process has the names, the selection reads them.
    assert_eq!(
        pipeline::current_profile_for_pinned_graph(&root.0, &binary_id, &graph),
        selected
    );
}
