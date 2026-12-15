// Changed in the AlpaGit/zword fork. See "About this fork" in README.md.
//! The return-types layer drops a result every caller ignores. The reply and
//! the pseudocode must say so (tester report H2).
//!
//! The image is one function at the entry that calls a second one and
//! overwrites RAX and RDX on its return path, so the second function's returned
//! value is one no caller in the image can read.

use std::process::Command;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// The entry function calls `sub_1020` and discards what it leaves in RAX.
/// `sub_1020` returns 7.
fn image() -> Vec<u8> {
    let mut code = vec![0x90_u8; 0x26];
    // 0x1000: call 0x1020 (rel32 = 0x1020 - 0x1005).
    code[0] = 0xe8;
    code[1..5].copy_from_slice(&0x1b_i32.to_le_bytes());
    // 0x1005: mov eax, 0.
    code[5..10].copy_from_slice(&[0xb8, 0, 0, 0, 0]);
    // Discard the second register too. Otherwise the entry could
    // forward a still-live RDX to a caller outside the image.
    code[10..15].copy_from_slice(&[0xba, 0, 0, 0, 0]);
    code[15] = 0xc3;
    // 0x1020: mov eax, 7.
    code[0x20..0x25].copy_from_slice(&[0xb8, 7, 0, 0, 0]);
    // 0x1025: ret.
    code[0x25] = 0xc3;
    // The decoder needs real function boundaries to attribute the call.
    // Add a GNU unwind header at 0x1040 with one FDE per function.
    code.resize(0x40, 0xcc);
    code.extend([1, 0x1b, 3, 0x3b]); // PC-relative CIE, data-relative rows
    for word in [28_i32, 2, -64, 56, -32, 80, 0] {
        code.extend(word.to_le_bytes());
    }
    // zR CIE at header + 32, using signed PC-relative addresses.
    code.extend([
        20, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
    ]);
    for (offset, start, size) in [(56_i32, -64, 16), (80, -32, 6)] {
        for word in [20, offset + 4 - 32, start - offset - 8, size, 0, 0] {
            code.extend(word.to_le_bytes());
        }
    }
    code.extend([0; 4]);
    let mut elf = fixtures::elf64_code(&code);
    elf[56] = 2; // e_phnum
    let header = &mut elf[120..176];
    header[..4].copy_from_slice(&0x6474_e550_u32.to_le_bytes()); // PT_GNU_EH_FRAME
    header[4] = 4;
    for (slot, word) in header[8..]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([0x140_u64, 0x1040, 0x1040, 28, 28, 4])
    {
        *slot = word.to_le_bytes();
    }
    elf
}

/// One decompile call against a fresh store, as JSON (`text` false) or as
/// the rendered pseudocode (`text` true).
fn decompile(scratch: &fixtures::Scratch, text: bool) -> String {
    let path = scratch.0.join("ignored-result");
    std::fs::write(&path, image()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
    command
        .arg("decompile")
        .arg(&path)
        .arg("0x1020")
        .arg("--store")
        .arg(scratch.0.join("store"));
    if text {
        command.arg("--text");
    }
    let output = command.output().expect("running zword decompile");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

#[test]
fn a_dropped_return_is_disclosed_in_the_reply_and_the_text() {
    let scratch = fixtures::Scratch::new("dropped-return");
    let answer: serde_json::Value =
        serde_json::from_str(&decompile(&scratch, false)).expect("JSON output");
    let returns = &answer["decompilation"]["returns"];
    assert_eq!(returns["dropped"], true, "{answer}");
    assert_eq!(returns["type"], "void", "{answer}");
    assert_eq!(returns["source"], "callers", "{answer}");
    assert_eq!(returns["via"], serde_json::json!(["0x1000"]), "{answer}");
    assert!(
        answer["pseudocode"]
            .as_str()
            .is_some_and(|text| text.contains("void sub_1020")),
        "{answer}"
    );
    let text = decompile(&scratch, true);
    assert!(
        text.contains(
            "the return value is not shown: every call in the image (1 site) overwrites the \
             result registers before reading them"
        ),
        "{text}"
    );
}

#[test]
fn a_read_return_keeps_its_value_and_carries_no_disclosure() {
    // The entry function returns what the callee left: `call 0x1020; ret`.
    let mut code = vec![0x90_u8; 0x26];
    code[0] = 0xe8;
    code[1..5].copy_from_slice(&0x1b_i32.to_le_bytes());
    code[5] = 0xc3;
    code[0x20..0x25].copy_from_slice(&[0xb8, 7, 0, 0, 0]);
    code[0x25] = 0xc3;
    let scratch = fixtures::Scratch::new("read-return");
    let path = scratch.0.join("read-result");
    std::fs::write(&path, fixtures::elf64_code(&code)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg("0x1020")
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile");
    assert!(output.status.success());
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    let text = answer["pseudocode"].as_str().expect("pseudocode");
    // The value is kept: the function's result type and value are printed.
    assert!(text.contains("uint64_t sub_1020"), "{answer}");
    assert!(text.contains("return 7"), "{answer}");
    assert!(answer["decompilation"].get("returns").is_none(), "{answer}");
    assert!(!text.contains("the return value is not shown"), "{answer}");
}
