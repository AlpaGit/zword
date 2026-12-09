// Changed in the AlpaGit/zword fork; see "About this fork" in README.md.
//! The CLI `decompile` accepts the image entry and a PE export, as the MCP
//! tool does (tester report L8).

use std::process::Command;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[test]
fn the_cli_decompiles_the_image_entry() {
    let scratch = fixtures::Scratch::new("cli-entry");
    let path = scratch.0.join("entry-only");
    // One `ret` at the entry (0x1000).
    std::fs::write(&path, fixtures::elf64_code(&[0xc3])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg("--entry")
        .arg(&path)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile --entry");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON output");
    assert_eq!(answer["address"], "0x1000", "{answer}");
    assert_eq!(answer["address_match"], "image_entry", "{answer}");
    // The entry's body is one `ret`. Upstream's System V float-values row
    // calls it partial, since it might return a floating-point argument it
    // received; this fork keeps its System V rendering, which shows no
    // floating-point value here and reports the function complete.
    assert_eq!(answer["status"], "complete", "{answer}");
}

#[test]
fn a_function_argument_and_entry_are_refused_together() {
    let scratch = fixtures::Scratch::new("cli-entry-conflict");
    let path = scratch.0.join("entry-only");
    std::fs::write(&path, fixtures::elf64_code(&[0xc3])).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg("0x1000")
        .arg("--entry")
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword decompile");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used"), "{stderr}");
}
