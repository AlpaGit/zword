//! Universal Mach-O files through the `zword` binary: the default slice,
//! an explicitly named slice, the arm64e.x1 slice zword does not analyze,
//! and the exit status of a command that produced nothing.
//!
//! `fixtures/universal/x1-universal.macho` has the slices of macOS 27
//! `/bin/ls`: x86_64 (0), arm64e (1) and arm64e.x1 (2, cpu_subtype
//! 0x8000000c). Its functions `_add_one`, `_twice` and `_main` are at
//! 0x100000388, 0x100000390 and 0x1000003a8 in the arm64 slices, from
//! `llvm-objdump-18 -d` and `llvm-nm-18` (fixtures/universal/README.md).

use std::{path::Path, process::Command};

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const UNIVERSAL: &[u8] = include_bytes!("fixtures/universal/x1-universal.macho");

/// Run one command against `store`: its exit success and the last JSON
/// document it printed (sweep commands print progress lines first).
fn zword(store: &Path, args: &[&str]) -> (bool, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last = stdout.lines().last().unwrap_or_default();
    let value = serde_json::from_str(last).unwrap_or_else(|error| {
        panic!(
            "{args:?} printed invalid JSON ({error}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), value)
}

fn ok(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(success, "{args:?} failed: {value}");
    value
}

/// A command that must exit non-zero; returns what it printed.
fn refused(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(!success, "{args:?} succeeded: {value}");
    value
}

fn slice<'a>(selection: &'a Value, index: u64) -> &'a Value {
    selection["slices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["index"] == index)
        .unwrap_or_else(|| panic!("slice {index} missing from {selection}"))
}

#[test]
fn a_universal_binary_is_swept_through_its_default_slice() {
    let scratch = fixtures::Scratch::new("universal-sweep");
    let path = fixtures::write(&scratch.0, UNIVERSAL);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let output = scratch.0.join("functions.tsv");
    let export = ok(
        &store,
        &[
            "sweep-export",
            path,
            "--output",
            output.to_str().unwrap(),
            "--workers",
            "1",
        ],
    );
    let selection = &export["image_selection"];
    assert_eq!(selection["container"], "universal_macho", "{export}");
    assert_eq!(selection["selected_by"], "default");
    assert_eq!(selection["slice_index"], 1);
    assert_eq!(selection["architecture"], "arm64e");
    assert_eq!(selection["slice_count"], 3);
    assert_eq!(selection["binary_id"], export["binary_id"]);
    assert_eq!(slice(selection, 1)["analyzable"], "yes");
    assert_eq!(slice(selection, 0)["architecture"], "x86_64");
    assert_eq!(slice(selection, 0)["analyzable"], "not_checked");
    // The slice zword does not analyze is listed with its reason, without
    // being opened.
    let x1 = slice(selection, 2);
    assert_eq!(x1["architecture"], "arm64e.x1");
    assert_eq!(x1["cpu_subtype"], "0x8000000c");
    assert_eq!(x1["analyzable"], "no");
    assert!(
        x1["reason"].as_str().unwrap().contains("not supported yet"),
        "{x1}"
    );
    assert!(
        selection["choose_another"]
            .as_str()
            .unwrap()
            .contains("macho-slice-select")
    );
    assert_ne!(export["status"], "failed", "{export}");
    assert!(export["candidate_count"].as_u64().unwrap() >= 3, "{export}");
    assert!(export["exported"].as_u64().unwrap() >= 3, "{export}");
    let rows = std::fs::read_to_string(&output).unwrap();
    for start in ["0x100000388", "0x100000390", "0x1000003a8"] {
        assert!(rows.contains(start), "{start} missing from\n{rows}");
    }

    // sweep-prepare given the same path names the same slice and sweep.
    let prepared = ok(&store, &["sweep-prepare", path]);
    assert_eq!(prepared["binary_id"], export["binary_id"]);
    assert_eq!(prepared["sweep_id"], export["sweep_id"]);
    assert_eq!(prepared["image_selection"]["architecture"], "arm64e");
    // functions finds the slice's sweep from the container's path.
    let found = ok(&store, &["functions", path, "--address", "0x100000390"]);
    assert_eq!(found["binary_id"], export["binary_id"], "{found}");
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["image_selection"]["slice_index"], 1);
}

#[test]
fn one_call_commands_take_the_default_or_the_named_slice() {
    let scratch = fixtures::Scratch::new("universal-onecall");
    let path = fixtures::write(&scratch.0, UNIVERSAL);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");

    let default = ok(
        &store,
        &["decompile", path, "0x100000390", "--detail", "full"],
    );
    assert_eq!(default["image_selection"]["architecture"], "arm64e");
    assert_eq!(default["image_selection"]["selected_by"], "default");
    assert!(
        default["pseudocode"].as_str().unwrap().contains("add_one"),
        "{default}"
    );
    // The input record names the container the path was imported as.
    let container = default["image_selection"]["container_binary_id"].clone();
    assert_eq!(default["input"]["binary_id"], container, "{default}");
    assert_ne!(default["binary_id"], container);

    let x86 = ok(&store, &["find-function", path, "--image", "0", "_main"]);
    assert_eq!(x86["image_selection"]["architecture"], "x86_64", "{x86}");
    assert_eq!(x86["image_selection"]["selected_by"], "request");
    assert_eq!(x86["image_selection"]["requested"], "0");

    // The container's binary ID selects the same default slice.
    let by_id = ok(
        &store,
        &["find-function", container.as_str().unwrap(), "_twice"],
    );
    assert_eq!(by_id["binary_id"], default["binary_id"], "{by_id}");

    // A named arm64e.x1 slice is an explicit unsupported answer that names
    // the slice, the reason and the slices to use instead.
    for args in [
        vec!["decompile", path, "--image", "arm64e.x1", "_main"],
        vec!["macho-slice-select", container.as_str().unwrap(), "2"],
    ] {
        let reply = refused(&store, &args);
        assert_eq!(reply["status"], "unsupported", "{args:?}: {reply}");
        let message = reply["message"].as_str().unwrap();
        assert!(message.contains("arm64e.x1"), "{message}");
        assert!(message.contains("universal slice 2"), "{message}");
        assert!(message.contains("0x8000000c"), "{message}");
    }
    let reply = refused(
        &store,
        &["decompile", path, "--image", "arm64e.x1", "_main"],
    );
    assert!(
        reply["message"].as_str().unwrap().contains("1: arm64e"),
        "{reply}"
    );
    // A name no slice has lists the slices.
    let missing = refused(&store, &["decompile", path, "--image", "ppc", "_main"]);
    assert!(
        missing["message"]
            .as_str()
            .unwrap()
            .contains("0: x86_64, 1: arm64e, 2: arm64e.x1"),
        "{missing}"
    );
}

#[test]
fn a_thin_arm64e_x1_image_is_unsupported_and_its_sweep_exits_non_zero() {
    let scratch = fixtures::Scratch::new("universal-thin-x1");
    // The x1 slice of the fixture as a thin file (lipo -thin arm64e.x1):
    // its fat entry gives offset and size, big-endian.
    let entry = 8 + 2 * 20;
    let word = |at: usize| u32::from_be_bytes(UNIVERSAL[at..at + 4].try_into().unwrap()) as usize;
    assert_eq!(word(entry + 4), 0x8000_000c);
    let (offset, size) = (word(entry + 8), word(entry + 12));
    let thin = fixtures::write(&scratch.0, &UNIVERSAL[offset..offset + size]);
    let thin = thin.to_str().unwrap();
    let store = scratch.0.join("store");

    let decompiled = refused(&store, &["decompile", thin, "0x100000390"]);
    assert_eq!(decompiled["status"], "unsupported", "{decompiled}");
    let prepared = refused(&store, &["sweep-prepare", thin]);
    assert_eq!(prepared["status"], "unsupported", "{prepared}");
    assert_eq!(prepared["discovery_status"], "unsupported");
    assert_eq!(prepared["candidate_count"], 0);
    assert!(
        prepared["message"].as_str().unwrap().contains("arm64e.x1"),
        "{prepared}"
    );
    let output = scratch.0.join("x1.tsv");
    let export = refused(
        &store,
        &["sweep-export", thin, "--output", output.to_str().unwrap()],
    );
    assert_eq!(export["status"], "unsupported", "{export}");
    assert_eq!(export["candidate_count"], 0);
    assert!(export["exported"].is_null(), "{export}");
    let found = refused(&store, &["functions", thin]);
    assert_eq!(found["status"], "unsupported", "{found}");
    assert_eq!(found["total"], 0);
}

#[test]
fn a_sweep_whose_discovery_failed_exits_non_zero_with_status_failed() {
    let scratch = fixtures::Scratch::new("universal-failed-discovery");
    // An ELF identification and nothing after it: discovery cannot parse
    // the image, and that is a failure, not an unsupported input.
    let mut truncated = b"\x7fELF\x02\x01\x01".to_vec();
    truncated.resize(40, 0);
    let path = fixtures::write(&scratch.0, &truncated);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let prepared = refused(&store, &["sweep-prepare", path]);
    assert_eq!(prepared["status"], "failed", "{prepared}");
    assert_eq!(prepared["discovery_status"], "failed");
    assert_eq!(prepared["candidate_count"], 0);
    assert!(
        prepared["message"]
            .as_str()
            .unwrap()
            .starts_with("discovery failed and found no function candidates"),
        "{prepared}"
    );
    let output = scratch.0.join("failed.tsv");
    let export = refused(
        &store,
        &["sweep-export", path, "--output", output.to_str().unwrap()],
    );
    assert_eq!(export["status"], "failed", "{export}");
    assert!(!output.exists());
    let sweep_id = prepared["sweep_id"].as_str().unwrap();
    let run = refused(&store, &["sweep-run", path, sweep_id]);
    assert_eq!(run["status"], "failed", "{run}");
    let all = refused(&store, &["sweep-run", path, sweep_id, "--all"]);
    assert_eq!(all["status"], "failed", "{all}");
    let found = refused(&store, &["functions", path]);
    assert_eq!(found["status"], "failed", "{found}");
}
