//! Calls that do not return, and calls that end a function (issue #24).
//!
//! The fixtures under `tests/fixtures/noreturn` are built from the issue's
//! reproduction (`noreturn_chain.c`: `die_oom` calls `die_msg` calls `leave`
//! calls `exit`) and from `unproven.c`, whose callee ends in a call through a
//! pointer and so cannot be proven. In both the call is the last instruction
//! of its function and the next function follows. Before the fix the
//! pseudocode ran on into that function and the row was `complete`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const FUNCTION_END: &str = "__function_end(); /* the call does not return here, or control continues outside this function */";
const NO_FALLTHROUGH: &str = "__no_fallthrough(); /* inferred after call */";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/noreturn")
        .join(name)
}

fn zword(scratch: &fixtures::Scratch, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .output()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> Value {
    let path = fixture(file);
    let answer = zword(scratch, &["decompile", path.to_str().unwrap(), function]);
    serde_json::from_str(&answer).expect("JSON output")
}

/// The warnings of the stored graph of the function a decompile answered.
fn graph_warnings(scratch: &fixtures::Scratch, answer: &Value) -> Vec<String> {
    let graph = zword(
        scratch,
        &[
            "read",
            answer["binary_id"].as_str().unwrap(),
            answer["address"].as_str().unwrap(),
            "--artifact-id",
            answer["decompilation"]["graph_artifact_id"]
                .as_str()
                .unwrap(),
        ],
    );
    let graph: Value = serde_json::from_str(&graph).expect("JSON output");
    graph["warnings"]
        .as_array()
        .expect("graph warnings")
        .iter()
        .map(|warning| warning.as_str().unwrap().to_owned())
        .collect()
}

fn text(answer: &Value) -> &str {
    answer["pseudocode"].as_str().expect("pseudocode")
}

/// The text ends the path after `call` with `statement` and prints nothing
/// of the function that follows.
fn assert_ends_after(answer: &Value, call: &str, statement: &str) {
    let text = text(answer);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with(call))
        .unwrap_or_else(|| panic!("no call of {call}:\n{text}"));
    assert_eq!(lines[at + 1], statement, "{text}");
    assert_eq!(lines[at + 2], "}", "{text}");
    assert!(
        !text.contains("unrelated_next") && !text.contains(" puts("),
        "the next function's code is shown:\n{text}"
    );
}

/// The chain of the issue, three calls deep before `exit`: the caller's path
/// ends at the call, the function is complete, and the graph says why.
#[test]
fn a_chain_of_calls_that_do_not_return_is_proven() {
    for (file, callee) in [
        ("chain-gcc-O2.x64", "die_oom"),
        ("chain-clang-O2.x64", "die_oom"),
        ("chain-clang-O2.a64", "die_oom"),
    ] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let answer = decompile(&scratch, file, "xmalloc_like");
        assert_eq!(answer["status"], "complete", "{file}: {answer}");
        assert_eq!(answer["graph"]["status"], "complete", "{file}: {answer}");
        assert_ends_after(&answer, callee, NO_FALLTHROUGH);
        let warnings = graph_warnings(&scratch, &answer);
        assert!(
            warnings.iter().any(|warning| {
                warning.starts_with("noreturn: call at 0x")
                    && warning.contains(": every path of the ")
                    && warning.ends_with(
                        " instructions reachable from it ends in a call that does not return",
                    )
            }),
            "{file}: {warnings:?}"
        );
        // Each link of the chain ends in its own call.
        for (function, call) in [
            ("die_oom", "die_msg"),
            ("die_msg", "leave"),
            ("leave", "exit"),
        ] {
            let link = decompile(&scratch, file, function);
            assert_eq!(link["status"], "complete", "{file} {function}: {link}");
            assert_ends_after(&link, call, NO_FALLTHROUGH);
        }
    }
}

/// Without symbols the same holds: the unwind rows bound the functions.
#[test]
fn the_chain_is_proven_without_symbols() {
    let scratch = fixtures::Scratch::new("noreturn-stripped");
    let named = decompile(&scratch, "chain-gcc-O2.x64", "xmalloc_like");
    let address = named["address"].as_str().unwrap();
    let answer = decompile(&scratch, "chain-gcc-O2-stripped.x64", address);
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_ends_after(&answer, "sub_", NO_FALLTHROUGH);
}

/// A callee that is not proven: the path ends at the function's end with a
/// statement that says what is not known, the function is partial, and the
/// answer names the reason. Nothing of the next function is shown.
#[test]
fn an_unproven_call_at_the_end_of_a_function_ends_the_path_and_is_partial() {
    for file in ["unproven-gcc-O2.x64", "unproven-clang-O2.a64"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let answer = decompile(&scratch, file, "checked_alloc");
        assert_eq!(answer["status"], "partial", "{file}: {answer}");
        assert_eq!(answer["graph"]["status"], "partial", "{file}: {answer}");
        assert_eq!(
            answer["partial"],
            serde_json::json!(["decompilation"]),
            "{file}"
        );
        let reason = &answer["partial_reasons"]["decompilation"]["reasons"][0];
        assert_eq!(reason["reason"], "function_end", "{file}: {answer}");
        assert_eq!(reason["paths"], 1, "{file}: {answer}");
        assert_eq!(
            answer["decompilation"]["function_end"]["paths"], 1,
            "{file}"
        );
        assert_ends_after(&answer, "stop(3)", FUNCTION_END);
        let warnings = graph_warnings(&scratch, &answer);
        assert!(
            warnings.iter().any(|warning| {
                warning.starts_with("function end: call at 0x")
                    && warning.contains(": a declared function starts at 0x")
                    && warning.ends_with(
                        ", after it; the call does not return here, or control continues \
                         outside this function",
                    )
            }),
            "{file}: {warnings:?}"
        );
        // `stop` itself ends in a call through a pointer, at its own end.
        let stop = decompile(&scratch, file, "stop");
        assert_eq!(stop["status"], "partial", "{file}: {stop}");
        assert!(text(&stop).contains(FUNCTION_END), "{file}: {stop}");
        assert!(!text(&stop).contains("malloc"), "{file}: {stop}");
    }
    // Without symbols, by the unwind rows.
    let scratch = fixtures::Scratch::new("noreturn-unproven-stripped");
    let named = decompile(&scratch, "unproven-gcc-O2.x64", "checked_alloc");
    let address = named["address"].as_str().unwrap();
    let answer = decompile(&scratch, "unproven-gcc-O2-stripped.x64", address);
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_ends_after(&answer, "sub_", FUNCTION_END);
}

/// A whole-image sweep gives the same rows: the proven caller complete, the
/// unproven one partial, neither with the next function's code.
#[test]
fn sweep_rows_carry_the_same_statuses() {
    use base64::Engine as _;
    for (file, function, status, statement) in [
        (
            "chain-gcc-O2.x64",
            "xmalloc_like",
            "complete",
            NO_FALLTHROUGH,
        ),
        (
            "chain-clang-O2.a64",
            "xmalloc_like",
            "complete",
            NO_FALLTHROUGH,
        ),
        (
            "unproven-gcc-O2.x64",
            "checked_alloc",
            "partial",
            FUNCTION_END,
        ),
        (
            "unproven-clang-O2.a64",
            "checked_alloc",
            "partial",
            FUNCTION_END,
        ),
    ] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-sweep-{file}"));
        let address = decompile(&scratch, file, function)["address"]
            .as_str()
            .unwrap()
            .to_owned();
        let export = scratch.0.join("export.tsv");
        zword(
            &scratch,
            &[
                "sweep-export",
                fixture(file).to_str().unwrap(),
                "--output",
                export.to_str().unwrap(),
                "--workers",
                "1",
            ],
        );
        let rows = std::fs::read_to_string(&export).unwrap();
        let row: Vec<&str> = rows
            .lines()
            .map(|line| line.split('\t').collect::<Vec<_>>())
            .find(|row| row[0] == address)
            .unwrap_or_else(|| panic!("{file}: no row for {address}"));
        assert_eq!(row[1], status, "{file}");
        let text = base64::engine::general_purpose::STANDARD
            .decode(row[2])
            .unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains(statement), "{file}:\n{text}");
        assert!(!text.contains("unrelated_next"), "{file}:\n{text}");
    }
}
