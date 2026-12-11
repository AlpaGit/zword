//! The `ZWORD_BENCH_*` environment switches exist only in a build with the
//! `bench-switches` Cargo feature (`SECURITY.md`, "The command-line tool is
//! not confined"). Without it no executable reads one, and none holds a
//! switch name.

use std::ffi::OsString;
use std::fs;

/// The start of every switch name.
const PREFIX: &[u8] = b"ZWORD_BENCH_";

/// Every executable of the package, as Cargo built it for this test run.
const EXECUTABLES: [(&str, &str); 6] = [
    ("zword", env!("CARGO_BIN_EXE_zword")),
    ("zword-bench", env!("CARGO_BIN_EXE_zword-bench")),
    ("zword-capsule", env!("CARGO_BIN_EXE_zword-capsule")),
    ("zword-mcp", env!("CARGO_BIN_EXE_zword-mcp")),
    ("zword-protogen", env!("CARGO_BIN_EXE_zword-protogen")),
    ("zword-release", env!("CARGO_BIN_EXE_zword-release")),
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// A variable that is set in the environment of this test, read the way
/// every switch is read.
fn read_through_the_gate() -> (Option<OsString>, Option<OsString>) {
    let set = std::env::var_os("PATH");
    assert!(set.is_some(), "the test needs PATH in its environment");
    (zword::bench_switch!("PATH"), set)
}

#[cfg(not(feature = "bench-switches"))]
#[test]
fn a_set_variable_is_not_read_without_the_feature() {
    let (seen, set) = read_through_the_gate();
    assert!(set.is_some());
    assert_eq!(seen, None);
}

#[cfg(not(feature = "bench-switches"))]
#[test]
fn no_executable_holds_a_switch_name_without_the_feature() {
    for (name, path) in EXECUTABLES {
        let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        assert!(
            !contains(&bytes, PREFIX),
            "{name} holds a ZWORD_BENCH_ name in a build without the bench-switches feature"
        );
    }
}

#[cfg(feature = "bench-switches")]
#[test]
fn a_set_variable_is_read_with_the_feature() {
    let (seen, set) = read_through_the_gate();
    assert_eq!(seen, set);
}

/// The scan above can find a name: the benchmark build of `zword` holds them.
#[cfg(feature = "bench-switches")]
#[test]
fn the_benchmark_build_holds_the_switch_names() {
    let (name, path) = EXECUTABLES[0];
    let bytes = fs::read(path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    assert!(contains(&bytes, PREFIX), "{name} holds no switch name");
    assert!(contains(&bytes, b"ZWORD_BENCH_LEGACY_PROGRESS"));
}
