//! Source files are text: none holds a NUL byte.
//!
//! One raw NUL inside a string literal compiles, but `git diff`, `git grep`
//! and `grep` then treat the whole file as binary and stop showing its
//! lines (issue #18: `src/decompile/callees.rs`).
//! Write the escape (`\0`, `\x00`) instead.

use std::fs;
use std::path::{Path, PathBuf};

/// Rust sources below `directory`, at any depth.
fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_rust_source_file_holds_a_nul_byte() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources = vec![root.join("build.rs")];
    for directory in ["src", "tests", "examples"] {
        rust_sources(&root.join(directory), &mut sources);
    }
    assert!(sources.len() > 100, "only {} sources found", sources.len());
    let mut with_nul = Vec::new();
    for path in sources {
        let bytes = fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        if let Some(offset) = bytes.iter().position(|&byte| byte == 0) {
            let line = bytes[..offset]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count()
                + 1;
            with_nul.push(format!("{}:{line}", path.display()));
        }
    }
    assert!(
        with_nul.is_empty(),
        "raw NUL bytes (write \0 or \x00 instead): {with_nul:?}"
    );
}
