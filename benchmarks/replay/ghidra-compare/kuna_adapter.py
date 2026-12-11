"""Kuna adapter for the zword / Borer / Ghidra comparison (README.md, "Kuna").

Kuna (https://github.com/Noelo-Lab/kuna, Apache-2.0) is a Rust decompiler originally
ported from Ghidra. The release under test is pinned below: the GitHub release asset, its
SHA-256 (the release publishes no checksum file; the value is the GitHub asset digest,
checked again by `setup`), and the SHA-256 of the `kuna` binary inside it.

Every Kuna process runs through the same wrapper as the other three tools
(ghidra_adapter.measured: taskset to GC_CPU, the bwrap sandbox, timer.py, GNU time, the
process-tree RSS sampler), with the Kuna tree read-only at /kuna.

Specs. A release `kuna` carries its compiled SLEIGH tree and unpacks it once per user into
the cache directory on first use. A fresh sandbox home would unpack it again in every
measured process, which is an install step, not work on the binary. `setup` therefore lets
kuna unpack its own tree once (KUNA_ROOT/specs-builtin) and every measured process reads
that tree read-only through KUNA_SPECS, the override the CLI documents (docs/cli.md, "Where
kuna finds the engine and the specs"). `setup` checks that the unpacked tree is file for
file the compiled part of the release's own specs asset, and the smoke run checked that the
text is byte-identical with and without the override.

Configuration: Kuna's defaults. `decompile-project` and `decompile` with no `--mode` use
the documented `auto` policy (aggressive under 500 KiB, reliable to 2 MiB, fast from 2 MiB,
with `ctypes` on), the default serial run (no `--jobs`) and the default per-function
watchdog (10 s for an unfiltered fast export, 120 s otherwise). The `fast` configuration
(`--mode fast`, Kuna's documented latency-first preset) is measured as a second
whole-binary configuration on the inputs where `auto` does not already resolve to it, and
the speed rows take the faster of the two, as Ghidra's take the fastest of its three.
"""
import hashlib
import os
import re
from pathlib import Path

import ghidra_adapter as G

KUNA_VERSION = "1.1017"
KUNA_TAG = "v1.1017"
KUNA_COMMIT = "7b341790e20a2994dd19a4eb14525951d0406ab3"  # the commit tag v1.1017 points at
KUNA_RELEASE_PAGE = "https://github.com/Noelo-Lab/kuna/releases/tag/v1.1017"
KUNA_ASSET = "kuna-v1.1017-linux-x86_64.tar.gz"
KUNA_URL = f"https://github.com/Noelo-Lab/kuna/releases/download/{KUNA_TAG}/{KUNA_ASSET}"
KUNA_ASSET_SHA256 = "3118b06a0c1e2091d634dac51a02fe08de310d1637b4363847e92dfb6dad71fd"
KUNA_BINARY_SHA256 = "4e76c0549bb21360bc9ad0a1dd86e7f7af89a09b06824ee3b1f563c8ef08379a"
KUNA_SPECS_ASSET = "kuna-v1.1017-specs.tar.gz"
KUNA_SPECS_URL = f"https://github.com/Noelo-Lab/kuna/releases/download/{KUNA_TAG}/{KUNA_SPECS_ASSET}"
KUNA_SPECS_ASSET_SHA256 = "288405cdf3b65e1c202ff6e7adfc9d41fc8b68e1c38c33bb00671d0b0f81741a"
# The name kuna gives the tree it unpacks from the binary (derived from the tree's contents).
KUNA_BUILTIN_SPECS = "specs-d4b81d1795b39911"

# KUNA_ROOT layout (each download and extraction in its own new directory):
#   dl/<asset>                         the downloaded archives (untrusted until checked)
#   tree/kuna-v1.1017-linux-x86_64/    the extracted release (kuna, LICENSE, NOTICE)
#   specs/specs/                       the extracted specs asset (only compared against)
#   specs-builtin/<KUNA_BUILTIN_SPECS> the tree kuna unpacked itself (KUNA_SPECS)
KUNA_ROOT = Path(os.environ.get("KUNA_ROOT", "/root/zword-bench/peers/kuna-v1.1017"))
KUNA_DIR = KUNA_ROOT / "tree" / "kuna-v1.1017-linux-x86_64"
KUNA_BIN = KUNA_DIR / "kuna"
SPECS_DIR = KUNA_ROOT / "specs-builtin" / KUNA_BUILTIN_SPECS

# Per-function decompile budget of an unfiltered `auto`/`fast` export is Kuna's own default.
MODE_FAST_FROM = 2 * 1024 * 1024  # `auto` resolves to `fast` at 2 MiB (docs/modes.md)

ENV = {"KUNA_SPECS": "/kuna-specs", "XDG_CACHE_HOME": "/out/home/.cache"}


def available():
    return KUNA_BIN.exists() and SPECS_DIR.is_dir()


def ro():
    return [(KUNA_DIR, "/kuna"), (SPECS_DIR, "/kuna-specs")]


def argv(*args):
    return ["/kuna/kuna", *args]


def auto_mode(size):
    """The preset Kuna's `auto` policy picks for an input of `size` bytes."""
    if size < 512_000:
        return "aggressive"
    return "reliable" if size < MODE_FAST_FROM else "fast"


def project_argv(name, mode=None):
    """One whole-binary export: every function Kuna discovers, into /out/proj."""
    return argv("decompile-project", f"/corpus/{name}", "-o", "/out/proj", *(["--mode", mode] if mode else []))


def first_argv(name, address):
    """One function by address on a fresh binary (Kuna keeps no store between processes)."""
    return argv("decompile", f"/corpus/{name}", address, "--addr")


def selection_argv(name, list_file):
    """The sampled entries the export has no definition at, decompiled by address in one
    load (`decompile-all --addr @FILE --json`, Kuna's machine-readable selection run)."""
    return argv("decompile-all", f"/corpus/{name}", "--addr", f"@{list_file}", "--json")


def measured(out_dir, inner, timeout):
    return G.measured(inner, out_dir, ro=ro(), env=ENV, timeout=timeout)


# ------------------------------------------------------------------ export parsing

COMPLETION = re.compile(r"functions: (\d+) ok, (\d+) failed")
# A function Kuna failed on keeps its header, with the reason on the same line:
# `// Function: sub_494c12 @ 0x494c12  (error: per-function decompile budget exceeded (10 s) ...)`.
FUNCTION = re.compile(r"^// Function: (.*?) @ (0x[0-9a-fA-F]+)(?:\s+\(error: (.*)\))?\s*$")
README_COUNTS = re.compile(r"\|\s*Functions\s*\|\s*(\d+) total, (\d+) decompiled, (\d+) failed")
# Kuna's per-function budget (10 s in an unfiltered `fast` export, 120 s otherwise) stopping a
# function, or its per-function memory limit.
BUDGET_STOP = re.compile(r"per-function (?:decompile budget exceeded|memory limit exceeded)")


def split_functions(c_text):
    """[(address, name, text)] of every `// Function: <name> @ <addr>` block of an export's .c.
    A failed function is a block of its own whose text is its reason, `// error: <reason>`
    (Kuna prints the reason on the header line and no body)."""
    out, cur = [], None
    for line in c_text.splitlines():
        m = FUNCTION.match(line)
        if m:
            if cur:
                out.append(cur)
            cur = [hex(int(m.group(2), 16)), m.group(1), [f"// error: {m.group(3)}"] if m.group(3) else []]
            continue
        if cur is not None:
            cur[2].append(line)
    if cur:
        out.append(cur)
    return [(a, n, "\n".join(lines).strip("\n")) for a, n, lines in out]


def is_body(text):
    """Whether an export block holds a C body (a failure is a comment or a prototype tombstone)."""
    code = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith(("//", "/*", "*"))]
    return any(l.strip() == "{" or l.rstrip().endswith("{") for l in code) and any(l.strip() == "}" for l in code)


def export_counts(proj, name, stdout):
    """Functions found, decompiled and failed, and the failures that are Kuna's per-function
    budget stopping the function (`budget_stops`), of one export: from the completion line,
    cross-checked against README.md and the .c blocks."""
    c_path, readme = Path(proj) / f"{name}.c", Path(proj) / "README.md"
    out = {"functions": None, "decompiled": None, "failures": None, "budget_stops": None}
    m = COMPLETION.search(stdout or "")
    if m:
        ok, failed = int(m.group(1)), int(m.group(2))
        out.update(functions=ok + failed, decompiled=ok, failures=failed)
    if readme.exists():
        r = README_COUNTS.search(readme.read_text(errors="replace"))
        if r:
            out["readme"] = {"total": int(r.group(1)), "decompiled": int(r.group(2)), "failed": int(r.group(3))}
    if c_path.exists():
        blocks = split_functions(c_path.read_text(errors="replace"))
        out["c_blocks"] = len(blocks)
        out["c_bodies"] = sum(1 for _a, _n, t in blocks if is_body(t))
        out["budget_stops"] = sum(1 for _a, _n, t in blocks if not is_body(t) and BUDGET_STOP.search(t))
    return out


def tree_files(root):
    root = Path(root)
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def specs_match_asset():
    """Every file of the tree kuna unpacked (but its `.complete` marker) is in the release's
    specs asset (extracted at KUNA_ROOT/specs/specs) with the same bytes."""
    asset = KUNA_ROOT / "specs" / "specs"
    files = [f for f in tree_files(SPECS_DIR) if f != ".complete"]
    bad = [f for f in files if not (asset / f).is_file() or sha256(SPECS_DIR / f) != sha256(asset / f)]
    return {"files": len(files), "mismatches": len(bad), "examples": bad[:10]}


def manifest():
    """What `setup` records for Kuna, with every pinned hash checked."""
    asset = KUNA_ROOT / "dl" / KUNA_ASSET
    specs_asset = KUNA_ROOT / "dl" / KUNA_SPECS_ASSET
    rec = {"version": KUNA_VERSION, "tag": KUNA_TAG, "commit": KUNA_COMMIT, "release_page": KUNA_RELEASE_PAGE,
           "asset": str(asset), "asset_url": KUNA_URL, "asset_sha256": sha256(asset),
           "published_sha256": KUNA_ASSET_SHA256, "published_sha256_source": "GitHub release asset digest",
           "binary": str(KUNA_BIN), "binary_sha256": sha256(KUNA_BIN), "expected_binary_sha256": KUNA_BINARY_SHA256,
           "specs_asset": str(specs_asset), "specs_asset_url": KUNA_SPECS_URL,
           "specs_asset_sha256": sha256(specs_asset), "specs_published_sha256": KUNA_SPECS_ASSET_SHA256,
           "specs_tree": str(SPECS_DIR), "specs_tree_equals_asset": specs_match_asset(),
           "configuration": {"mode": "auto (Kuna's default; per input: "
                                     + ", ".join(f"{n} {auto_mode(s)}" for n, s in _sizes().items()) + ")",
                             "second_whole_binary_configuration": "--mode fast where auto is not fast",
                             "jobs": "default (serial, no --jobs)", "per_function_watchdog": "Kuna's default",
                             "env": ENV}}
    assert rec["asset_sha256"] == KUNA_ASSET_SHA256, "Kuna archive does not match the release's asset digest"
    assert rec["binary_sha256"] == KUNA_BINARY_SHA256, "kuna binary is not the one the pinned archive holds"
    assert rec["specs_asset_sha256"] == KUNA_SPECS_ASSET_SHA256, "specs archive does not match its asset digest"
    assert rec["specs_tree_equals_asset"]["mismatches"] == 0, "unpacked specs differ from the specs asset"
    return rec


def _sizes():
    corpus = Path(os.environ.get("BENCH_CORPUS", "/root/zword-bench/corpus"))
    return {p.name: p.stat().st_size for p in sorted(corpus.iterdir()) if p.is_file()} if corpus.is_dir() else {}
