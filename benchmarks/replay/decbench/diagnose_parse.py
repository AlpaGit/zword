"""Find why GED is missing for a decompiler's artifacts (diagnosis only, not scoring).

DecBench parses every function of one binary's artifact as ONE file with Rust
Joern in strict mode (``utils/cfg.py`` ``extract_cfgs_from_decompilation`` and
``scripts/reeval_ged.py``): a parser diagnostic anywhere in the file yields no
CFG for any function of that binary. This script repeats that parse for each
artifact and, where it fails, parses each function alone to name the functions
and diagnostics responsible.

Output JSON: per artifact, whether the whole-file parse succeeded, how many
functions it held, and per failing function the parser message plus the
offending source lines when the message carries a line number.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing
import re
import tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path


def _parse(text: str) -> tuple[bool, str, int]:
    from rust_joern import parse_source

    with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as f:
        f.write(text)
        p = Path(f.name)
    try:
        parsed = parse_source(p, no_ddg=True, strict=True, preprocessed=True)
        return True, "", len(parsed or {})
    except Exception as e:  # noqa: BLE001
        return False, str(e)[:2000], 0
    finally:
        p.unlink(missing_ok=True)


def _prepared(functions: list[tuple[str, str]]) -> str:
    from decbench.utils.cfg import (
        canonicalize_infinite_loops,
        preprocess_decompiled_c,
        sanitize_decompiled_c,
    )

    marked = [f"// Function: {n}\n{sanitize_decompiled_c(code)}" for n, code in functions]
    return canonicalize_infinite_loops(preprocess_decompiled_c("\n\n".join(marked)))


def check(c_path: str, dec: str) -> dict:
    from decbench.pipeline.materialized import load_decompilation

    dr = load_decompilation(Path(c_path), dec, Path(c_path))
    funcs = [(fd.name, fd.decompiled_code or "") for fd in dr.functions.values()]
    ok, msg, n = _parse(_prepared(funcs))
    out = {"artifact": c_path, "functions": len(funcs), "whole_file_ok": ok, "parsed": n}
    if ok:
        return out
    out["whole_file_error"] = msg[:600]
    bad = []
    for name, code in funcs:
        text = _prepared([(name, code)])
        fok, fmsg, _ = _parse(text)
        if not fok:
            lines = text.splitlines()
            snippets = []
            for m in re.finditer(r"line (\d+)", fmsg):
                i = int(m.group(1)) - 1
                if 0 <= i < len(lines):
                    snippets.append(lines[i].strip()[:200])
            bad.append({"function": name, "error": fmsg[:400], "lines": snippets[:3]})
    out["failing_functions"] = bad
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("-d", "--decompiler", default="zword")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    paths = sorted(str(p) for p in args.tree.glob(f"*/*/decompiled/{args.decompiler}_*.c"))
    ctx = multiprocessing.get_context("spawn")
    results = []
    with ProcessPoolExecutor(max_workers=args.workers, mp_context=ctx) as pool:
        futs = [pool.submit(check, p, args.decompiler) for p in paths]
        for fut in as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: r["artifact"])
    args.out.write_text(json.dumps(results, indent=1))
    n_ok = sum(r["whole_file_ok"] for r in results)
    n_bad_fn = sum(len(r.get("failing_functions", [])) for r in results)
    lost = sum(r["functions"] for r in results if not r["whole_file_ok"])
    print(f"{len(results)} artifacts, {n_ok} parse whole; {len(results) - n_ok} fail "
          f"({lost} functions lose GED) because of {n_bad_fn} functions that fail alone")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
