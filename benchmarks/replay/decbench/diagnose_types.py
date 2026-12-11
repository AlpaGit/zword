"""Explain type_match misses for one decompiler (diagnosis only, not scoring).

For each function of a config, pairs the DWARF ground-truth variables with the
variables DecBench's code-only parser recovers from the decompiled text, the
way the fallback correspondence does (argument ABI position, then stack offset
from ``local_<hex>`` names, then exact name), and records why each ground-truth
variable was a hit, a type miss or unmatched. Categories are aggregated over the
config so the most common causes can be named, with examples.

Usage:
    python diagnose_types.py --tree TREE --manifest MANIFEST.json -d zword --out OUT.json
"""

from __future__ import annotations

import argparse
import collections
import json
from pathlib import Path


def _forms(t: str) -> set[str]:
    from decbench.metrics.type_match import normalize_type

    return normalize_type(t or "")


def classify(gt_type: list[str], dec_type: str | None) -> str:
    if dec_type is None:
        return "unmatched"
    g = set()
    for t in gt_type:
        g |= _forms(t)
    d = _forms(dec_type)
    if g & d:
        return "hit"
    gt0 = gt_type[0] if gt_type else "?"
    gptr, dptr = "*" in gt0, "*" in dec_type
    if gptr and not dptr:
        return "pointer_as_integer"
    if dptr and not gptr:
        return "integer_as_pointer"
    if gptr and dptr:
        if "void" in dec_type or "uint8_t" in dec_type:
            return "pointee_void_or_bytes"
        return "pointee_differs"
    if "struct" in gt0 or "union" in gt0:
        return "aggregate_differs"
    if "uint64_t" in dec_type or "int64_t" in dec_type:
        return "width_64_for_narrower"
    if dec_type.startswith("uint") and not gt0.startswith("unsigned"):
        return "unsigned_for_signed"
    if "float" in gt0 or "double" in gt0:
        return "float_differs"
    if gt0 in ("_Bool", "bool"):
        return "bool_differs"
    return "scalar_differs"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", required=True, type=Path)
    ap.add_argument("--manifest", required=True, type=Path)
    ap.add_argument("-d", "--decompiler", default="zword")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    from decbench.evalkit.resolve import discover_binary
    from decbench.metrics.type_match import (
        _calibrate_shift,
        _ground_truth_for_function,
        _legacy_effective_offset,
        extract_ground_truth_type_index,
        parse_c_variables,
    )
    from decbench.pipeline.materialized import load_decompilation
    from decbench.utils import binfmt

    m = json.loads(args.manifest.read_text())
    cats = collections.Counter()
    by_role = collections.Counter()
    pairs = collections.Counter()
    examples: dict[str, list] = collections.defaultdict(list)
    funcs_out = []
    for b in m["binaries"]:
        opt, project, stem = b["opt"], b["project"], b["binary"]
        c_path = args.tree / opt / project / "decompiled" / f"{args.decompiler}_{stem}.c"
        if not c_path.is_file():
            continue
        binary = discover_binary(args.tree, opt, project, stem)
        info = binfmt.detect(binary)
        arch = info.arch if info else ""
        dr = load_decompilation(c_path, args.decompiler, binary)
        gt_index = extract_ground_truth_type_index(binary)
        for fn in b.get("functions") or []:
            fd = dr.functions.get(fn)
            if fd is None:
                continue
            gt = _ground_truth_for_function(gt_index, fn, int(fd.address), arch)
            if not gt:
                continue
            dvars = parse_c_variables(fd.decompiled_code or "", fn)
            by_arg = {v.arg_index: v for v in dvars if v.arg_index is not None}
            # The legacy matcher's shift: 0 unless 0 aligns nothing and the
            # per-function calibration aligns something (text-only producers
            # have no structured offsets for the binary-wide calibration).
            gt_offs = [o for gv in gt for o in gv.get("rbp_offset", [])]
            d_offs = [o for v in dvars if (o := _legacy_effective_offset(v)) is not None]
            shift = 0
            if d_offs and not ({d for d in d_offs} & set(gt_offs)):
                fs = _calibrate_shift(gt_offs, d_offs)
                if fs is not None and ({d + fs for d in d_offs} & set(gt_offs)):
                    shift = fs
            by_off = collections.defaultdict(list)
            for v in dvars:
                off = _legacy_effective_offset(v)
                if off is not None:
                    by_off[off + shift].append(v)
            by_name = {v.name: v for v in dvars if v.name}
            rows = []
            for gv in gt:
                role = "arg" if gv.get("is_arg") else "local"
                dv, via = None, None
                if gv.get("is_arg") and gv.get("arg_index") in by_arg:
                    dv, via = by_arg[gv["arg_index"]], "arg"
                if dv is None:
                    for off in gv.get("rbp_offset", []):
                        if by_off.get(off):
                            dv, via = by_off[off][0], "offset"
                            break
                if dv is None and gv.get("name") in by_name:
                    dv, via = by_name[gv["name"]], "name"
                cat = classify(list(gv.get("type", [])), dv.type if dv else None)
                cats[cat] += 1
                by_role[(role, cat)] += 1
                gt0 = (gv.get("type") or ["?"])[0]
                if dv is not None and cat != "hit":
                    pairs[(gt0, dv.type)] += 1
                rows.append({"gt": gv.get("name"), "gt_type": gt0, "role": role,
                             "dec": dv.name if dv else None, "dec_type": dv.type if dv else None,
                             "via": via, "cat": cat})
                if cat != "hit" and len(examples[cat]) < 8:
                    examples[cat].append({"key": f"{opt}::{project}::{stem}::{fn}",
                                          "gt": f"{gt0} {gv.get('name')}",
                                          "dec": f"{dv.type} {dv.name}" if dv else None})
            funcs_out.append({"key": f"{opt}::{project}::{stem}::{fn}", "arch": arch,
                              "perfect": all(r["cat"] == "hit" for r in rows), "vars": rows})
    summary = {
        "categories": cats.most_common(),
        "by_role": [[list(k), v] for k, v in by_role.most_common()],
        "top_type_pairs": [[list(k), v] for k, v in pairs.most_common(40)],
        "examples": examples,
        "functions": funcs_out,
    }
    args.out.write_text(json.dumps(summary, indent=1))
    print(json.dumps({"categories": summary["categories"],
                      "by_role": summary["by_role"][:14],
                      "top_type_pairs": summary["top_type_pairs"][:20]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
