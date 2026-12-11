"""Four-tool tables (zword, Borer, Ghidra 12.2, Kuna) for the axes Kuna is measured on:
metric 1 (whole binary), metric 2 (first answer) and metric 5 (native replay), from the raw
results of compare.py under GC_OUT. Writes summary-kuna.md and summary-kuna.json.

Ghidra's speed rows take the fastest of its configurations that ran (default, tuned, fast),
Kuna's the faster of its default (`auto`) and `--mode fast` runs, each named in the note.
Function counts are each tool's own discovery rule and are not a correctness measure."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare as C  # noqa: E402

OUT = C.OUT
TOOLS = ["zword", "borer", "ghidra", "kuna"]
LABEL = {"zword": "zword", "borer": "Borer", "ghidra": "Ghidra", "kuna": "Kuna"}
ROWS = []


def load(path):
    path = Path(path)
    return C.read_json(path) if path.exists() else None


def fmt_s(v):
    return "n/a" if v is None else (f"{v * 1000:.1f} ms" if v < 1 else f"{v:.2f} s")


def fmt_mib(kib):
    return "n/a" if kib is None else f"{kib / 1024:.1f} MiB"


def fmt_n(v):
    return "n/a" if v is None else str(v)


def fmt_pct(v):
    return "n/a" if v is None else f"{100 * v:.1f}%"


def row(axis, binary, measure, values, better, fmt, note=""):
    present = {t: v for t, v in values.items() if v is not None}
    winner = "n/a"
    if present:
        best = (min if better == "low" else max)(present.values())
        top = [t for t, v in present.items() if v == best]
        winner = LABEL[top[0]] if len(top) == 1 else "tie (" + ", ".join(LABEL[t] for t in top) + ")"
    ROWS.append({"axis": axis, "binary": binary, "measure": measure, "values": values, "better": better,
                 "winner": winner, "note": note, "cells": {t: fmt(values.get(t)) for t in TOOLS}})


def ghidra_fastest(name):
    runs = [load(OUT / "raw" / "ghidra-m1" / f"{name}.{c}.json") or {} for c in ("default", "tuned", "fast")]
    timed = [r for r in runs if r.get("status") == "complete" and (r.get("run") or {}).get("cpu_s") is not None]
    return (min(timed, key=lambda r: r["run"]["cpu_s"]) if timed else {}), timed


def kuna_fastest(name):
    runs = [load(OUT / "raw" / "kuna-m1" / f"{name}.{c}.json") or {} for c in ("default", "fast")]
    timed = [r for r in runs if (r.get("summary") or {}).get("median_cpu_s") is not None]
    return (min(timed, key=lambda r: r["summary"]["median_cpu_s"]) if timed else {}), timed


def m1_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m1" / f"{name}.json") or {}
        z = (peers.get("zword") or {}).get("summary") or {}
        b = (peers.get("borer") or {}).get("summary") or {}
        ztr = ((peers.get("zword") or {}).get("trials") or [{}])[0]
        btr = ((peers.get("borer") or {}).get("trials") or [{}])[0]
        g, gtimed = ghidra_fastest(name)
        k, ktimed = kuna_fastest(name)
        gs, ks = g.get("summary") or {}, k.get("summary") or {}
        ktr = (k.get("trials") or [{}])[0]
        kdefault = load(OUT / "raw" / "kuna-m1" / f"{name}.default.json") or {}
        kfail = next((t for t in kdefault.get("trials") or [] if not t.get("ok")), None)
        gnote = ("Ghidra: fastest of " + ", ".join(f"{r.get('config')} {r['run']['cpu_s']:.0f} s CPU" for r in gtimed)
                 if gtimed else "Ghidra: not measured")
        knote = ("Kuna: faster of " + ", ".join(f"{r.get('config')} ({r.get('resolved_mode')}) "
                                               f"{r['summary']['median_cpu_s']:.1f} s CPU, {r['summary']['ok_trials']}/"
                                               f"{r['summary']['trials']} trials" for r in ktimed)
                 if ktimed else "Kuna: " + (f"failed: {(kfail or {}).get('stderr_tail', '')[-200:]}" if kfail else "not measured"))
        row("1 whole binary", name, "wall, every function decompiled",
            {"zword": z.get("median_wall_s"), "borer": b.get("median_wall_s"),
             "ghidra": (g.get("run") or {}).get("wall_s"), "kuna": ks.get("median_wall_s")}, "low", fmt_s,
            f"{gnote}; {knote}")
        row("1 whole binary", name, "CPU time",
            {"zword": z.get("median_cpu_s"), "borer": b.get("median_cpu_s"),
             "ghidra": (g.get("run") or {}).get("cpu_s"), "kuna": ks.get("median_cpu_s")}, "low", fmt_s)
        row("1 whole binary", name, "peak RSS (all processes)",
            {"zword": z.get("median_peak_rss_kib"), "borer": b.get("median_peak_rss_kib"),
             "ghidra": (g.get("run") or {}).get("peak_rss_kib"), "kuna": ks.get("median_peak_rss_kib")}, "low", fmt_mib)
        zdone = sum(ztr.get(x) or 0 for x in ("complete", "partial")) if ztr else None
        row("1 whole binary", name, "functions found",
            {"zword": ztr.get("candidate_count"), "borer": btr.get("indexed"), "ghidra": gs.get("functions"),
             "kuna": ktr.get("functions")}, "high", fmt_n,
            "each tool's own discovery rule (Ghidra's and Kuna's from the run the speed rows use)")
        kdone = ktr.get("decompiled")
        row("1 whole binary", name, "functions decompiled",
            {"zword": zdone, "borer": (btr.get("indexed") or 0) - (btr.get("panics") or 0) if btr else None,
             "ghidra": gs.get("decompiled"), "kuna": kdone}, "high", fmt_n,
            f"Ghidra timeouts {gs.get('timeouts')} (30 s default), failures {gs.get('failures')}; "
            f"Kuna failed {ktr.get('failures')}, of them stopped by its per-function budget "
            f"{ktr.get('budget_stops', 'n/a (run recorded before the count; compare.py kuna_recount)')} "
            f"(10 s in an unfiltered fast export, 120 s otherwise)")


def m2_rows():
    for name in C.binaries():
        peers = load(OUT / "raw" / "peers-m2" / f"{name}.json") or {}
        g = (load(OUT / "raw" / "ghidra-m2" / f"{name}.json") or {}).get("summary") or {}
        k = (load(OUT / "raw" / "kuna-m2" / f"{name}.json") or {}).get("summary") or {}
        z = (peers.get("zword") or {}).get("summary") or {}
        b = (peers.get("borer") or {}).get("summary") or {}
        for measure, key, fmt in (("cold, one process: wall", "median_wall_s", fmt_s), ("cold: CPU", "median_cpu_s", fmt_s),
                                  ("cold: peak RSS", "median_peak_rss_kib", fmt_mib)):
            row("2 first answer", name, measure, {"zword": z.get(key), "borer": b.get(key), "ghidra": g.get(key),
                                                  "kuna": k.get(key)}, "low", fmt,
                f"Ghidra without auto-analysis ({g.get('ok_trials')}/{g.get('trials')} ok); Kuna `decompile --addr` "
                f"({k.get('ok_trials')}/{k.get('trials')} ok)" if key == "median_wall_s" else "")


def m5_rows():
    for seed in C.SEEDS:
        for name in C.binaries():
            r = load(OUT / "raw" / f"m5-native-seed{seed}" / f"{name}.json") or {}
            tools = r.get("tools") or {}
            row(f"5 native replay (seed {seed})", name, "functions whose text agrees on every input",
                {t: (tools.get(t) or {}).get("passed") for t in TOOLS}, "high", fmt_n,
                "compiled: " + ", ".join(f"{LABEL[t]} {(tools.get(t) or {}).get('compiled')}" for t in TOOLS if t in tools))


def main():
    m1_rows()
    m2_rows()
    m5_rows()
    manifest = load(OUT / "raw" / "kuna-manifest.json") or {}
    lines = ["# zword, Borer, Ghidra 12.2 and Kuna", "",
             f"Kuna {manifest.get('version')} ({manifest.get('tag')}, binary `{manifest.get('binary_sha256')}`), "
             f"CPU {manifest.get('cpu')}. Every process ran through the same sandbox and wrapper (README.md). "
             "Function counts follow each tool's own discovery rule.", ""]
    axis = None
    for r in ROWS:
        if r["axis"] != axis:
            axis = r["axis"]
            lines += ["", f"## {axis}", "", "| binary | measure | " + " | ".join(LABEL[t] for t in TOOLS) + " | winner | note |",
                      "|---|---|" + "---:|" * len(TOOLS) + "---|---|"]
        lines.append(f"| {r['binary']} | {r['measure']} | " + " | ".join(r["cells"][t] for t in TOOLS)
                     + f" | {r['winner']} | {r['note']} |")
    (OUT / "summary-kuna.md").write_text("\n".join(lines) + "\n")
    C.write_json(OUT / "summary-kuna.json", {"rows": ROWS, "kuna": manifest})
    print(f"wrote {OUT / 'summary-kuna.md'} ({len(ROWS)} rows)")


if __name__ == "__main__":
    main()
