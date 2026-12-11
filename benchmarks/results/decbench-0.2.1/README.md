# DecBench: Zword 0.2.1

[DecBench](https://decbench.com) is an open decompiler benchmark from Noelo Lab, the team behind Kuna. Each function is compiled from source and then decompiled. The output is checked against the original in three ways:

- **GED:** does the control flow match?
- **Type:** do the variable types match the DWARF debug info?
- **Byte:** does the C recompile with the original toolchain to the same code?

A function counts toward the **Union** score if it is perfect on at least one of the three. Union is the headline number on the DecBench leaderboard.

## Results

Percent of functions, higher is better. Zword is version 0.2.1. The other tools' numbers come from DecBench's published outputs, scored by the same scorer in the same run.

**Sample set** (250 functions):

| Decompiler | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| **Zword 0.2.1** | **39.6** | **37.0** | 5.5 | **4.4** |
| Kuna | 35.2 | 32.5 | **8.1** | 2.5 |
| angr | 32.0 | 28.0 | 6.8 | **4.4** |
| IDA Pro | 30.8 | 27.6 | 6.4 | 2.5 |
| Binary Ninja | 28.0 | 25.2 | 6.4 | 0.6 |
| Ghidra | 26.4 | 22.4 | 6.4 | 2.5 |

**Unoptimized, -O0** (34,260 functions):

| Decompiler | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| **Zword 0.2.1** | **58.0** | **57.7** | 7.5 | 3.3 |
| Kuna | 51.4 | 48.4 | 11.6 | 5.4 |
| IDA Pro | 49.1 | 46.0 | 10.0 | 3.6 |
| angr | 47.5 | 42.4 | **12.7** | **7.1** |
| Binary Ninja | 37.9 | 32.7 | 12.2 | 2.5 |
| Ghidra | 37.5 | 32.4 | 10.6 | 3.9 |

**Optimized, -O2 without inlining** (35,173 functions):

| Decompiler | Union | GED | Type | Byte |
|---|---:|---:|---:|---:|
| **Zword 0.2.1** | **39.6** | **37.7** | 5.3 | 5.4 |
| Kuna | 37.3 | 35.4 | 5.1 | **5.7** |
| IDA Pro | 37.0 | 34.1 | 6.9 | 3.5 |
| angr | 36.9 | 33.3 | 7.2 | 4.6 |
| Ghidra | 31.5 | 27.7 | 7.0 | 4.6 |
| Binary Ninja | 30.7 | 27.0 | **8.1** | 2.0 |

Zword has the highest Union and GED scores on all three sets. Kuna, angr, IDA Pro and Binary Ninja recover types better (the Type column), which is Zword's next target. The full output, with function counts per cell and ARM / non-ARM splits, is in [scores.txt](scores.txt).

**Not shown:**

- **LLM-based entries** (psalms, Codex, Claude Code, Similarity). They decompiled the 250-function sample, where they score 49.6 to 62.4, but only about 100 functions of each full set.
- **Tools below Zword on every set:** glaurung, fission, r2dec, reko, dewolf and manifold. They are in scores.txt.

## Method

- **Zword:** 0.2.1, release commit `0469b65e`. The run used `d21748ae`, which differs only by an AArch64 memory fix; DecBench has no AArch64 inputs.
- **DecBench:** `Noelo-Lab/decbench` at `a8819ed4` and `rust-joern` at `6b85a042`, with the dataset `noelo-lab/decbench-dataset` at revision `dde8aaec` (2026-12-05).
- **Scoring:** DecBench's own evaluation code, driven by the scripts in [benchmarks/replay/decbench](../../replay/decbench/README.md): `run_zword.py` decompiles, and `evaluate_tree.py` scores. Byte matching recompiles with GCC 11.5, the toolchain the dataset was built with. With it, the published byte-perfect functions of other tools reproduce exactly.
- **Other tools:** scored from DecBench's published decompiler outputs in the same run, so every column uses the same scorer, dataset and fix-up pass.
- **Machine and date:** AMD Ryzen 9 9950X3D, Linux (WSL2), December 2026.
- **Status:** this is our local run, not yet an official leaderboard entry. Submissions to DecBench are made by people, not automated tools, and one is planned.

The chart is rendered from [chart-data.json](chart-data.json) by [render_chart.py](render_chart.py).

## Reproduce

1. Set up DecBench, the dataset and GCC 11.5 as described in [benchmarks/replay/decbench/README.md](../../replay/decbench/README.md).
2. Build Zword 0.2.1 (`cargo build --profile dist`).
3. Run `run_zword.py` for each config (`sample-set`, `unoptimized`, `optimized`), then `evaluate_tree.py`. Rank the result with `score.py`, which uses DecBench's own site aggregation.

Note that the dataset includes real malware samples. Decompilers only read them, and nothing in it should ever be executed. Run it in an isolated machine or container.
