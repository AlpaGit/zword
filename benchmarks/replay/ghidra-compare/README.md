# zword versus Borer versus Ghidra

Measures zword against Ghidra's decompiler on the Borer gate's eight real binaries, with the gate's method (`../borer-compare`, batch 4 results in `../../results/borer-compare-batch4`): the same targets, samples, seeds, oracle and rules. zword and Borer are measured again through the same sandbox and wrapper as Ghidra, on the same CPU. The scripts are Python 3 standard library, bash and two Ghidra scripts in Java. They download nothing.

Results of the first run (zword batch 4): `../../results/ghidra-compare-1`. Second run (zword int6 at bbf46c8, against that build's own gate run): `../../results/ghidra-compare-2`.

## Running it against another zword build

`GC_GATE` names the Borer gate results of the build under test (`run_gate.sh` with the same `ZWORD_BIN`); targets, samples, inventories, metric 4 texts and agent-task verdicts come from there. `GC_GATE_LABEL` and `GC_ZWORD_COMMIT` label it. `GC_TEXTS_FROM=` (empty) makes the replay capture zword's and Borer's texts itself. `GC_PREVIOUS` adds a table against an earlier comparison to `summary.md`.

Ghidra's measurements do not depend on the zword build. `compare.py reuse` takes over Ghidra's whole-binary runs with default and speed-tuned analysis (and the saved default projects) from an earlier comparison (`GC_REUSE_OUT`, `GC_REUSE_WORK`) only after proving the same inputs and configuration: the corpus SHA-256s recorded then; the Ghidra zip and JDK hashes recorded then and published; the installed Ghidra and JDK trees equal to those archives file by file; the recorded JVM arguments, heap sizes and analyzer lists equal to this harness's; and each reused run's recorded process argv equal to the argv this harness builds now. Any failed check stops it, and nothing is copied (`raw/reuse.json`). `texts_identical` then compares Ghidra's texts exported again from the saved projects with the earlier export, record by record (`raw/ghidra-texts-identical.json`). Every other Ghidra step is run again.

## Competitor-output cache and the fast gate

`ghidra_cache.py` stores Ghidra's raw outputs once, in the competitor-output cache ([`../competitor-cache/README.md`](../competitor-cache/README.md)). It stores the Ghidra comparison's Borer record too. Four kinds of output are cached:

- the whole-binary counts with default analysis (`ghidra_m1.counts`: functions, decompiled, timeouts, failures);
- the text and sidecar of every exported entry, plus the inventory (`ghidra_texts`);
- the agent-task entries (`ghidra_m6`);
- Borer's sandboxed index record (`peers_m1.borer`).

Ghidra's identity in every key is the verified install:

- the zip and JDK tarball SHA-256;
- the content hash of the installed `ghidra_12.2_PUBLIC/` and `jdk/` trees.

The rest of each key is:

- the corpus SHA-256;
- the step and item;
- the settings: for the whole-binary run, the exact process argv this harness builds (`whole_argv`) with heap and JVM arguments; for texts and agent tasks, the saved project those runs produce, plus the address delta, task argument, reference target and reference string;
- for a text, its list context. `ZwBench.java list` decompiles the whole address list in one transaction, and it creates a function at every entry Ghidra has none at. A text therefore depends on the earlier entries of the same list that the saved project lacked: a call to one prints as `FUN_<b>` instead of `func_0x<b>`, and its signature applies. The key holds those entries (`list_contexts`). A build whose sample adds such an entry before an address refuses that address's text;
- the producer: the ZwBench.java methods (every overload), the fields they read and the Python functions that produce the output. For the counts this includes the helpers that format them (`mapJson`, `q`, `hex`, `trim`, `clock`).

The Ghidra texts that are a time limit's outcome are not Ghidra's output. In ghidra-compare-2 there is one, a decompile of `pe-x64-notepad.exe` 0x140013154 that ran 31.5 s against the 30 s default. They are cached, because the fast gate never runs Ghidra. Each is marked `timing_dependent`, and the fast gate lists it among the timing-dependent outcomes of its run.

`ghidra_cache.py seed` imports a finished comparison and refuses on any failed check. Its checks are:

- the reuse proof's checks: archives equal to the published hashes, trees equal to the archives file by file, corpus, JVM arguments, heap;
- the Borer hash;
- for the texts, that the stored file keeps the list's order and that every entry Ghidra created a function at is one its inventory lacks. Otherwise the list context does not describe the run, and none of that binary's texts is seeded.

The harnesses are named `git:<commit>` with `--git-dir`, so the producers are read from the commits themselves. A plain directory is accepted too, and the report lists it as unverified.

The whole-binary runs that ghidra-compare-2 reused do not record which ZwBench.java revision ran them. Their counts are seeded only because the counting methods (`run`, `decompileAll`, `decompile`, `status`, ...) hash identically in every revision from 6e65485 to 3fa7bdd and in this checkout. The cold agent answers that the same process prints are not cached: only timing rows read them.

The fast gate (`../fast_gate.sh`) materializes these files per binary (`ghidra_cache.py materialize`). It then runs `compare.py quality`, the three-tool native replay, and `summarize.py` with `GC_FAST=1`. In fast mode every wall, CPU, RSS, disk and latency row is `not measured: fast gate`. Ghidra's agent-task verdicts are the cached verdicts, because ghidra-compare-2 stored only the first 400 characters of Ghidra's replies. If a run stores the full replies as `raw/ghidra-m6/<binary>.replies.json.gz`, `seed` imports them and the fast gate judges them again with the current judge code. Changing `step_ghidra_agent` to store them changes the producer. That refuses the old entries, as it should.

Published speed and RAM numbers still need `run_ghidra.sh` with every timed step.

## Ghidra under test

| | |
|---|---|
| Release | Ghidra 12.2 PUBLIC, build 20261016, the latest release on github.com/NationalSecurityAgency/ghidra/releases |
| Zip | `ghidra_12.2_PUBLIC_20261016.zip`, SHA-256 `2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67`. That is the value the release notes publish, and the GitHub asset digest. `compare.py setup` checks it again |
| Source | https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip |
| Java | Ghidra 12.2 requires Java 25. Temurin 25.0.5.1+2, SHA-256 `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0`, which matches Adoptium's published `.sha256.txt` |
| Tree | `$GHIDRA_ROOT` (default `~/zword-bench/peers/ghidra-official`): `ghidra_12.2_PUBLIC/` and `jdk/jdk-25.0.5.1+2/`, both extracted from the verified archives |

The 12.1.4 tree another agent fetched (`peers/rbinmcp/bin/ghidra_12.1.4_PUBLIC`) is not used. Its zip is not on the machine, so the tree cannot be checked against the published hash, and 12.2 is newer.

## Configuration, chosen in Ghidra's favour

- **Launch.** The JVM is started the way `support/analyzeHeadless` starts it: `ghidra.Ghidra ghidra.app.util.headless.AnalyzeHeadless`, with the `launch.properties` VM arguments and analyzeHeadless's `-XX:ParallelGCThreads=2 -XX:CICompilerCount=2 -Djava.awt.headless=true`. The launcher script is skipped. `launch.sh` would first start three short JVMs (LaunchSupport) to find the JDK and read `launch.properties`, so skipping it only removes time from Ghidra's rows.
- **Heap.** `-Xmx4G` for inputs under 3 MiB and `-Xmx8G` for the others. The analyzeHeadless default is 2G. The heap per binary is recorded in `manifest.json`.
- **Analysis.**
  - *Default:* analyzeHeadless with Ghidra's default auto-analysis. Quality rows use this configuration.
  - *Speed-tuned:* the same run with these analyzers off (`ZwOptions.java` pre-script): Decompiler Parameter ID, WindowsResourceReference, Function ID, Embedded Media, Stack, ASCII Strings, Scalar Operand References, Variadic Function Signature Override, Condense Filler Bytes, and Create Address Tables - One Time. None of them is needed to find function bodies, call targets, switch tables or types for the decompiler.
  - *Fast* (review rerun, `compare.py ghidra_fast`): the tuned set plus Decompiler Switch Analysis. On python3.12 that analyzer alone took 4,618 of 4,847 s of analysis; without it the listing lacks the switch flow it would add, but the decompiler still recovers jump tables while decompiling.

  The whole-binary speed rows take the fastest of the three configurations; their note lists all three CPU times and the function counts of the run used.
- **One-request processes.** The first answer, the warm CLI read and the agent-task CLI rows add `-XX:TieredStopAtLevel=1` (client JIT only): 6.0 s to 3.7 s per process on one CPU. `-XX:+UseSerialGC` and `-Xshare:auto` changed nothing measurable. Long runs and the live process keep the default JIT.
- **Decompiler.** DecompInterface with the program's default options (`grabFromProgram`), simplification style `decompile`, the default per-function timeout (30 s). A timeout counts as a failure and is reported in its own column.
- **Durable store.** Ghidra's own project database, saved after analysis. Retained disk is the project directory. Ghidra keeps no decompiled C in it, so the exported C (gzip JSON lines) is reported beside it.

## Sandbox and measurement

Every measured process of all three tools runs as:

```
taskset -c $GC_CPU bwrap <sandbox> /usr/bin/time -f '%e %U %S %M' -o /out/tmp/<file> <tool argv>
```

- **Sandbox** (`ghidra_adapter.sandbox`, the peer benchmark's): `--unshare-all` without `--share-net` (no network), read-only `/usr` and corpus (`/corpus`), the tool's files read-only (`/ghidra`, `/scripts`, `/zw`, `/borer`), one private writable directory (`/out`), a tmpfs `/tmp` and a cleared environment.
- **Where GNU time runs.** It sits inside the sandbox, directly above the tool. Under `--unshare-pid` bwrap's pid-1 helper reaps the tool, so a GNU time outside bwrap sees none of its CPU time or memory. The first trial read 0.0 s CPU and 2 MiB for a 250 s Ghidra run.
- **Peak memory** is the larger of two figures. GNU time's `%M` is the largest single process. A 10 ms sampler sums the resident size of every process in the sandbox. Ghidra runs a JVM and a native `decompile` process side by side, so `%M` alone would report only the larger of the two. zword and Borer are measured the same way.
- **Pinning.** Everything is pinned to CPU 28 (`GC_CPU`). The host was shared with other agents on other CPUs. Each timing is repeated `GC_ROUNDS` = 3 times (one extra unrecorded warm-up for the first-answer and warm-read routes) and the median is reported. CPU time and peak RSS are steadier than wall time.

## Steps (`run_ghidra.sh [step ...]`, implemented in `compare.py`)

| Step | What runs | Output under `GC_OUT/raw` |
|---|---|---|
| `setup` | copies the Ghidra scripts to `GC_WORK/scripts`, checks both archive hashes, records tool hashes and conditions | `../manifest.json` |
| `ghidra_m1` | per binary, one process with default analysis: `-import`, auto-analysis, then `ZwBench.java all`, which first answers the six agent tasks for the gate's target (the cold route of metrics 2 and 6, with a timestamp, CPU and RSS after each) and then decompiles every non-external function. The project is saved, then the function inventory is exported | `ghidra-m1/<bin>.default.json` |
| `ghidra_tuned` | the same with the speed-tuned analyzers, without the cold answers | `ghidra-m1/<bin>.tuned.json` |
| `ghidra_texts` | `ZwBench.java list` on the saved project (read-only): Ghidra's C and a sidecar for every entry of the metric 4 sample and both metric 5 samples. Where Ghidra has no function at an entry, the export creates one, as a user would, in a transaction that is never saved, and records `created` | `ghidra-texts/<bin>.json.gz`, `<bin>.inventory.json.gz` |
| `quality` | metric 4 on the gate's 200 entries; Ghidra's C parsed by `m4_quality.analyze_ghidra`, zword's and Borer's batch 4 texts re-parsed by the same code | `m4-quality/<bin>.json` |
| `replay` | metric 5: `native-replay/replay.py` with Ghidra as a third tool, both seeds (20261119, 20261120), 100 functions each | `m5-native-seed<seed>/<bin>.json` |
| `ghidra_first` | metric 2, Ghidra's fastest cold route: `-import -noanalysis -readOnly` and `ZwBench.java one <target>` (create the function, decompile it) | `ghidra-m2/<bin>.json` |
| `ghidra_warm` | metric 3: a new analyzeHeadless process on the saved project (`-process -noanalysis -readOnly`, decompile the target), then a long-lived analyzeHeadless process running `ZwBench.java serve` (one request per stdin line) for live reads | `ghidra-m3/<bin>.json` |
| `ghidra_agent` | metric 6: each task as one warm CLI process and as live requests; the cold answer comes from `ghidra_m1`; every answer judged by the gate's rules and `reference.py` | `ghidra-m6/<bin>.json` |
| `peers_m1`, `peers_first`, `peers_warm`, `peers_agent` | zword (`import`, `sweep-prepare`, `sweep-run --all --workers 1`; one-call `decompile`, `find-function`, ...; `zword-mcp`) and Borer (`index`, `decompile`, ...; Borer MCP) through the identical wrapper | `peers-m*/<bin>.json` |
| `summarize` | `summary.md` and `summary.json`: one table per axis, the winner of every row, the rows Ghidra wins | |

In the committed results under `benchmarks/results`, the pseudocode and disassembly texts of the proprietary inputs (notepad, ntdll, shell32, BootabilityBrain) are removed or redacted and kept in a private archive; see `../../results/RIGHTS-AUDIT.md`. Every count, timing and verdict stays.

Addresses: Ghidra loads a position-independent ELF (tar, python3.12) at 0x100000, not at the link address 0 that the gate, zword and Borer use. Every address passed to Ghidra is shifted by that difference and every address Ghidra returns is shifted back (`compare.expected_delta`, checked by `ghidra_delta` against the function listings).

## What each metric means for Ghidra

- **1 whole binary.** Functions found: Ghidra's non-external functions, thunks included. Decompiled: functions whose decompilation completed. Timeouts and failures are counted separately and never dropped.
- **2 first answer.** The full C of the gate's fixed function, cold, in one process. There are two routes:
  - without auto-analysis: `import -noanalysis`, create the function and decompile it;
  - with default auto-analysis: read from the metric 1 process.

  The second route's CPU and RSS are what that process had used when the answer was printed.
- **3 warm read.** Ghidra keeps no decompiled C in its project. A warm read therefore re-decompiles the function from the saved, analysed project, in a fresh process (CLI) or in a process that stays alive (live).
- **6 agent tasks.** All six tasks are measured three ways:
  - one analyzeHeadless process with `ZwBench.java query` (CLI warm);
  - live requests to one process;
  - cold, from the metric 1 process.

  The answers are judged as for zword and Borer:
  - find by name: the symbol-table address is listed;
  - find by address: the sampled function start is returned;
  - decompile: complete C;
  - xrefs, callers and find by string: `reference.py`'s third-party disassembly and image metadata, with the gate's judge functions.

  zword's and Borer's correctness are the batch 4 verdicts for the same builds. Their timings are re-measured here.
- **4 and 5.** These follow the gate's definitions. Ghidra's own markers of code it could not express are `halt_baddata()`, `halt_unimplemented()` and `UNRECOVERED_JUMPTABLE`. Native replay compiles Ghidra's C against `native-replay/shims/ghidra.h` with the sidecar's facts; the rules are listed in `../native-replay/README.md`.

## Kuna

Kuna (https://github.com/Noelo-Lab/kuna, Apache-2.0) is a Rust decompiler originally ported from Ghidra. It is measured as a fourth tool on metric 1 (whole binary), metric 2 (first answer) and metric 5 (native replay), through the same sandbox, wrapper and CPU as the other three (`kuna_adapter.py`). It keeps no store between processes and has no MCP server, so metrics 3 and 6 are not measured for it; metric 4 is not wired yet.

### Release under test

| | |
|---|---|
| Release | Kuna v1.1017, published 2026-12-08, the latest release with a prebuilt Linux x86-64 binary when this adapter was written. Tag `v1.1017` points at commit `7b341790e20a2994dd19a4eb14525951d0406ab3`. Kuna releases nightly; newer releases are not picked up |
| Archive | `kuna-v1.1017-linux-x86_64.tar.gz` (the glibc build; the release notes say the musl build decompiles about a fifth slower), https://github.com/Noelo-Lab/kuna/releases/download/v1.1017/kuna-v1.1017-linux-x86_64.tar.gz, SHA-256 `3118b06a0c1e2091d634dac51a02fe08de310d1637b4363847e92dfb6dad71fd`. The release publishes no checksum file; this is the GitHub asset digest, which the download matched. `kuna_setup` checks it again |
| Binary | `kuna` inside the archive, SHA-256 `4e76c0549bb21360bc9ad0a1dd86e7f7af89a09b06824ee3b1f563c8ef08379a`, `kuna --version` prints `kuna 1.1017` |
| Specs | `kuna-v1.1017-specs.tar.gz`, SHA-256 `288405cdf3b65e1c202ff6e7adfc9d41fc8b68e1c38c33bb00671d0b0f81741a` (asset digest), used only to check the tree below |
| Tree | `$KUNA_ROOT` (default `~/zword-bench/peers/kuna-v1.1017`): `dl/` (both archives), `tree/kuna-v1.1017-linux-x86_64/` (the extracted release), `specs/` (the extracted specs asset), `specs-builtin/specs-d4b81d1795b39911/` (the tree kuna unpacked itself). Each was created empty for its contents. The download is untrusted: `kuna` runs only inside the sandbox |

To recreate the tree: download both assets into `dl/`, check them with `sha256sum -c` against the values above, extract the binary archive into `tree/` and the specs archive into `specs/`; `kuna_setup` lets kuna unpack its built-in tree (inside the sandbox) and copies it to `specs-builtin/`.

### Configuration

- **Kuna's defaults.** No `--mode`: Kuna's documented `auto` policy picks `aggressive` under 500 KiB (notepad, tar), `reliable` up to 2 MiB (none here) and `fast` from 2 MiB (the other six), with `ctypes` on. No `--jobs` (the default, one serial process). Kuna's default per-function watchdog: 10 s in an unfiltered `fast` export, 120 s otherwise. A function the watchdog stops is a failure; `export_counts` counts it as a timeout.
- **Fastest configuration.** `kuna_fast` runs `--mode fast`, Kuna's documented latency-first preset, where `auto` is not already `fast` (notepad and tar). The speed rows take the faster of the two runs, as Ghidra's take the fastest of its three. Function counts, texts and replay use the default run.
- **Specs.** A release `kuna` unpacks its compiled SLEIGH tree into the user cache on first use. A fresh sandbox would do that install step again in every measured process. Every measured process therefore reads the tree kuna unpacked itself, read-only, through `KUNA_SPECS` (the override `docs/cli.md` documents). `kuna_setup` checks that the tree's 529 files are byte-identical to the compiled files of the specs asset. The smoke test checked that the text is byte-identical with and without the override.
- **Sandbox.** As for every tool: Kuna's tree read-only at `/kuna`, the specs at `/kuna-specs`, `HOME` and `XDG_CACHE_HOME` under `/out`, no network.

### Steps

| Step | What runs | Output under `GC_OUT/raw` |
|---|---|---|
| `kuna_setup` | checks both archive digests and the binary hash, unpacks the built-in specs once if needed, checks them against the specs asset | `kuna-manifest.json` |
| `kuna_m1` | metric 1: `kuna decompile-project /corpus/<bin> -o /out/proj` in a fresh directory, `GC_ROUNDS` times. A first run longer than `GC_KUNA_LONG_RUN_S` (300 s CPU, mainstream-compare's `LONG_RUN_S`) is not repeated; Ghidra's whole-binary runs are one per configuration. Counts come from the completion line (`functions: N ok, M failed`), checked against the README and the `.c` blocks | `kuna-m1/<bin>.default.json` |
| `kuna_fast` | the same with `--mode fast`, on inputs under 2 MiB | `kuna-m1/<bin>.fast.json` |
| `kuna_recount` | the counts of each recorded `kuna_m1`/`kuna_fast` run whose export is kept (the first trial), read again: functions, decompiled, failed, and `budget_stops`, the failures that are Kuna's per-function budget (its error reason `per-function decompile budget exceeded`). A failed function is a block of its own in the `.c` (header with the reason, no body); runs recorded before that rule counted 0 | `kuna-m1/<bin>.*.json`, updated in place |
| `kuna_first` | metric 2: `kuna decompile /corpus/<bin> <target> --addr`, fresh directory, `GC_ROUNDS` + 1 runs (the first one not recorded) | `kuna-m2/<bin>.json` |
| `kuna_texts` | Kuna's text for every sampled entry, from `kuna_m1`'s first export; entries the export lacks via `kuna decompile-all --addr @FILE --json` (one untimed process); the `.h` type block, global declarations and prototypes | `kuna-texts/<bin>.json.gz`, `.header.json.gz`, `.inventory.json.gz` |
| `replay` | with `raw/kuna-texts` present, Kuna is the fourth tool (`../native-replay/README.md`, "Kuna as a fourth tool") | `m5-native-seed<seed>/<bin>.json` |
| `summarize_kuna.py` | four-tool tables for metrics 1, 2 and 5 | `../summary-kuna.md`, `../summary-kuna.json` |

`GC_REPLAY_SAMPLE` and `GC_REPLAY_SEEDS` shrink the replay for a smoke test (the samples are the lowest hash ranks, so a smaller sample is the start of the full one).

### The timed run

`run_kuna_timing.sh` runs, one after another on `GC_CPU` (default 16, the driver on `GC_DRIVER_CPU`, default 18): `setup`, `kuna_setup`, `peers_first`, `ghidra_first`, `kuna_first`, `peers_m1`, `kuna_m1`, `kuna_fast`, `ghidra_fast`, `ghidra_tuned` (on the six binaries where tuned was the faster Ghidra configuration in ghidra-compare-2) and `summarize_kuna.py`. It copies the harness to ext4 first (`GC_RUN_ROOT`), and logs the load average and the busiest processes before every step (`logs/timed-load.log`). `ZWORD_BIN` and `ZWORD_MCP_BIN` must name the zword build under test; there is no default. The correctness steps (`kuna_texts`, `replay`) are not timing steps and are run separately.

### Smoke test (2026-12-09, no timings)

Each binary exported once with the default configuration, two at a time on CPUs 30 and 31 while other agents' builds kept the host loaded (load average 10 to 74). Wall times are not measurements. Kuna loaded every format, the arm64e BootabilityBrain included; nothing was refused. Ghidra's count from ghidra-compare-3 is given for scale (different discovery rules).

| binary | format | `auto` resolves to | functions found | decompiled | failed | first answer (`decompile --addr`, gate target) | wall, loaded host |
|---|---|---|---:|---:|---:|---|---:|
| notepad.exe | PE x86-64 | aggressive | 522 (Ghidra 519) | 522 | 0 | complete C | 178 s |
| tar | ELF x86-64 PIE | aggressive | 823 (Ghidra 827) | 823 | 0 | complete C | 23 to 48 s |
| gofmt | Mach-O arm64 | fast | 3,322 (Ghidra 3,321) | 3,322 | 0 | complete C | 45 s |
| gofmt | ELF arm64 | fast | 3,181 (Ghidra 2,192) | 3,181 | 0 | complete C | 42 s |
| ntdll.dll | PE x86-64 | fast | 4,651 (Ghidra 4,656) | 4,649 | 2 | complete C | 146 s |
| python3.12 | ELF x86-64 PIE | fast | 25,682 (Ghidra 7,270) | 25,447 | 235, all stopped by the 10 s watchdog | complete C | 3,609 s |
| BootabilityBrain | Mach-O arm64e | fast | 13,957 (Ghidra 14,228) | 13,957 | 0 | complete C | 167 s |
| shell32.dll | PE x86-64 | fast | 32,159 (Ghidra 32,455) | 32,154 | 5 | complete C | 538 s |

Adapter check (`kuna_m1`, `kuna_first` and `kuna_texts` through the harness, one round): tar 823 functions, 0 failed, all 322 sampled entries found in the export; on shell32 28 of the 399 sampled entries came from the selection run, on notepad 1 of 311. Native replay of all four tools on tar, seed 20261119, 100 functions, on a loaded host: zword 81, Ghidra 73, Borer 56, Kuna 55 (compiled: zword 100, Ghidra 97, Borer 89, Kuna 79). The first twelve sampled functions on five more binaries, Kuna against Ghidra: notepad 10 and 11, shell32 10 and 11, BootabilityBrain 9 and 8, Mach-O gofmt 2 and 5, ELF gofmt 2 and 7. These are smoke figures, not results.

### Not like for like

- Each tool runs with its own defaults. Ghidra's per-function decompile timeout is 30 s; Kuna's watchdog is 10 s on the six `fast` inputs and 120 s on notepad and tar. On python3.12 the watchdog stopped 235 functions in the smoke run, so about 2,350 s of that run's 3,609 s were functions Kuna gave up on (Ghidra: 26 timeouts at 30 s in ghidra-compare-3).
- Kuna's `auto` changes with input size: notepad and tar get the slower `aggressive` preset, the larger inputs the `fast` preset, which discovers fewer functions by design (`docs/modes.md`). The speed rows take the faster of `auto` and `fast`.
- `decompile-project` always writes a labelled disassembly of every code section beside the C (127 MB for shell32), which Ghidra's and zword's whole-binary runs do not. It has no option to skip it, so Kuna's whole-binary time includes that I/O.
- Kuna's replay texts come from its whole-binary export, with program-wide prototypes, as Ghidra's come from its analysed project. They compile against Kuna's own `.h`, which leaves some libc types opaque. A local of such a type does not compile: 12 of tar's 100 seed-20261119 functions (locals of `stat`, `tm`, `timespec`). This adapter does not supply the platform layout Kuna did not print.
- Kuna's Go texts name things that are not C and that the adapter does not resolve: Go symbols with no image address in the text's spelling (`go:typedesc`), and pieces of values wider than 8 bytes (`v31._0_40_`). On the gofmt samples these are most of Kuna's compile errors.

## Limits

- One run of each whole-binary configuration per binary (not three).
- The review rerun (fast configuration, first answer, warm and agent rows, texts, quality, replay) ran on CPU 29; the first run, including all zword and Borer timings, on CPU 28 (same host and CPU model).
- The Ghidra cold rows of metrics 2 (with analysis) and 6 are read inside the metric 1 process. They are one measurement each, not a median. Their CPU counts the JVM and the decompiler processes alive at the answer, so it is a lower bound. Their wall time and RSS are exact.
- The whole-binary Ghidra runs use GNU time's 10 ms resolution. They took minutes, and `timer.py` was added for the short processes afterwards.
- Live rows are timed by the Python driver (`perf_counter` around each request), not inside the sandbox. Pin the driver to idle CPUs: in ghidra-compare-2 a driver on CPUs another job kept busy added about 4 ms to every zword and Borer live reply (those rows were rerun with the driver on idle CPUs).
- Ghidra's live process reads one request per stdin line. zword's and Borer's live servers answer full JSON-RPC MCP requests, so the live rows do not use the same transport.
- zword and Borer agent-task correctness is taken from the batch 4 gate, not judged again. Their outputs are deterministic for the same build and input.
