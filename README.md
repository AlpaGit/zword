<p align="center">
  <img src="docs/assets/zword-banner.png" alt="Zword" width="560">
</p>

<p align="center">
  <strong>The reverse engineering engine built for AI agents.</strong><br>
  Decompile whole binaries in seconds. Every answer is backed by the original bytes.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-blue"></a>
  <img alt="Written in Rust" src="https://img.shields.io/badge/written%20in-Rust-orange">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-native-black">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey">
</p>

<p align="center">
  <a href="#benchmarks">Benchmarks</a> |
  <a href="#quick-start">Quick start</a> |
  <a href="#use-it-from-your-agent">Agents</a> |
  <a href="#use-it-from-the-terminal">Terminal</a> |
  <a href="#what-it-reads">Formats</a> |
  <a href="#documentation">Docs</a>
</p>

---

Zword reads executables, libraries, firmware and app packages, finds their functions, follows references and decompiles machine code to typed C. It ships as two Rust binaries with no runtime to install: `zword` for the terminal and scripts, and `zword-mcp` as a shared MCP server for AI agents.

## About this fork

Fork of [sai2fast/zword](https://github.com/sai2fast/zword) taken at commit `13399e6` (Apache License 2.0). Modified source files note this on line 1. Key additions in this fork:

- **Large-binary scale and reliability**: full PE `.pdata` and exception tables up to 325 MB images, bounded region layout, and crash-safe atomic sweeps.
- **Higher-fidelity decompilation**: typed structs and arrays, exact internal callee arity, x86 SSE2/AVX2/AVX-512/FMA3 and AArch64 NEON lifting, Go/Rust/C++/.NET NativeAOT/IL2CPP support, and cleaner loop/epilogue structure.
- **Fast parallel storage across native, .NET CIL and WebAssembly**: block-compressed packs (`.zpack`, `.cilpack`, `.wasmpack`), contiguous run files, and low-contention verified snapshots.
- **Continuous source-oracle testing**: stripped open-source builds checked against their debug/DWARF source builds and compared to Ghidra 12.2.

Full per-commit notes and before/after metrics live in [CHANGELOG.md](CHANGELOG.md#fork-changes-alpagitzword).

## Benchmarks

### Zword (`c2cda87`) vs Ghidra 12.2 (open-source multi-language corpus)

Measured on identical idle 8-core Linux VMs (12 GiB cgroup RAM cap, 600 s timeout, cold store). Both tools analyzed identical stripped binaries blind, verified against unstripped debug twins compiled from the same source. Across all 17 native binaries, Zword is **25x to 251x faster** (median **44x**), uses **7x to 23x less RAM** (30 to 430 MB vs 567 to 4,734 MB), achieves **98.7% to 100.0%** function recall (100.0% on 12 of 14 vs Ghidra's **32.8% to 97.3%**), and reaches **100.0% call-graph recall** and **100.0% modeled functions** across every native target.

| Binary | Target | Size | Time (Zword / Ghidra) | RAM (MB) | Fn Recall | Decomp OK | Call Graph | Params | Calls | Modeled |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `inventory-gcc` | ELF x64 C | 0.02 MB | **0.04s** / 10.04s (**251x**) | **30** / 567 | - | 94.7% / 100.0% | - | - | - | 100.0% / 100.0% |
| `inventory.exe` | PE x64 C | 0.14 MB | **0.19s** / 17.09s (**90x**) | **48** / 810 | - | 87.9% / 100.0% | - | - | - | 100.0% / 100.0% |
| `tar` | ELF x64 C | 0.44 MB | **0.47s** / 20.02s (**43x**) | **78** / 934 | - | 98.2% / 99.9% | - | - | - | 100.0% / 100.0% |
| `sqlite3` | ELF x64 C | 1.68 MB | **1.32s** / 48.54s (**37x**) | **130** / 1,797 | **100.0%** / 63.2% | 98.4% / 100.0% | **100.0%** / 94.8% | 76.9% / **100.0%** | 95.6% / **98.1%** | 100.0% / 100.0% |
| `zstd` | ELF x64 C | 0.81 MB | **0.87s** / 26.94s (**31x**) | **132** / 1,211 | **100.0%** / 66.2% | 99.1% / 100.0% | **100.0%** / 58.2% | 86.7% / **90.0%** | 100.0% / 100.0% | 100.0% / 100.0% |
| `redis-server` | ELF x64 C | 3.81 MB | **2.95s** / 72.76s (**25x**) | **148** / 1,742 | **100.0%** / 80.7% | 96.9% / 100.0% | **100.0%** / 64.7% | 86.7% / **90.0%** | 97.3% / **100.0%** | 100.0% / 100.0% |
| `simdjson-cli` | ELF x64 C++ | 0.50 MB | **0.37s** / 22.34s (**60x**) | **130** / 1,021 | **100.0%** / 32.8% | 94.8% / 100.0% | **100.0%** / 85.0% | 71.4% / **88.9%** | **100.0%** / 99.1% | 100.0% / 100.0% |
| `ninja` | ELF x64 C++ | 0.43 MB | **0.35s** / 21.58s (**62x**) | **62** / 994 | **100.0%** / 69.6% | 99.6% / 99.8% | **100.0%** / 62.4% | 64.3% / **66.7%** | 100.0% / 100.0% | 100.0% / 100.0% |
| `ripgrep` | ELF x64 Rust | 5.14 MB | **1.66s** / 79.73s (**48x**) | **127** / 2,064 | **100.0%** / 40.7% | 98.1% / 99.5% | **100.0%** / 60.3% | **28.6%** / 27.3% | **100.0%** / 96.1% | 100.0% / 100.0% |
| `zword` | ELF x64 Rust | 34.50 MB | **13.00s** / >600s (**>46x**) | **326** / 4,201 | **100.0%** / 80.0% | **95.4%** / timeout | **100.0%** / 84.1% | 20.0% / **23.1%** | **100.0%** / 99.8% | 100.0% / 100.0% |
| `esbuild` | ELF x64 Go | 10.59 MB | **4.36s** / 174.19s (**40x**) | **205** / 4,734 | **100.0%** / 59.3% | 96.4% / 100.0% | **100.0%** / 89.8% | **26.7%** / 21.4% | 99.7% / **100.0%** | 100.0% / 100.0% |
| `caddy` | ELF x64 Go | 56.04 MB | **16.92s** / >510s (**>30x**) | **430** / 2,879 | **100.0%** / timeout | **99.2%** / timeout | **100.0%** / timeout | - | **100.0%** / timeout | **100.0%** / timeout |
| `dotnet-aot` | ELF x64 C# AOT | 3.22 MB | **2.23s** / 78.76s (**35x**) | **144** / 1,634 | **98.7%** / 60.0% | 98.9% / 100.0% | **100.0%** / 67.7% | **78.6%** / 77.8% | 90.5% / **100.0%** | 100.0% / 100.0% |
| `sqlite3-pe` | PE x64 C | 1.61 MB | **2.55s** / 93.88s (**37x**) | **136** / 1,703 | **99.9%** / 97.3% | 96.5% / 100.0% | 100.0% / 100.0% | **86.7%** / 80.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| `zstd-pe` | PE x64 C | 0.86 MB | **0.89s** / 56.68s (**64x**) | **148** / 1,475 | **100.0%** / 94.9% | 94.1% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% / 100.0% | 100.0% / 100.0% |
| `sqlite3-arm64` | ELF AArch64 C | 1.64 MB | **1.34s** / 58.36s (**44x**) | **115** / 2,333 | **100.0%** / 74.2% | 99.0% / 100.0% | **100.0%** / 98.4% | 93.3% / **100.0%** | 100.0% / 100.0% | 100.0% / 100.0% |
| `zstd-arm64` | ELF AArch64 C | 0.76 MB | **0.67s** / 41.73s (**62x**) | **103** / 1,246 | **100.0%** / 76.7% | 98.8% / 100.0% | **100.0%** / 79.7% | **93.3%** / 83.3% | 100.0% / 100.0% | 100.0% / 100.0% |

Notes: Zword's **Decomp OK** column counts strict `complete` functions only (non-failed output is **100.0%** on all 17 binaries, 0 failures, 0 panics); Ghidra does not distinguish complete from partial functions. The oracle parser now checks all 14 to 15 sampled functions per binary, including functions with leading use-type `struct` definitions. Params and Calls of `sqlite3`, `sqlite3-pe` and `sqlite3-arm64` come from the shown-arity layer (Iteration 26), Decomp OK of `ripgrep` and `zword` and Calls of `ripgrep` from the ELF x86-64 noreturn proofs through a trap after a call (Iteration 27), Calls of `sqlite3` from the strict shown-arity rules (Iteration 27B), and the updated Decomp OK cells from the unread-unknown-bits layer (Iteration 28), the callee preserved-registers layer (Iteration 29), the callee-saved table bases and ELF x86-64 unguarded table rows (Iteration 30), the strict callee proofs and bounded unguarded table rows (Iteration 31, which take back unsound proofs on `sqlite3` and `redis-server`), and the indirect jumps read as tail calls (Iteration 32), on the same VM and sampled functions.

Bytecode targets (not built into Ghidra 12.2 out of the box): `Newtonsoft.Json.dll` (.NET CIL, 4,277 methods) sweeps in **0.10 s** (3.7 MB store, **100.0%** complete on all 4,154 methods with IL bodies, 0 partial, 0 failed, 100% resolved/modeled); `zstd-wasm` (Wasm32, 270 functions) sweeps in **0.20 s** (5.3 MB store, 100.0% across all metrics).

### Zword vs Ghidra 12.2 and Borer 0.3 (upstream single-core suite)

<p align="center">
  <img src="docs/assets/zword-borer-ghidra.png" alt="Zword vs Borer 0.3 vs Ghidra 12.2 on eight binaries: wall time 61 s, 5 min and 39 min; peak memory 56 MB, 383 MB and 2.9 GB; first answer 90 ms, 363 ms and 6.3 s" width="840">
</p>

On the upstream eight-binary single-core suite, Zword finishes in **61 s** (peak 56 MB) vs **5 min** for Borer 0.3 (383 MB) and **39 min** for Ghidra 12.2 (2.9 GB), with 1,203 of 1,600 recompiled functions matching original execution vs 974 for Ghidra and 918 for Borer. Full tables and methods: [Benchmarks](benchmarks/README.md) and [Ghidra comparison](benchmarks/results/ghidra-compare-3/summary.md).

**Readability vs Ghidra 12.2** (105 functions across 5 binaries):

| Metric | Zword | Ghidra 12.2 |
| --- | ---: | ---: |
| Functions won (18 ties) | **53** | 33 |
| `goto` statements / labels | **92 / 36** | 142 / 100 |
| Unknown values | **22** | 102 |
| `DAT_` placeholder names | **0** | 248 |
| Median function length (lines) | **17** | 21.5 |

## Quick start

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
zword-mcp setup          # registers Zword with Claude Code, Claude Desktop and Cursor
```

Requires Rust 1.98+ (MSVC or MinGW-w64 on Windows). See [Install and prebuilt binaries](docs/install.md#prebuilt-binaries) and the [Quickstart](docs/quickstart.md#start-with-an-unfamiliar-file).

## Use it from your agent

`zword-mcp setup` creates `~/zword/store` and `~/zword/samples` and registers `zword-mcp` with detected MCP clients without touching the network. To register manually or share one HTTP server across agents:

```sh
claude mcp add zword -- /abs/path/zword-mcp --store /abs/path/zword-store --import-root /abs/path/samples

# Or shared loopback HTTP server:
zword-mcp --listen 127.0.0.1:8765 --store /abs/path/zword-store --import-root /abs/path/samples
claude mcp add --transport http zword http://127.0.0.1:8765/mcp
```

Core MCP tools (every reply includes `status`, provenance and pagination via `next_call`):

| Task | Tool |
| --- | --- |
| Locate a function by name or address | `find_function`, `function_at` |
| Decompile a function to typed C | `decompile` |
| Callers, callees, arguments and xrefs | `callers`, `callees`, `caller_args`, `xrefs` |
| Find strings, bytes, instructions or constants | `find_string`, `search_bytes`, `search_instructions`, `search_constants` |
| Inspect classes, vtables, ObjC/Swift or packages | `list_classes`, `read_class`, `metadata`, `inspect_artifact` |
| Diff versions, emulate, annotate or debug | `diff_binaries`, `emulate_function`, `annotate`, `debug_open` |

See [Agent quickstart](docs/quickstart-agents.md) and [Agent workflow](docs/agent-workflow.md).

## Use it from the terminal

```sh
zword find-function ./app parse_header        # locate a function
zword callers ./app parse_header              # inspect callers
zword decompile ./app parse_header --text     # print typed C pseudocode
zword find-string ./app 'usage:'              # trace string references
zword sweep-export ./app --output app.tsv     # decompile the whole binary
```

Import/export Ghidra or IDA annotations with `zword interop-import` / `zword interop-export` ([Coming from Ghidra or IDA](docs/coming-from-ghidra.md)), and apply static library signatures with `zword libsig-apply` ([Library signatures](docs/library-signatures.md)). See the full [Command reference](docs/cli-reference.md).

## What it reads

| Area | Supported |
| --- | --- |
| **Binaries** | ELF and `.so`; PE/PE32+ (`.exe`, `.dll`, `.sys`, `.efi`); Mach-O thin, universal and fileset |
| **ISAs** | x86-64, i386, AArch64 (arm64e), ARM32/Thumb, RISC-V, PowerPC, MIPS32/64, R5900, Cell PPU/SPU |
| **Managed / Bytecode** | .NET CIL, Android DEX, Java class/JAR/JMOD, WebAssembly |
| **Apple** | IPSW, kernelcaches, dyld shared caches, chained fixups, ObjC/Swift metadata, IMG4, APFS |
| **Containers & Consoles** | ZIP, IPA, APK, UDIF, HFS+, `.a`/`.lib`, PS1-5, Xbox XBE |

## Documentation

- [Install](docs/install.md)
- [Quickstart](docs/quickstart.md)
- [Agent quickstart](docs/quickstart-agents.md)
- [Agent workflow](docs/agent-workflow.md)
- [Command reference](docs/cli-reference.md)
- [Pseudocode semantics](docs/pseudocode-semantics.md)
- [Benchmarks](benchmarks/README.md)
- [Apple platform](docs/apple-platform.md) | [Kernelcache](docs/kernelcache.md) | [dyld shared cache](docs/dyld-shared-cache.md) | [ObjC and Swift](docs/objc-swift-metadata.md) | [Apple firmware](docs/apple-firmware.md)
- [Changelog](CHANGELOG.md)
- [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
