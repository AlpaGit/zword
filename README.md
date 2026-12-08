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
- **Higher-fidelity decompilation**: typed structs and arrays, exact internal callee arity, x86 SSE2/AVX2/FMA3 and AArch64 NEON lifting, Go/Rust/C++/.NET NativeAOT/IL2CPP support, and cleaner loop/epilogue structure.
- **Fast parallel storage across native, .NET CIL and WebAssembly**: block-compressed packs (`.zpack`, `.cilpack`, `.wasmpack`), contiguous run files, and low-contention verified snapshots.
- **Continuous source-oracle testing**: stripped open-source builds checked against their debug/DWARF source builds and compared to Ghidra 12.2.

Full per-commit notes and before/after metrics live in [CHANGELOG.md](CHANGELOG.md#fork-changes-alpagitzword).

## Benchmarks

### Open-source multi-language corpus (stripped release builds)

Measured on Linux (8 cores, cold store, commit `1679370`). Each stripped binary is analyzed blind and checked against its unstripped debug build from the same source. Same-VM Ghidra 12.2 wall-time and resolution comparison columns are being added next.

| Binary | Language / Target | Size | Time (8c) | Functions | Fn Recall | Complete | Call Graph | Params | Resolved Calls | Modeled Instrs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sqlite3` | C (ELF x64) | 1.7 MB | 1.48 s | 2,556 | 100.0% | 94.9% | 100.0% | 88.9% | 95.9% | 100.0% |
| `zstd` | C AVX2 (ELF x64) | 0.8 MB | 0.87 s | 1,030 | 100.0% | 91.6% | 100.0% | 90.9% | 100.0% | 100.0% |
| `redis-server` | C (ELF x64) | 3.8 MB | 3.95 s | 7,589 | 100.0% | 86.3% | 100.0% | 75.0% | 87.2% | 100.0% |
| `simdjson-cli` | C++ (ELF x64) | 0.5 MB | 0.37 s | 172 | 100.0% | 89.0% | 100.0% | 80.0% | 100.0% | 93.3% |
| `ninja` | C++ (ELF x64) | 0.4 MB | 0.41 s | 935 | 100.0% | 99.4% | 97.8% | 80.0% | 100.0% | 100.0% |
| `ripgrep` | Rust (ELF x64) | 5.1 MB | 1.62 s | 9,052 | 100.0% | 91.2% | 100.0% | 66.7% | 100.0% | 100.0% |
| `zword` | Rust (ELF x64) | 34.5 MB | 12.43 s | 34,423 | 100.0% | 81.8% | 100.0% | 37.5% | 100.0% | 100.0% |
| `esbuild` | Go (ELF x64) | 10.6 MB | 4.14 s | 8,713 | 100.0% | 78.4% | 100.0% | 28.6% | 99.7% | 100.0% |
| `caddy` | Go (ELF x64) | 56.0 MB | 18.21 s | 72,166 | 100.0% | 70.3% | 100.0% | n/a | 100.0% | 100.0% |
| `dotnet-aot` | C# NativeAOT (ELF x64) | 3.2 MB | 2.10 s | 8,725 | 95.1% | 96.9% | 100.0% | 66.7% | 91.0% | 100.0% |
| `sqlite3` | C (PE x64 MinGW) | 1.6 MB | 2.81 s | 2,666 | 97.8% | 94.2% | 100.0% | 80.0% | 100.0% | 100.0% |
| `zstd` | C (PE x64 MinGW) | 0.9 MB | 0.99 s | 1,032 | 95.4% | 91.8% | 100.0% | 76.9% | 100.0% | 100.0% |
| `sqlite3` | C (ELF AArch64) | 1.6 MB | 1.18 s | 2,464 | 100.0% | 91.4% | 77.8% | 100.0% | 100.0% | 100.0% |
| `zstd` | C (ELF AArch64) | 0.8 MB | 0.65 s | 945 | 100.0% | 89.2% | 100.0% | 100.0% | 100.0% | 93.3% |
| `Newtonsoft.Json` | C# (.NET CIL) | 0.7 MB | 8.75 s | 4,277 | n/a | 88.1% | n/a | n/a | 100.0% | 100.0% |
| `zstd` | C (Wasm32) | 0.4 MB | 0.46 s | 270 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |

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
