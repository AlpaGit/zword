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

## About this fork

This fork of [sai2fast/zword](https://github.com/sai2fast/zword) combines the 0.2.2 engine with additional x86 and Arm lifting, call and type recovery, and compact storage for native, CIL and WebAssembly sweeps. [Changes](CHANGELOG.md#fork-changes-alpagitzword) and [pseudocode semantics](docs/pseudocode-semantics.md) describe the differences.

## Quick start

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
zword --help
zword-mcp --help
```

Use Rust 1.98.1 or later. To update a source build, run `git pull --ff-only` and repeat the install command. Check `zword --version` before reopening a project. Each package version uses its own stores.

## Benchmarks

Zword 0.2.2-alpagit (`43f8115`) and Ghidra 12.2 ran on the same 8-core Linux VM with the same stripped public binaries. Each pair lists Zword first. Zword times and peak memory are medians of three fresh exports on December 15, 2026. Ghidra ran on December 8.

| Binary | Target | MiB | Seconds | Speedup | Peak MiB | Functions found | Complete / OK | Call graph | Params | Calls resolved (sample) | Zword unknown (full) | Modeled |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| inventory-gcc | ELF x64 C | 0.02 | 0.0226 / 10.04 | 443.5x | 32 / 567 | - | 84.2% / 100.0% | - | - | - / 100.0% (16/16) | 1 | 100.0% / 100.0% |
| inventory.exe | PE x64 C | 0.14 | 0.15 / 17.09 | 114.8x | 49 / 810 | - | 72.8% / 100.0% | - | - | - / 76.8% (43/56) | 68 | 100.0% / 100.0% |
| tar | ELF x64 C | 0.44 | 0.45 / 20.02 | 44.7x | 69 / 934 | - | 77.8% / 99.9% | - | - | - / 100.0% (133/133) | 53 | 99.9% / 100.0% |
| sqlite3 | ELF x64 C | 1.68 | 1.40 / 48.54 | 34.7x | 101 / 1797 | 100.0% / 63.2% | 75.7% / 100.0% | 100.0% / 94.8% | 76.9% / 100.0% | 100.0% (171/171) / 98.1% (106/108) | 181 | 100.0% / 100.0% |
| zstd | ELF x64 C | 0.81 | 0.81 / 26.94 | 33.2x | 88 / 1211 | 100.0% / 66.2% | 79.7% / 100.0% | 100.0% / 58.2% | 86.7% / 90.0% | 100.0% (161/161) / 100.0% (139/139) | 23 | 100.0% / 100.0% |
| simdjson-cli | ELF x64 C++ | 0.50 | 0.36 / 22.34 | 62.8x | 107 / 1021 | 100.0% / 32.8% | 82.6% / 100.0% | 100.0% / 85.0% | 71.4% / 88.9% | 100.0% (309/309) / 99.1% (223/225) | 9 | 100.0% / 100.0% |
| ninja | ELF x64 C++ | 0.43 | 0.45 / 21.58 | 48.3x | 71 / 994 | 100.0% / 69.6% | 53.6% / 99.8% | 100.0% / 62.4% | 64.3% / 66.7% | 100.0% (555/555) / 100.0% (204/204) | 67 | 100.0% / 100.0% |
| ripgrep | ELF x64 Rust | 5.14 | 2.56 / 79.73 | 31.2x | 122 / 2064 | 100.0% / 40.7% | 50.0% / 99.5% | 100.0% / 60.3% | 28.6% / 27.3% | 100.0% (932/932) / 96.1% (222/231) | 67 | 100.0% / 100.0% |
| esbuild | ELF x64 Go | 10.59 | 3.45 / 174.19 | 50.6x | 162 / 4734 | 100.0% / 59.3% | 86.1% / 100.0% | 100.0% / 89.8% | 33.3% / 21.4% | 100.0% (310/310) / 100.0% (283/283) | 122 | 100.0% / 100.0% |
| dotnet-aot | ELF x64 C# AOT | 3.22 | 2.45 / 78.76 | 32.2x | 125 / 1634 | 100.0% / 60.0% | 93.6% / 100.0% | 100.0% / 67.7% | 85.7% / 77.8% | 100.0% (229/229) / 100.0% (85/85) | 401 | 100.0% / 100.0% |
| redis-server | ELF x64 C | 3.81 | 3.27 / 72.76 | 22.3x | 104 / 1742 | 100.0% / 80.7% | 78.7% / 100.0% | 100.0% / 64.7% | 86.7% / 90.0% | 100.0% (298/298) / 100.0% (131/131) | 417 | 100.0% / 100.0% |
| zword-self | ELF x64 Rust | 34.50 | 24.73 / >600 | - | 346 / 4201 | 100.0% / 80.0% | 52.3% / - | 100.0% / 84.1% | 20.0% / 23.1% | 100.0% (1197/1197) / 99.8% (601/602) | 489 | 100.0% / 100.0% |
| caddy | ELF x64 Go | 56.04 | 16.00 / error | - | 416 / 2879 | 100.0% / - | 96.5% / - | 100.0% / - | - | - | 126 | - |
| sqlite3-pe | PE x64 C | 1.61 | 3.04 / 93.88 | 30.9x | 108 / 1703 | 99.9% / 97.3% | 82.4% / 100.0% | 100.0% / 100.0% | 86.7% / 80.0% | 100.0% (94/94) / 100.0% (89/89) | 153 | 100.0% / 100.0% |
| zstd-pe | PE x64 C | 0.86 | 0.90 / 56.68 | 62.6x | 86 / 1475 | 100.0% / 94.9% | 81.9% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% (166/166) / 100.0% (201/201) | 55 | 100.0% / 100.0% |
| sqlite3-arm64 | ELF Arm64 C | 1.64 | 2.02 / 58.36 | 28.9x | 94 / 2333 | 100.0% / 74.2% | 87.1% / 100.0% | 100.0% / 98.4% | 100.0% / 100.0% | 100.0% (148/148) / 100.0% (81/81) | 19 | 100.0% / 100.0% |
| zstd-arm64 | ELF Arm64 C | 0.76 | 0.57 / 41.73 | 73.4x | 83 / 1246 | 100.0% / 76.7% | 95.8% / 100.0% | 100.0% / 79.7% | 93.3% / 83.3% | 100.0% (551/551) / 100.0% (255/255) | 17 | 100.0% / 100.0% |

Zword requires strict completion. Ghidra includes partial output. Function recall uses debug twins. Graph and parameter checks use samples. Modeled counts functions without opaque operations in the sample or, for the three smaller fixtures without debug twins, in the full export. A dash means no measurement. Ghidra timed out on Zword and failed on Caddy.

Of 154,283 candidates, 124,654 met the strict completion criteria, 29,629 were partial and none failed. Stricter checks on return registers moved 20,161 listings to partial and one to complete compared with `fa7097e`. A partial listing can retain a plausible result whose location or width is uncertain. Input counts matched 101,695 of 146,214 headers. In C, C++ and Rust, 5,423 of 177,531 explicit argument lists conflicted with debug information.

Call samples differ by tool. Zword checks literal `(?)` markers in the sample. The full sweep includes unknown argument comments and trailing output bindings. Its 2,268 occurrences span 1,830 instruction and destination pairs. All 25,497 rendered Caddy bounds checks matched their encoded operands. Another 160 sites were outside the rendered output. Across eight Go assembly helpers, 4,585 of 4,591 direct calls matched the expected input locations. Six remained unknown after writes to X15. Argument values remain unverified.

On full Go sweeps, input counts matched debug declarations in 6,614 of 8,573 esbuild functions and 55,761 of 72,078 Caddy functions. Return presence matched in 6,904 of 8,520 on esbuild, 67,192 of 71,721 on Caddy and 6,399 of 6,414 on dotnet-aot. This measure includes partial listings and excludes ambiguous references. It checks only whether the function returns a value.

New sweeps store tokens and semantic documents directly when they decode a landing pad. This increases disk use on Rust, C++ and NativeAOT binaries. For older pins that lack the landing pad graph, run a fresh sweep to read those documents.

## Documentation

[Install](docs/install.md) | [CLI](docs/cli-reference.md) | [MCP](docs/quickstart-agents.md) | [Benchmarks](benchmarks/README.md) | [Upstream comparison with Kuna and Ghidra](benchmarks/results/kuna-compare-0.2.1/README.md) | [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
