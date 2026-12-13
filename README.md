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

Zword 0.2.2-alpagit (`ac1f026`) and Ghidra 12.2 ran on the same 8-core Linux VM with the same stripped public binaries. Each pair lists Zword first. Zword times and peak memory are medians of three fresh exports on December 13, 2026. Ghidra ran on December 8.

| Binary | Target | MiB | Seconds | Speedup | Peak MiB | Functions found | Complete / OK | Call graph | Params | Calls resolved (sample) | Zword unknown (full) | Modeled |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| inventory-gcc | ELF x64 C | 0.02 | 0.0202 / 10.04 | 495.8x | 32 / 567 | - | 89.5% / 100.0% | - | - | - / 100.0% (16/16) | 1 | 100.0% / 100.0% |
| inventory.exe | PE x64 C | 0.14 | 0.12 / 17.09 | 138.2x | 48 / 810 | - | 84.6% / 100.0% | - | - | - / 76.8% (43/56) | 99 | 100.0% / 100.0% |
| tar | ELF x64 C | 0.44 | 0.41 / 20.02 | 49.0x | 73 / 934 | - | 92.7% / 99.9% | - | - | - / 100.0% (133/133) | 51 | 99.9% / 100.0% |
| sqlite3 | ELF x64 C | 1.68 | 1.30 / 48.54 | 37.4x | 108 / 1797 | 100.0% / 63.2% | 89.1% / 100.0% | 100.0% / 94.8% | 76.9% / 100.0% | 100.0% (171/171) / 98.1% (106/108) | 153 | 100.0% / 100.0% |
| zstd | ELF x64 C | 0.81 | 0.79 / 26.94 | 34.3x | 98 / 1211 | 100.0% / 66.2% | 89.4% / 100.0% | 100.0% / 58.2% | 86.7% / 90.0% | 100.0% (161/161) / 100.0% (139/139) | 24 | 100.0% / 100.0% |
| simdjson-cli | ELF x64 C++ | 0.50 | 0.40 / 22.34 | 55.8x | 108 / 1021 | 100.0% / 32.8% | 88.4% / 100.0% | 100.0% / 85.0% | 71.4% / 88.9% | 100.0% (306/306) / 99.1% (223/225) | 30 | 100.0% / 100.0% |
| ninja | ELF x64 C++ | 0.43 | 0.36 / 21.58 | 60.6x | 65 / 994 | 100.0% / 69.6% | 77.5% / 99.8% | 100.0% / 62.4% | 50.0% / 66.7% | 100.0% (49/49) / 100.0% (204/204) | 356 | 100.0% / 100.0% |
| ripgrep | ELF x64 Rust | 5.14 | 2.16 / 79.73 | 36.9x | 118 / 2064 | 100.0% / 40.7% | 63.9% / 99.5% | 100.0% / 60.3% | 33.3% / 27.3% | 100.0% (129/129) / 96.1% (222/231) | 87 | 100.0% / 100.0% |
| esbuild | ELF x64 Go | 10.59 | 3.23 / 174.19 | 54.0x | 173 / 4734 | 100.0% / 59.3% | 94.5% / 100.0% | 100.0% / 89.8% | 26.7% / 21.4% | 100.0% (311/311) / 100.0% (283/283) | 202 | 100.0% / 100.0% |
| dotnet-aot | ELF x64 C# AOT | 3.22 | 2.14 / 78.76 | 36.9x | 130 / 1634 | 98.7% / 60.0% | 24.0% / 100.0% | 100.0% / 67.7% | 85.7% / 77.8% | 100.0% (232/232) / 100.0% (85/85) | 1031 | 100.0% / 100.0% |
| redis-server | ELF x64 C | 3.81 | 2.79 / 72.76 | 26.1x | 115 / 1742 | 100.0% / 80.7% | 84.3% / 100.0% | 100.0% / 64.7% | 86.7% / 90.0% | 100.0% (298/298) / 100.0% (131/131) | 485 | 100.0% / 100.0% |
| zword-self | ELF x64 Rust | 34.50 | 18.04 / >600 | - | 311 / 4201 | 100.0% / 80.0% | 81.0% / - | 100.0% / 84.1% | 33.3% / 23.1% | 100.0% (557/557) / 99.8% (601/602) | 734 | 100.0% / 100.0% |
| caddy | ELF x64 Go | 56.04 | 15.06 / error | - | 380 / 2879 | 100.0% / - | 97.8% / - | 100.0% / - | - | - | 399 | - |
| sqlite3-pe | PE x64 C | 1.61 | 1.76 / 93.88 | 53.3x | 127 / 1703 | 99.9% / 97.3% | 94.7% / 100.0% | 100.0% / 100.0% | 86.7% / 80.0% | 100.0% (94/94) / 100.0% (89/89) | 153 | 100.0% / 100.0% |
| zstd-pe | PE x64 C | 0.86 | 0.71 / 56.68 | 80.2x | 99 / 1475 | 100.0% / 94.9% | 93.0% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% (166/166) / 100.0% (201/201) | 60 | 100.0% / 100.0% |
| sqlite3-arm64 | ELF Arm64 C | 1.64 | 1.70 / 58.36 | 34.4x | 105 / 2333 | 100.0% / 74.2% | 90.7% / 100.0% | 100.0% / 98.4% | 93.3% / 100.0% | 100.0% (148/148) / 100.0% (81/81) | 19 | 100.0% / 100.0% |
| zstd-arm64 | ELF Arm64 C | 0.76 | 0.52 / 41.73 | 81.0x | 87 / 1246 | 100.0% / 76.7% | 96.0% / 100.0% | 100.0% / 79.7% | 93.3% / 83.3% | 100.0% (551/551) / 100.0% (255/255) | 18 | 100.0% / 100.0% |

Zword requires strict completion. Ghidra includes partial output. Function recall uses debug twins. Graph and parameter checks use samples. Modeled counts functions without opaque operations in the sample or, for the three smaller fixtures without debug twins, in the full export. A dash means no measurement. Ghidra timed out on Zword and failed on Caddy.

The 0.2.2 rules keep uncertain exception paths and split functions partial. Relative to `198820b`, 8,280 functions moved from complete to partial and 19 went the other way. The same 154,574 candidates yielded 133,362 complete results, 21,212 partial results and no failures. Across 146,101 comparable headers, 91,999 input counts matched the debug references, up by 17 with no lost matches.

Call samples differ by tool. Zword checks literal `(?)` markers in the sample. The full sweep includes unknown argument comments and trailing output bindings. Its 3,902 occurrences span 3,299 instruction and destination pairs. Argument values remain unverified.

On full Go sweeps, input counts matched debug declarations in 6,061 of 8,573 esbuild functions and 47,813 of 72,078 Caddy functions. Return presence matched in 6,751 of 8,520 and 60,020 of 71,721. Ambiguous results were excluded. Return counts and values remain unverified.

## Documentation

[Install](docs/install.md) | [CLI](docs/cli-reference.md) | [MCP](docs/quickstart-agents.md) | [Benchmarks](benchmarks/README.md) | [Upstream comparison with Kuna and Ghidra](benchmarks/results/kuna-compare-0.2.1/README.md) | [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
