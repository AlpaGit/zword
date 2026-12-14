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

Zword 0.2.2-alpagit (`1fe24e7`) and Ghidra 12.2 ran on the same 8-core Linux VM with the same stripped public binaries. Each pair lists Zword first. Zword times and peak memory are medians of three fresh exports on December 14, 2026. Ghidra ran on December 8.

| Binary | Target | MiB | Seconds | Speedup | Peak MiB | Functions found | Complete / OK | Call graph | Params | Calls resolved (sample) | Zword unknown (full) | Modeled |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| inventory-gcc | ELF x64 C | 0.02 | 0.0222 / 10.04 | 452.6x | 31 / 567 | - | 89.5% / 100.0% | - | - | - / 100.0% (16/16) | 1 | 100.0% / 100.0% |
| inventory.exe | PE x64 C | 0.14 | 0.13 / 17.09 | 127.3x | 48 / 810 | - | 84.6% / 100.0% | - | - | - / 76.8% (43/56) | 68 | 100.0% / 100.0% |
| tar | ELF x64 C | 0.44 | 0.42 / 20.02 | 48.1x | 67 / 934 | - | 92.7% / 99.9% | - | - | - / 100.0% (133/133) | 49 | 99.9% / 100.0% |
| sqlite3 | ELF x64 C | 1.68 | 1.26 / 48.54 | 38.6x | 98 / 1797 | 100.0% / 63.2% | 89.2% / 100.0% | 100.0% / 94.8% | 76.9% / 100.0% | 100.0% (171/171) / 98.1% (106/108) | 152 | 100.0% / 100.0% |
| zstd | ELF x64 C | 0.81 | 0.75 / 26.94 | 36.1x | 85 / 1211 | 100.0% / 66.2% | 89.4% / 100.0% | 100.0% / 58.2% | 86.7% / 90.0% | 100.0% (161/161) / 100.0% (139/139) | 24 | 100.0% / 100.0% |
| simdjson-cli | ELF x64 C++ | 0.50 | 0.35 / 22.34 | 64.2x | 107 / 1021 | 100.0% / 32.8% | 88.4% / 100.0% | 100.0% / 85.0% | 85.7% / 88.9% | 100.0% (306/306) / 99.1% (223/225) | 30 | 100.0% / 100.0% |
| ninja | ELF x64 C++ | 0.43 | 0.42 / 21.58 | 51.7x | 68 / 994 | 100.0% / 69.6% | 77.8% / 99.8% | 100.0% / 62.4% | 64.3% / 66.7% | 100.0% (493/493) / 100.0% (204/204) | 332 | 100.0% / 100.0% |
| ripgrep | ELF x64 Rust | 5.14 | 2.41 / 79.73 | 33.1x | 118 / 2064 | 100.0% / 40.7% | 64.2% / 99.5% | 100.0% / 60.3% | 28.6% / 27.3% | 100.0% (933/933) / 96.1% (222/231) | 84 | 100.0% / 100.0% |
| esbuild | ELF x64 Go | 10.59 | 3.14 / 174.19 | 55.5x | 155 / 4734 | 100.0% / 59.3% | 94.9% / 100.0% | 100.0% / 89.8% | 33.3% / 21.4% | 100.0% (311/311) / 100.0% (283/283) | 122 | 100.0% / 100.0% |
| dotnet-aot | ELF x64 C# AOT | 3.22 | 2.23 / 78.76 | 35.3x | 112 / 1634 | 98.7% / 60.0% | 24.0% / 100.0% | 100.0% / 67.7% | 85.7% / 77.8% | 100.0% (232/232) / 100.0% (85/85) | 1031 | 100.0% / 100.0% |
| redis-server | ELF x64 C | 3.81 | 2.97 / 72.76 | 24.5x | 101 / 1742 | 100.0% / 80.7% | 84.3% / 100.0% | 100.0% / 64.7% | 86.7% / 90.0% | 100.0% (298/298) / 100.0% (131/131) | 431 | 100.0% / 100.0% |
| zword-self | ELF x64 Rust | 34.50 | 22.46 / >600 | - | 329 / 4201 | 100.0% / 80.0% | 81.6% / - | 100.0% / 84.1% | 20.0% / 23.1% | 100.0% (1203/1203) / 99.8% (601/602) | 712 | 100.0% / 100.0% |
| caddy | ELF x64 Go | 56.04 | 15.38 / error | - | 360 / 2879 | 100.0% / - | 97.8% / - | 100.0% / - | - | - | 126 | - |
| sqlite3-pe | PE x64 C | 1.61 | 1.97 / 93.88 | 47.7x | 113 / 1703 | 99.9% / 97.3% | 94.7% / 100.0% | 100.0% / 100.0% | 86.7% / 80.0% | 100.0% (94/94) / 100.0% (89/89) | 153 | 100.0% / 100.0% |
| zstd-pe | PE x64 C | 0.86 | 0.73 / 56.68 | 77.7x | 87 / 1475 | 100.0% / 94.9% | 93.0% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% (166/166) / 100.0% (201/201) | 55 | 100.0% / 100.0% |
| sqlite3-arm64 | ELF Arm64 C | 1.64 | 1.92 / 58.36 | 30.5x | 92 / 2333 | 100.0% / 74.2% | 90.7% / 100.0% | 100.0% / 98.4% | 100.0% / 100.0% | 100.0% (148/148) / 100.0% (81/81) | 19 | 100.0% / 100.0% |
| zstd-arm64 | ELF Arm64 C | 0.76 | 0.54 / 41.73 | 77.3x | 83 / 1246 | 100.0% / 76.7% | 96.0% / 100.0% | 100.0% / 79.7% | 93.3% / 83.3% | 100.0% (551/551) / 100.0% (255/255) | 18 | 100.0% / 100.0% |

Zword requires strict completion. Ghidra includes partial output. Function recall uses debug twins. Graph and parameter checks use samples. Modeled counts functions without opaque operations in the sample or, for the three smaller fixtures without debug twins, in the full export. A dash means no measurement. Ghidra timed out on Zword and failed on Caddy.

Of 154,574 candidates, 133,603 met the strict completion criteria, 20,971 were partial and none failed. Input counts matched 101,266 of 146,101 headers, up 296 net from `8912a25` (302 gains and six losses). In C, C++ and Rust, 5,545 of 177,496 explicit argument lists conflicted with debug information, down from 6,270 of 177,462.

Call samples differ by tool. Zword checks literal `(?)` markers in the sample. The full sweep includes unknown argument comments and trailing output bindings. Its 3,407 occurrences span 2,849 instruction and destination pairs. All 25,497 rendered Caddy bounds checks matched their encoded operands. Another 160 sites were outside the rendered output. Across eight Go assembly helpers, 4,585 of 4,591 direct calls matched the expected input locations. Six remained unknown after writes to X15. Argument values remain unverified.

On full Go sweeps, input counts matched debug declarations in 6,617 of 8,573 esbuild functions and 55,762 of 72,078 Caddy functions. Return presence matched in 6,751 of 8,520 and 60,020 of 71,721. Ambiguous results were excluded. Return counts and values remain unverified.

New sweeps store tokens and semantic documents directly when they decode a landing pad. This increases disk use on Rust and C++ binaries. For older pins that lack the landing pad graph, run a fresh sweep to read those documents.

## Documentation

[Install](docs/install.md) | [CLI](docs/cli-reference.md) | [MCP](docs/quickstart-agents.md) | [Benchmarks](benchmarks/README.md) | [Upstream comparison with Kuna and Ghidra](benchmarks/results/kuna-compare-0.2.1/README.md) | [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
