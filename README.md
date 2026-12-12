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

This fork of [sai2fast/zword](https://github.com/sai2fast/zword) combines the 0.2.1 engine with additional x86 and Arm lifting, call and type recovery, and compact storage for native, CIL and WebAssembly sweeps. [Changes](CHANGELOG.md#fork-changes-alpagitzword) and [pseudocode semantics](docs/pseudocode-semantics.md) describe the differences.

## Quick start

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
zword --help
zword-mcp --help
```

Use Rust 1.98.1 or later. To update a source build, run `git pull --ff-only` and repeat the install command. Check `zword --version` before reopening a project. Each package version uses its own stores.

## Benchmarks

Zword 0.2.1-alpagit and Ghidra 12.2 ran on the same 8-core Linux VM using the same stripped public binaries. Each pair lists Zword first. Ghidra measurements are from December 8, 2026. Zword was measured again under shared load, so timing ratios are indicative.

| Binary | Target | MiB | Seconds | Speedup | Peak MiB | Functions found | Complete / OK | Call graph | Params | Calls resolved | Modeled |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| inventory-gcc | ELF x64 C | 0.02 | 0.81 / 10.04 | 12.4x | 31 / 567 | - | 94.7% / 100.0% | - | - | - / 100.0% | 100.0% / 100.0% |
| inventory.exe | PE x64 C | 0.14 | 1.33 / 17.09 | 12.8x | 47 / 810 | - | 87.5% / 100.0% | - | - | - / 76.8% | 100.0% / 100.0% |
| tar | ELF x64 C | 0.44 | 0.64 / 20.02 | 31.3x | 78 / 934 | - | 95.9% / 99.9% | - | - | - / 100.0% | 99.9% / 100.0% |
| sqlite3 | ELF x64 C | 1.68 | 2.19 / 48.54 | 22.2x | 109 / 1797 | 100.0% / 63.2% | 92.4% / 100.0% | 100.0% / 94.8% | 76.9% / 100.0% | 98.3% / 98.1% | 100.0% / 100.0% |
| zstd | ELF x64 C | 0.81 | 1.80 / 26.94 | 15.0x | 97 / 1211 | 100.0% / 66.2% | 96.1% / 100.0% | 100.0% / 58.2% | 86.7% / 90.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| simdjson-cli | ELF x64 C++ | 0.50 | 0.43 / 22.34 | 52.0x | 111 / 1021 | 100.0% / 32.8% | 91.9% / 100.0% | 100.0% / 85.0% | 71.4% / 88.9% | 100.0% / 99.1% | 100.0% / 100.0% |
| ninja | ELF x64 C++ | 0.43 | 0.41 / 21.58 | 52.6x | 61 / 994 | 100.0% / 69.6% | 96.4% / 99.8% | 100.0% / 62.4% | 64.3% / 66.7% | 100.0% / 100.0% | 100.0% / 100.0% |
| ripgrep | ELF x64 Rust | 5.14 | 1.93 / 79.73 | 41.3x | 114 / 2064 | 100.0% / 40.7% | 64.6% / 99.5% | 100.0% / 60.3% | 28.6% / 27.3% | 100.0% / 96.1% | 100.0% / 100.0% |
| esbuild | ELF x64 Go | 10.59 | 3.82 / 174.19 | 45.6x | 175 / 4734 | 100.0% / 59.3% | 94.5% / 100.0% | 100.0% / 89.8% | 26.7% / 21.4% | 99.7% / 100.0% | 100.0% / 100.0% |
| dotnet-aot | ELF x64 C# AOT | 3.22 | 2.29 / 78.76 | 34.4x | 121 / 1634 | 98.7% / 60.0% | 96.8% / 100.0% | 100.0% / 67.7% | 78.6% / 77.8% | 90.9% / 100.0% | 100.0% / 100.0% |
| redis-server | ELF x64 C | 3.81 | 3.21 / 72.76 | 22.7x | 116 / 1742 | 100.0% / 80.7% | 91.9% / 100.0% | 100.0% / 64.7% | 86.7% / 90.0% | 98.7% / 100.0% | 100.0% / 100.0% |
| zword-self | ELF x64 Rust | 34.50 | 17.01 / >600 | - | 311 / 4201 | 100.0% / 80.0% | 82.9% / - | 100.0% / 84.1% | 20.0% / 23.1% | 100.0% / 99.8% | 100.0% / 100.0% |
| caddy | ELF x64 Go | 56.04 | 17.17 / error | - | 401 / 2879 | 100.0% / - | 97.7% / - | 100.0% / - | - | 100.0% / - | 100.0% / - |
| sqlite3-pe | PE x64 C | 1.61 | 2.33 / 93.88 | 40.3x | 126 / 1703 | 99.9% / 97.3% | 94.7% / 100.0% | 100.0% / 100.0% | 86.7% / 80.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| zstd-pe | PE x64 C | 0.86 | 0.87 / 56.68 | 65.1x | 104 / 1475 | 100.0% / 94.9% | 93.1% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% / 100.0% | 100.0% / 100.0% |
| sqlite3-arm64 | ELF Arm64 C | 1.64 | 1.89 / 58.36 | 30.9x | 98 / 2333 | 100.0% / 74.2% | 90.7% / 100.0% | 100.0% / 98.4% | 93.3% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| zstd-arm64 | ELF Arm64 C | 0.76 | 0.74 / 41.73 | 56.4x | 84 / 1246 | 100.0% / 76.7% | 96.0% / 100.0% | 100.0% / 79.7% | 93.3% / 83.3% | 100.0% / 100.0% | 100.0% / 100.0% |

Zword counts only strict complete results. Ghidra counts successful decompilations, including partial output. Function and call graph recall use debug twins. Params measures agreement with DWARF. The call and modeling columns measure sampled calls with known arity and functions without opaque operations. A dash means no comparable measurement. Ghidra timed out on Zword and failed on Caddy.

## Documentation

[Install](docs/install.md) | [CLI](docs/cli-reference.md) | [MCP](docs/quickstart-agents.md) | [Benchmarks](benchmarks/README.md) | [Upstream comparison with Kuna and Ghidra](benchmarks/results/kuna-compare-0.2.1/README.md) | [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
