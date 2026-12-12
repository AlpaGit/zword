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

Zword 0.2.1-alpagit (`de87178`) and Ghidra 12.2 ran on the same 8-core Linux VM using the same stripped public binaries. Each pair lists Zword first. Ghidra measurements are from December 8, 2026. Zword was measured again under shared load, so timing ratios are indicative.

| Binary | Target | MiB | Seconds | Speedup | Peak MiB | Functions found | Complete / OK | Call graph | Params | Calls resolved | Modeled |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| inventory-gcc | ELF x64 C | 0.02 | 0.05 / 10.04 | 200.8x | 31 / 567 | - | 94.7% / 100.0% | - | - | - / 100.0% | 100.0% / 100.0% |
| inventory.exe | PE x64 C | 0.14 | 0.29 / 17.09 | 58.9x | 45 / 810 | - | 87.5% / 100.0% | - | - | - / 76.8% | 100.0% / 100.0% |
| tar | ELF x64 C | 0.44 | 0.70 / 20.02 | 28.6x | 77 / 934 | - | 95.9% / 99.9% | - | - | - / 100.0% | 99.9% / 100.0% |
| sqlite3 | ELF x64 C | 1.68 | 2.47 / 48.54 | 19.7x | 108 / 1797 | 100.0% / 63.2% | 92.4% / 100.0% | 100.0% / 94.8% | 76.9% / 100.0% | 100.0% / 98.1% | 100.0% / 100.0% |
| zstd | ELF x64 C | 0.81 | 1.38 / 26.94 | 19.5x | 100 / 1211 | 100.0% / 66.2% | 96.1% / 100.0% | 100.0% / 58.2% | 86.7% / 90.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| simdjson-cli | ELF x64 C++ | 0.50 | 0.68 / 22.34 | 32.9x | 108 / 1021 | 100.0% / 32.8% | 91.9% / 100.0% | 100.0% / 85.0% | 71.4% / 88.9% | 100.0% / 99.1% | 100.0% / 100.0% |
| ninja | ELF x64 C++ | 0.43 | 0.77 / 21.58 | 28.0x | 60 / 994 | 100.0% / 69.6% | 96.4% / 99.8% | 100.0% / 62.4% | 64.3% / 66.7% | 100.0% / 100.0% | 100.0% / 100.0% |
| ripgrep | ELF x64 Rust | 5.14 | 3.41 / 79.73 | 23.4x | 119 / 2064 | 100.0% / 40.7% | 64.6% / 99.5% | 100.0% / 60.3% | 28.6% / 27.3% | 100.0% / 96.1% | 100.0% / 100.0% |
| esbuild | ELF x64 Go | 10.59 | 6.45 / 174.19 | 27.0x | 173 / 4734 | 100.0% / 59.3% | 94.5% / 100.0% | 100.0% / 89.8% | 26.7% / 21.4% | 100.0% / 100.0% | 100.0% / 100.0% |
| dotnet-aot | ELF x64 C# AOT | 3.22 | 2.46 / 78.76 | 32.0x | 119 / 1634 | 98.7% / 60.0% | 96.8% / 100.0% | 100.0% / 67.7% | 78.6% / 77.8% | 100.0% / 100.0% | 100.0% / 100.0% |
| redis-server | ELF x64 C | 3.81 | 3.69 / 72.76 | 19.7x | 114 / 1742 | 100.0% / 80.7% | 91.9% / 100.0% | 100.0% / 64.7% | 86.7% / 90.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| zword-self | ELF x64 Rust | 34.50 | 19.47 / >600 | - | 311 / 4201 | 100.0% / 80.0% | 82.9% / - | 100.0% / 84.1% | 20.0% / 23.1% | 100.0% / 99.8% | 100.0% / 100.0% |
| caddy | ELF x64 Go | 56.04 | 21.73 / error | - | 419 / 2879 | 100.0% / - | 97.8% / - | 100.0% / - | - | 100.0% / - | 100.0% / - |
| sqlite3-pe | PE x64 C | 1.61 | 3.21 / 93.88 | 29.2x | 121 / 1703 | 99.9% / 97.3% | 94.7% / 100.0% | 100.0% / 100.0% | 86.7% / 80.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| zstd-pe | PE x64 C | 0.86 | 1.09 / 56.68 | 52.0x | 107 / 1475 | 100.0% / 94.9% | 93.1% / 100.0% | 100.0% / 100.0% | 86.7% / 86.7% | 100.0% / 100.0% | 100.0% / 100.0% |
| sqlite3-arm64 | ELF Arm64 C | 1.64 | 1.85 / 58.36 | 31.5x | 101 / 2333 | 100.0% / 74.2% | 90.7% / 100.0% | 100.0% / 98.4% | 93.3% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| zstd-arm64 | ELF Arm64 C | 0.76 | 0.73 / 41.73 | 57.2x | 84 / 1246 | 100.0% / 76.7% | 96.0% / 100.0% | 100.0% / 79.7% | 93.3% / 83.3% | 100.0% / 100.0% | 100.0% / 100.0% |

Zword counts strict complete results. Ghidra counts successful decompilations, including partial output. Function recall uses debug twins. The call graph, parameter, call and modeling columns sample edge recall, agreement with DWARF parameter counts, known argument counts and functions without opaque operations. A dash means no comparable measurement. Ghidra timed out on Zword and failed on Caddy.

## Documentation

[Install](docs/install.md) | [CLI](docs/cli-reference.md) | [MCP](docs/quickstart-agents.md) | [Benchmarks](benchmarks/README.md) | [Upstream comparison with Kuna and Ghidra](benchmarks/results/kuna-compare-0.2.1/README.md) | [Security](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party notices are included in release archives as `THIRD-PARTY-NOTICES.txt`.
