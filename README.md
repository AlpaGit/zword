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
  <a href="#quick-start">Quick start</a> ·
  <a href="#use-it-from-your-agent">Agents</a> ·
  <a href="#use-it-from-the-terminal">Terminal</a> ·
  <a href="#what-it-reads">Formats</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#documentation">Docs</a>
</p>

---

Zword reads executables, libraries, firmware and app packages. It finds their functions, follows every reference and decompiles machine code to clean, typed C. Point your agent at a binary and ask what it does. You get the function, its callers, its pseudocode and the evidence behind each answer, all in one call.

It ships as two binaries with no runtime to install: `zword` for the terminal and scripts, and `zword-mcp`, an MCP server that many agents can share at once.

## About this fork

This repository is a fork of [sai2fast/zword](https://github.com/sai2fast/zword), taken at commit `13399e6` and distributed under the same Apache License 2.0. Files changed here say so in their first lines. Every change comes with the test that reproduces what it fixes, and with its numbers in the commit message. What differs from upstream:

- **Large PE images keep their exception directory.** The `.pdata` table, the handler index and the loader write ranges are read whole instead of being dropped once a table passes 65,536 rows or a section passes one 8 MiB metadata read. On a 68 MB Rust PE, the functions found go from 39,025 (all partial) to 177,782 (156,738 complete), in 55 s instead of 19 s on 8 cores.
- **Unguarded jump tables of PE images.** A `match` on a value whose range the language guarantees (a Rust enum discriminant) compiles to a RIP-relative table with no bounds check before the jump. Its rows are now read while their destinations stay inside the function extent the exception directory declares, and the evidence says that no guard bounds them. Static PE dispatch-table verification is also cached per image with binary search over merged loader writes. On a 68 MB Rust PE (8 cores, cold cache), 1,969 functions gain recovered arms at 53.3 s vs 53.2 s before.
- **Typed field accesses, globals, and array indexing (`PassSet::FIELD_TYPES`, profile bit 37).** Mapped data addresses are no longer taken as scaled pointer steps or array subscripts (eliminating bogus indices like `v4[0x50008ace]`); named data symbols and global struct arrays recover typed `extern` declarations (`items[i].field_18`, `g_...[i].field_18`); struct recovery covers single-offset pointers, non-overlapping aligned `uint128_t` fields, nested struct-pointer fields, typed scalar pointer fields, escaped frame aggregates (`local_1b8.field_8`), and `strncpy`/`memcpy` buffer refinement while ignoring unread Win64 parameter home stores; and pointer inference supports 64-bit indices, inline phi steps, cast-free same-type pointer comparisons, and standalone fallbacks. On a small C struct-array benchmark (GCC -O2 ELF and MSVC /O2 PE), raw pointer casts and bogus subscripts drop to 0 on the main struct functions (sweeps in 44 ms for 19 functions and 239 ms for 545 functions). On a 50-function sample of a 68 MB Rust PE, typed memory access share rises from 44.4% to 58.3% (`->field_*` accesses rise from 124 to 227, raw casts drop from 330 to 254 overall and non-`rsp` casts from 106 to 36) at 52.8 s vs 52.2 s baseline (max per-function time 1.46 s vs 2.09 s).
- **Exact internal callee arity (`PassSet::CALLEE_ARITY`, profile bit 38).** Cross-register argument forwarding into calls (such as moving `rdi` into `rsi` for `strcmp`), known non-variadic library prototypes along forwarding chains, and lazy sub-register extracts (so `xor ecx, ecx` / `xor eax, eax` do not fake reads) now feed exact arity recovery for closed internal callees. Calls to zero-argument helpers (`total_value()`, `report()`), forwarded wrappers (`find_item(rdi)`), and functions whose callers hoisted unrelated register writes (`checksum(v2)`) now show exact argument lists without `(?)` or `/* arguments inferred */`. On a 68 MB Rust PE (8 cores, cold cache), whole-image sweep is 54.0 s vs 53.3 s before (481 MiB peak).
- **x86-64 SSE2, SSSE3, SSE4, AVX, AVX2 and FMA3 vector semantics.** Vector instructions without a plain C operator lift under IR schema 50 (semantic profile row 83) as `Value::X86Intrinsic` expressions named after the Intel C intrinsics (`_mm_cmpeq_epi8`, `_mm_movemask_epi8`, `_mm_shuffle_epi8`, `_mm_min_epu8`, `_mm_fmadd_ps`, and peers), with `ymmhN` roots tracking the upper halves of YMM registers, `Effect::StorePair` for 256-bit stores, and `FlagRule::X86VectorTest` recovering `ptest`/`vptest` conditions. On an MSVC PE benchmark (545 functions), `__opaque` calls drop from 317 to 5 (-98.4%); on MSVC and GCC AVX2 benchmarks, `__opaque` calls drop from 467 to 7 (-98.5%, sweep 9.3 s vs 10.1 s before) and 68 to 0 (-100%, sweep 41 ms vs 82 ms before). Total sweep time across six x86-64 binaries (9,669 functions) drops from 21.4 s to 20.1 s (-6.1%).
- **Cleaner loop layout without dead code after `return`.** Under IR schema 50, loop header labels stand before `do` and `while (true)` instead of inside the loop body (allowing forward-jump folding and single-jump inlining on loops), and unemitted jump targets strictly dominated by a branch arm are laid out inside that arm before the branch join rather than spilling after the function's `return`.
- **Length-sliced string literals (`PassSet::SLICED_STRINGS`, profile bit 39).** When a computed read-only data pointer is passed alongside a consistent constant byte length in the adjacent ABI argument slot (such as Rust `&str` or Go `string` slices) and NUL-terminated string lookup fails or truncates a packed string pool, zword renders those exact bytes as a C string literal while leaving ordinary short C strings, binary data, and byte-search calls (`memchr`/`memset`) untouched. On a 68 MB Rust PE (177,782 functions, 8 cores, cold cache on tmpfs), `sweep-run --all` completes in 35.5 s / 340 MiB peak with 159,321 complete functions and 0 failures.
- **Merged cleanup epilogues and universal loop-header cleanup (`PassSet::MERGED_EXITS`, profile bit 40).** Repeated 4-to-7 line exit epilogues (such as duplicated `HeapFree` or drop blocks before a shared return) are now merged before forward-jump folding so preceding checks collapse into structured nested `if` blocks with a single cleanup epilogue, intervening named labels are guarded during folding, and `clean_loops` applies to non-SIMD functions as well. On a 68 MB Rust PE (177,782 functions, 8 cores, cold cache on tmpfs), the checked helper shrinks from 111 to 76 lines (7 duplicated `HeapFree` blocks down to 1, 0 lines after `return`), and `sweep-run --all` runs in 34.6 s / 352 MiB peak (faster than 35.5 s before).
- **Multi-predecessor jump-table guards, `jbe` primary guards, and loop-carried PIC table bases.** Standard ELF and PE x86-64 jump-table recovery now verifies switches guarded across multiple predecessors (`ja` or `jbe` checks bounding the same selector within the primary count, recorded in `alternate_guard_address` and `extra_guard_addresses`), accepts a `jbe` jump-to-dispatch primary guard directly, and tracks loop-carried PIC table bases copied through `mov r64, r64` and `lea r64, [base + disp]` without blocking unrelated switches on interior-call paths. On GNU `tar` (1,116 functions, 8 cores, cold cache on tmpfs), complete functions rise from 1,076 to 1,078 (0.45 s / 61 MiB peak); on a 68 MB Rust PE (177,782 functions), complete functions rise from 159,321 to 159,326 (35.2 s / 356 MiB peak, 0 failed).
- **Agent ergonomics: variable storage comments (`PassSet::VAR_STORAGE`, profile bit 41), packaging detection, function summaries, and per-function timeouts.** Variable, stack-slot, and global declarations now carry trailing comments naming their observed register and memory backing (`// eax | ram 0x4060`, `// stack -0x28`); `inspect_artifact` and `list_functions` report bounded O(1) structural detection of UPX, PyInstaller, .NET/CLR, and Go binaries; `list_functions` includes a function summary (total, named, declared vs inferred extents, entry points, exports, thunks, fragments, and entry-reachable count when the reference index is cached); and both `decompile` (CLI `--timeout-ms` / MCP `timeout_ms`) and sweep candidate deadlines return explicit per-function timeout errors naming the function address and timeout duration without saving partial cache output. On a 68 MB Rust PE (177,782 functions, 8 cores, cold cache on tmpfs), `sweep-run --all` completes in 35.8 s / 370 MiB peak with 159,326 complete functions and 0 failures.
- **Windows sweep throughput and worker stack reliability.** Sweep worker threads now start with a 16 MiB stack (8 MiB for preparer and publisher threads) to prevent stack overflows on very large binaries; `sweep-run --all` now enables the asynchronous publication pipeline alongside `sweep-export`; Windows path-trust verification caches process SIDs (`OnceLock<TrustedSids>`) to eliminate repeated `LookupAccountNameW` RPCs to `lsass.exe`, removes redundant double ancestor ACL walks in `verify_confidential_directory` and `admit_or_protect_empty_confidential_directory`, skips `SetSecurityInfo` rewrites when a new temp file already inherits a private owner-only DACL, avoids duplicate post-link checks in `batch_pack` and per-file ancestor walks in `sweep_results` directory scans, and syncs staged `.zbatch` files sequentially on Windows instead of spawning one Win32 thread per batch. On a 68 MB Rust PE (Linux tmpfs, 8 cores, cold cache), `sweep-run --all` drops from 35.77 s / 370 MiB peak to 33.22 s / 344 MiB peak (159,326 complete, 0 failed); on an MSVC PE benchmark on Windows (545 functions, 8 workers), engine sweep drops from 232 ms to 210 ms median despite all new analysis and decompilation layers.
- **Bounded `copy_region` / `region_join` layout (no stack overflow on nested-loop post-dominators).** In `src/decompile/emit.rs`, `region_join` now requires the candidate post-dominator `join` to be reached inside the copied region before any `region_stops` exit (and rejects reaching the branch block itself), and `copy_region` tracks and bounds `self.depth` across recursive calls. Previously, when both arms of a copied branch inside an inner loop exited via `region_stops` while their plain post-dominator lay outside the loop, `copy_region` jumped out of the verified region into an enclosing loop and recursed until overflowing the 16 MiB worker stack. On a 325 MB browser DLL (747,220 functions, 8 cores), `sweep-export` now finishes cleanly with exit code 0 and 0 panics instead of aborting with `SIGABRT` at 186 s.
- **Large-PE exception metadata, tolerant `.pdata` parsing, and scaled discovery read budgets.** `pe_loader_write_ranges` (`src/image.rs`) now coalesces adjacent base relocations on the fly and raises `MAX_LOADER_WRITES` to 4M, and `src/image/pe_eh.rs` raises its legacy image-wide target, scope-row, and FH4 read caps, unblocking 120 MB to 325 MB PE images with more than 1M base relocations; `pe_guard_cf_functions` reads bounded `LOAD_CONFIG` bytes instead of scanning to the end of `.rdata`; `pe_metadata::MAX_EXPORT_SCAN` rises to 131,072; `pe_function_starts` (`src/image.rs`) and PE EH indexing (`src/image/pe_eh/kinds.rs`, `src/image/pe_eh.rs`) skip individual zero, reversed, or non-executable `.pdata` rows (reporting an explicit skipped-entry count in discovery warnings) and sort disjoint out-of-order `.pdata` tables while still rejecting overlapping or all-invalid tables; and `src/discovery.rs` raises its code-chunk cache to 128 MiB and scales its decode read budget to 32x executable bytes. Measured gains (8 cores, Linux): a 14.6 MB Go PE jumps from 0 to 11,500 complete functions (78.3% of 14,682 in 5 s); a 12.6 MB OS kernel PE rises from 25,420 to 31,224 complete functions (+5,804, skipping 1 non-executable `.pdata` row); a 120 MB IL2CPP DLL (464,971 functions) rises from 0% complete to 29/32 complete on its first slice; a 325 MB browser DLL gains +31,315 functions (747,220 to 778,535), cuts unexplored code from 19.1% to 8.7%, and rises from 0% to 22/32 complete on its first slice; and 108 MB / 183 MB LLVM and Rust compiler PEs eliminate `decode read budget reached` warnings (unexplored code down from 27.1% to 19.5% and 28.9% to 24.1%).
- **Streaming export tee resilience and contiguous-run `.crun`/`.zrun` result batching.** `StagedPseudocodeExport` (`src/sweep/export.rs`) now emits `Failed` and `Unsupported` rows without aborting the streaming tee, handles groups without packs cleanly, and scales its spool and evidence limits (2 GiB spool, 1M spooled rows, 4,096 checked pending rows, 131,072 packs and result batches) so large binaries no longer discard the tee and fall back to single-threaded export re-reading; `src/sweep_results.rs`, `src/sweep.rs`, and `src/sweep/complete.rs` add contiguous-run result files (`.crun`/`.zrun`, up to 256 rows per file with 171-byte digest-authenticated filenames) and scale large-sweep publication groups (`>= 2,048` candidates) to 512 rows (4 MiB staged group budget, 32 MiB pending budget) while preserving atomic `SIGKILL` durability and `sweep-integrity` verification. Measured gains (8 cores, Linux, `sweep-export`): on a 65.6 MB Rust PE (177,782 functions), wall time drops from 57.53 s to 37.30 s (-35.2%) and `export_ms` drops from 18.5 s to 281 ms; on a 120 MB IL2CPP DLL (464,971 functions), wall time drops from 273.57 s to 84.55 s (-69.1%), `export_ms` drops from 40.0 s to 653 ms, store files drop from 18,932 to 4,543 (-76%), and 430,224 functions (92.5%) complete cleanly; and on a 12.6 MB OS kernel PE (44,364 functions), store files drop to 571 (209 `.crun`) with `SIGKILL` resume and `sweep-integrity` verified 100% exact.
- **Extended Go ABI and noreturn/trap callee arity (`PassSet::EXTENDED_ABI_ARITY`, profile bit 42).** `GoInternalAmd64` and `GoInternalArm64` now recover floating-point parameters and call arguments from their independent FP register bank (`xmm0` to `xmm14` on amd64, `v0` to `v15` on arm64) and treat Go stack-growth and write-barrier runtime stubs (`runtime.morestack*`, `runtime.gcWriteBarrier1` to `runtime.gcWriteBarrier8`, `runtime.spillArgs`) as zero user-argument calls (`Source::Summary`); `callee_reads` now accepts closed `Terminator::NoReturn` and breakpoint/trap exits (`interrupt or exception at`) plus zero-read call chains that unconditionally overwrite the first argument register at entry, and `calls::arguments` no longer falls back to legacy non-lazy sub-register read scanning after `callee_arity` already analyzed a callee. Measured gains on stripped release binaries: unknown-arity `(?)` calls drop from 46 to 1 (-97.8%) on a 15-function Go ELF sample (with floating-point parameter recovery rising from 0 to 3 and 0 to 1 on float-only helpers), from 57 to 12 (-78.9%) on a 15-function C# NativeAOT ELF sample, from 689 to 0 (-100%) on a 10-function 57 MB IL2CPP DLL sample, and from 1,334 to 127 (-90.5%) on a 10-function 120 MB IL2CPP DLL sample, while preserving every prior semantic profile byte for byte.
- **Aligned 256-row claim chunks and shared low-contention `PagedSnapshot` cache.** On large sealed sweeps (`>= 2,048` candidates), claim chunks (`src/sweep.rs`, `src/sweep/complete.rs`) now align with contiguous run files at 256 rows (`MAX_RUN_ROWS`) instead of 32, keeping 32-row chunks on small sweeps and deterministic boundaries across concurrent runners; `PagedSnapshot` (`src/image/input.rs`, `src/native_view.rs`) switches page slots from `Mutex` to `RwLock`, avoids redundant `used` atomic stores on hot cache hits, and scales its shared resident budget up to 16 MiB per worker capped at 128 MiB (bounded by file page count). Measured with `ZWORD_IO_STATS` on a 65.6 MB Rust PE (177,782 functions, 8 workers, Linux tmpfs): `snapshot_page_load` drops from 178,412 to 16,794 (-90.6%, exact 1.0x file pages), `lock` calls drop from 5,632 to 695 (-87.7%), `create` drops from 7,823 to 2,852 (-63.5%), `remove` drops from 7,820 to 2,851 (-63.5%), `read_dir` drops from 4,072 to 1,686 (-58.6%), and wall time drops from 31.49 s to 30.51 s with exact `SIGKILL` resume and clean `sweep-integrity`.
- **Fast integer hashing, allocation-free callee-register scanning, and hash-indexed decoding.** Added a zero-dependency deterministic `FxHasher` (`src/fast_hash.rs`) and replaced default `SipHash-1-3` on pure integer-keyed maps and sets in `src/decompile/inferred_types.rs`, `src/decompile/struct_types.rs`, `src/decompile/cast_slots.rs`, `src/decompile/ssa_build.rs`, and `src/decompile/simplify.rs`; replaced `String`/`BTreeSet` word scanning in `annotate_callee_preserves` (`src/analysis.rs`) with an ASCII byte-slice scanner and `u16`/`u32` bitmasks with early exit; and replaced `BTreeMap` in `DecodedInstructions` (`src/analysis.rs`) with `FastHashMap`, an O(1) `highest_byte` short-circuit, bounded delta probing in `covering_instruction`, and a zero-sort fast path for ascending functions. On a 65.6 MB Rust PE (177,782 functions, 8 workers, Linux tmpfs), `sweep-export` drops from 30.49 s wall / 212.98 s user CPU to 28.75 s to 29.09 s wall (-4.6% to -5.7%) and 198.11 s to 200.97 s user CPU (-5.6% to -7.0%, saving 12 to 15 CPU-seconds) with an exact SHA-256 match on the full 591 MB exported C output.
- **Capsule `.crun`/`.zrun` compatibility, `private_bulk` pack integrity, callee-arity cache guards, and lock-free empty-slot skipping in `PagedSnapshot::evict`.** `src/capsule.rs` and `src/sweep_results.rs` now accept contiguous `run-*.crun`/`.zrun` result files and their 256-row compressed size bound during sealing, replay, and scratch restore; `publish_private_bulk` (`src/sweep/complete.rs`) now groups rows by `self.pack_group_batches()` so multi-worker 129-to-256 function sweeps retain every pack after `stage_prefix_early`; `StoredReads` (`src/decompile/callee_reads.rs`) skips caching results cut short by per-function cancellation, pins `analyze_arity` to `X86_SIMD_PROFILE` (schema <= 50) against future IR drift, and restricts the `arg0`-killed zero-argument shortcut in `resolve_arity` to `NoReturn`/trap helpers so ordinary wrappers forwarding `arg1..` to unanalyzed callees never drop real arguments; `PagedSnapshot::evict` (`src/image/input.rs`) skips empty slots with a read-only `present: AtomicBool` load and evicts in small batches to avoid O(N) atomic RMW contention on binaries larger than 128 MiB; `src/decompile/summary.rs` fixes stack-parameter register padding to skip `count`; and `src/sweep.rs` is normalized to LF with `*.rs text eol=lf` in `.gitattributes`.
- **Large Go `.gopclntab` tables, ELF x86-64 unguarded signed jump tables, and ELF AArch64 NEON + jump-table + tail-jump coverage (`+image-sweep-v128` and `+image-sweep-v129`).** Go runtime metadata parsing raises its section cap from 16 MiB to 128 MiB (`src/go_pclntab.rs`, `src/go_pe.rs`) and `BoundedObjectRead::MAX_TOTAL_READS` to 256 MiB (`src/image.rs`) so large Go binaries no longer drop `.gopclntab`; unguarded RIP-relative signed 32-bit jump-table recovery (`src/jump_table_unguarded.rs`, `src/jump_table.rs`) now extends to ELF x86-64 functions within verified symbol/segment extents under `+image-sweep-v129` (`AnalysisProfile::Current`); and little-endian AArch64 ELF sweeps move to `+image-sweep-v128` (`AnalysisProfile::Current`, IR schema 60), enabling NEON interleaved and single-lane structure transfers (`ld2`/`ld4`/`st2`/`st4`/`ld1r`..`ld4r`), guarded jump tables up to 512 entries (`src/aarch64_jump_table.rs`, keeping the 128-row bound for masked absolute Go dispatches), and stack-verified AArch64 tail-jump splitting (`src/analysis.rs`). Measured gains (8 cores, Linux, stripped release binaries): on a 56 MB Go ELF (21.1 MiB `.gopclntab`), complete functions jump from 37,513 / 77,135 (48.6%) to 50,765 / 72,166 (70.3%, +13,252 complete) while wall time drops from 19.40 s to 15.38 s (-20.7%); on a stripped Rust ELF x86-64 binary, a checked unguarded signed 32-bit switch recovers from 9 lines / 5 calls to 143 lines / 139 calls; on a stripped AArch64 `zstd` ELF (945 functions), vector-transfer `__opaque` functions drop from 29 to 0 (-100%), total `__opaque` functions drop from 45 to 18 (-60.0%), `__jump_indirect` functions drop from 16 to 8 (-50.0%), and complete functions rise from 804 to 843 (85.1% to 89.2%); on a stripped AArch64 `sqlite3` ELF (2,464 functions), `__jump_indirect` lines drop from 108 to 39 (-63.9%), `__opaque` functions drop from 47 to 38, and complete functions rise from 2,196 to 2,253 (89.1% to 91.4%).
- **Hardware-accelerated SHA-256 (`sha2` 0.11) on hot storage/export paths and remaining integer-keyed `FastHashMap`/`FastHashSet` migrations.** `src/fast_hash.rs` adds allocation-free `sha256_bytes`, `sha256_hex`, `encode_sha256_hex`, and 64 KiB stack-buffered `copy_into_sha256` helpers backed by `sha2_fast` (`sha2` 0.11 with runtime SHA-NI / ARMv8-SHA2 dispatch), and switches hot digest paths in `src/batch_pack.rs`, `src/decomp_store.rs`, `src/image/input.rs`, `src/sweep_results.rs`, `src/sweep/export.rs`, and `src/store.rs` off software `sha2` 0.10; the remaining internal integer-keyed `SipHash` maps and sets in `src/decompile/calls.rs`, `src/decompile/emit.rs`, `src/decompile/condense_alias.rs`, `src/decompile/condense_loads.rs`, and `src/decompile/callee_reads.rs` move to `FastHashMap`/`FastHashSet`. On a 65.6 MB Rust PE (177,782 functions, 8 workers, Linux tmpfs), `sweep-export` drops from 28.87 s to 29.06 s wall / 198.80 s to 200.56 s user CPU down to 28.51 s to 28.69 s wall / 196.69 s to 198.06 s user CPU (-1.3% wall, -2.3 CPU-s) with an exact SHA-256 match on the full 563.7 MB exported output.
- **CIL / .NET sweep parity: parallel `--all --workers`, block-compressed `.cilpack` storage, and C# metadata symbol names (`cil_pseudocode-v4`).** `cil-sweep-run` (`src/main.rs`, `src/cil_sweep.rs`) now supports `--all` and `--workers` to run a full managed assembly sweep in one invocation across shared worker threads using one verified snapshot and one parsed metadata instance; `src/cil_pseudocode_store.rs` groups up to 256 methods per `.cilpack` file with 32-method deflate blocks and contiguous `run-*.zrun` result files while preserving offline pinned `cil-read-decompilation`, `sweep-integrity --kind cil`, and legacy v1 to v3 artifacts; and `src/clr.rs` + `src/cil_pseudocode.rs` resolve `TypeRef`, `TypeDef`, `TypeSpec`, `FieldDef`, `MethodDef`, `MemberRef`, `MethodSpec`, and `#US` `UserString` tokens into readable C# names (`Type.Method(...)`, `new Type(...)`, fields, `typeof(Type)`, escaped string literals) under `Profile::V4` while keeping v1 to v3 unchanged. Measured gains (8 workers, Linux): on `Newtonsoft.Json.dll` (4,277 methods), wall time drops from 1.68 s (134 CLI calls) to 0.07 s (1 call, 24x faster), store files drop from 17,246 to 55 (-99.7%), and store size drops from 24.06 MB to 3.71 MB (-84.6%); on a 1.87 MB Unity Mono C# assembly (7,334 methods), wall time drops from 3.77 s (230 CLI calls) to 0.13 s (1 call, 29x faster), store files drop from 29,570 to 91 (-99.7%), and store size drops from 64.38 MB to 9.57 MB (-85.1%) with 0 integrity anomalies.
- **WebAssembly sweep parity: parallel `--all --workers`, block-compressed `.wasmpack` storage, and stack expression folding (`wasm_pseudocode-v4`).** `wasm-sweep-run` (`src/main.rs`, `src/wasm_sweep.rs`) now supports `--all` and `--workers` to run a full WebAssembly module sweep in one invocation across shared worker threads using one verified snapshot and dynamic per-worker pack grouping; `src/wasm_store.rs` groups up to 256 functions per `.wasmpack` file with fast 32-function deflate blocks, SHA-NI/ARMv8-SHA2 hashing, and contiguous `run-*.zrun` result files while preserving offline pinned `wasm-read-decompilation`, `sweep-integrity --kind wasm`, and legacy v1 to v3 artifacts; and `src/wasm_pseudocode.rs` adds `Profile::V4` (`wasm_pseudocode-v4`) with symbolic stack expression folding and sound variable-write materialization (`VarMask`) for cleaner C-like statements (`local[1] = 0;`, `v0 = i32_load(memory[0], 0, 0x2f90);`, `if ((local[1] == local[0])) {`) while preserving exact 1-to-1 `operator_index` provenance and v1 to v3 unchanged. Measured gains (8 workers, Linux) on a 0.39 MB stripped `zstd` WebAssembly module (270 functions): wall time drops from 0.19 s (9 CLI calls) to 0.06 s (1 call, 3.2x faster), store files drop from 553 to 28 (-94.9%), and store size drops from 29.43 MB to 5.32 MB (-81.9%) with 270/270 complete and 0 integrity anomalies.
- **Sweep callee-arity recording, nested noreturn propagation, ELF local `.plt` resolution, and oversized single-line storage.** `Recording` and `CalleeLog` (`src/decomp_store.rs`) now forward, record (in a compact 2-to-3 byte trailing extension section that keeps legacy logs byte-for-byte identical), and replay `CalleeSource::callee_arity`, restoring `PassSet::CALLEE_ARITY` and `PassSet::EXTENDED_ABI_ARITY` across all `sweep-run` and `sweep-export` passes; `StoredReads` (`src/decompile/callee_reads.rs`) moves its hot caches from `Mutex` to `RwLock` for lock-free concurrent reads across sweep workers, propagates `noreturn_or_trap` upward through nested `NoReturn`/trap helpers that have no `Return` path, and resolves ELF `.plt`/`.plt.sec`/`.plt.got` stubs targeting uniquely defined local executable symbols in the same image (`src/decompile/callees.rs`, `src/decompile/calls.rs`); and `src/decomp_store.rs` isolates single oversized pseudocode lines up to 4 MiB in dedicated 1-line chunks while keeping multi-line chunks bounded at 256 KiB. Measured gains (8 workers, Linux, `sweep-export`): on a stripped .NET NativeAOT ELF (8,725 functions), unknown-arity `(?)` calls drop from 5,126 to 1,669 (-67.4%, unique callees 531 to 347) in 2.74 s vs 2.75 s before; on a stripped `redis-server` ELF (7,589 functions), `(?)` calls drop from 9,436 to 7,853 (-16.8%, unique callees 1,136 to 895) in 4.45 s vs 4.43 s before; and on a 108.2 MB LLVM linker PE (76,837 functions), failed functions drop from 1 to 0 (`failed=0`, complete functions 70,976 to 71,153, wall 32.13 s).

## Why Zword

**⚡ Whole-binary speed.** Zword decompiles every function in a 12,000-function binary in under 7 seconds. Across five real-world binaries it turned 34,063 functions into pseudocode in 18 seconds, and not one failed.

**🧠 Built for agents from day one.** MCP is native here, not bolted on. Agents get one-call tools for find, decompile, callers, strings and diffs. Answers are compact and come back in pages, so even huge functions fit a model's context. Many agents can share one server, and an interrupted sweep picks up where it stopped.

**🔍 Answers you can trust.** Every answer says what was read directly from the file and what was inferred. Each function carries an explicit `complete` or `partial` status, and pseudocode cites the original instructions. On every gate run, more than 300 decompiled functions are recompiled and executed against the original binaries.

**📖 Pseudocode people actually read.** Measured function by function against Ghidra 12.2, Zword's output wins **53 to 33**, with 18 ties. It has 35% fewer `goto`s, 78% fewer unknown values and no `DAT_` placeholder names. It names imports, strings and globals, prints recovered struct definitions, and infers `void` returns.

**📦 Goes where the code lives.** Zword works inside IPSWs, kernelcaches, dyld shared caches, APKs, IPAs, disk images and console packages. It keeps each piece's original coordinates, so every answer points back to the exact bytes.

**🦀 One Rust binary.** No JVM, no Python and no project setup. Run it on Linux, macOS or Windows, on a laptop, in CI or in a container.

## Benchmarks

<p align="center">
  <img src="docs/assets/zword-vs-ghidra.png" alt="Zword vs Borer 0.3 vs Ghidra 12.2, decompiling every function in eight binaries: Zword is 39 times faster than Ghidra and 5.4 times faster than Borer, with 41 times less memory than Ghidra and 4.9 times less than Borer" width="900">
</p>

The task was to analyse each binary and decompile every function in it. Across eight real binaries, Zword finished all of them in **61 seconds**. Ghidra 12.2, in its fastest headless configuration, took **40 minutes**. Zword never needed more than 57 MB of memory; Ghidra peaked at 2.9 GB. Both ran on the same machine, sandboxed and pinned to one CPU core. The full table is in [benchmarks/results/ghidra-compare-3](benchmarks/results/ghidra-compare-3/summary.md).

The other open-source decompilers are slower still. Decompiling every function took radare2 and rizin between 34 seconds and 15 minutes of CPU time per binary; Zword took 0.4 to 20 seconds on the same binaries ([full comparison](benchmarks/results/mainstream-compare-3/summary.md)).

### Zword vs Borer vs Ghidra

<p align="center">
  <img src="docs/assets/zword-borer-ghidra.png" alt="Zword vs Borer 0.3 vs Ghidra 12.2 on eight binaries: wall time 61 s, 5 min and 39 min; peak memory 56 MB, 383 MB and 2.9 GB; first answer 90 ms, 363 ms and 6.3 s; 1,203, 918 and 974 decompiled functions that run correctly out of 1,600; 47, 47 and 37 agent questions answered correctly out of 47" width="900">
</p>

Same eight binaries, same machine, same sandbox, one core each. Zword decompiles every function **5.4 times faster than Borer and 39 times faster than Ghidra**, with **a fifth of Borer's memory and a fortieth of Ghidra's**. It also produces more correct code: when decompiled functions are recompiled and run against the original machine code, 1,203 of 1,600 of Zword's agree on every input, against Ghidra's 974 and Borer's 918. On the agent questions (find a function, follow cross-references, decompile), Zword answers all 47 correctly, each in a single call.

### What this changes in a real engagement

- **Triage a whole target before your coffee cools.** shell32.dll has 34,000 functions. Zword decompiles all of them in 21 seconds; Ghidra takes 11 minutes. Your first look at a new firmware image, app or malware family starts with every function already readable.
- **Answers while you're still thinking.** Zword answers its first question on a fresh binary in about a tenth of a second, with no project to create and no auto-analysis to wait for. An agent can ask hundreds of questions in the time a GUI tool spends loading.
- **Run it anywhere, many at once.** At about 60 MB a binary, a laptop runs dozens of analyses side by side, and a standard CI runner can check every build. Ghidra needs between half a gigabyte and 3 GB for each one.
- **Diff every release, not just the big ones.** Re-decompiling a new version takes seconds, so patch diffing and regression hunting can cover every build.
- **Lower bills at scale.** 39 times less CPU time means 39 times fewer machine-hours when you sweep thousands of samples in the cloud.

**Pseudocode readability against Ghidra 12.2.** The test set is 105 functions from five real binaries: GNU tar, Python 3.12, notepad.exe, ntdll.dll and an Apple arm64 Mach-O. Each function is scored on lines, `goto`s, casts, untyped declarations, raw addresses and unknown values.

| | Zword | Ghidra 12.2 |
| --- | ---: | ---: |
| **Functions won** | **53** | 33 |
| Ties | 18 | 18 |
| `goto` statements | **92** | 142 |
| Labels | **36** | 100 |
| Unknown values | **22** | 102 |
| `DAT_` placeholder names | **0** | 248 |
| Total nesting depth | **159** | 244 |
| Median function length (lines) | **17** | 21.5 |

**Whole-binary decompilation.** Every function, one command, timed end to end:

| Binary | Functions | Time | Failed |
| --- | ---: | ---: | ---: |
| GNU tar (ELF x64) | 1,038 | 0.96 s | 0 |
| notepad.exe (PE x64) | 522 | 0.61 s | 0 |
| ntdll.dll (PE x64) | 6,351 | 4.12 s | 0 |
| Python 3.12 (ELF x64, stripped) | 12,247 | 6.71 s | 0 |
| Apple Mach-O (arm64) | 13,905 | 5.94 s | 0 |

**Checked by execution.** On every gate run, decompiled functions from tar and notepad are recompiled and run against the original binaries: 311 of them pass.

These numbers come from the release-candidate build, measured on Linux with 32 CPUs. Method, metric definitions and the reproduction command are in [benchmarks/scorecard](benchmarks/scorecard/README.md).

## Quick start

```sh
cargo install --locked --path . --bin zword --bin zword-mcp
zword-mcp setup          # adds Zword to Claude Code, Claude Desktop and Cursor
```

Then ask your agent: *"What does the function that calls `CreateFileW` in app.exe do?"*

Building needs Rust 1.98 or newer. On Windows, use the Visual Studio C++ Build Tools or MinGW-w64. Prebuilt packages and every platform are covered in [docs/install.md](docs/install.md).

## Use it from your agent

`zword-mcp setup` finds the MCP clients installed on your machine. It creates a store (`~/zword/store`) and a samples folder (`~/zword/samples`), then registers Zword with each client. It never overwrites an existing entry without `--force`, it backs up any file it changes, and it never touches the network. `--print` previews the changes without writing anything.

To register Zword with Claude Code by hand:

```sh
claude mcp add zword -- /abs/path/zword-mcp --store /abs/path/zword-store --import-root /abs/path/samples
```

**What your agent can ask**

| Question | Tool call |
| --- | --- |
| Where is a function, and is it exported? | `find_function {"path":"app.exe","name":"CreateFileW"}` |
| Which function contains this address? | `function_at {"path":"app.exe","address":"0x14000ca5c"}` |
| Decompile it | `decompile {"path":"app.exe","name":"main"}` |
| Who calls it, and what does each caller do? | `callers {"path":"app.exe","name":"CreateFileW","decompile_rows":2}` |
| What does each caller pass in? | `caller_args {"path":"app.exe","name":"CreateFileW","arg":1}` |
| Which code uses this string? | `find_string {"path":"app.exe","text":"usage:","decompile_rows":1}` |
| Objective-C or Swift classes | `metadata {"path":"App","kind":"classes"}` |
| C++ classes, vtables and virtual calls | `list_classes {"path":"app.exe"}`, then `read_class {"path":"app.exe","class":"CShellView"}` |
| A function inside an IPSW, kernelcache or dyld cache | `decompile {"path":"iPhone.ipsw","image":"kernelcache.release.v53!com.apple.kernel","name":"_read"}` |
| What changed between two versions? | `diff_binaries {"old_path":"app-1.0.exe","new_path":"app-1.1.exe","view":"changed"}` |
| Search bytes, instructions or constants | `search_bytes`, `search_instructions {"pattern":"call ->CreateFileW"}`, `search_constants {"name":"crc32"}` |
| Run a decoder on these bytes | `emulate_function {"path":"app.exe","name":"decode","args":["hex:1f2e3d","3","buf:64"]}` |
| Use my PDB, DWARF or struct definitions | `load_debug_info`, `define_types`, `apply_type` |
| Name library functions in a stripped static binary | `apply_signatures {"path":"server"}`, then `signature_matches` |
| Rename things and keep the names | `annotate {"path":"app.exe","edits":[{"kind":"function_name","address":"0x140001000","value":"parse_header"}]}` |
| Break on a function in the running program | `debug_open`, `debug_breakpoint {"function":"parse"}`, `debug_run` |

Answers are brief by default: the answer, its `status`, and what was `inferred`. Every name says where it came from: an export, a symbol table, a Go runtime table, a library signature or your own annotation. Add `"detail":"full"` for complete provenance, including evidence, artifact IDs, extents and every call site. Large answers stay within the size an MCP client accepts, and each one includes `next_call`, the exact call that fetches the next page.

**Share one server between many agents.** Run it over HTTP on loopback:

```sh
zword-mcp --listen 127.0.0.1:8765 --store /abs/path/zword-store --import-root /abs/path/samples
claude mcp add --transport http zword http://127.0.0.1:8765/mcp
```

The setup command exposes a compact core catalog and lets agents discover specialist tools on demand. Use `--tools all`, or combine groups such as `--tools core,apple`.

[Agent quickstart](docs/quickstart-agents.md) · [Agent workflow guide](docs/agent-workflow.md)

## Use it from the terminal

Zword keeps its analysis in `./.zword` (or `--store DIR`) and reuses it in later commands.

```sh
zword find-function ./app parse_header        # where is it?
zword callers ./app parse_header              # who calls it?
zword decompile ./app parse_header --text     # what does it do?
zword find-string ./app 'usage:'              # who uses this string?
zword sweep-export ./app --output app.tsv     # decompile everything
```

**Bring your Ghidra and IDA work with you.** `zword interop-import` reads names, comments and prototypes from a Ghidra XML export, an IDA `.idc` or `.map` file, `nm` output or CSV. `zword interop-export` writes them back out as an IDAPython or Ghidra script. [Coming from Ghidra or IDA](docs/coming-from-ghidra.md)

**Name stripped library code.** `zword libsig-build --system` builds signature sets from the static libraries on your machine, and `zword libsig-apply` names the matching functions. [Library signatures](docs/library-signatures.md)

`zword --help` lists every command, and the [command reference](docs/cli-reference.md) explains each one.

## What it reads

| Area | Supported |
| --- | --- |
| **Executables and libraries** | ELF and `.so`; PE/PE32+ `.exe`, `.dll`, `.sys`, `.efi` and friends; Mach-O thin, universal and fileset |
| **Instruction sets** | x86-64, i386, AArch64 (including arm64e), ARM32 and Thumb, RISC-V, PowerPC, MIPS32/64, R5900, Cell PPU and SPU |
| **Apple** | IPSW, kernelcaches, dyld shared caches with subcaches, chained fixups, Objective-C and Swift metadata, IMG4/IM4P, iBoot, SEP, RTKit, DeviceTree, APFS, OTA and cryptex archives |
| **Managed and bytecode** | .NET CIL, Android DEX, Java class, JAR and JMOD, WebAssembly |
| **Containers** | ZIP, IPA, APK, UDIF disk images, HFS+, APFS, static archives (`.a`, `.lib`) and objects |
| **Consoles** | PS1, PS2 and PS3 executables, original Xbox XBE, and PlayStation 1–5 disc and package formats |
| **Analysis** | Whole-binary function discovery; typed C pseudocode with recovered structs, arrays, switches and loops; cross-references; callers and callees; strings and their users; imports and exports; C++ classes and vtables; Go runtime tables; MSVC, Itanium, Rust and Swift demangling |

[Apple platform](docs/apple-platform.md) · [Kernelcache](docs/kernelcache.md) · [dyld shared cache](docs/dyld-shared-cache.md) · [Objective-C and Swift](docs/objc-swift-metadata.md)

## Documentation

[Install](docs/install.md) · [Quickstart](docs/quickstart.md) · [Agent quickstart](docs/quickstart-agents.md) · [Agent workflow](docs/agent-workflow.md) · [Command reference](docs/cli-reference.md) · [Pseudocode semantics](docs/pseudocode-semantics.md) · [Coming from Ghidra or IDA](docs/coming-from-ghidra.md) · [Apple firmware](docs/apple-firmware.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

## License

Zword is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components keep their own licenses and notices. Release archives include `THIRD-PARTY-NOTICES.txt`.
