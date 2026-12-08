# Changelog

## Fork changes (AlpaGit/zword)

This repository is a fork of [sai2fast/zword](https://github.com/sai2fast/zword) taken at commit `13399e6` under the Apache License 2.0. Modified source files carry a header notice on line 1. Detailed changes landed on top of `13399e6`:

- **Sweep callee-arity recording, nested noreturn propagation, ELF local `.plt` resolution, and oversized single-line storage (`22a33dd`, `23112eb`).** `Recording` and `CalleeLog` (`src/decomp_store.rs`) now forward, record (in a compact 2-to-3 byte trailing extension section that keeps legacy logs byte-for-byte identical), and replay `CalleeSource::callee_arity`, restoring `PassSet::CALLEE_ARITY` and `PassSet::EXTENDED_ABI_ARITY` across all `sweep-run` and `sweep-export` passes; `StoredReads` (`src/decompile/callee_reads.rs`) moves its hot caches from `Mutex` to `RwLock` for lock-free concurrent reads across sweep workers, propagates `noreturn_or_trap` upward through nested `NoReturn`/trap helpers that have no `Return` path, and resolves ELF `.plt`/`.plt.sec`/`.plt.got` stubs targeting uniquely defined local executable symbols in the same image (`src/decompile/callees.rs`, `src/decompile/calls.rs`); and `src/decomp_store.rs` isolates single oversized pseudocode lines up to 4 MiB in dedicated 1-line chunks while keeping multi-line chunks bounded at 256 KiB. Measured gains (8 workers, Linux, `sweep-export`): on a stripped .NET NativeAOT ELF (8,725 functions), unknown-arity `(?)` calls drop from 5,126 to 1,669 (-67.4%, unique callees 531 to 347) in 2.74 s vs 2.75 s before; on a stripped `redis-server` ELF (7,589 functions), `(?)` calls drop from 9,436 to 7,853 (-16.8%, unique callees 1,136 to 895) in 4.45 s vs 4.43 s before; and on a 108.2 MB LLVM linker PE (76,837 functions), failed functions drop from 1 to 0 (`failed=0`, complete functions 70,976 to 71,153, wall 32.13 s).
- **WebAssembly sweep parity: parallel `--all --workers`, block-compressed `.wasmpack` storage, and stack expression folding (`d921642`, `wasm_pseudocode-v4`).** `wasm-sweep-run` (`src/main.rs`, `src/wasm_sweep.rs`) now supports `--all` and `--workers` to run a full WebAssembly module sweep in one invocation across shared worker threads using one verified snapshot and dynamic per-worker pack grouping; `src/wasm_store.rs` groups up to 256 functions per `.wasmpack` file with fast 32-function deflate blocks, SHA-NI/ARMv8-SHA2 hashing, and contiguous `run-*.zrun` result files while preserving offline pinned `wasm-read-decompilation`, `sweep-integrity --kind wasm`, and legacy v1 to v3 artifacts; and `src/wasm_pseudocode.rs` adds `Profile::V4` (`wasm_pseudocode-v4`) with symbolic stack expression folding and sound variable-write materialization (`VarMask`) for cleaner C-like statements while preserving exact 1-to-1 `operator_index` provenance and v1 to v3 unchanged. On a 0.39 MB stripped `zstd` WebAssembly module (270 functions, 8 workers, Linux): wall time drops from 0.19 s (9 CLI calls) to 0.06 s (1 call, 3.2x faster), store files drop from 553 to 28 (-94.9%), and store size drops from 29.43 MB to 5.32 MB (-81.9%) with 270/270 complete and 0 integrity anomalies.
- **CIL / .NET sweep parity: parallel `--all --workers`, block-compressed `.cilpack` storage, and C# metadata symbol names (`520cab9`, `cil_pseudocode-v4`).** `cil-sweep-run` (`src/main.rs`, `src/cil_sweep.rs`) now supports `--all` and `--workers` to run a full managed assembly sweep in one invocation across shared worker threads using one verified snapshot and one parsed metadata instance; `src/cil_pseudocode_store.rs` groups up to 256 methods per `.cilpack` file with 32-method deflate blocks and contiguous `run-*.zrun` result files while preserving offline pinned `cil-read-decompilation`, `sweep-integrity --kind cil`, and legacy v1 to v3 artifacts; and `src/clr.rs` + `src/cil_pseudocode.rs` resolve `TypeRef`, `TypeDef`, `TypeSpec`, `FieldDef`, `MethodDef`, `MemberRef`, `MethodSpec`, and `#US` `UserString` tokens into readable C# names under `Profile::V4` while keeping v1 to v3 unchanged. On `Newtonsoft.Json.dll` (4,277 methods, 8 workers, Linux): wall time drops from 1.68 s (134 CLI calls) to 0.07 s (1 call, 24x faster), store files drop from 17,246 to 55 (-99.7%), and store size drops from 24.06 MB to 3.71 MB (-84.6%); on a 1.87 MB Unity Mono C# assembly (7,334 methods): wall time drops from 3.77 s to 0.13 s (29x faster), store files drop from 29,570 to 91 (-99.7%), and store size drops from 64.38 MB to 9.57 MB (-85.1%) with 0 integrity anomalies.
- **Hardware-accelerated SHA-256 (`sha2` 0.11) on hot storage/export paths and remaining integer-keyed `FastHashMap`/`FastHashSet` migrations (`1679370`).** `src/fast_hash.rs` adds allocation-free `sha256_bytes`, `sha256_hex`, `encode_sha256_hex`, and 64 KiB stack-buffered `copy_into_sha256` helpers backed by `sha2_fast`, and switches hot digest paths in `src/batch_pack.rs`, `src/decomp_store.rs`, `src/image/input.rs`, `src/sweep_results.rs`, `src/sweep/export.rs`, and `src/store.rs` off `sha2` 0.10; the remaining internal integer-keyed `SipHash` maps and sets in `src/decompile/calls.rs`, `src/decompile/emit.rs`, `src/decompile/condense_alias.rs`, `src/decompile/condense_loads.rs`, and `src/decompile/callee_reads.rs` move to `FastHashMap`/`FastHashSet`.
- **Large Go `.gopclntab` tables, ELF x86-64 unguarded signed jump tables, and ELF AArch64 NEON + jump-table + tail-jump coverage (`87b8a09`, `+image-sweep-v128` and `+image-sweep-v129`).** Go runtime metadata parsing raises its section cap from 16 MiB to 128 MiB (`src/go_pclntab.rs`, `src/go_pe.rs`) and `BoundedObjectRead::MAX_TOTAL_READS` to 256 MiB (`src/image.rs`) so large Go binaries no longer drop `.gopclntab`; unguarded RIP-relative signed 32-bit jump-table recovery extends to ELF x86-64 functions within verified symbol/segment extents; and little-endian AArch64 ELF sweeps move to IR schema 60 with NEON interleaved/single-lane structure transfers, guarded jump tables up to 512 entries, and stack-verified tail-jump splitting. On a 56 MB Go ELF (21.1 MiB `.gopclntab`), function recall jumps from 31.4% to 100.0%, complete functions jump from 37,513 to 50,765, and wall time drops from 22.53 s to 18.21 s (-19.2%); on stripped AArch64 `zstd`, vector-transfer `__opaque` functions drop from 29 to 0 (-100%) and parameter match rises from 55.6% to 100.0%.
- **Capsule `.crun`/`.zrun` compatibility, `private_bulk` pack integrity, callee-arity cache guards, and lock-free empty-slot skipping in `PagedSnapshot::evict` (`efd5e5c`).** `src/capsule.rs` and `src/sweep_results.rs` accept contiguous `run-*.crun`/`.zrun` files during sealing, replay, and scratch restore; `publish_private_bulk` groups rows by `self.pack_group_batches()`; `StoredReads` skips caching cancelled results, pins `analyze_arity` to `X86_SIMD_PROFILE`, and restricts the `arg0`-killed zero-argument shortcut to `NoReturn`/trap helpers; `PagedSnapshot::evict` skips empty slots lock-free via `present: AtomicBool`; and `.gitattributes` enforces LF on `*.rs`.
- **Fast integer hashing, allocation-free callee-register scanning, and hash-indexed decoding (`ec500cd`).** Added zero-dependency `FxHasher` (`src/fast_hash.rs`) on pure integer-keyed maps/sets, replaced `String`/`BTreeSet` scanning in `annotate_callee_preserves` with byte-slice bitmasks, and replaced `BTreeMap` in `DecodedInstructions` with `FastHashMap`. On a 65.6 MB Rust PE (177,782 functions, 8 workers, Linux tmpfs), `sweep-export` drops from 30.49 s wall / 212.98 s user CPU to 28.75 s / 198.11 s user CPU with an exact SHA-256 output match.
- **Aligned 256-row claim chunks and shared low-contention `PagedSnapshot` cache (`cc1c9f5`).** On large sealed sweeps (`>= 2,048` candidates), claim chunks align with contiguous run files at 256 rows; `PagedSnapshot` moves page slots from `Mutex` to `RwLock`, avoids hot atomic stores, and scales its shared budget up to 128 MiB (`snapshot_page_load` -90.6%, `lock` calls -87.7%).
- **Extended Go ABI and noreturn/trap callee arity (`a9a8009`, `PassSet::EXTENDED_ABI_ARITY`, profile bit 42).** `GoInternalAmd64` and `GoInternalArm64` recover floating-point arguments from `xmm0`..`xmm14` / `v0`..`v15` and treat Go stack-growth/write-barrier stubs as zero-argument calls; `callee_reads` accepts closed `NoReturn`/trap exits (`esbuild` unknown-arity `(?)` calls drop from 46 to 1; IL2CPP samples drop by 90.5% to 100%).
- **Streaming export tee resilience and contiguous-run `.crun`/`.zrun` result batching (`806871a`).** `StagedPseudocodeExport` handles `Failed`/`Unsupported` rows without aborting the streaming tee and scales spool limits (2 GiB / 1M rows), while `.crun`/`.zrun` contiguous run files batch up to 256 rows per file (cutting wall time by 35.2% on a 65.6 MB Rust PE and 69.1% on a 120 MB IL2CPP DLL, with -76% store files and exact `SIGKILL` resume).
- **Large-PE exception metadata, tolerant `.pdata` parsing, and scaled discovery read budgets (`b3753d1`).** `pe_loader_write_ranges` coalesces adjacent relocations and raises `MAX_LOADER_WRITES` to 4M; PE EH read caps and `MAX_EXPORT_SCAN` (131,072) scale up; `.pdata` parsing skips individual invalid rows and sorts disjoint tables; and discovery scales its decode read budget to 32x executable bytes.
- **Bounded `copy_region` / `region_join` layout (`433c515`).** Fixes unbounded recursion on nested-loop post-dominators in `src/decompile/emit.rs` (eliminating `SIGABRT` stack overflow on a 325 MB browser DLL with 778,535 functions).
- **Windows sweep throughput, worker stack reliability, and agent ergonomics (`0ed1d46`, `f377f1e`, `4f57bc5`, `37a26ed`, `ccac7c4`, `9a2a0a8`, `089ff91`, `23fce75`, `54a4296`, `80b4d83`).** Full large-PE `.pdata` reading, unguarded PE jump tables, typed field/global/array recovery (`FIELD_TYPES`), exact internal callee arity (`CALLEE_ARITY`), x86-64 SSE2/SSSE3/SSE4/AVX/AVX2/FMA3 intrinsics (IR schema 50, cutting `__opaque` by 98% to 100%), loop layout without dead code after `return`, length-sliced string literals (`SLICED_STRINGS`), merged cleanup epilogues (`MERGED_EXITS`), multi-predecessor jump-table guards, `VAR_STORAGE` comments, O(1) UPX/PyInstaller/.NET/Go detection, per-function `--timeout-ms`, 16 MiB worker stacks, and cached Windows SID trust checks (`OnceLock<TrustedSids>`).

---

The entries below are grouped by development batch for the `0.1.0` preview. The comparison batches used Borer v0.3.0 and the same eight input binaries. [Benchmark methods and selected results](docs/benchmark-results.md)

Older stores retain their saved artifacts and IDs. Sweep profiles v46 and v47 and semantic profile 36 can still change output before the first release. Pinned printed text and stored documents remain readable. Regeneration of an affected, unstored IR, SSA or HIR document can return `stale` when it would differ from the saved artifact. A new sweep uses the current analysis profile. The signed-comparison update resumed a previous ARM64 sweep with all 11 result pins matching and reopened the saved graph and semantic pages after input removal.

## Unreleased

The private `e2ba425` distribution candidate qualified the Linux x64 and Windows x64 packages for selected install, upgrade, replay, Android JNI, and iOS entry workflows.

### Changed (security; see `SECURITY.md`)
- `zword-mcp` has no default `--import-root`: without it every tool that takes a file path is refused (binary IDs still work). Files of the store are never inputs, also when the store sits inside the import root. `--import-root` is repeatable: a path inside any of the roots is admitted by the same rules, and a refusal names every root.
- The MCP debugger tools are off unless `--enable-debugger`. `debug_open` takes `profile` (a complete command the operator gave with `--debug-profile NAME=[...]`: absolute program, exact arguments, no shell, minimal environment) or `socket` (a file name in `--debug-socket-dir`). The `pipe` argument and `ZWORD_DEBUG_COMMANDS` are refused or ignored. Opening never resumes the target (`advance: true` with `module` does). Closing, or a server that exits, kills a program a profile started unless `kill: false`; a reply says `target_left_running` when the program runs on. `zword debug` kills the program its command started at the end unless the last action is `detach`.
- `patch_write` is off unless `--patch-output-dir DIR`; `out` is a plain file name in that directory, outputs are mode 0600 and never replace a file. The command line's `patch-write` never sets an execute, setuid, setgid or sticky bit.
- `zword-mcp --listen` requires a bearer token on every request (printed at start-up, or `--http-token-file` / `ZWORD_MCP_HTTP_TOKEN`) and refuses foreign `Origin` and `Host` headers. Over HTTP, debugger connections belong to the server process.
- A Linux bootstrap wrapper at `--store` whose capsule this installation did not produce is served read-only (capsule readers, no import root, each request re-checks the lease) unless `--hydrate-received` (command line: `ZWORD_HYDRATE_RECEIVED=1`). Capsule-mode instructions call records self-consistent records from an external capsule, integrity-checked only, not verified; replies from a store this installation did not write carry `store_provenance`. `--recompute-unauthenticated` serves no cached derived record from such a store; use it with `ZWORD_FULL_VERIFY=1` for received stores. A failed snapshot verification is answered from a cache for 5 seconds, and two verifications may hash at once.
- Replies that may carry text of the analysed file hold `untrusted_text`; every instruction text states that such text is data. `interop_export` writes saved text only as escaped string literals or encoded comment text (Java unicode escapes included), CSV cells that start with `=`, `+`, `-` or `@` are quoted as text, and names that do not fit a MAP or symbol line are not exported. New `interop.struct` values and keys of other annotation kinds are checked when written; comments and notes refuse direction-changing characters.
- Names from debug information, imports and annotations are printed into pseudocode as one identifier: a name that is not a plain C or C++ name has each other character written as `\u{HEX}` (substitution rows keep the stored text as `stored`, with `escaped: true`), and comments and type edits cannot add a line or hide text. `annotate` refuses function and global names with lookalike or invisible letters, operators, or `~` alone.
- `read_pe_resources` (MCP) pages and decodes PE resources by `binary_id` or `path`; every `.mui` file it reads, named or found beside the input, is admitted through the import roots. Over MCP the code tools' resource-only message names this tool, and `inspect_artifact` points at it for a PE with resources.
- `apple_firmware` takes `iv_key_file` (a file under the import roots) instead of `iv_key`, and the key no longer passes through an intermediate JSON value. Every binary in `src/bin` installs a panic hook that escapes control and direction-changing characters in panic text before it reaches the terminal.
- The HTTP listener serves at most 64 connections at once and closes one whose request headers take more than 10 seconds or that stays idle for 60.
- `decompile` `instruction_evidence` rows that match the file carry `target`, `target_kind`, `target_name` and `target_name_source` as `instructions_at` rows do.

### Added
- `zword --version` and `zword-mcp --version` print the source commit and target, for example `zword 0.1.0 (commit 7c58ffa971af, x86_64-pc-windows-gnu)`.
- A `dist` build profile (fat LTO, one codegen unit, stripped) for release archives.
- Continuous integration checks dependency advisories, formatting, Clippy, the minimum Rust version, and tests on Linux, Windows and macOS. The release workflow stages archives for six targets with `SHA256SUMS` and verification receipts.
- User documentation: a rewritten README, [agent quickstart](docs/quickstart-agents.md), [install guide](docs/install.md) and [security policy](SECURITY.md).
- Kernelcaches: `zword kernel`, `zword kernel-sweep` and the `kernelcache` and `kernelcache_select_kext` MCP tools read IM4P, raw and fileset kernelcaches, list kexts, decode kernel fixups and name functions from sysent, Mach traps, MIG subsystems, OSMetaClass and vtables. One-call commands accept `--kext`.
- Dyld shared caches: `zword dyld-cache` and the `dyld_cache` MCP tool read split caches with `.symbols` files, slide info v1-v5, cross-image stubs and calls, and ObjC tables. One-call commands accept `--image` (not together with `--kext`).
- Boot-chain firmware: `zword firmware` and the `apple_firmware` MCP tool inspect iBoot, SecureROM, SEP, DeviceTree, trust caches and IM4M, infer a load base with evidence, and select images for analysis. Keybag IM4P payloads are decrypted only with a user-supplied IV and key.
- Apple platform: `zword apple` and the `apple_platform` MCP tool read APFS OS volumes (sealed volumes, snapshots, firmlinks, decmpfs including LZVN and LZBITMAP), pbzx, xz, Apple Archive and AEA containers, and RTKit firmware. AEA profile 1 is decrypted only with a user-supplied key, after every segment is verified.
- Snapshot inputs now carry `.verify` records (version 2) next to `input*.bin` in the store.
- One-call answers say where a name comes from. `named_by` on the rows of `find_function` and `function_at` and on the `function` of a `decompile` answer lists the tables of the file that name the start (`symbol`, `pe_export`, `go_runtime_function`, `objc_metadata`, `swift_metadata`, `import_table`), so one call answers whether a PE function is exported. A name zword inferred carries `name_inferred_from` wherever it is shown: in the brief `decompile` answer, on the rows of `callers`, `callees`, `xrefs` and `find_string` and on their subject; `import_thunk` marks a thunk named after its import there. Full `find_function` rows carry `evidence`.
- A `decompile` answer names the instructions whose semantics are not modeled: `decompilation.unmodeled_instructions` (the first four, address and disassembly) and `unmodeled_instruction_count`.
- A name spelled as pseudocode prints it (`main_gofmtMain`, `main___reporter__Write`) is found by every one-call tool; `find_function` answers with `match: "pseudocode_spelling"`.
- `callers` and `callees` list conditional branches that leave a function (`via: "conditional_branch"`), the way a function enters a block the compiler split out of it, beside calls and tail jumps; a row whose sites transfer in more than one way has `via_counts`, and `subject.fragment_of` names the function a split-off block belongs to.
- `zword-mcp setup` prints the number of tools and the bytes of tool descriptions it configures, offers `--tools core`, and refuses a `--tools` list the server would refuse.
- Selecting an image of a dyld shared cache reports what the store holds and what the call copied: `image_selection.store_copy` over MCP, `cache_files`, `cache_bytes` and `imported_bytes` from `dyld-cache select`, and `select_copies_into_store` from `dyld-cache info`, which copies nothing.

### Changed
- ARM64 call analysis retains the guarded write in the documented `codesign` method and reports `partial` where the stored error value remains uncertain. The signed-comparison rules recover a direct signed comparison from the corresponding ARM64 addition flags. [Observed case](docs/benchmark-results.md#arm64e-conditional-store-regression) · [Matched results](docs/benchmark-results.md#matched-signed-comparison-builds)
- Updated the XML and P-256 dependencies to versions that resolve the reported RustSec advisories.
- DEX sweeps record a retry attempt for every method already processed in a batch, even when more than one method encounters a temporary error.
- Source snapshot reads on macOS use kernel flags to guard against final-component symbolic links and blocking special files. AEA key readers enforce byte limits while reading and accept raw 32-byte key files that happen to be valid UTF-8.
- Over MCP, `decompile` returns 32 KiB of pseudocode unless `max_bytes` asks for more (it was 256 KiB, more than MCP clients accept as one tool result), and the decompilations attached to one `callers`, `callees`, `xrefs` or `find_string` answer hold 48 KiB together unless `decompile_bytes` is given. Text that is left is named by `next_call`, the exact `decompile` call that returns it. The CLI default is unchanged.
- `zword sweep-run --all` no longer holds its whole input in memory. The snapshot (up to 8 MiB) is hashed once and then read from the store a 4 KiB page at a time; every page is checked against the SHA-256 the verification recorded for it, and at most 1 MiB of pages per worker stays in memory. A snapshot that changes during a run now ends the run with an error that names the page and the cause, instead of the run finishing from the bytes it had loaded. The same holds for a page that is cut short or fails three reads. Nothing analyzed after the failed read is recorded, those functions stay pending for the next run, and the rows recorded before it were computed from verified bytes only.
- The tables a sweep reads from an image (function extents, PE unwind owners and exception scopes, import slots, the Go function table, the PE import index) are read once per run instead of once per worker. Callee summaries no longer keep a copy of each callee's code, and string literals are read from the verified input when asked for. A publication group is bounded at 1 MiB of staged packs as well as at four result batches. Result rows and artifact IDs are unchanged.

### Fixed
- The `apple_firmware` MCP tool no longer fails when the client leaves out `limit`.
- Kernelcache names keep their confidence and source in `name_inferred_from` and `name_confidence` instead of the demangled text, so name searches no longer match them (function index v4). A panic-string name is given only to the one function that prints it.
- Dyld shared caches: calls through the Objective-C selector stubs outside every image resolve to `objc_msgSend$<selector>`.
- Decrypting an iBoot-family or SEP payload reports `iv_verified: false` and a `first_block_unverified` warning, and load-base inference no longer keeps registers that a load pair, call or ARM32 load overwrote.
- The text check records an `else if` line's hidden statements from its own arm, and the memory operand of one read-modify-write instruction (such as `lock cmpxchg`) is printed as one read.

## Batch 4

In that batch, zword won 171 rows and Borer won 38. The remaining 66 were ties or lacked a comparable result. Native replay passed 543 and 549 of 800 sampled functions over two seeds, against Borer's 450 and 435.

### Added
- Mach-O loader fixups: chained fixups, including arm64e authenticated and tagged pointers, are decoded and used to resolve pointers in Objective-C and Swift metadata.
- Objective-C and Swift metadata: classes, categories, protocols, selectors, method implementations, Swift types, protocols and conformances, and Swift symbol demangling. Methods get names from the metadata, and `objc_msgSend` calls print with their selectors. New `metadata` command and MCP tool.
- Switch statements recovered from jump tables, and indirect tail calls.
- Stub, delay-load and Go runtime transfers are resolved; PE tail-jump, thunk and funclet entries are discovered.

### Changed
- Stored reads no longer need the original input: graphs and pseudocode reopen from the store alone after the input snapshot is gone.
- Shorter output: tail jumps to known function starts print as tail calls, call arguments are joined, and resolver thunks stay jumps.
- AArch64: return-address signing pairs, exclusive load/store loops and Go register results are modelled.
- MCP: whole-function decompilation pages, cancellation of abandoned calls, and callers found through chained unwind records.

### Known regressions
- shell32: `find_function_by_name` answered in one call but with the wrong function in the gate.
- The AArch64 fixture export omits instruction evidence, so the fixture replay scores 0 of 3,936 vectors although all 97 functions decompile complete.

## Batch 3

Gate: zword wins 151 rows, Borer 55, 68 tie or not comparable.

### Added
- Call targets named from the binary's own tables (imports, exports, symbols, Go runtime tables) and an MSVC demangler.
- Native replay: decompiled C is compiled and run against the original machine code on the real corpus.
- More dispatch tables recovered; AArch64 pointer authentication, atomics and division are lifted.

### Changed
- The structured emitter produces far fewer `goto`s and prints condensed C.
- Sweep storage uses columnar batch containers with derived graphs and documents and compact line encoding, which cut retained disk.
- Finished one-call answers are served by ID from memory.

### Known regressions (fixed in batch 4)
- Stored v47 graphs were re-derived from the input snapshot, so reads failed once the input was removed.

## Batch 2

Gate: zword wins 108 rows, Borer 64, 52 tie or not comparable.

### Added
- One-call tools: `find-function`, `function-at`, `decompile`, `xrefs`, `callers`, `callees` and `find-string` (MCP: `find_function`, `function_at`, `decompile`, `xrefs`, `callers`, `callees`, `find_string`) answer from a file path in one call, from a cold store, with no sweep.
- Native decompiler pipeline: calling-convention tables, an embedded prototype database, HIR and pruned SSA, branch-condition recovery and C-like pseudocode with recovered calls (semantic profile 36, sweep profile v47).
- Sweep profile v46: function discovery at whole-binary scale, sealed plans and a code index.
- Sweep results published in batch containers with one group commit per batch.

### Changed
- Code reads stop at ciphertext; damaged Mach-O tails stay openable; allocations are bounded.
- Return values survive stack-cookie checks; registers set up for a call are shown.

## Batch 1

Gate: zword wins 84 rows, Borer 131 (baseline before batch 1: 94 and 137).

### Added
- Task-shaped navigation: string index and search, function lookup by name or address, symbol tables, store catalog, and one-call `decompile-at`.
- x86-64 core lifter coverage (IR schema 32, sweep profile v45).
- In-engine run-to-completion sweeps (`sweep-run --all`) with isolated candidates, so one bad function cannot stop a sweep.
- Hostile-input and store-corruption harnesses. Encrypted and unparseable native images are reported as such.

### Changed
- Sweep failures are classified; navigation tools are hardened against hostile inputs and mislabelled states.

## Beta 3 (baseline)

The starting point: content-addressed store, CLI and MCP server with concurrent clients, native analysis and decompilation for x86-64, i386, AArch64 and ARM32, managed and bytecode decompilers (CIL, DEX, JVM, WebAssembly), Rust source indexing, and container support for ZIP, IPSW, IMG4, UDIF, HFS Plus, APFS, Mach-O universal binaries, filesets and dyld shared caches.
