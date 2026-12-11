# Fixtures for calls that do not return (issue #24)

Small ELF files for analysis only. They import their C library names from a
stub (`libc_stub.c`) and are never run; no C library or start-up code is
linked into them.

| File | Source | Built with |
| --- | --- | --- |
| `chain-gcc-O2.x64` | `noreturn_chain.c` | GCC 13.3.0 `-O2 -fno-reorder-functions`, GNU ld 2.42 |
| `chain-gcc-O2-stripped.x64` | the same, `-s` | the same |
| `chain-clang-O2.x64` | `noreturn_chain.c` | Clang 18.1.3 `-O2`, GNU ld 2.42 |
| `chain-clang-O2.a64` | `noreturn_chain.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |
| `unproven-gcc-O2.x64` | `unproven.c` | GCC 13.3.0 `-O2 -fno-reorder-functions`, GNU ld 2.42 |
| `unproven-gcc-O2-stripped.x64` | the same, `-s` | the same |
| `unproven-clang-O2.a64` | `unproven.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2`, LLD 18.1.3 |

`noreturn_chain.c` is the reproduction of the issue with its two C library
headers replaced by the declarations it uses: `xmalloc_like` ends in a call
to `die_oom`, which reaches `exit` three calls further on. `unproven.c` has
the same shape with a callee that ends in a call through a pointer, which
nothing in the image proves not to return.

Rebuild with `sh build.sh <output directory>` on Ubuntu 24.04 (GCC, Clang and
LLD; no AArch64 GCC or sysroot is needed). `tests/noreturn_closure.rs` reads
the files.
