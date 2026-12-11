# Fixtures for PLT calls to a library's own exports (issue #25)

Two small ELF shared objects for analysis only, built from the report's
source with its two C library headers replaced by the declarations it uses
(`plt.c`). They import `malloc`, `free` and `strdup` from a stub
(`libc_stub.c`); no C library is linked into them.

| File | Built with |
| --- | --- |
| `libplt-gcc-O2.x64.so` | GCC 13.3.0 `-O2 -fPIC -shared`, GNU ld 2.42 |
| `libplt-clang-O2.a64.so` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2 -fPIC -fsemantic-interposition -shared`, LLD 18.1.3 |

`obj_new` calls `obj_release` and `obj_rename` jumps to it, both through
the PLT stub whose `JUMP_SLOT` relocation names `obj_release`, a symbol the
library itself defines with default visibility. Clang binds such a call
directly unless `-fsemantic-interposition` is given; GCC goes through the
PLT by default.

Rebuild with `sh build.sh <output directory>` on Ubuntu 24.04 (GCC, Clang and
LLD; no AArch64 GCC or sysroot is needed). `tests/elf_plt_exports.rs` reads
the files.
