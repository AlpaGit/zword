#!/bin/sh
# Rebuilds the ELF fixtures of issue #25 into the directory given as $1.
# Needs GCC (x86-64), Clang and LLD (the AArch64 file is cross-linked with
# LLD, so no AArch64 GCC or sysroot is needed). The checked files were built
# with GCC 13.3.0, GNU ld 2.42 and Clang/LLD 18.1.3 on Ubuntu 24.04.
# Nothing of a C library is linked in: `libc_stub.c` gives the linker the
# imported names. Clang needs -fsemantic-interposition to call the
# library's own export through the PLT, as GCC does by default.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
free="-nostdlib -ffreestanding -fno-builtin -fPIC -shared -Wl,--build-id=none"
a64="--target=aarch64-linux-gnu -fuse-ld=lld"
gcc -O1 $free -Wl,-soname,libc.so.6 -o "$tmp/x64-libc.so.6" "$here/libc_stub.c"
clang $a64 -O1 $free -Wl,-soname,libc.so.6 -o "$tmp/a64-libc.so.6" "$here/libc_stub.c"
gcc -O2 $free -Wl,-soname,libplt.so -o "$out/libplt-gcc-O2.x64.so" "$here/plt.c" "$tmp/x64-libc.so.6"
clang $a64 -O2 -fsemantic-interposition $free -Wl,-soname,libplt.so -o "$out/libplt-clang-O2.a64.so" "$here/plt.c" "$tmp/a64-libc.so.6"
