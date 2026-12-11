#!/bin/sh
# Rebuilds the ELF fixtures of issue #24 into the directory given as $1.
# Needs GCC (x86-64), Clang and LLD (the AArch64 files are cross-linked with
# LLD, so no AArch64 GCC or sysroot is needed). The checked files were built
# with GCC 13.3.0, GNU ld 2.42 and Clang/LLD 18.1.3 on Ubuntu 24.04.
# Nothing of a C library is linked in: `libc_stub.c` gives the linker the
# imported names.
set -eu
out=${1:?usage: build.sh <output directory>}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
free="-nostdlib -ffreestanding -fno-builtin -fasynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,main -Wl,--eh-frame-hdr"
a64="--target=aarch64-linux-gnu -fuse-ld=lld"

gcc -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/x64-libc.so.6" "$here/libc_stub.c"
clang $a64 -O1 -fPIC -shared -nostdlib -Wl,--build-id=none -Wl,-soname,libc.so.6 -o "$tmp/a64-libc.so.6" "$here/libc_stub.c"

# The chain of the issue, GCC and Clang, x86-64 and AArch64.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -o "$out/chain-gcc-O2.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
clang $free -O2 -fPIE -pie -o "$out/chain-clang-O2.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
clang $a64 $free -O2 -fPIE -pie -o "$out/chain-clang-O2.a64" "$here/noreturn_chain.c" "$tmp/a64-libc.so.6"
# The same without symbols: the unwind rows alone bound the functions.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -s -o "$out/chain-gcc-O2-stripped.x64" "$here/noreturn_chain.c" "$tmp/x64-libc.so.6"
# A callee that is not proven: the path must end at the function's end.
gcc $free -O2 -fno-reorder-functions -fPIE -pie -o "$out/unproven-gcc-O2.x64" "$here/unproven.c" "$tmp/x64-libc.so.6"
gcc $free -O2 -fno-reorder-functions -fPIE -pie -s -o "$out/unproven-gcc-O2-stripped.x64" "$here/unproven.c" "$tmp/x64-libc.so.6"
clang $a64 $free -O2 -fPIE -pie -o "$out/unproven-clang-O2.a64" "$here/unproven.c" "$tmp/a64-libc.so.6"
