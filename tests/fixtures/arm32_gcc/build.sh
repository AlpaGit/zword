#!/bin/sh
# Rebuilds the stripped ELF images from gcc_m4.c (see README.md for the
# toolchain the checked-in files were built with).
set -eu
cd "$(dirname "$0")"
build() {
    name=$1; shift
    arm-none-eabi-gcc -mthumb "$@" -ffreestanding -nostdlib -fno-pic -g0 \
        -T gcc_m4.ld -Wl,-z,max-page-size=4096 -o "$name.elf" gcc_m4.c -lgcc
    arm-none-eabi-objdump -d "$name.elf" > "$name.elf.objdump.txt"
    arm-none-eabi-strip --strip-all "$name.elf"
}
build m4-hard-O2 -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard -O2
build m4-hard-O0 -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard -O0
build m4-softfp-O2 -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=softfp -O2
build m7-hard-O2 -mcpu=cortex-m7 -mfpu=fpv5-d16 -mfloat-abi=hard -O2
sha256sum ./*.elf
