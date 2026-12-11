#!/bin/sh
# Rebuilds the Cortex-M3 fixtures from cortexm.c. See README.md for the
# compiler versions the checked-in files were built with.
set -eu
cd "$(dirname "$0")"
for opt in O0 O2; do
    clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -"$opt" \
        -ffreestanding -nostdlib -fno-pic -g0 -c cortexm.c -o "cortexm-$opt.o"
    ld.lld -T cortexm.ld --no-pie -z max-page-size=4096 -o "cortexm-$opt.elf" "cortexm-$opt.o"
    rm "cortexm-$opt.o"
done
# GCC builds a switch as a table of addresses that `ldr.w pc` loads from.
arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -O0 \
    -ffreestanding -nostdlib -fno-pic -g0 -c cortexm.c -o cortexm-gcc-O0.o
arm-none-eabi-ld -T cortexm.ld -z max-page-size=4096 -o cortexm-gcc-O0.elf cortexm-gcc-O0.o
rm cortexm-gcc-O0.o
# The system instructions of an RTOS port, at -O2.
clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -O2 \
    -ffreestanding -nostdlib -fno-pic -g0 -c system.c -o cortexm-system-O2.o
ld.lld -T cortexm.ld --no-pie -z max-page-size=4096 -o cortexm-system-O2.elf cortexm-system-O2.o
rm cortexm-system-O2.o
for name in O0 O2 gcc-O0; do
    llvm-objcopy --strip-all "cortexm-$name.elf"
    llvm-objcopy -O binary --only-section=.text "cortexm-$name.elf" "cortexm-$name.bin"
done
llvm-objcopy --strip-all cortexm-system-O2.elf
llvm-objcopy -O binary --only-section=.text cortexm-system-O2.elf cortexm-system-O2.bin
