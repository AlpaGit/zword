# ARM32 semantics fixtures

A small freestanding Cortex-M3 program, `cortexm.c`, built with clang at
`-O0` and `-O2` and with GCC at `-O0`, for `tests/arm32_semantics.rs`.
Nothing here is ever run: zword only reads the bytes.

| File | What it is |
| --- | --- |
| `cortexm.c` | The source: a vector table with an odd (Thumb) reset handler, leaf functions with stack locals, a loop over a stack array, a switch, a call through a function pointer, and `cpsid i`, `cpsie i`, `wfi` and `svc #1` in inline assembly. |
| `system.c` | The system instructions of an RTOS port in inline assembly (FreeRTOS ARM_CM3 shapes): `msr msp`, `cpsie i`, `cpsie f`, `dsb`, `isb`, `svc 0`; `mrs`/`msr basepri`; `mrs primask`; `msr psp`; `bkpt`; `sev`, `wfe`, `yield`; `svc #2` with a result. |
| `cortexm.ld` | The linker script: flash at `0x08000000`, RAM at `0x20000000`. |
| `build.sh` | Rebuilds every file below from the two above. |
| `cortexm-O0.elf`, `cortexm-O2.elf`, `cortexm-gcc-O0.elf` | The linked images, stripped (`llvm-objcopy --strip-all`). |
| `cortexm-O0.bin`, `cortexm-O2.bin`, `cortexm-gcc-O0.bin` | Their flash images (`llvm-objcopy -O binary --only-section=.text`), loaded at `0x08000000`. |
| `cortexm-system-O2.elf`, `cortexm-system-O2.bin` | `system.c` built by clang at `-O2` with the clang flags below, stripped, and its flash image. |

## Toolchain

Built on Ubuntu 24.04 (WSL) with the distribution packages:

- `clang-18` 1:18.1.3-1ubuntu1 (`Ubuntu clang version 18.1.3 (1ubuntu1)`)
- `lld-18` 1:18.1.3-1ubuntu1 (`Ubuntu LLD 18.1.3`)
- `llvm-18` 1:18.1.3-1ubuntu1 (`llvm-objcopy`, LLVM 18.1.3)
- `gcc-arm-none-eabi` 15:13.2.rel1-2 (`arm-none-eabi-gcc` 13.2.1 20231009)
- `binutils-arm-none-eabi` 2.42-1ubuntu1+23 (`arm-none-eabi-ld`, GNU ld 2.42)

Flags:

```
clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -O0|-O2 \
    -ffreestanding -nostdlib -fno-pic -g0 -c cortexm.c
ld.lld -T cortexm.ld --no-pie -z max-page-size=4096

arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -O0 \
    -ffreestanding -nostdlib -fno-pic -g0 -c cortexm.c
arm-none-eabi-ld -T cortexm.ld -z max-page-size=4096
```

`ld.lld` warns that there is no `_start`; the reset vector is the entry.
clang builds the switch of `classify` as `tbb` at `-O0` and as a value
table at `-O2`; GCC builds it as `adr r2, #4; ldr.w pc, [r2, r3, lsl #2]`
over a table of addresses at `0x08000148`.

SHA-256 of the flash images:

```
612e793f00f484a9493c493fca0da67783b21a5d3c30d6950f3aab6f0d47d884  cortexm-O0.bin
a1167fe2a0a90f84445861faba9c176adfd91ec7532df373238492286d1f60ca  cortexm-O2.bin
ba34e03aa7c07e1f77651c16eca0949a10e4710b8e3cc3630809e2b424e0c579  cortexm-gcc-O0.bin
b598833d42c5c21122db4b06f2cf7c871df35aab5e5b759700087e08e6d2b466  cortexm-system-O2.bin
```

`cortexm-system-O2` functions (clang `-O2`): `start_first_task` `0x08000008`,
`enter_critical` `0x08000024`, `primask` `0x08000038`, `set_psp`
`0x08000040`, `breakpoint` `0x08000048`, `events` `0x0800004c`,
`syscall2` `0x08000054`, `reset_handler` `0x0800005c`.

## Function addresses

Taken from an unstripped link of the same objects (`llvm-nm -n`).

| Function | clang `-O0` | clang `-O2` | GCC `-O0` |
| --- | --- | --- | --- |
| `irq_off` (`cpsid i`) | `0x08000040` | `0x08000040` | `0x08000040` |
| `irq_on` (`cpsie i`) | `0x08000044` | `0x08000044` | `0x0800004e` |
| `idle` (`wfi`) | `0x08000048` | `0x08000048` | `0x0800005c` |
| `syscall1` (`svc #1`) | `0x0800004c` | `0x0800004c` | `0x0800006a` |
| `sum` | `0x08000060` | `0x08000050` | `0x08000082` |
| `checksum` | `0x08000098` | `0x080000cc` | `0x080000c0` |
| `first_nonzero` (`cbz`, `cbnz`) | `0x080000d4` | `0x08000104` | `0x08000106` |
| `classify` (a switch) | `0x08000104` | `0x08000128` | `0x08000134` |
| `call_hook` (`blx r1` at clang `-O0`, `bx r1` at `-O2`, `blx r3` at GCC `-O0`) | `0x0800014c` | `0x0800013c` | `0x08000184` |
| `locals` | `0x08000174` | `0x08000150` | `0x080001ac` |
| `reset_handler` | `0x08000194` | `0x08000168` | `0x080001d6` |
| `default_handler` (`b .`) | `0x08000220` | `0x080001c8` | `0x08000250` |
| `systick_handler` | `0x08000224` | `0x080001cc` | `0x08000256` |
