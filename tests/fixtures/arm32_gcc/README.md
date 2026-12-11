# ARM32 GCC fixtures

A small freestanding Cortex-M4F program, `gcc_m4.c`, built with GCC for
`tests/arm32_gcc.rs`. Nothing here is ever run: zword only reads the bytes.

| File | What it is |
| --- | --- |
| `gcc_m4.c` | The source: a function that saves only LR and returns with `ldr.w pc, [sp], #4`, integer multiplies and divides (`mul`, `mla`, `mls`, `umull`, `smull`, `umlal`, `smlal`, `udiv`, `sdiv`), and single- and double-precision arithmetic, comparisons, conversions, loads and stores, all called from the reset handler. |
| `gcc_m4.ld` | The linker script: flash at `0x08000000` with the vector table first, RAM at `0x20000000`, `reset_handler` (odd, Thumb) the ELF entry. |
| `build.sh` | Rebuilds every file below from the two above. |
| `m4-hard-O2.elf`, `m4-hard-O0.elf` | Cortex-M4 with the single-precision FPU, hard-float ABI (`Tag_ABI_VFP_args: VFP registers`), at `-O2` and `-O0`; doubles go through libgcc. |
| `m4-softfp-O2.elf` | The same at `-O2` with the soft-float calling convention and VFP instructions (`-mfloat-abi=softfp`). |
| `m7-hard-O2.elf` | Cortex-M7 with the double-precision FPU (`fpv5-d16`), hard-float ABI, `-O2`: VFP double arithmetic. |
| `*.elf.objdump.txt` | `arm-none-eabi-objdump -d` of each image before stripping, with symbols. |

Every image is stripped (`arm-none-eabi-strip --strip-all`).

## Toolchain

Built on Ubuntu 24.04 (WSL) with the distribution packages
`gcc-arm-none-eabi` 15:13.2.rel1-2 (`arm-none-eabi-gcc` 13.2.1 20231009)
and `binutils-arm-none-eabi` 2.42-1ubuntu1+23, linking libgcc of the
matching multilib:

```
arm-none-eabi-gcc -mthumb <cpu flags> -ffreestanding -nostdlib -fno-pic -g0 \
    -T gcc_m4.ld -Wl,-z,max-page-size=4096 -o <name>.elf gcc_m4.c -lgcc
```

| Image | CPU flags |
| --- | --- |
| `m4-hard-O2` | `-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard -O2` |
| `m4-hard-O0` | `-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard -O0` |
| `m4-softfp-O2` | `-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=softfp -O2` |
| `m7-hard-O2` | `-mcpu=cortex-m7 -mfpu=fpv5-d16 -mfloat-abi=hard -O2` |

`m4-hard-O2` functions: `read_byte` `0x08000008`, `read_register`
`0x08000018`, `mul_add` `0x08000030`, `mul_sub` `0x08000038`, `mul3`
`0x08000040`, `umul_wide` `0x0800004c`, `smul_wide` `0x08000054`,
`umul_acc` `0x0800005c`, `smul_acc` `0x08000064`, `udivide` `0x0800006c`, `sdivide` `0x08000074`, `uremainder`
`0x0800007c`, `fmix` `0x08000088`, `dmix` `0x0800009c`, `fless`
`0x080000e0`, `dless` `0x080000f0`, `from_int` `0x08000108`, `to_int`
`0x08000114`, `to_uint` `0x08000120`, `widen` `0x0800012c`, `narrow`
`0x08000144`, `store_float` `0x08000154`, `load_float` `0x08000164`,
`float_bits` `0x08000174`, `reset_handler` `0x08000180`.

SHA-256 of the images:

```
435c2176137e28a4b01b105f39d7be232c44a9aaa286e9d70036b6d2c1e7699c *m4-hard-O0.elf
b5b1587b3a4f1c08f6d2edb4ba611292978e5eb65a26619606d07f7d53b8922b *m4-hard-O2.elf
d0079696302f3ef63aef421ca30bbd916dfb1e1de3159ba99ff3e6c8cd9f8f88 *m4-softfp-O2.elf
4896307ff3d24b623cda890a2ae0c42474fe410041652ccb3c58d25b2865a4a7 *m7-hard-O2.elf
```
