# Fixtures for define-function

`hidden.c` has a function nothing calls, `hidden_square`. Built stripped,
with no symbol table and (for the Mach-O) no `LC_FUNCTION_STARTS`, no table
of the file names its start. `tests/function_definitions.rs` uses them.

Built in WSL Ubuntu 24.04 with Ubuntu clang 18.1.3 and lld 18:

```text
clang-18 -target arm64-apple-macos13 -O1 -c hidden.c -o hidden.o
ld64.lld-18 -arch arm64 -platform_version macos 13.0 13.0 -e _main \
    -undefined dynamic_lookup -no_function_starts -o hidden.macho hidden.o
llvm-strip-18 hidden.macho

clang-18 -target x86_64-linux-gnu -O1 -fno-pic -fno-asynchronous-unwind-tables \
    -c hidden.c -o hidden-elf.o
ld.lld-18 -static -e main --no-rosegment -o hidden.elf hidden-elf.o
llvm-strip-18 --strip-all hidden.elf
```

Function starts, from `llvm-objdump-18 -d` of the files before stripping:

| File | `add_one` | `main` (entry) | `hidden_square` |
| --- | --- | --- | --- |
| `hidden.macho` | 0x1000002e0 | 0x1000002e8 | 0x1000002ec |
| `hidden.elf` | 0x2000f0 | 0x200100 | 0x200110 |

`main` ends in a tail jump to `add_one`. In `hidden.elf`, `add_one` is
`leal 0x1(%rdi), %eax` (3 bytes) at 0x2000f0 and `hidden_square` is
`imull %edi, %edi; leal 0x7(%rdi), %eax; retq`.

SHA-256:

- `hidden.macho`: `3dfadc9e7143b87486c30c39e0ded2ce2e8591dafa11173a22bd9a0c4ac05927`
- `hidden.elf`: `1ee8c8cadbea0720ee21f3ba2818b4f29ada14204d48c5dc40faccf22f3233fa`
