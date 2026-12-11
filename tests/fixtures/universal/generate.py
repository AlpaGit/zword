"""Assemble x1-universal.macho from two thin Mach-O executables.

Usage: python3 generate.py x86_64.thin arm64e.thin x1-universal.macho

The thin images are linked from universal.c as README.md describes. The
universal file has three slices, as macOS 27 /bin/ls does:

  0: x86_64     cputype 0x01000007, cpusubtype 0x00000003
  1: arm64e     cputype 0x0100000c, cpusubtype 0x80000002
  2: arm64e.x1  cputype 0x0100000c, cpusubtype 0x8000000c

ld64.lld 18 writes CPU_SUBTYPE_ARM64_ALL for an arm64e link, so the thin
header of slices 1 and 2 is given the subtype of its fat entry here. Slice
2 is the arm64e image with only its subtype changed: it stands for a slice
zword recognizes but does not analyze, not for a real arm64e.x1 image.
"""

import struct
import sys

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C


def with_subtype(thin: bytes, subtype: int) -> bytes:
    magic, cputype = struct.unpack_from("<II", thin, 0)
    assert magic == 0xFEEDFACF and cputype == CPU_ARM64, "expected a thin arm64 image"
    patched = bytearray(thin)
    struct.pack_into("<I", patched, 8, subtype)
    return bytes(patched)


def main() -> None:
    x86_path, arm_path, output = sys.argv[1:4]
    x86 = open(x86_path, "rb").read()
    arm = open(arm_path, "rb").read()
    slices = [
        (CPU_X86_64, 3, 12, x86),
        (CPU_ARM64, 0x80000002, 14, with_subtype(arm, 0x80000002)),
        (CPU_ARM64, 0x8000000C, 14, with_subtype(arm, 0x8000000C)),
    ]
    header = struct.pack(">II", 0xCAFEBABE, len(slices))
    offset = 8 + 20 * len(slices)
    entries = b""
    body = b""
    for cputype, subtype, align, data in slices:
        offset = (offset + (1 << align) - 1) & ~((1 << align) - 1)
        entries += struct.pack(">IIIII", cputype, subtype, offset, len(data), align)
        body += b"\0" * (offset - (8 + 20 * len(slices) + len(body))) + data
        offset += len(data)
    with open(output, "wb") as out:
        out.write(header + entries + body)


if __name__ == "__main__":
    main()
