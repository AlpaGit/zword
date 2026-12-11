"""Show why one function misses byte_match (diagnosis only, not scoring).

Runs DecBench's own byte_match steps for one function of one artifact: the
compilability fixup (``metrics.fixup.compile_with_fixup``) with the producer
flags, then the normalized disassembly of the original and recompiled bytes
(``metrics.byte_match._disassemble_bytes``), and prints the fixed-up source,
the compiler error if any, and a unified diff of the two listings.

Usage:
    python diagnose_bytes.py TREE opt::project::binary::function [-d zword]
"""

from __future__ import annotations

import argparse
import difflib
import shutil
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("tree", type=Path)
    ap.add_argument("key")
    ap.add_argument("-d", "--decompiler", default="zword")
    ap.add_argument("--source", action="store_true", help="print the fixed-up source")
    args = ap.parse_args()

    from decbench.evalkit.resolve import discover_binary
    from decbench.metrics.byte_match import _disassemble_bytes
    from decbench.metrics.fixup import compile_with_fixup, derive_context_decls
    from decbench.pipeline.materialized import load_decompilation
    from decbench.utils import binfmt

    opt, project, stem, fn = args.key.split("::")
    binary = discover_binary(args.tree, opt, project, stem)
    c_path = args.tree / opt / project / "decompiled" / f"{args.decompiler}_{stem}.c"
    dr = load_decompilation(c_path, args.decompiler, binary)
    fd = dr.functions[fn]
    info = binfmt.detect(binary)
    recompiler = binfmt.recompiler_for(info)
    flags = binfmt.producer_flags(binary) + ["-c", "-fno-builtin", "-w"]
    thumb = binfmt.elf_function_is_thumb(binary, fd.name, fd.address)
    arch_mode = binfmt.capstone_arch_mode(info, thumb=thumb)
    original = binfmt.function_bytes(binary, fd.name, fd.address)
    ctx = derive_context_decls({n: f.decompiled_code or "" for n, f in dr.functions.items()})
    fix = compile_with_fixup(fd.decompiled_code, fd.name, recompiler, flags, context_decls=ctx)
    print(f"recompiler={recompiler} flags={' '.join(flags)}")
    print(f"compilable={fix.compilable} iterations={fix.iterations} injected={fix.injected[:12]}")
    if args.source or not fix.compilable:
        print("----- fixed-up source -----")
        print(fix.source[-6000:])
    if fix.error:
        print("----- error -----")
        print(fix.error)
    if fix.obj_path is None:
        return 0
    try:
        rec = binfmt.object_text_bytes(fix.obj_path, fd.name)
        a = _disassemble_bytes(original, fd.address, arch_mode)
        b = _disassemble_bytes(rec, 0, arch_mode)
        print(f"original {len(original)} bytes / {len(a)} lines; recompiled {len(rec)} bytes / "
              f"{len(b)} lines")
        for line in difflib.unified_diff(a, b, "original", "recompiled", lineterm="", n=1):
            print(line)
    finally:
        shutil.rmtree(fix.obj_path.parent, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
