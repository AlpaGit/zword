"""Kuna's text for native replay (README.md, "Kuna as a fourth tool").

Kuna (github.com/Noelo-Lab/kuna) prints Ghidra-style C. Its text goes through
translate.generic_unit, the rule set every other tool shares, after the rules below, and is
compiled with shims/kuna.h (Kuna's prelude names; written by shims/make_kuna_h.py). The
rules change spelling, or supply a fact from Kuna's own .h; they change nothing Kuna
computed. From a whole-binary export, `header` holds the parts of Kuna's .h the text needs
(ghidra-compare `kuna_header`): the user-defined type block, the declared type of each
global (`extern T dat_<hex>;`), the globals the .h lists at several types, and the return
type of each function prototype.

This module is separate from translate.py, and replay.py reaches it without changing
run_text, so the replay producer of the competitor-output cache (replay.REPLAY_PRODUCER)
is unchanged and no stored zword, Borer or Ghidra result is refused by adding Kuna."""
import contextlib
import os
import re

import layout as L
import translate as T
from image import sanitize

DATA = re.compile(r"(&\s*)?\b((?:dat|s|ptr)_([0-9a-fA-F]{4,}))\b")
DECL = re.compile(r"^(.*?)\b((?:dat|s|ptr)_[0-9a-fA-F]+)\b\s*((?:\[[^\]]*\])*)\s*$")
ULL = re.compile(r"\bunsigned\s+long\s+long(?:\s+int)?\b")
LL = re.compile(r"\b(?:signed\s+)?long\s+long(?:\s+int)?\b")


def one_word(text):
    return LL.sub("int64_t", ULL.sub("uint64_t", text))


RULES = [
    # Go symbol names, as mainstream-compare spells them for every tool that prints them.
    ("Go method receivers .(*T). -> .__T_. (the spelling native-replay's sanitize gives the symbol)",
     re.compile(r"(?<=\.)\(\*([A-Za-z_]\w*)\)(?=\.)"), r"__\1_"),
    ("Go symbols used as values (go:itab.*T,I / type:T / pkg/path.name) spelled with native-replay's sanitize",
     re.compile(r"(?<![\w\"'.$])(go:itab\.\*?[\w./]+,[\w./*]+|(?:go|type):[\w./*]+|[A-Za-z_]\w*(?:/[\w]+)+(?:\.[\w]+)+)"
                r"(?![\w./*]|\s*\()"),
     lambda m: sanitize(m.group(1))),
    ("a called name with . / :: (Go, Objective-C, C++) spelled with native-replay's sanitize",
     re.compile(r"(?<![\w\"'.$])([A-Za-z_][\w$]*(?:(?:[./]|::)[A-Za-z_$][\w$]*)+)(?=\s*\()"),
     lambda m: sanitize(m.group(1))),
    # generic_unit's declaration check would read `dat_<hex> = ...` at the start of a
    # statement as a declaration (mainstream-compare's rule for every Ghidra-family tool).
    ("a statement that begins with an address-named global gets the name parenthesised",
     re.compile(r"^(\s*\**\s*)((?:dat|s|ptr)_[0-9a-fA-F]{4,})(\s*(?:=(?!=)|\[|\+=|-=|\|=|&=|\^=|\+\+|--|->))", re.M),
     r"\1(\2)\3"),
    # generic_unit's header rule reads one type word after the qualifiers; Kuna prints its
    # 8-byte integers on Windows as `long long` (the same types, spelled in one word).
    ("unsigned long long / long long spelled uint64_t / int64_t (the same types)", ULL, "uint64_t"),
    ("unsigned long long / long long spelled uint64_t / int64_t (the same types)", LL, "int64_t"),
    # Ghidra's piece of a variable (mainstream-compare's rule for the Ghidra family).
    ("a piece of a variable v._<off>_<size>_ -> the <size> bytes at byte <off> of v",
     re.compile(r"\b([A-Za-z_]\w*)\._(\d+)_([1248])_"),
     lambda m: f"(*(uint{int(m.group(3)) * 8}_t *)((uint8_t *)&{m.group(1)} + {m.group(2)}))"),
    ("__attribute__((...)) on a definition dropped (no effect on what the code computes)",
     re.compile(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)\s*"), ""),
    # A function-pointer type in a declaration, parameter or cast: generic_unit reads
    # `R (*name)(args)` as a call. The pointer is respelled `code *` (generic.h's function
    # type), which keeps its value; a call through it is an indirect call either way.
    ("a function-pointer type R (*name)(args) respelled code *name (the same pointer value)",
     re.compile(r"(^|[(,;{])(\s*)(?!(?:return|if|while|for|switch|case|else|do|goto|sizeof)\b)"
                r"((?:(?:const|unsigned|signed|struct|union|enum)\s+)*[A-Za-z_]\w*(?:\s*\*)*)\s*"
                r"\(\s*(\*+)\s*(\w*)\s*\)\s*\((?:[^()]|\([^()]*\))*\)", re.M),
     lambda m: f"{m.group(1)}{m.group(2)}code {m.group(4)}{m.group(5)}"),
]
TYPEDEF = re.compile(r"^typedef\s+(?:struct|union|enum)\s+(\w+)\s+(\w+)\s*;(.*)$")
# `T (*name)[N]`: a pointer to an array, which generic_unit's declaration rules do not read.
# Respelled through a typedef of the same array type (`typedef T kuna_arrN_T[N]; kuna_arrN_T *name`).
ARRAY_PTR = re.compile(r"\b((?:(?:const|unsigned|signed|struct|union)\s+)*[A-Za-z_]\w*)\s*\(\s*\*\s*(\w+)\s*\)\s*\[\s*(\d+)\s*\]")
# Return types a call result already has at 64 bits (`long` is 32 bits on Windows, LLP64).
SCALAR_RETURNS = {"long long", "unsigned long long", "int64_t", "uint64_t", "void", "undefined8", "uint8", "int8",
                  "xunknown8"}
LP64_RETURNS = {"long", "unsigned long"}


KEYWORDS = T.C_KEYWORDS | T.TYPE_WORDS | {"auto", "register", "static", "extern", "const", "volatile", "struct",
                                         "union", "enum", "typedef", "goto", "break", "continue", "inline",
                                         "restrict", "signed", "unsigned"}
MEMBER_KEYWORD = re.compile(r"^(\s+[^;{}]*?[\s*])(" + "|".join(sorted(KEYWORDS)) + r")(\s*(?:\[[^\]]*\])*\s*(?::\s*\d+\s*)?;)",
                            re.M)
ACCESS_KEYWORD = re.compile(r"(->|\.)\s*(" + "|".join(sorted(KEYWORDS)) + r")\b")


def kuna_types(block, used, shim_types):
    """(C text, type names) of the definitions in the export's user-defined type block that
    the text needs: the ones it names, and the ones those name, to a fixed point. Kuna's
    text as printed, but for two things: an opaque forward typedef of a name a shim already
    defines is left out (the shim's type stands in), and a member named with a C keyword
    (`bool signed;`, in Go type metadata) gets a trailing `_`, in the text too (kuna_unit)."""
    if not block:
        return "", set()
    lines = block.split("\n")
    fwd, items, i = [], [], 0      # fwd: (tag, name, line); items: (names, text)
    while i < len(lines):
        s = lines[i].strip()
        m = TYPEDEF.match(s)
        if m:
            if m.group(2) not in shim_types:
                fwd.append((m.group(1), m.group(2), lines[i]))
            i += 1
            continue
        d = re.match(r"^(?:struct|union|enum)\s+(\w+)\s*\{", s)
        if d:
            j = i
            while j < len(lines) and not re.match(r"^\}\s*\w*\s*;", lines[j].strip()):
                j += 1
            items.append(({d.group(1)}, "\n".join(lines[i:j + 1])))
            i = j + 1
            continue
        if s.startswith("typedef "):
            t = re.search(r"\(\s*\*\s*(\w+)\s*\)", s) or re.search(r"(\w+)\s*(?:\[[^\]]*\])*\s*;", s)
            if t:
                items.append(({t.group(1)}, lines[i]))
        i += 1
    need, emitted = set(used), set()
    keep_fwd, keep = set(), set()
    changed = True
    while changed:
        changed = False
        for tag, name, _l in fwd:
            if (name in need or tag in need) and (tag, name) not in keep_fwd:
                keep_fwd.add((tag, name))
                need |= {tag, name}
                changed = True
        for k, (names, text) in enumerate(items):
            if k not in keep and names & need:
                keep.add(k)
                need |= set(re.findall(r"\b\w+\b", text))
                changed = True
    if not keep_fwd and not keep:
        return "", set()
    out = [l for tag, name, l in fwd if (tag, name) in keep_fwd]
    for k, (names, text) in enumerate(items):
        if k in keep:
            out.append(MEMBER_KEYWORD.sub(r"\1\2_\3", text))
            emitted |= names
    emitted |= {name for tag, name in keep_fwd} | {tag for tag, name in keep_fwd}
    return "\n".join(out) + "\n", emitted


LAYOUT_TOKEN = {"char": "i8", "signed char": "i8", "int1": "i8", "unsigned char": "u8", "bool": "u8", "uint1": "u8",
                "undefined": "u8", "undefined1": "u8", "xunknown1": "u8", "short": "i16", "int2": "i16",
                "unsigned short": "u16", "uint2": "u16", "undefined2": "u16", "xunknown2": "u16", "int": "i32",
                "int4": "i32", "unsigned int": "u32", "uint4": "u32", "undefined4": "u32", "xunknown4": "u32",
                "long": "i64", "long long": "i64", "int8": "i64", "unsigned long": "u64", "unsigned long long": "u64",
                "uint8": "u64", "undefined8": "u64", "xunknown8": "u64", "float": "f32", "float4": "f32",
                "double": "f64", "float8": "f64"}
MEMBER = re.compile(r"^\s+(.+?)\s*(\(?\s*\**)\s*field_0x([0-9a-fA-F]+)\s*(\[[^\]]*\])?\s*(\))?.*;\s*$")


def layouts(types_src, text):
    """`// layout <var>: <offset> <type>, ...` lines (generic_unit's width rule for
    `<var>->field_0x<offset>`) for every variable the text declares as a pointer to a struct
    the included definitions give, from that definition's scalar and pointer members.
    An array or struct member gets no line: the rule's default applies to it as before."""
    tags = {}
    for m in re.finditer(r"^typedef\s+(?:struct|union)\s+(\w+)\s+(\w+)\s*;", types_src, re.M):
        tags[m.group(2)] = m.group(1)
    members = {}
    for m in re.finditer(r"^(?:struct|union)\s+(\w+)\s*\{\n(.*?)^\}\s*;", types_src, re.M | re.S):
        fields = []
        for line in m.group(2).split("\n"):
            f = MEMBER.match(line)
            if not f or f.group(4):
                continue
            if "*" in f.group(2):
                fields.append(f"0x{f.group(3).lower()} ptr")
            elif " ".join(f.group(1).split()) in LAYOUT_TOKEN:
                fields.append(f"0x{f.group(3).lower()} {LAYOUT_TOKEN[' '.join(f.group(1).split())]}")
        members[m.group(1)] = fields
    out = []
    for m in re.finditer(r"(?:^|[(,])\s*(?:struct\s+)?(\w+)\s*\*\s*(\w+)\s*(?=[;,)=])", text, re.M):
        tag = tags.get(m.group(1), m.group(1))
        if members.get(tag):
            out.append(f"// layout {m.group(2)}: " + ", ".join(members[tag]))
    return sorted(set(out))


def call_returns(text, prototypes, function, notes, abi):
    """A call to a function whose prototype Kuna's .h states returns a narrower type than
    the 64-bit value the harness hands back (bool, int, char, a pointer ...) is read at that
    type, as compiling Kuna's own project against its .h would read it. `bool` is the low
    byte (a C cast to bool would test all 64 bits)."""
    if not prototypes:
        return text
    wide = SCALAR_RETURNS | (set() if abi == L.ABI_MS else LP64_RETURNS)
    hit = []

    def fix(name, args):
        rt = prototypes.get(name)
        if not rt or name == function or " ".join(rt.split()) in wide:
            return None
        hit.append(name)
        cast = "(bool)(uint8_t)" if rt.strip() == "bool" else f"({rt})"
        return f"({cast}{name}({', '.join(args)}))"
    out = T.rewrite_calls(text, fix)
    if hit:
        notes.append("a call's result read at the return type of the callee's prototype in Kuna's .h")
    return out


# The generous variant of Kuna's replay (KUNA_LIBC_LAYOUTS=1, fairness rule (a) of the timed
# comparison): the standard layouts of the libc and Core Foundation types Kuna's .h leaves
# opaque or never defines, supplied as the platform defines them. The default (strict) replay
# adds no fact Kuna did not print. glibc x86-64 (LP64) layouts for the ELF x86-64 inputs:
# struct timespec (16 bytes), struct tm (56), struct stat (144); on every target CFStringRef
# as the pointer type Apple's headers declare.
LIBC_LAYOUTS = {
    "timespec": "struct timespec { long tv_sec; long tv_nsec; };",
    "tm": ("struct tm { int tm_sec; int tm_min; int tm_hour; int tm_mday; int tm_mon; int tm_year; "
           "int tm_wday; int tm_yday; int tm_isdst; long tm_gmtoff; const char *tm_zone; };"),
    "stat": ("struct stat { unsigned long st_dev; unsigned long st_ino; unsigned long st_nlink; "
             "unsigned int st_mode; unsigned int st_uid; unsigned int st_gid; int __pad0; "
             "unsigned long st_rdev; long st_size; long st_blksize; long st_blocks; "
             "struct timespec st_atim; struct timespec st_mtim; struct timespec st_ctim; "
             "long __glibc_reserved[3]; };"),
}


def libc_layouts(types_src, text, abi, known):
    """(C text, notes) of the LIBC_LAYOUTS the unit needs under KUNA_LIBC_LAYOUTS=1: each
    opaque `typedef struct T T;` Kuna's .h gave for stat, tm or timespec (ELF x86-64 only),
    timespec first, and CFStringRef where the text names it and nothing defines it. Empty
    otherwise."""
    if os.environ.get("KUNA_LIBC_LAYOUTS") != "1":
        return "", []
    out, notes = [], []
    if abi == L.ABI_SYSV:
        def opaque(tag):
            return (re.search(rf"^typedef\s+struct\s+{tag}\s+\w+\s*;", types_src, re.M)
                    and not re.search(rf"\bstruct\s+{tag}\s*\{{", types_src))
        wanted = {tag for tag in ("stat", "tm", "timespec") if opaque(tag)}
        if "stat" in wanted and not re.search(r"\bstruct\s+timespec\s*\{", types_src):
            wanted.add("timespec")
        for tag in ("timespec", "tm", "stat"):
            if tag in wanted:
                out.append(LIBC_LAYOUTS[tag])
                notes.append(f"generous variant: glibc x86-64 layout of struct {tag} supplied")
    if re.search(r"\bCFStringRef\b", text) and "CFStringRef" not in known and "CFStringRef" not in types_src:
        out.append("typedef const struct __CFString *CFStringRef;")
        notes.append("generous variant: CFStringRef as Apple's headers declare it")
    return ("\n".join(out) + "\n") if out else "", notes


def kuna_unit(lines, header, abi, resolve, exits, shim, address_of):
    header = header or {}
    text = "\n".join(lines)
    notes = []
    for about, pattern, repl in RULES:
        new = pattern.sub(repl, text)
        if new != text:
            notes.append(about)
        text = new
    arrays_t = {}

    def arr(m):
        base = " ".join(m.group(1).split())
        tname = f"kuna_arr{m.group(3)}_{re.sub(r'[^A-Za-z0-9]', '_', base)}"
        arrays_t[tname] = f"typedef {base} {tname}[{m.group(3)}];"
        return f"{tname} *{m.group(2)}"
    new = ARRAY_PTR.sub(arr, text)
    if new != text:
        notes.append("T (*name)[N] respelled through a typedef of the array type")
        text = new
    if abi == L.ABI_A64:
        # AArch64 register names Kuna prints as Ghidra does: Go's goroutine register `g`
        # (x28 in Go's arm64 ABI) and `Register00000008` (register space offset 8, sp), the
        # entry values generic_unit reads as unaff_x28 and in_sp (mainstream-compare's rule).
        declared_g = re.search(r"^\s*[A-Za-z_][\w\s\*]*\bg\s*[;=,]", T.strip_comments(text), re.M)
        new = re.sub(r"\bRegister0+8\b", "in_sp", text)
        if not declared_g:
            # Kuna types it `runtime_g *` (g->stackguard0) when its .h defines runtime.g.
            g = "((runtime_g *)unaff_x28)" if "struct runtime_g" in (header.get("types") or "") else "unaff_x28"
            new = re.sub(r"(?<![\w.>$])g\b(?!\s*\()", g, new)
        if new != text:
            notes.append("AArch64 `g` (Go, x28) and Register00000008 (sp) read as those registers' entry values")
            text = new
    # Kuna's `Stack<16 hex>` (Ghidra's stack0x<hex>): the byte at that offset from the
    # stack pointer at entry, as translate.ghidra_unit defines stack0x<hex>.
    def stack(m):
        off = int(m.group(1), 16)
        off = off - (1 << 64) if off >= 1 << 63 else off
        return f"(*(uint8_t *)({L.STK_ENTRY:#x}ULL + ({off})))"
    new = re.sub(r"\bStack([0-9a-fA-F]{8,16})\b", stack, text)
    if new != text:
        notes.append("Stack<hex> (the stack at entry plus <hex>) read as ghidra_unit reads stack0x<hex>")
        text = new
    # A variable Kuna names like a register of the target (`v6`, `s1`, `fp` on AArch64)
    # would be read by generic_unit as that register's entry value: kv_<name>.
    registers = T.REG_A64 if abi == L.ABI_A64 else T.REG_X64
    clash = sorted(set(re.findall(r"(?<![\w.>$])([A-Za-z_]\w*)\b", T.strip_comments(text))) & registers)
    if clash:
        text = re.sub(r"(?<![\w.>$])(" + "|".join(clash) + r")\b(?!\s*\()", r"kv_\1", text)
        notes.append("a variable named like a target register renamed kv_<name>")
    head = next((m.group(2) for m in map(T.GENERIC_HEADER.match, T.strip_comments(text).split("\n")) if m), None)
    if header.get("prototypes"):
        # Prototypes are Kuna's spelling: the same one-word respelling as the text.
        protos = {n: one_word(rt) for n, rt in header["prototypes"].items()}
        text = call_returns(text, protos, head, notes, abi)
    decls = header.get("globals") or {}
    multi = header.get("multi_typed") or {}
    outside, arrays = [], {}
    for _amp, full, hexa in set(DATA.findall(text)):
        decl = decls.get(full)
        m = DECL.match(decl) if decl else None
        if not m and full in multi and re.search(rf"(?:\*\s*\(?\s*{full}\b|\b{full}\s*\)?\s*(?:\[|->))", text):
            # Kuna's .h leaves a global used at several types undeclared and lists them; a
            # text that dereferences it reads it at the first pointer type listed (the 64-bit
            # value is the same at every pointer type).
            ptr = next((t for t in multi[full] if t.endswith("*") and "(" not in t), None)
            if ptr:
                outside.append(f"{ptr} {full}; // @ 0x{hexa.lower()}")
                notes.append("a global Kuna's .h lists at several types, dereferenced: its first pointer type")
            continue
        if not m:
            if full.startswith("s_"):
                # Kuna's s_<hex> is a string label: the array at that address, its name its address.
                arrays[full] = ("char", hexa.lower())
            continue
        ctype, dims = m.group(1).strip(), m.group(3)
        if dims:
            arrays[full] = (ctype, hexa.lower())
        elif "(" not in ctype:
            outside.append(f"{ctype} {full}; // @ 0x{hexa.lower()}")
    if arrays:
        text = DATA.sub(lambda mo: f"(({arrays[mo.group(2)][0]} *)&DAT_{arrays[mo.group(2)][1]})"
                        if mo.group(2) in arrays else mo.group(0), text)
        notes.append("an array global or string label -> its address")
    if outside:
        notes.append("Kuna's .h declaration of a global -> its type at its address")
    used = set(re.findall(r"\b\w+\b", text + "\n" + "\n".join(outside) + "\n" + "\n".join(arrays_t.values())))
    types_src, type_names = kuna_types(header.get("types") or "", used, shim[0])
    if types_src:
        notes.append("the definitions of Kuna's .h type block the text needs compiled with it")
        new = ACCESS_KEYWORD.sub(r"\1\2_", text)
        if new != text:
            notes.append("a struct member named with a C keyword gets a trailing _ (text and definition)")
            text = new
        # `p->field_0x<offset>` is read by generic_unit's (Borer's) rule, 64 bits unless a
        # `// layout p: ...` line gives the width. For a variable the text declares as a
        # pointer to a struct Kuna defines, the layout is that definition's member types.
        lay = layouts(types_src, text)
        if lay:
            outside = lay + outside
            notes.append("p->field_0x<offset> read at the member type of Kuna's struct definition (layout)")
    if arrays_t:
        types_src += "\n".join(arrays_t.values()) + "\n"
        type_names |= set(arrays_t)
    extra, extra_notes = libc_layouts(types_src, text, abi, shim[0] | type_names)
    if extra:
        types_src += extra
        notes += extra_notes
        if "CFStringRef" in extra:
            type_names |= {"CFStringRef"}
    shim = (shim[0] | type_names, shim[1], shim[2] | type_names)
    unit = T.generic_unit(outside + text.split("\n"), abi, resolve, exits, shim, address_of)
    unit.source = unit.source.replace('#include "generic.h"\n', '#include "generic.h"\n#include "kuna.h"\n' + types_src, 1)
    unit.notes = sorted(set(unit.notes) | set(notes) | {"kuna prelude kuna.h"})
    return unit


@contextlib.contextmanager
def dialect(header, shim):
    """For one replay.run_text call on Kuna's text: run_text's last branch builds the unit
    with translate.borer_unit; for that one call it builds it with kuna_unit (the header of
    this text, the Kuna shim names) instead. The first call restores borer_unit, so
    generic_unit's own call of borer_unit inside kuna_unit is the real one."""
    real = T.borer_unit

    def once(lines, abi, resolve, exits, _shim, address_of, **_kw):
        T.borer_unit = real
        return kuna_unit(lines, header, abi, resolve, exits, shim, address_of)
    T.borer_unit = once
    try:
        yield
    finally:
        T.borer_unit = real
