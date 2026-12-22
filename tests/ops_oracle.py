#!/usr/bin/env python3
"""dz_ops against the text of GNU objdump and llvm-objdump.

    python -I tests/ops_vectors.py
    cc -O2 tests/ops_test.c -o build/ops_test
    python -I tests/ops_oracle.py [--exe build/ops_test] [--count N]
                                  [--out build/ops_oracle.txt]

A sample of the encodings in build/ops_vectors is decoded by the C library
(``ops_test -dump``), by GNU objdump (-M intel,intel64) and by llvm-objdump
(--x86-asm-syntax=intel).  Both listings are parsed into the same operand
tuples as dz_ops' output: registers by number and class, memory by size,
segment, base, index, scale, displacement and broadcast, immediates and
branch targets by value.  Opmask, zeroing and rounding are decorations and
are dropped from the text.

Every operand list that differs is put in one class of ``CAUSES``, each with
its explanation; the first matching rule wins.  A difference no rule explains
fails the run.  The output file lists the classes, the mnemonics in each and
examples.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
SLOT = 32
PAD = 0x90
MODES = (16, 32, 64)

CLASS = {n: i for i, n in enumerate(
    "NONE GPR8 GPR8H GPR16 GPR32 GPR64 SEG XMM YMM ZMM MM K ST TMM CR DR BND IP BSR".split())}
LOW = ("ax", "cx", "dx", "bx", "sp", "bp", "si", "di")
SIZES = {"byte": 1, "word": 2, "dword": 4, "fword": 6, "qword": 8, "tbyte": 10, "oword": 16,
         "xmmword": 16, "ymmword": 32, "zmmword": 64, "xword": 10}
SEG = {"es": 1, "cs": 2, "ss": 3, "ds": 4, "fs": 5, "gs": 6}


class OracleError(Exception):
    """A tool this check runs failed."""


class Mem(NamedTuple):
    size: int
    seg: int
    base: int
    index: int
    scale: int
    disp: int
    bcst: int
    a67: int = 0             # ours only: a 67 prefix is present


class Item(NamedTuple):
    """One sampled encoding with what the library says."""

    mode: int
    code: bytes
    mnem: str
    ops: list[Any]
    row: dict[str, Any]
    pfx: int


def _registers() -> dict[str, int]:
    """Register name as either tool prints it -> DZ_R_* id."""
    out: dict[str, int] = {}

    def add(cls: str, num: int, *names: str) -> None:
        for n in names:
            out[n] = CLASS[cls] << 8 | num

    for i, n in enumerate(LOW):
        add("GPR16", i, n)
        add("GPR32", i, "e" + n)
        add("GPR64", i, "r" + n)
        add("GPR8", i, ("al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil")[i])
    for i in range(8, 32):
        add("GPR8", i, "r%db" % i)
        add("GPR16", i, "r%dw" % i)
        add("GPR32", i, "r%dd" % i)
        add("GPR64", i, "r%d" % i)
    for i, n in enumerate(("ah", "ch", "dh", "bh")):
        add("GPR8H", 4 + i, n)
    for i, n in enumerate(("es", "cs", "ss", "ds", "fs", "gs")):
        add("SEG", i, n)
    for i in range(32):
        for cls in ("XMM", "YMM", "ZMM"):
            add(cls, i, "%s%d" % (cls.lower(), i))
    for i in range(8):
        add("MM", i, "mm%d" % i)
        add("K", i, "k%d" % i)
        add("ST", i, "st(%d)" % i)
        add("TMM", i, "tmm%d" % i)
    add("ST", 0, "st")
    for i in range(16):
        add("CR", i, "cr%d" % i)
        add("DR", i, "dr%d" % i, "db%d" % i)
    for i in range(4):
        add("BND", i, "bnd%d" % i)
    add("BSR", 0, "bsr0")
    add("IP", 0, "rip", "eip")
    return out


REGS = _registers()
NUMBER = re.compile(r"[+-]?(0x[0-9a-f]+|\d+)$")


def split_operands(text: str) -> list[str]:
    """Split at the commas outside brackets and braces."""
    out, depth, cur = [], 0, ""
    for c in text:
        depth += (c in "[({") - (c in "])}")
        if c == "," and not depth:
            out.append(cur)
            cur = ""
        else:
            cur += c
    out.append(cur)
    return [s.strip() for s in out if s.strip()]


def parse_memory(text: str) -> Mem | None:
    """``DWORD PTR fs:[rax+rcx*4+0x10]{1to16}`` -> Mem."""
    bcst = int(bool(re.search(r"\{1to\d+\}|\bbcst\b", text)))
    text = re.sub(r"\{1to\d+\}", "", text)
    m = re.match(r"(?:([a-z]+)(?: (?:ptr|bcst))+ )?(?:([a-z]{2}):)?(.*)$", text)
    size = SIZES.get(m.group(1) or "", 0)
    if m.group(1) and m.group(1) not in SIZES:
        return None
    seg, body = SEG.get(m.group(2) or "", 0), m.group(3).strip()
    if NUMBER.match(body):
        return Mem(size, seg, 0, 0, 0, int(body, 0), bcst)
    if not (body.startswith("[") and body.endswith("]")):
        return None
    base = index = scale = disp = 0
    body = body[1:-1].replace(" ", "")
    m = re.match(r"([a-z]{2}):(.*)$", body)
    if m:
        seg, body = SEG[m.group(1)], m.group(2)
    for sign, term in re.findall(r"([+-]?)([^+-]+)", body):
        if NUMBER.match(term):
            disp += -int(term, 0) if sign == "-" else int(term, 0)
            continue
        m = re.match(r"(?:([a-z0-9]+)\*(\d)|(\d)\*([a-z0-9]+))$", term)
        if m:
            name, factor = m.group(1) or m.group(4), int(m.group(2) or m.group(3))
            index, scale = REGS.get(name, 0), factor.bit_length() - 1
        elif term in ("riz", "eiz"):           # objdump: SIB without an index
            continue
        elif term not in REGS:
            return None
        elif REGS[term] >> 8 in (CLASS["XMM"], CLASS["YMM"], CLASS["ZMM"]) or base:
            index = REGS[term]
        else:
            base = REGS[term]
    return Mem(size, seg, base, index, scale, disp, bcst)


def parse_operand(text: str) -> Any:
    """-> int register id | Mem | ("n", number) | ("far", sel, off) | ("?", text)."""
    text = re.sub(r"\{(k[0-7]|z|sae|r[nduz]-sae|r[nduz]-bad|bad|evex|vex3?|dfv=[a-z, ]*)\}", "",
                  text).strip()
    if text in REGS:
        return REGS[text]
    if NUMBER.match(text):
        return "n", int(text, 0)
    m = re.match(r"(0x[0-9a-f]+|\d+):(0x[0-9a-f]+|\d+)$", text)
    if m:
        return "far", int(m.group(1), 0), int(m.group(2), 0)
    if "[" in text or ":" in text or " ptr " in text:
        got = parse_memory(text)
        if got:
            return got
    return "?", text


_PREFIX_WORDS = frozenset("""lock rep repz repnz repe repne data16 data32 addr32 addr16 cs ds es ss
    fs gs rex notrack bnd xacquire xrelease rex2 {evex} {vex} {vex3} {nf} {load} {store} {rex2}
    pt pn ,pt ,pn""".split())


def parse_line(text: str) -> tuple[str, list[Any]]:
    """Instruction text -> (mnemonic, operands)."""
    text = re.sub(r"\s+(#|<).*$|\(\d+ only\)", "", text.lower().replace("\t", " ")).strip()
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"\{(dfv=[^}]*|rex2 [^}]*)\} ?", "", text)
    while True:
        word, _, rest = text.partition(" ")
        if rest and (word in _PREFIX_WORDS or word.startswith(("rex.", "rex2."))):
            text = rest
            continue
        break
    word, _, rest = text.partition(" ")
    word = re.sub(r",p[tn]$", "", word)
    ops = [parse_operand(o) for o in split_operands(rest)]
    return word, [o for o in ops if o != ("?", "")]


# the tools

def _run(args: list[str], stdin: str | None = None) -> str:
    run = subprocess.run(args, input=stdin, capture_output=True, text=True)
    if run.returncode:
        raise OracleError("%s failed: %s" % (args[0], run.stderr.strip()[:300]))
    return run.stdout


def gnu_lines(path: Path, mode: int) -> dict[int, str]:
    """Slot number -> text of the instruction at its start (GNU objdump)."""
    arch = {16: ["-m", "i8086", "-M", "intel"], 32: ["-m", "i386", "-M", "intel"],
            64: ["-m", "i386:x86-64", "-M", "intel,intel64"]}[mode]
    text = _run(["objdump", "-D", "-z", "-b", "binary", "--insn-width=16"] + arch + [str(path)])
    out = {}
    for line in text.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$", line)
        if m and int(m.group(1), 16) % SLOT == 0:
            out[int(m.group(1), 16) // SLOT] = m.group(3)
    return out


def llvm_lines(path: Path, mode: int) -> dict[int, str]:
    """The same from llvm-objdump, which wants an object file."""
    obj = path.with_suffix(".o")
    fmt = "elf64-x86-64" if mode == 64 else "elf32-i386"
    _run(["objcopy", "-I", "binary", "-O", fmt, "-B", "i386",
          "--rename-section", ".data=.text,code,alloc,load,readonly,contents", str(path), str(obj)])
    triple = {16: "i386-unknown-linux-code16", 32: "i386-unknown-linux",
              64: "x86_64-unknown-linux"}[mode]
    text = _run(["llvm-objdump", "-d", "-z", "--triple=" + triple, "--x86-asm-syntax=intel",
                 "--no-show-raw-insn", "--print-imm-hex", str(obj)])
    out: dict[int, str] = {}
    prefix_only = set()                        # "lock" is printed as a line of its own
    for line in text.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s*(.*)$", line)
        if not m:
            continue
        slot, at = divmod(int(m.group(1), 16), SLOT)
        if at == 0 or slot in prefix_only:
            out[slot] = (out.get(slot, "") + " " + m.group(2)).strip()
            prefix_only.discard(slot)
            if m.group(2).strip() in _PREFIX_WORDS:
                prefix_only.add(slot)
    return out


# the library

def sample(vectors: Path, count: int) -> list[tuple[int, bytes]]:
    """Distinct (mode index, bytes): all of rows and edge, the rest at random."""
    rng = random.Random(7)
    chosen: set[tuple[int, bytes]] = set()
    for group in ("rows", "edge", "sdm", "regs", "mem"):
        got = [(w, c) for w, c in _records(vectors / (group + ".bin")) if w < 3]
        if group in ("regs", "mem"):
            got = rng.sample(got, min(len(got), max(0, count - len(chosen)) if group == "mem"
                                      else count // 2))
        chosen.update(got)
    return sorted(chosen)


def _records(path: Path) -> Iterator[tuple[int, bytes]]:
    data = path.read_bytes()
    at = 0
    while at < len(data):
        word, n, nops = struct.unpack_from("<IBB", data, at)
        yield word, data[at + 24:at + 24 + n]
        at += 24 + n + 16 * nops + 48


def library(exe: str, items: list[tuple[int, bytes]], db: dict[str, Any]) -> list[Item]:
    text = _run([str(Path(exe).resolve()), "-dump"], "".join("%x %s\n" % (m, c.hex()) for m, c in items))
    rows = {r["form"]: r for r in db["rows"]}
    out = []
    for (mode, code), line in zip(items, text.splitlines()):
        f = line.split()
        if int(f[0]) != len(code):
            raise OracleError("%s: dz_decode gives %s" % (code.hex(), f[0]))
        ops = [_library_op(o, len(code)) for o in f[4:]]
        out.append(Item(mode, code, db["ids"][int(f[1])], ops, rows[int(f[2])], int(f[3], 16)))
    return out


def _library_op(text: str, length: int) -> Any:
    kind, size, _, attr, reg, index, val = text.split(":")
    k, a, v = int(kind), int(attr, 16), int(val)
    if k == 1:
        return int(reg, 16)
    if k == 2:
        base = int(reg, 16)
        if base >> 8 == CLASS["IP"]:
            v -= length                        # the listings show the raw displacement
        return Mem(int(size), a >> 2 & 7, base, int(index, 16), a & 3, v, a >> 5 & 1, a >> 6 & 1)
    if k == 3:
        return "imm", v, int(size)
    if k == 4:
        return "rel", v, int(size)
    return "far", v >> 32 & 0xFFFF, v & 0xFFFFFFFF


# comparison

def same(ours: Any, theirs: Any, item: Item, slot: int) -> bool:
    if isinstance(ours, int) or isinstance(theirs, int):
        return ours == theirs
    if isinstance(ours, Mem):
        return isinstance(theirs, Mem) and not memory_diff(ours, theirs, item)
    if isinstance(theirs, Mem) or theirs[0] == "?":
        return False
    if ours[0] == "far":
        return ours == theirs
    if theirs[0] != "n":
        return False
    if ours[0] == "rel":
        got = slot * SLOT + ours[1] - theirs[1]
        return got % (1 << (16 if item.mode == 0 or ours[2] == 2 else 32)) == 0
    # immediates: equal at the width of the instruction's operand
    width = max([ours[2]] + [(1, 1, 1, 2, 4, 8)[o >> 8] if o >> 8 < 6 else 1
                             for o in item.ops[:1] if isinstance(o, int)])
    return (ours[1] - theirs[1]) % (1 << 8 * width) == 0


def memory_diff(a: Mem, b: Mem, item: Item) -> list[str]:
    """Names of the fields that differ."""
    out = []
    if a.size != b.size:
        out.append("size")
    if a.seg and a.seg != b.seg:
        out.append("seg")
    if a.base != b.base:
        out.append("base")
    if (a.index, a.scale if a.index else 0) != (b.index, b.scale if b.index else 0):
        out.append("index")
    short = item.mode == 0 and not a.a67 or item.mode == 1 and a.a67     # 16-bit addresses
    if (a.disp - b.disp) % (1 << (16 if short else 32)):
        out.append("disp")
    if a.bcst != b.bcst:
        out.append("bcst")
    return out


def differing(item: Item, theirs: list[Any], slot: int) -> str:
    """What differs: "count", "order", "reg", "imm", "kind" or memory fields."""
    ours = item.ops
    if len(ours) != len(theirs):
        return "count"
    bad = [(a, b) for a, b in zip(ours, theirs) if not same(a, b, item, slot)]
    if not bad:
        return ""
    if len(ours) > 1 and all(any(same(a, b, item, slot) for b in theirs) for a in ours):
        return "order"
    kinds = set()
    for a, b in bad:
        if isinstance(a, Mem) and isinstance(b, Mem):
            kinds.update(memory_diff(a, b, item))
        elif isinstance(a, int) and isinstance(b, int):
            kinds.add("class" if a & 31 == b & 31 else "number")
        elif isinstance(a, tuple) and isinstance(b, tuple) and a[0] == "imm" and b[0] == "n":
            kinds.add("imm")
        else:
            kinds.add("kind")
    return "+".join(sorted(kinds))


# causes: (name, explanation, rule(item, their mnemonic, their operands, what, tool))
Rule = Callable[[Item, str, list[Any], str, str], bool]


def _pairs(item: Item, theirs: list[Any]) -> list[tuple[Any, Any]]:
    return [(a, b) for a, b in zip(item.ops, theirs) if a != b]


def _string_op(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return bool(re.match(r"(INS|OUTS|MOVS|CMPS|LODS|STOS|SCAS)[BWDQ]$|XLAT$", item.mnem)) \
        and not item.ops


def _predicate(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    """The immediate is part of the mnemonic: ours has it, theirs does not."""
    return bool(re.match(r"V?CMP|VP?COM|VPCMP|V?PCLMUL", item.mnem)) and \
        len(item.ops) == len(theirs) + 1 and all(
            same(a, b, item, 0) for a, b in zip(item.ops, theirs))


def _shift_one(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return item.ops[-1:] == [("imm", 1, 1)] and len(theirs) == len(item.ops) - 1 and \
        all(same(a, b, item, 0) for a, b in zip(item.ops, theirs)) and item.mnem in ("ROL", "ROR", "RCL", "RCR", "SHL", "SHR", "SAR")


def _sizeless(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return what == "size" and all(b.size == 0 for a, b in _pairs(item, theirs)
                                  if isinstance(a, Mem) and isinstance(b, Mem)
                                  and a.size != b.size)


def _sixteen_bit_sse(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return tool == "llvm-objdump" and item.mode == 0 and item.pfx & 1 == 1 and \
        item.row["space"] == "legacy" and item.row["map"] in (1, 2, 3)


def _rex2_vector(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    if not item.pfx & 0x200 or len(theirs) != len(item.ops):
        return False
    vector = range(CLASS["XMM"], CLASS["ZMM"] + 1)
    return all(same(a, b, item, 0) or isinstance(a, int) and a >> 8 in vector and b == a + 16
               for a, b in zip(item.ops, theirs))


def _evex_b4(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    at = item.code.find(b"\x62")
    return tool == "llvm-objdump" and item.mode == 2 and item.row["space"] == "evex" and \
        bool(item.code[at + 1] & 8)


def _is4_bit7(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return tool == "llvm-objdump" and item.mode != 2 and bool(item.code[-1] & 0x80) and \
        any(s["key"] == "is4" for s in item.row["slots"])


def _wide_source(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
    return what == "class" and item.mnem in (
        "LLDT", "LTR", "VERR", "VERW", "LKGS", "ARPL", "MOV") and all(
        a >> 8 == CLASS["GPR16"] and b >> 8 == CLASS["GPR32"] and a & 31 == b & 31
        for a, b in _pairs(item, theirs) if isinstance(a, int) and isinstance(b, int))


def _named(tool_name: str, names: str, differs: str) -> Rule:
    wanted = frozenset(names.split())

    def rule(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
        return tool_name in ("*", tool) and item.mnem in wanted and \
            bool(re.fullmatch(differs, what))
    return rule


def _other(names: str) -> Rule:
    """The tool prints another instruction for the same bytes."""
    wanted = dict(n.split("=") for n in names.split())

    def rule(item: Item, word: str, theirs: list[Any], what: str, tool: str) -> bool:
        return item.mnem in wanted and word in wanted[item.mnem].split(",")
    return rule


CAUSES: list[tuple[str, str, Rule]] = [
    ("string operands", "both tools print the implicit memory and accumulator operands of "
     "string instructions and XLAT; dizam reports them in dz_detail only (XED: suppressed)",
     _string_op),
    ("predicate mnemonic", "the comparison predicate (or PCLMULQDQ's selector) is printed as "
     "part of an alias mnemonic, dizam keeps the immediate", _predicate),
    ("shift by one", "LLVM leaves out the count of D0 / D1; SDM: SHL r/m, 1", _shift_one),
    ("no size keyword", "the tool prints no PTR keyword for this memory operand", _sizeless),
    ("16-bit mode 66", "LLVM decodes 66 0F xx in 16-bit mode as the form without the "
     "mandatory prefix", _sixteen_bit_sse),
    ("REX2 vector register", "both tools extend xmm numbers by REX2.R4 / B4; XED's tables do "
     "not: REX2 reaches only general registers 16..31", _rex2_vector),
    ("66 before REX2", "LLVM reads 66 + REX2 7E as the MMX form of MOVQ",
     lambda i, w, t, what, tool: tool == "llvm-objdump" and i.pfx & 0x201 == 0x201
     and i.mnem == "MOVQ"),
    ("EVEX B4", "LLVM misreads EVEX with B4 set where B4 names nothing (a vector r/m, or SIB "
     "without a base): it prints a register of the wrong class or a base", _evex_b4),
    ("is4 bit 7", "LLVM uses imm8[7] outside 64-bit mode, where the SDM says it is ignored",
     _is4_bit7),
    ("16-bit register source", "the tool prints the 32-bit name of a 16-bit source "
     "(SDM: LLDT r/m16, MOV Sreg, r/m16)", _wide_source),
    ("UD0 / UD1", "the tools follow the operand size; SDM: UD1 r32, r/m32",
     _named("*", "UD0 UD1", ".*class.*")),
    ("invalid segment register", "MOV with segment register 6 or 7, which #UDs; the tool "
     "prints '?'", _named("*", "MOV", ".*kind.*")),
    ("mask pair", "GNU prints the encoded register of VP2INTERSECT; SDM: its low bit is "
     "ignored, the pair starts at the even register",
     _named("objdump", "VP2INTERSECTD VP2INTERSECTQ", "number")),
    ("SETcc disp8", "LLVM scales the disp8 of APX SETcc by 16; map 4 has N = 1",
     lambda i, w, t, what, tool: tool == "llvm-objdump" and what == "disp"
     and i.row["space"] == "evex" and i.mnem.startswith("SET")),
    ("XBEGIN target", "the tools cut the rel16 target to 16 bits or misplace it; SDM: it is "
     "not truncated", _named("*", "XBEGIN", "kind")),
    ("XOP imm32", "LLVM reads two immediate bytes in 16-bit mode; AMD: imm32",
     _named("llvm-objdump", "LWPVAL LWPINS BEXTR_XOP", "imm")),
    ("LAR / LSL source", "LLVM prints the r16 name; SDM: LAR r32, r32/m16",
     _named("llvm-objdump", "LAR LSL", "order|class")),
    ("XCHG order", "LLVM prints reg, r/m; the instruction is symmetric",
     _named("llvm-objdump", "XCHG", "order|kind")),
    ("URDMSR order", "LLVM prints reg first; SDM: URDMSR r64 (r/m, written), r64 (reg)",
     _named("llvm-objdump", "URDMSR", "order|number")),
    ("VMOVD / VMOVW store form", "LLVM prints reg first for the AVX10.2 opcodes D6 and 7E; "
     "AVX10.2: xmm1/m32 (r/m) is the destination, as GNU prints it",
     _named("llvm-objdump", "VMOVD VMOVW", "order|number")),
    ("LLVM memory size", "LLVM prints another size than the SDM: BOUND m16&16, VMOVW m16, "
     "RSTORSSP m64, CLRSSBSY m64",
     _named("llvm-objdump", "BOUND VMOVW RSTORSSP CLRSSBSY", "size")),
    ("far pointer m16:64", "GNU prints FWORD with REX.W; SDM: m16:64 is ten bytes",
     _named("objdump", "CALL_FAR JMP_FAR", "size")),
    ("AAM / AAD base", "LLVM leaves out the default base 10",
     _named("llvm-objdump", "AAM AAD", "count")),
    ("RMPUPDATE", "GNU prints rax,[rcx]; dizam reports the fixed registers in dz_detail only",
     _named("objdump", "RMPUPDATE", "count")),
    ("other instruction", "the tool prints another instruction for the bytes: MPX, CLDEMOTE "
     "or IBHF against a hint NOP, a hint NOP against PREFETCHIT0/1 (GNU knows them only "
     "RIP-relative), xchg ax,ax against 66 90, XCHG with REX2.B4 against PAUSE",
     _other("NOP=bndstx,bndldx,cldemote,bndmk,bndcl,xchg IBHF=nop PAUSE=xchg "
            "PREFETCHIT0=nop PREFETCHIT1=nop")),
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--exe", default=str(ROOT / "build" / "ops_test"))
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--vectors", default=str(ROOT / "build" / "ops_vectors"))
    ap.add_argument("--count", type=int, default=60000)
    ap.add_argument("--out", default=str(ROOT / "build" / "ops_oracle.txt"))
    args = ap.parse_args(argv)
    try:
        return run(args)
    except (OracleError, OSError) as e:
        print("ops_oracle: %s" % e, file=sys.stderr)
        return 1


def classify(item: Item, text: str, slot: int, tool: str) -> tuple[str, str]:
    """-> (class, what differs)."""
    if not text or "(bad)" in text or "<unknown>" in text or ".byte" in text:
        return "rejected", ""
    word, theirs = parse_line(text)
    if item.ops and isinstance(item.ops[0], tuple) and item.ops[0][0] == "far" and \
            [t[0] for t in theirs if isinstance(t, tuple)] == ["n", "n"]:
        theirs = [("far", theirs[0][1] & 0xFFFF, theirs[1][1])]     # LLVM: selector, offset
    what = differing(item, theirs, slot)
    if not what:
        return "equal", ""
    for name, _, rule in CAUSES:
        if rule(item, word, theirs, what, tool):
            return name, what
    return "UNEXPLAINED", what


def run(args: argparse.Namespace) -> int:
    with open(args.rows, encoding="utf-8") as f:
        db = json.load(f)
    items = library(args.exe, sample(Path(args.vectors), args.count), db)
    report = ["ops_oracle: %d encodings from %s" % (len(items), args.vectors)]
    for tool in ("objdump", "llvm-objdump"):
        report.append("%s: %s" % (tool, next(line for line in _run([tool, "--version"]).splitlines()
                                             if "version" in line or "GNU" in line).strip()))
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for tool, lines in (("objdump", gnu_lines), ("llvm-objdump", llvm_lines)):
            bad += compare(tool, lines, items, Path(tmp), report)
    text = "\n".join(report) + "\n"
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("\n".join(line for line in report if not line.startswith("    ")))
    print("ops_oracle: %d unexplained; details in %s" % (bad, os.path.relpath(args.out)))
    return 1 if bad else 0


def compare(tool: str, lines: Callable[[Path, int], dict[int, str]], items: list[Item],
            tmp: Path, report: list[str]) -> int:
    counts: collections.Counter[str] = collections.Counter()
    maps: collections.Counter[str] = collections.Counter()
    members: collections.defaultdict[tuple[str, str], collections.Counter[str]] = \
        collections.defaultdict(collections.Counter)
    examples: collections.defaultdict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for mode in range(3):
        group = [i for i in items if i.mode == mode]
        path = tmp / ("%s%d.bin" % (tool, mode))
        path.write_bytes(b"".join(i.code + bytes([PAD]) * (SLOT - len(i.code)) for i in group))
        listing = lines(path, MODES[mode])
        for slot, item in enumerate(group):
            text = listing.get(slot, "")
            cause, what = classify(item, text, slot, tool)
            counts[cause] += 1
            if cause == "equal":
                maps["%s/%d" % (item.row["space"], item.row["map"])] += 1
                continue
            members[cause, what][item.mnem] += 1
            if len(examples[cause, what]) < 400:
                examples[cause, what].append("%d %s %s: ours %s, theirs %s" % (
                    MODES[mode], item.code.hex(), item.mnem, show(item.ops), text.strip()))
    report.append("")
    report.append("%s: %s" % (tool, ", ".join("%s %d" % kv for kv in counts.most_common())))
    report.append("equal by map: " + ", ".join("%s %d" % kv for kv in sorted(maps.items())))
    notes = {name: note for name, note, _ in CAUSES}
    notes["rejected"] = "the tool prints (bad) or <unknown>: no operands to compare"
    for name in sorted({c for c, _ in members}):
        report.append("  %s (%d): %s" % (name, counts[name], notes.get(name, "")))
        for (cause, what), names in sorted(members.items()):
            if cause != name:
                continue
            report.append("    differs in [%s]: %s" % (what, " ".join(
                "%s x%d" % kv for kv in names.most_common(60))))
            step = max(1, len(examples[cause, what]) // 12)
            report += ["      " + e for e in examples[cause, what][::step]]
    return counts["UNEXPLAINED"]


def show(ops: list[Any]) -> str:
    names = {v: k for k, v in REGS.items()}
    out = []
    for o in ops:
        if isinstance(o, int):
            out.append(names.get(o, hex(o)))
        elif isinstance(o, Mem):
            out.append("m%d%s[%s+%s*%d%+d]%s" % (
                8 * o.size, ":%d" % o.seg if o.seg else "", names.get(o.base, "-"),
                names.get(o.index, "-"), 1 << o.scale, o.disp, "b" if o.bcst else ""))
        else:
            out.append(" ".join(map(str, o)))
    return ", ".join(out)


if __name__ == "__main__":
    sys.exit(main())
