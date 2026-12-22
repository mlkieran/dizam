#!/usr/bin/env python3
"""Write the generated vector region of dz_smoke.c.

    python -I tests/ops_vectors.py          (the encodings to choose from)
    python -I tools/dz_vec.py [--smoke dz_smoke.c] [--report build/dz_vec.txt]
                              [--check]

What goes into the region, and where each expected value comes from:

  vectors  for every instruction row: a register and a memory form, every
           vector length, every condition code, a REX2 form (of every second
           row) and a form outside 64-bit mode (VEX, EVEX, XOP: of one
           row in 16), where the row has them.  Bytes are chosen from
           build/ops_vectors; mnemonic, text, operands and effects come from
           the reference model of tests/dec_vectors.py, ops_vectors.py and
           fmt_vectors.py, which read XED's data and never dizam.h.
  edge     PLAN.md 7.6, the flags and the structure cases, with the expected
           result written by hand (tests/tab_check.py EDGE, and EDGE below).
  fields   every member of struct dz_insn, from the same model.
  target, options, registers   likewise.
  heads    checksums per enumerated opcode map: lengths, all members of
           struct dz_insn, operands and effects, text, from the same model.
           tools/dz_refdec.py (rows.json only) and the table decoder of
           tests/tab_check.py must give the same lengths and mnemonics.

Independent tools
-----------------
Each candidate is put to NASM (the text must assemble to exactly the same
bytes), GNU objdump and llvm-objdump (same length, mnemonic, operands and
decorations).  A vector is confirmed when at least one of them agrees, and
confirmed encodings are preferred.  The report lists the rest one by one.
"""
from __future__ import annotations

import argparse
import collections
import json
import multiprocessing
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "tests"))
import dec_vectors   # noqa: E402
import dz_refdec     # noqa: E402
import fmt_nasm      # noqa: E402
import fmt_vectors   # noqa: E402
import ops_oracle    # noqa: E402
import ops_vectors   # noqa: E402
import tab_check     # noqa: E402

BEGIN, END = "/* DZ_VECTORS_BEGIN", "/* DZ_VECTORS_END */"
ADDR = 0x1000
NASM, GNU, LLVM = 1, 2, 4
BATCH = 500
GROUPS = ("map0", "0f", "0f38", "0f3a", "x87", "3dnow", "vex", "evex", "evex4", "rex2", "xop",
          "sys")
F = dz_refdec.FLAG
LAX = dec_vectors.F_LAX

# more edge cases, in the form of tab_check.EDGE: bytes, mode word, result,
# length, mnemonic or DZ_ERR_* number, note
EDGE = [
    ("0f38ffc0", 2 | LAX, 4, 4, 3, "LAX: the length of an unknown opcode"),
    ("f30fb8c1", 2 | LAX | F["DZ_F_NO_ABM"], 4, 4, 6, "LAX: a disabled instruction"),
    ("c5f8ae00", 2, -2, 4, 5, "VEX 0F AE /0: no such form"),
    ("c5f8ae00", 2 | LAX, 4, 4, 5, "the same under LAX"),
    ("0f04", 2 | LAX, -2, 0, 3, "LAX does not invent a length"),
    ("0f1a00", 2, 3, 3, "NOP", "MPX off by default"),
    ("0f1a00", 2 | F["DZ_F_MPX"], 3, 3, "BNDLDX", ""),
]


class VecError(Exception):
    """The region cannot be written."""


class Fact(NamedTuple):
    """One encoding with everything the smoketest may expect of it."""

    word: int
    code: bytes
    x: Any                              # ops_vectors.Insn
    name: str                           # DZ_MN_ suffix
    text: str                           # at ADDR, DZ_FMT_INTEL
    ops: list[tuple[int, ...]]
    info: tuple[int, ...]
    group: str
    seen: int                           # NASM | GNU | LLVM


# the model, in the workers

_REF: dz_refdec.RefDec | None = None
_TAB: tab_check.TabDec | None = None


def _init(rows: str, xed: str, header: str, sizes: Any) -> None:
    global _REF, _TAB
    fmt_vectors._init(rows, xed, sizes)
    _REF = dz_refdec.RefDec(rows)
    _TAB = tab_check.TabDec(header)


def text_of(word: int, code: bytes, addr: int, fmt: int = 0) -> str:
    p, x, ops = fmt_vectors._facts(word, code)
    ok = ops_vectors._EXPECT._prefixes(p, x)
    return fmt_vectors._TEXT(p, x, ops, ok, fmt_vectors._bare_osz(word, code, x), addr, fmt)


def group_of(p: dict[str, Any], x: Any) -> str:
    space, mapno = p["space"], x.enc & 15
    if space != "legacy":
        return "evex4" if space == "evex" and mapno == 4 else space
    if x.pfx & 0x200:
        return "rex2"
    if mapno == 15:
        return "3dnow"
    if ops_vectors.Expect._category(p) == "SYSTEM":
        return "sys"
    if mapno == 0 and (0xD8 <= x.opcode <= 0xDF or x.opcode == 0x9B):
        return "x87"
    return ("map0", "0f", "0f38", "0f3a")[mapno]


def fact(word: int, code: bytes) -> Fact:
    p, x, ops = fmt_vectors._facts(word, code)
    info = struct.unpack("<9IH2B4B2H", ops_vectors._EXPECT.info(p, ops, x))
    info = info[:11] + (3 - info[11],) + info[12:]
    return Fact(word, code, x, fmt_vectors._TEXT.ids[x.mnem], text_of(word, code, ADDR), ops,
                info, group_of(p, x), 0)


def _facts(items: list[tuple[int, bytes]]) -> list[Fact]:
    """Facts of one batch (one mode word), with the verdict of the tools."""
    out = [fact(word, code) for word, code in items]
    for f in out:
        if f.x.len != len(f.code):
            raise VecError("%s has trailing bytes" % f.code.hex())
    if items[0][0] > 2:      # the tools do not know the flags
        return out
    seen = confirm(items[0][0], out)
    return [f._replace(seen=s) for f, s in zip(out, seen)]


# the independent tools

def confirm(mode: int, facts: list[Fact]) -> list[int]:
    seen = [0] * len(facts)
    with tempfile.TemporaryDirectory() as tmp:
        texts = [text_of(mode, f.code, fmt_nasm.ORG + fmt_nasm.SLOT * i)
                 for i, f in enumerate(facts)]
        got = fmt_nasm.assemble(mode, texts, Path(tmp), "n")
        for i, (f, (data, _)) in enumerate(zip(facts, got)):
            # the rest of the slot is filled with 90
            if data and data == (f.code + b"\x90" * 15)[:15]:
                seen[i] |= NASM
        path = Path(tmp) / "d.bin"
        path.write_bytes(b"".join(f.code.ljust(ops_oracle.SLOT, b"\x90") for f in facts))
        for bit, tool in ((GNU, "objdump"), (LLVM, "llvm-objdump")):
            listing = disassemble(tool, path, mode)
            for i, f in enumerate(facts):
                if agrees(mode, f, i, listing.get(i), tool):
                    seen[i] |= bit
    return seen


def disassemble(tool: str, path: Path, mode: int) -> dict[int, tuple[int, str]]:
    """Slot -> (length, text) of the instruction at its start."""
    slots: collections.defaultdict[int, list[tuple[int, str]]] = collections.defaultdict(list)
    if tool == "objdump":
        arch = (["-m", "i8086", "-M", "intel"], ["-m", "i386", "-M", "intel"],
                ["-m", "i386:x86-64", "-M", "intel,intel64"])[mode]
        text = ops_oracle._run(["objdump", "-D", "-z", "-b", "binary", "--insn-width=16"] + arch +
                               [str(path)])
        found = re.findall(r"^\s*([0-9a-f]+):\t(?:[0-9a-f]{2} )+\s*\t?(.*)$", text, re.M)
    else:
        obj = path.with_suffix(".o")
        ops_oracle._run(["objcopy", "-I", "binary", "-O",
                         "elf64-x86-64" if mode == 2 else "elf32-i386", "-B", "i386",
                         "--rename-section", ".data=.text,code,alloc,load,readonly,contents",
                         str(path), str(obj)])
        triple = ("i386-unknown-linux-code16", "i386-unknown-linux", "x86_64-unknown-linux")[mode]
        text = ops_oracle._run(["llvm-objdump", "-d", "-z", "--triple=" + triple,
                                "--x86-asm-syntax=intel", "--no-show-raw-insn",
                                "--print-imm-hex", str(obj)])
        found = re.findall(r"^\s*([0-9a-f]+):\s*(.*)$", text, re.M)
    for at, line in found:
        slot, off = divmod(int(at, 16), ops_oracle.SLOT)
        slots[slot].append((off, line.strip()))
    out = {}
    for slot, lines in slots.items():
        if lines[0][0] or len(lines) < 2:
            continue
        i, text = 0, lines[0][1]
        # LLVM prints "lock" on a line of its own
        while lines[i][1] in ("lock", "rep", "repne") and i + 2 < len(lines):
            i += 1
            text += " " + lines[i][1]
        out[slot] = (lines[i + 1][0], text)
    return out


DECORATION = re.compile(r"\{(?:k[1-7]|z|sae|r[nduz]-sae|1to\d+|nf)\}|\block\b")
SAME_NAME = frozenset(("condition code", "predicate mnemonic", "size suffix", "{zu}",
                       "AT&T or old alias"))
SAME_OPS = ("predicate mnemonic", "shift by one", "no size keyword")


def agrees(mode: int, f: Fact, slot: int, got: tuple[int, str] | None, tool: str) -> bool:
    """Same length, mnemonic (or another name of it), operands, decorations."""
    if not got or got[0] != len(f.code) or \
            re.search(r"\(bad\)|<unknown>|\.byte|\{bad\}|-bad\}", got[1]):
        return False
    low = got[1].lower()
    if sorted(DECORATION.findall(low)) != sorted(DECORATION.findall(f.text)):
        return False
    row = _REF_ROWS()[f.x.form]
    ops = [ops_oracle._library_op("%d:%d:%d:%x:%x:%x:%d" % o, len(f.code)) for o in f.ops]
    item = ops_oracle.Item(mode, f.code, f.name, ops, row, f.x.pfx)
    if ops_oracle.classify(item, got[1], slot, tool)[0] not in ("equal",) + SAME_OPS:
        return False
    mine, word = fmt_vectors._TEXT.texts[f.x.mnem], ops_oracle.parse_line(got[1])[0]
    if mine == word:
        return True
    line = fmt_nasm.Line(len(f.code), f.x.mnem, f.x.form, f.x.pfx, (), f.text)
    case = fmt_nasm.Case(mode, f.code, line, None, b"", got[1], f.name, row)
    cause = next((n for n, _, rule in fmt_nasm.SPELLING if rule(mine, word, case)), "")
    return cause in SAME_NAME


_ROWS: dict[int, Any] = {}


def _REF_ROWS() -> dict[int, Any]:
    if not _ROWS:
        _ROWS.update(ops_vectors._MODEL.rows)
    return _ROWS


# choosing

def kind_of(x: Any) -> str:
    return "mem" if x.flags & 4 else "reg" if x.flags & 1 else "none"


def variety(f: Fact) -> int:
    """Encodings whose registers differ show swapped operands."""
    regs = [o[4] & 31 for o in f.ops if o[0] in (1, 2)] + [o[5] & 31 for o in f.ops if o[5]]
    return len({r for r in regs if r}) - (len(regs) - len(set(regs)))


def rank(f: Fact) -> tuple[Any, ...]:
    """Best first: confirmed, 64-bit mode, by many tools, varied, short."""
    return (not f.seen, f.word & 3 != 2, -bin(f.seen).count("1"), -min(variety(f), 3), len(f.code) > 9,
            len(f.text) // 8, zlib.crc32(f.code + bytes([f.word & 255])))


# always taken, with operands and effects: what a reader may want to see fail
# by name (repeat counts, shift counts, {nf}, masks, is4, byte registers)
ALWAYS = """2:f3a4 2:f2a6 2:f3a6 2:a6 2:f3ab 2:f36c 2:67a4 2:c1e000 2:c1e001 2:c1e020 2:48c1e020
2:d3e0 2:62f47c0cc1e001 2:62f47c0cc1e005 2:62f47c08c1e000 2:62f4fc1c01cb 2:62f4fc1801cb
1:c4e37148c2f5 2:c4e37148c225 2:88e0 2:4088e0 2:d50088e0 2:62f17c4958c1 2:62f17cc958c1
2:62f17c491100 2:62f27d49920c88 2:c5f877 1:c5f877 2:0fa2 2:0f05 2:ff10 2:e2fe 2:67e3fe
2:488d0510000000 2:8d0424 2:0f1f440000 2:90 2:4190 2:f390 2:c9 2:c3 2:cf 2:9b""".split()
# CCMPcc and CTESTcc with every source condition
ALWAYS += ["2:62f484%02x%sc8" % (scc, op) for scc in range(16) for op in ("38", "84")]


def choose(facts: list[Fact]) -> tuple[list[Fact], set[tuple[int, bytes]]]:
    """-> (vectors, the ones that also carry operands and effects)."""
    slots: dict[Any, Fact] = {}
    for f in sorted(facts, key=rank):
        x = f.x
        long_mode, kind = f.word & 3 == 2, kind_of(x)
        keys: list[Any] = [(x.form, "vl", x.szs >> 4 & 3), (x.form, "mnem", x.mnem),
                           (x.form, "kind", kind)]
        # VEX and EVEX behave alike in every mode: one row in 16 will do
        if not long_mode and (x.enc < 16 or not x.form % 16):
            keys.append((x.form, "short"))
        if x.pfx & 0x200 and not x.form % 2:
            keys.append((x.form, "rex2"))
        if x.flags & 0x40:
            keys.append((x.form, "bcst"))
        for k in keys:
            slots.setdefault(k, f)
    always = set(parse_items(ALWAYS))
    slots.update(((f.word, f.code), f) for f in facts if (f.word, f.code) in always)
    full = {(f.word, f.code) for k, f in slots.items() if k in always or k[1] == "kind"}
    chosen = {(f.word, f.code): f for f in slots.values()}
    order = {g: i for i, g in enumerate(GROUPS)}
    return sorted(chosen.values(), key=lambda f: (order[f.group], f.x.form, f.word, f.code)), full


# rendering

def quote(text: str) -> str:
    return '"%s"' % text


def show_ops(ops: list[tuple[int, ...]]) -> str:
    """The notation of show_ops() in dz_smoke.c."""
    out = []
    for kind, size, acc, attr, reg, index, val in ops:
        nums = [size, acc]
        if kind == 1:
            nums.append(reg)
        elif kind == 2:
            nums += [attr, reg, index, val % (1 << 64)]
        else:
            nums.append(val % (1 << 64))
        out.append("?RMIJF"[kind] + ",".join("%x" % n for n in nums))
    return " ".join(out)


# "ring" is 3 - cpl: zero, and so not shown, for most instructions
INFO = "gr gw vr vw ft fm fs fc fu isa cat ring kr kw x87 misc pfx rsvd".split()


def show_members(names: list[str], values: Any) -> str:
    return " ".join("%s=%x" % (n, v % (1 << 64)) for n, v in zip(names, values) if v)


FIELDS = [n for n in ops_vectors.FIELDS]


def mode_text(word: int) -> str:
    return "%d" % word if word < 3 else "%#x" % word


def v_line(f: Fact, full: bool) -> str:
    head = '%s, %s, "%s", "%s"' % (mode_text(f.word), f.name, f.code.hex(), f.text)
    if not full:
        return "V(%s)" % head
    return 'W(%s, "%s", "%s")' % (head, show_ops(f.ops), show_members(INFO, f.info))


def edge_lines(ids: list[str]) -> list[str]:
    """Hand-written expectations, each checked against the model first."""
    out = []
    results: dict[tuple[str, int], tuple[Any, ...]] = {}
    for item in tab_check.EDGE + EDGE:
        hexs, word, ret, length, what, note = item[:6]
        data = bytes.fromhex(hexs)
        rec = ops_vectors._MODEL.decode(data, word)
        x = ops_vectors.Insn(*dec_vectors.INSN.unpack(rec.insn))
        name, err = (what, 0) if isinstance(what, str) else ("INVALID", what)
        if (rec.dec_ret, x.len, ids[x.mnem], x.err) != (ret, length, name, err):
            raise VecError("edge case %s mode %#x: the model says ret %d len %d %s err %d" % (
                hexs, word, rec.dec_ret, x.len, ids[x.mnem], x.err))
        text = "" if ret < 0 else "(bad)" if err else text_of(word, data[:length], ADDR)
        results[hexs, word] = (ret, length, name, err)
        out.append('E(%s, "%s", %d, %d, %d, %s, "%s")%s' % (
            mode_text(word), hexs, ret, length, err, name, text, " /* %s */" % note if note else ""))
    for name, flag in list(F.items()) + [("DZ_F_LAX", LAX)]:
        if name != "DZ_F_KNC" and not any(
                w & flag and results.get((h, w & ~flag), r) != r for (h, w), r in results.items()):
            raise VecError("no edge case changes under %s" % name)
    return out


def field_lines() -> list[str]:
    seen, out = set(), []
    items = [(bytes.fromhex(e[0]), e[1]) for e in tab_check.EDGE + EDGE]
    items += [(bytes.fromhex(h), w) for h, w in dec_vectors.EXTRA_EDGE]
    for data, word in items:
        if (data, word) in seen or not data:
            continue
        seen.add((data, word))
        rec = ops_vectors._MODEL.decode(data, word)
        members = show_members(FIELDS, dec_vectors.INSN.unpack(rec.insn))
        out.append('N(%s, "%s", %d, "%s")' % (mode_text(word), data.hex(), rec.dec_ret, members))
    return out


TARGETS = """2:ebfe 2:7480 2:e8fcffffff 2:0f8411223344 2:e380 2:66e811223344 102:66e81122
1:ebfe 1:e8fcffffff 1:66e80080 1:0f8411223380 0:ebfe 0:e8fcff 0:66e8fcffffff 0:0f840080
2:c7f800000080 2:66c7f80080 1:66c7f80080 0:c7f80080 2:488b05f0ffffff 2:67488b05f0ffffff
2:488d0510000000 2:c5f8580511223344 2:62f17c48580511223344 2:a11122334455667788 2:67a111223344
1:a011223344 0:a01122 2:d500a11122334455667788 2:8b00 2:c3 2:ffe0""".split()

OPTIONS = """2:488b442408 2:f0480fc10f 2:62f17cc958c1 2:62f1ed1858cb 2:62f4fc1c01cb 2:62f174585800
2:d51801c8 2:62f4c40239d8 2:488b0510000000 2:ebfe 2:e8fcffffff 2:7480 2:f3a4 2:64668b4c2410
2:c5f8c28400f0ffffff05 2:a11122334455667788 1:9a112233445566 2:ff18 2:0f18c8 2:4488e1 2:0f20c0
2:62f27d49920c887f 0:8b42f0 1:c8112233 2:3effe0 2:2e7400""".split()


def parse_items(items: list[str]) -> list[tuple[int, bytes]]:
    pairs = (i.split(":") for i in items)
    return [(int(w, 16), bytes.fromhex(h)) for w, h in pairs]


def target_lines() -> list[str]:
    out = []
    for word, code in parse_items(TARGETS):
        p, x, _ = fmt_vectors._facts(word, code)
        for addr in ops_vectors.ADDRS:
            out.append('T(%s, "%s", %#x, %#x)' % (
                mode_text(word), code.hex(), addr, ops_vectors.Expect.target(p, x, addr)))
    return out


def option_lines() -> list[str]:
    """DZ_FMT_UPPER 2, DZ_FMT_RELADDR 4, DZ_FMT_SIZES 8, at two addresses."""
    out = []
    for word, code in parse_items(OPTIONS):
        for fmt, addr in ((0, ADDR), (2, ADDR), (4, ADDR), (8, ADDR), (14, 0xFFFFFFFFFFFFFFF0)):
            out.append('F(%s, "%s", %#x, %d, "%s")' % (
                mode_text(word), code.hex(), addr, fmt, text_of(word, code, addr, fmt)))
    return out


def register_lines() -> list[str]:
    by_class = collections.defaultdict(dict)
    for rid, name in fmt_vectors.REG.items():
        by_class[rid >> 8][rid & 255] = name
    out = []
    for cls, names in sorted(by_class.items()):
        first = min(names)
        if sorted(names) != list(range(first, first + len(names))):
            raise VecError("register class %d has holes" % cls)
        out.append('R(%#x, "%s")' % (cls << 8 | first, " ".join(names[n] for n in sorted(names))))
    return out


# the enumeration

def heads() -> list[tuple[int, bytes, int]]:
    """(mode word, bytes in front of opcode and ModRM, step).  dz_smoke.c takes
    every step-th of the 65536 (opcode, ModRM) pairs of each."""
    out: list[tuple[int, bytes, int]] = []
    esc = (b"", b"\x0f", b"\x0f\x38", b"\x0f\x3a", b"\x0f\x0f")
    pre = (b"", b"\x66", b"\xf3", b"\xf2")
    for mode in (0, 1, 2):
        for p in pre:
            for rex in ((b"", b"\x48") if mode == 2 else (b"",)):
                out += [(mode, p + rex + e, 1 if p in pre[:1] else 3) for e in esc]
        out += [(mode, b"\x67" + e, 5) for e in esc[:2]]
        # the "opcode" may be a prefix again: every ordered pair of prefixes
        out += [(mode, bytes((p,)), 7) for p in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0xF0)]
        out += [(mode, p + rex + e, 5) for p in (b"\x66\xf3", b"\x66\xf2") for e in esc[:4]
                for rex in ((b"", b"\x48") if mode == 2 else (b"",))]
        for pp in range(4):
            for w in (0, 0x80):
                for ll in (0, 4):
                    p1 = w | 0x78 | ll | pp
                    out += [(mode, bytes((0xC4, 0xE0 | m, p1)), 11) for m in (1, 2, 3, 5, 7)]
                    out += [(mode, bytes((0x8F, 0xE0 | m, p1)), 11) for m in (8, 9, 10)]
                    out += [(mode, bytes((0xC5, 0x80 | p1)), 11)] if not w else []
        for m in (0, 4, 6, 31):
            out.append((mode, bytes((0xC4, 0xE0 | m, 0x78)), 97))
        for m in range(8):
            for pp in range(4):
                for w in (0, 0x80):
                    for p2 in ((0x08, 0x28, 0x48, 0x68, 0x18, 0x58, 0xC9) if mode == 2 else (0x48,)):
                        out.append((mode, bytes((0x62, 0xF0 | m, w | 0x7C | pp, p2)), 11))
    # EVEX with U = 0, V4 = 0 (map 4: a new data destination of 16..31) and z without a mask, W alternating
    for m in range(1, 8):
        for pp in range(4):
            for n, (u, p2) in enumerate(((0, 0x08), (4, 0x10 if m == 4 else 0), (4, 0x88))):
                p1 = (pp + n & 1) << 7 | 0x78 | u | pp
                out.append((2, bytes((0x62, 0xF0 | m, p1, p2)), 11))
    out += [(2, p + bytes((0xD5, b)), 5) for p in pre[:2]
            for b in (0x00, 0x08, 0x80, 0x88, 0x01, 0x10, 0x19, 0x98)]
    singles = [F[n] for n in ("DZ_F_AMD", "DZ_F_MPX", "DZ_F_NO_APX", "DZ_F_NO_CET",
                              "DZ_F_NO_HINTS", "DZ_F_NO_ABM", "DZ_F_DOC_ONLY")]
    for flag in singles + [F["DZ_F_MPX"] | F["DZ_F_NO_HINTS"]]:
        for mode in (0, 1, 2):
            out += [(mode | flag, p + e, 7) for p in pre for e in esc[:2]]
    out += [(mode | flag, p + rex + e, 11) for flag in (0, F["DZ_F_AMD"])
            for p in (b"\x67", b"\x66\x67") for mode in (0, 1, 2) for e in esc[:2]
            for rex in ((b"", b"\x48") if mode == 2 else (b"",))]
    out += [(mode | F["DZ_F_MPX"], b"\x67" + p + b"\x0f", 11) for mode in (0, 1, 2)
            for p in pre]
    no_apx = 2 | F["DZ_F_NO_APX"]
    out += [(no_apx, bytes((0x62, 0xF4, w | 0x7C | pp, 0x08)), 11) for pp in range(4)
            for w in (0, 0x80)]
    return out


DEEP = 4                  # operands, effects and text of every 4th valid one


class Sums(NamedTuple):
    """The checksums of one head, and what they were made from."""

    n: int
    lengths: int
    members: int
    effects: int
    texts: int
    count: int
    valid: int


def mix(h: int, v: int) -> int:
    return (h ^ v) * 0x01000193 & 0xFFFFFFFF


def mix_text(h: int, text: str) -> int:
    for c in text.encode("ascii"):
        h = mix(h, c)
    return h


def _head(task: tuple[int, tuple[int, bytes, int]]) -> Sums:
    """The checksums run_enum() of dz_smoke.c must arrive at."""
    n, (word, head, step) = task
    lengths = members = effects = texts = 0x811C9DC5
    count = valid = 0
    for idx in range(0, 65536, step):
        data = head + bytes((idx >> 8, idx & 255)) + tab_check.FILLER
        r = _REF.decode(data, word & 3, word & ~3)
        rec = ops_vectors._MODEL.decode(data, word)
        if not r == rec.res == _TAB.decode(data, word):
            raise VecError("the Python decoders differ on %s mode %#x" % (data.hex(), word))
        count += 1
        lengths = mix(lengths, (r.len or r.ret) & 0xFF)
        for v in struct.unpack("<12I", rec.insn):
            members = mix(members, v)
        if r.ret < 0:
            continue
        valid += 1
        if valid % DEEP == 1:
            f = fact(word, data[:r.len])
            effects = mix_text(mix_text(effects, show_ops(f.ops)), show_members(INFO, f.info))
            texts = mix_text(texts, f.text)
    return Sums(n, lengths, members, effects, texts, count, valid)


# the file

def table(name: str, kind: str, lines: list[str]) -> list[str]:
    return ["static const struct %s %s[] = {" % (kind, name)] + [line + "," if "/*" not in line
            else line.replace(" /*", ", /*", 1) for line in lines] + ["};", ""]


def region(args: argparse.Namespace, db: dict[str, Any], vectors: list[Fact],
           full: set[tuple[int, bytes]], sums: list[Sums]) -> str:
    out = ["%s: generated by tools/dz_vec.py from XED %s, do not edit */" % (
        BEGIN, db["meta"]["xed_tag"]), "/* clang-format off */",
        '#define XED_TAG "%s"' % db["meta"]["xed_tag"],
        "#define NROWS   %d" % len(db["rows"]),
        "#define DEEP    %d" % DEEP,
        '#define FILLER  "%s"' % tab_check.FILLER.hex(), ""]
    for g in GROUPS:
        out += table("v_" + g, "vec", [v_line(f, (f.word, f.code) in full)
                                       for f in vectors if f.group == g])
    out += ["static const struct vecs dec[] = {"]
    out += ['{"dec.%s", v_%s, COUNT(v_%s)},' % (g, g, g) for g in GROUPS] + ["};", ""]
    out += table("edges", "edge", edge_lines(db["ids"]))
    out += ["#ifdef HAVE_DECODE"] + table("fields", "field", field_lines())
    out += table("targets", "target", target_lines()) + ["#endif"]
    out += ["#ifdef HAVE_FORMAT"] + table("options", "option", option_lines())
    out += table("regs", "names", register_lines()) + ["#endif"]
    out += table("heads", "head", ['H(%s, "%s", %d, %#x, %#x, %#x, %#x)' % (
        mode_text(w), h.hex(), step, *s[1:5]) for (w, h, step), s in zip(heads(), sums)])
    out += ["/* clang-format on */", END]
    return "\n".join(out)


def report_text(db: dict[str, Any], vectors: list[Fact], pool: int,
                sums: list[Sums]) -> str:
    out = ["dz_vec: %d vectors chosen from %d encodings, XED %s" % (
        len(vectors), pool, db["meta"]["xed_tag"])]
    for tool in (["nasm", "-v"], ["objdump", "--version"], ["llvm-objdump", "--version"]):
        shown = subprocess.run(tool, capture_output=True, text=True).stdout.splitlines()
        out.append("%s: %s" % (tool[0], next(s.strip() for s in shown if re.search(r"\d\.\d", s))))
    row_seen: dict[int, int] = collections.defaultdict(int)
    for f in vectors:
        row_seen[f.x.form] |= f.seen
    yes = [f for f in vectors if f.seen]
    out.append("confirmed by an independent tool: %d of %d vectors, %d of %d rows" % (
        len(yes), len(vectors), sum(1 for s in row_seen.values() if s), len(db["rows"])))
    out.append("by NASM %d, GNU objdump %d, llvm-objdump %d; by two or more %d" % (
        *(sum(1 for f in vectors if f.seen & b) for b in (NASM, GNU, LLVM)),
        sum(1 for f in vectors if bin(f.seen).count("1") > 1)))
    for g in GROUPS:
        mine = [f for f in vectors if f.group == g]
        out.append("  %-6s %5d vectors, %5d confirmed" % (
            g, len(mine), sum(1 for f in mine if f.seen)))
    out.append("enumeration: %d heads, %d encodings, %d valid, 1 in %d of those in depth" % (
        len(sums), sum(s.count for s in sums), sum(s.valid for s in sums), DEEP))
    out.append("")
    for title, flagged in (("unconfirmed: no tool knows the instruction or agrees", False),
                           ("unconfirmed: needs a DZ_F_* flag, the tools cannot be asked", True)):
        rest = [f for f in vectors if not f.seen and (f.word > 2) == flagged]
        out.append("%s (%d):" % (title, len(rest)))
        out += ["  %-6s %-30s %s" % (mode_text(f.word), f.code.hex(), f.text) for f in rest]
    return "\n".join(out) + "\n"


def splice(path: Path, text: str) -> str:
    """The file with its region replaced."""
    old = path.read_text(encoding="utf-8")
    a, b = old.find(BEGIN), old.find(END)
    if a < 0 or b < a:
        raise VecError("%s has no vector region" % path)
    return old[:a] + text + old[b + len(END):]


def batches(items: list[tuple[int, bytes]]) -> list[list[tuple[int, bytes]]]:
    by_word = collections.defaultdict(list)
    for item in items:
        by_word[item[0]].append(item)
    return [g[i:i + BATCH] for _, g in sorted(by_word.items()) for i in range(0, len(g), BATCH)]


def open_sizes(pool: Any, items: list[tuple[int, bytes]]) -> dict[Any, set[int]]:
    """The rows whose memory size the operands do not show: fmt_vectors.build."""
    sizes, seen = collections.defaultdict(set), []
    for part in pool.imap_unordered(fmt_vectors._gather, batches(items)):
        seen += part
    for key, size, _, _ in seen:
        sizes[key].add(size)
    return {(form, "open"): {1} for key, _, form, same in seen if same and len(sizes[key]) > 1}


def check_coverage(vectors: list[Fact], full: set[tuple[int, bytes]], db: dict[str, Any]) -> None:
    missing = {r["form"] for r in db["rows"]} - {f.x.form for f in vectors}
    if missing:
        raise VecError("rows without a vector: %s" % sorted(missing)[:20])
    unnamed = set(range(1, len(db["ids"]))) - {f.x.mnem for f in vectors}
    if unnamed:
        raise VecError("mnemonic ids without a vector: %s" % sorted(unnamed)[:20])
    ops = [o for f in vectors if (f.word, f.code) in full for o in f.ops]
    if {o[0] for o in ops} != {1, 2, 3, 4, 5}:
        raise VecError("not every operand kind has a vector")
    classes = {o[4] >> 8 for o in ops if o[0] == 1}
    if len(classes) < 16:
        raise VecError("register classes in the operands: %s" % sorted(classes))


def build(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    with open(args.rows, encoding="utf-8") as f:
        db = json.load(f)
    items: set[tuple[int, bytes]] = set()
    for group in ops_vectors.GROUPS:
        items.update(ops_oracle._records(Path(args.vectors) / (group + ".bin")))
    pool_items = sorted(items.union(parse_items(ALWAYS)))
    base = (args.rows, args.xed, args.header)
    with multiprocessing.Pool(args.jobs, _init, base + ({},)) as pool:
        sizes = open_sizes(pool, pool_items)
    facts: list[Fact] = []
    with multiprocessing.Pool(args.jobs, _init, base + (sizes,)) as pool:
        for part in pool.imap_unordered(_facts, batches(pool_items)):
            facts += part
        vectors, full = choose(facts)
        check_coverage(vectors, full, db)
        sums = sorted(pool.imap_unordered(_head, enumerate(heads()), chunksize=4))
    _init(*base, sizes)
    path = Path(args.smoke)
    new = splice(path, region(args, db, vectors, full, sums))
    text = report_text(db, vectors, len(pool_items), sums)
    if args.check:
        same = new == path.read_text(encoding="utf-8")
        print("dz_vec: %s is %s" % (path.name, "up to date" if same else "OUT OF DATE"))
        return 0 if same else 1
    path.write_text(new, encoding="utf-8", newline="\n")
    Path(args.report).write_text(text, encoding="utf-8", newline="\n")
    print(text.split("\n\n")[0])
    print("dz_vec: %s is %d bytes, %.0f s" % (path.name, len(new), time.perf_counter() - t0))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--smoke", default=str(ROOT / "dz_smoke.c"))
    ap.add_argument("--header", default=str(ROOT / "dizam.h"),
                    help="only for the cross-check by tab_check.py's table decoder")
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--xed", default=str(ROOT / "build" / "xed_patterns.json"))
    ap.add_argument("--vectors", default=str(ROOT / "build" / "ops_vectors"))
    ap.add_argument("--report", default=str(ROOT / "build" / "dz_vec.txt"))
    ap.add_argument("--check", action="store_true", help="compare, write nothing")
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = ap.parse_args(argv)
    try:
        return build(args)
    except (VecError, OSError, ops_vectors.VectorError, ops_oracle.OracleError,
            fmt_nasm.NasmError) as e:
        print("dz_vec: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
