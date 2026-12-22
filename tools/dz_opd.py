#!/usr/bin/env python3
"""Stage 8b of the dizam table generator: operand and detail tables.

Input: the rows in their final order (dz_sel.py) and the width table of
rows.json.  Output: the arrays ``dz_ops`` and ``dz_detail`` read.  They are
kept apart from the decode-side arrays, which dz_decode reads: DZ_NO_DETAIL
and DZ_LEN_ONLY compile them out, and dz_decode never touches them.

How an operand is stored
------------------------
XED describes one operand per width; rows.json therefore holds about a
thousand descriptors.  Here an operand is *where it comes from* (``SRC``)
plus a *type*, and a type is a 10-bit word, key field f << 7 | base b: the
entry

    ty[b + ((key >> 2 * f) & 3)]

is ``number mask << 13 | register class << 8 | size in bytes``; class 0 is
memory.  The key is a word made once per instruction from fields dz_decode
already computed (``KEY``), two bits for each thing a type can depend on.
So "GPRv" is four entries indexed by the operand size, "xmm / ymm / zmm"
four entries indexed by the vector length, a fixed type one entry repeated.

A slot has two types, because the memory and the register form of an
instruction share a row: ``T0`` for memory (or the only form), ``T1`` for the
register form of ModRM.rm.  Memory-only rows with a vector index keep the
type of the index register in ``T1``.

aux[row]     [12:0] first slot in tpl, [15:13] slot count, [31:20] detail
             record.  Bit 16 (with EVEX.ND) and bit 17 (register form of
             ModRM): the row uses the template that ends where this one
             starts, one slot longer.  [19:18] text mark (dz_fmt.py).
tpl[]        slots, see ``slot_word``; templates share equal runs.
det[]        6 half-words per record: [7:0] flag record, [15:8] implicit
             record | [7:0] x87 byte, [11:8] category, [15:12]
             text marks (dz_fmt.py) | [8:0] misc bits,
             [13:9] flag variant, [14] opmask read, [15] and written |
             instruction-set type (f << 9 | b) | pfx_ok of the memory form |
             pfx_ok of the register form (both: bit 15 no 67 in 32-bit mode).
cct[]        RFLAGS bits condition code c tests, index c >> 1.
imp[]        implicit registers: general read, written, vector read, written.
flg[]        RFLAGS records: tested, modified, set, cleared, undefined.
isa[]        DZ_ISA_* values, indexed like ty.

``build`` checks every slot of every row against XED's descriptor in every
machine state the row accepts, so a type that cannot express a descriptor
stops the build.
"""
from __future__ import annotations

import collections
import re
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, Any

import dz_ids

if TYPE_CHECKING:
    from dz_sel import Row

RC = {name: i for i, name in enumerate(dz_ids.RC)}
SRC = ("REG", "RM", "VVVV", "IS4", "OPREG", "FIXED", "MOFFS", "IMM", "IMM2",
       "ONE", "REL", "FAR", "ABS")
S = {name: i for i, name in enumerate(SRC)}
# key word: name -> bit position of its two bits
KEY = collections.OrderedDict((
    ("OSZ", 0), ("ASZ", 2), ("VL", 4), ("MODE", 6), ("W", 8), ("APX", 10),
    ("VLB", 12), ("ZERO", 14)))
KEY_ORDER = ("ZERO", "OSZ", "VL", "W", "ASZ", "MODE", "VLB", "APX")
ACC_R, ACC_W, ACC_CR, ACC_CW = 1, 2, 4, 8
ACC = {"r": ACC_R, "w": ACC_W, "rw": ACC_R | ACC_W, "cr": ACC_CR, "cw": ACC_CW,
       "rcw": ACC_R | ACC_CW, "crw": ACC_CR | ACC_W}
GPR = {n: i for i, n in enumerate(dz_ids.LOW16)}
MAX_OPS = 5

# slot word: name -> (shift, width)
SLOT = collections.OrderedDict((
    ("SRC", (0, 4)), ("ACC", (4, 4)), ("T0", (8, 10)), ("T1", (18, 10)),
    ("MERGE", (28, 1)), ("MULTI", (29, 2)), ("AGEN", (31, 1)),
    ("NUM", (18, 5))))            # NUM: sources without T1
TY_BITS, ISA_BITS = 7, 9          # width of the base in a type word
# detail record: flag-record variants (half-word 2, from bit 9)
FV_CC, FV_SCC, FV_NF, FV_REP, FV_SHIFT = 1, 2, 4, 8, 16
# detail record: [5:0] DZ_MISC_*, then
DM_REP, DM_CPL0, DM_VEC64 = 0x40, 0x80, 0x100
FV_SHIFT_BY = 9                   # the variant bits, then
DM_MASK, DM_MASKW = 0x4000, 0x8000
AUX_ND, AUX_REG = 1 << 16, 1 << 17
NOT16 = 0x8000                    # pfx_ok half-words: no 67 in 32-bit mode

MISC = {"MEM_RD": 1, "MEM_WR": 2, "PUSH": 4, "POP": 8, "PRIV": 16, "SERIAL": 32}
PFX = {"66": 1, "67": 2, "LOCK": 4, "F3": 8, "F2": 16, "SEG": 0xE0, "REX": 0x100,
       "REX2": 0x200, "2E": 0x2000, "3E": 0x4000}
FL = {"cf": 0, "pf": 2, "af": 4, "zf": 6, "sf": 7, "tf": 8, "if": 9, "df": 10,
      "of": 11, "nt": 14, "rf": 16, "vm": 17, "ac": 18, "vif": 19, "vip": 20, "id": 21}
IOPL = 3 << 12
CC_TEST = ("of", "cf", "zf", "cf zf", "sf", "pf", "sf of", "sf of zf")

# SDM Vol. 3A 9.3, "Serializing Instructions": non-privileged CPUID, IRET, RSM
# and SERIALIZE; privileged as listed.  MOV to CR and DR is matched apart (CR8
# is an exception the row cannot express).
SERIAL = frozenset("""CPUID IRET IRETD IRETQ RSM SERIALIZE INVEPT INVLPG INVVPID LGDT
    LIDT LLDT LTR WBINVD WBNOINVD INVD WRMSR LMSW""".split())

INT_CLASSES = frozenset("BOUND INT INT1 INT3 INTO UD0 UD1 UD2 UDB".split())
RET_CLASSES = frozenset("UIRET ERETS ERETU SEAMRET".split())
NOT_JUMPS = frozenset("XABORT XEND".split())
SYSTEM_CATEGORIES = frozenset("""SYSTEM SYSCALL VTX SGX UINTR LKGS PCONFIG MSRLIST
    WRMSRNS USER_MSR PBNDKB HRESET SMAP""".split())


class OpdError(Exception):
    """A row cannot be expressed by the operand or detail tables."""


def values(table: dict[str, Any]) -> list[Any]:
    """Every value a rows.json property table can give."""
    return [table["is"]] if "is" in table else [v for _, v in table["cases"]]


def variables(table: dict[str, Any]) -> tuple[str, ...]:
    return () if "is" in table else tuple(sorted({v for c, _ in table["cases"] for v in c}))


def lookup(table: dict[str, Any], state: dict[str, int]) -> Any:
    """The table's value in ``state``; None when no case matches."""
    if "is" in table:
        return table["is"]
    for cond, value in table["cases"]:
        if all(state[v] in allowed for v, allowed in cond.items()):
            return value
    return None


# machine states a row accepts, projected on what operands depend on

class RowStates:
    """The distinct (state, key word fields) of one row."""

    VARS = ("ma", "w", "p66", "pp", "ll", "b", "mod", "aaa")
    DEFAULT = {"ma": range(6), "w": range(2), "p66": range(2), "pp": range(4),
               "ll": range(4), "b": range(2), "mod": range(2), "aaa": (0, 4)}

    def __init__(self, osz_word: Callable[[Iterable[str]], int]) -> None:
        self.osz_word = osz_word
        self.cache: dict[Any, list[tuple[dict[str, int], dict[str, int]]]] = {}

    def of(self, row: Row, kind: int, lig: bool) -> list[tuple[dict[str, int], dict[str, int]]]:
        cubes = {tuple(tuple(sorted(c.get(v, ()))) for v in self.VARS)
                 for c in row.all_cubes}
        nts = tuple(sorted({n for v in values(row.j["props"]["osz_nts"]) for n in v}))
        ignored = True in values(row.j["props"]["mod_ignored"])
        sig = (row.space, kind, lig, row.modrm, ignored, nts, tuple(sorted(cubes)))
        if sig not in self.cache:
            self.cache[sig] = self._expand(row, kind, lig, ignored, nts, cubes)
        return self.cache[sig]

    def _expand(self, row: Row, kind: int, lig: bool, ignored: bool, nts: tuple[str, ...],
                cubes: Iterable[tuple[tuple[int, ...], ...]]
                ) -> list[tuple[dict[str, int], dict[str, int]]]:
        osz = self.osz_word(nts)
        seen: dict[tuple[int, ...], tuple[dict[str, int], dict[str, int]]] = {}
        legacy = row.space == "legacy"
        for cube in cubes:
            dims = [c or tuple(self.DEFAULT[v]) for v, c in zip(self.VARS, cube)]
            if legacy:
                dims[3] = dims[4] = dims[5] = dims[7] = (0,)
            else:
                dims[2] = (0,)
            if row.space in ("vex", "xop"):
                dims[4] = tuple(v for v in dims[4] if v < 2)
                dims[5] = dims[7] = (0,)
            for point in _product(dims):
                st = dict(zip(self.VARS, point))
                if legacy and st["w"] and st["ma"] < 4:
                    continue
                if st["ll"] == 3 and not (st["b"] and st["mod"]):
                    continue
                if point not in seen:
                    seen[point] = (st, self._key(st, row, kind, lig, ignored, osz))
        return list(seen.values())

    @staticmethod
    def _key(st: dict[str, int], row: Row, kind: int, lig: bool, ignored: bool,
             osz: int) -> dict[str, int]:
        mode, a67 = st["ma"] >> 1, st["ma"] & 1
        o66 = st["p66"] if row.space == "legacy" else int(kind >= 3 and st["pp"] == 1)
        mem = int(row.modrm and not ignored and not st["mod"])
        vl = 0 if lig else min(st["ll"], 2)
        bcst = kind == 1 and st["b"] and mem
        if kind == 1 and st["b"] and not mem and not lig:
            vl = 2
        w = st["w"] if mode == 2 else 0
        return dict(OSZ=osz >> 2 * (mode * 2 + o66 + 2 * w) & 3,
                    ASZ=((1, 2), (2, 1), (3, 2))[mode][a67], VL=vl, MODE=mode,
                    W=st["w"] | (int(row.modrm) & (mem ^ 1)) << 1,
                    APX=st["b"] | (st["aaa"] >> 2) << 1, VLB=3 if bcst else vl, ZERO=0,
                    mem=mem)


def _product(dims: Sequence[Sequence[int]]) -> Iterable[tuple[int, ...]]:
    out: list[tuple[int, ...]] = [()]
    for d in dims:
        out = [p + (v,) for p in out for v in d]
    return out


# descriptors -> (class, size, number mask)

_NUM_MASK = {"SEG": 2, "MM": 2, "K": 2, "ST": 2, "TMM": 2, "BND": 3, "CR": 1, "DR": 1,
             "GPR8H": 2, "BSR": 2}        # 31 >> code
_REG_BYTES = {"GPR8": 1, "GPR16": 2, "GPR32": 4, "GPR64": 8, "SEG": 2, "XMM": 16, "YMM": 32,
              "ZMM": 64, "MM": 8, "K": 8, "ST": 10, "TMM": 0, "BND": 16, "BSR": 0}
_NT_CLASS = (
    (r"^V?GPR8_", "GPR8"), (r"^V?GPR16_", "GPR16"), (r"^V?GPR32_", "GPR32"),
    (r"^V?GPR64_", "GPR64"), (r"^XMM_", "XMM"), (r"^YMM_", "YMM"), (r"^ZMM_", "ZMM"),
    (r"^MMX_", "MM"), (r"^MASK", "K"), (r"^SEG", "SEG"), (r"^X87$", "ST"), (r"^TMM_", "TMM"),
    (r"^CR_", "CR"), (r"^DR_", "DR"), (r"^BND_", "BND"))
_BY_SIZE = (None, "GPR16", "GPR32", "GPR64")


def _fixed(name: str) -> tuple[str, int]:
    """Implicit register -> (class or "v" / "e" / "a" for a size rule, number)."""
    m = re.fullmatch(r"(O[re]|Ar)([A-Z]{2})", name)
    if m:
        return {"Or": "v", "Oe": "e", "Ar": "a"}[m.group(1)], GPR[m.group(2)]
    if name in GPR:
        return "GPR16", GPR[name]
    if name[0] in "ER" and name[1:] in GPR:
        return "GPR32" if name[0] == "E" else "GPR64", GPR[name[1:]]
    if name in dz_ids.LOW8[:4]:
        return "GPR8", dz_ids.LOW8.index(name)
    if name in ("AH", "CH", "DH", "BH"):
        return "GPR8H", 4 + ("AH", "CH", "DH", "BH").index(name)
    m = re.fullmatch(r"R(\d+)", name)
    if m:
        return "GPR64", int(m.group(1))
    if name in ("ES", "CS", "SS", "DS", "FS", "GS"):
        return "SEG", ("ES", "CS", "SS", "DS", "FS", "GS").index(name)
    m = re.fullmatch(r"(XMM|YMM|ST|BSR)(\d+)", name)
    if m:
        return m.group(1), int(m.group(2))
    raise OpdError("implicit register %s has no class" % name)


def reg_entry(cls: str, key: dict[str, int]) -> int:
    """ty entry of a register class."""
    size = _REG_BYTES.get(cls)
    if cls in ("CR", "DR"):
        size = 8 if key["MODE"] == 2 else 4
    return _NUM_MASK.get(cls, 0) << 13 | RC[cls] << 8 | size


def _sized_class(rule: str, key: dict[str, int]) -> str:
    """GPR class of XED's size rules: v, z, y (operand size), a (address)."""
    osz = key["ASZ"] if rule == "a" else key["OSZ"]
    if rule in "ze":
        osz = min(osz, 2)
    if rule == "y":
        osz = max(osz, 2)
    return _BY_SIZE[osz]


def nt_class(nt: str, key: dict[str, int]) -> str:
    """Register class of a XED register nonterminal in one state."""
    if nt.startswith("A_GPR"):
        return _sized_class("a", key)
    m = re.match(r"^V?GPR([vzy])_", nt)
    if m:
        return _sized_class(m.group(1), key)
    for rx, cls in _NT_CLASS:
        if re.match(rx, nt):
            return cls
    raise OpdError("register nonterminal %s has no class" % nt)


_TUPLE_SHARE = {"FULL": 0, "HALF": 1, "QUARTER": 2}


def mem_size(desc: Sequence[Any], key: dict[str, int], widths: dict[str, Any],
             tuple_name: str | None) -> int:
    """Bytes a memory operand covers; 0 when unsized or above 255."""
    if desc[0] == "agen":
        return 0
    width, xtype, mods = desc[1], desc[2], desc[3]
    if width == "mprefetch":                   # a cache-line hint; SDM: m8
        return 1
    bits = widths[width]["bits"][key["OSZ"] - 1]
    if "TXT=BCASTSTR" in mods and key["VLB"] != 3:      # XED's "vv": the tuple's share
        bits = 128 << key["VL"] >> _TUPLE_SHARE[tuple_name]
    elif "TXT=BCASTSTR" in mods:               # broadcast: one element
        m = re.fullmatch(r"(\d*)[a-z]+(\d+)", xtype)      # "f32", "4u8"
        bits = int(m.group(1) or 1) * int(m.group(2))
    size = bits // 8
    return size if size < 256 else 0


def desc_entry(desc: Sequence[Any], key: dict[str, int], widths: dict[str, Any],
               tuple_name: str | None) -> int:
    """ty entry of a XED descriptor in one state."""
    if desc[0] == "reg":
        return reg_entry(nt_class(desc[1], key), key)
    if desc[0] == "fixed":
        cls, _ = _fixed(desc[1])
        return reg_entry(_sized_class(cls, key) if len(cls) == 1 else cls, key)
    if desc[0] in ("mem", "agen", "imem"):
        return mem_size(desc, key, widths, tuple_name)
    raise OpdError("descriptor %s has no type" % (desc,))


# types

class TypePool:
    """Deduplicated groups of four entries, each with its key field."""

    def __init__(self, what: str, base_bits: int) -> None:
        self.what = what
        self.base_bits = base_bits
        self.groups: list[tuple[str, list[int | None]]] = []
        self.uses: collections.Counter[int] = collections.Counter()

    def add(self, points: list[tuple[dict[str, int], int]], label: str) -> int:
        """The type giving ``value`` at every (key, value) point."""
        for field in KEY_ORDER:
            quad: list[int | None] = [None] * 4
            if all(_put(quad, key[field], value) for key, value in points):
                return self._intern(field, quad)
        raise OpdError("%s: no key field separates the %s %s" % (
            label, self.what, sorted({hex(v) for _, v in points})))

    def _intern(self, field: str, quad: list[int | None]) -> int:
        for i, (f, have) in enumerate(self.groups):
            if f == field and all(a is None or b is None or a == b
                                  for a, b in zip(have, quad)):
                self.groups[i] = (f, [b if a is None else a for a, b in zip(have, quad)])
                return self._used(i)
        self.groups.append((field, quad))
        return self._used(len(self.groups) - 1)

    def _used(self, i: int) -> int:
        self.uses[i] += 1
        return i

    def layout(self) -> tuple[list[int], list[int]]:
        """-> (entries, per type its word: field number << base bits | base)."""
        pool: list[int] = []
        words = []
        for field, quad in self.groups:
            fill = next((v for v in quad if v is not None), 0)
            if field == "ZERO":
                run = [fill]
            else:
                top = max(i for i, v in enumerate(quad) if v is not None)
                run = [fill if v is None else v for v in quad[:top + 1]]
            base = place(pool, run)
            if base >> self.base_bits:
                raise OpdError("%d %s entries" % (len(pool), self.what))
            word = KEY[field] // 2 << self.base_bits | base
            if any(v is not None and pool[(word & ((1 << self.base_bits) - 1)) + i] != v
                   for i, v in enumerate(quad)):
                raise OpdError("%s do not read back" % self.what)
            words.append(word)
        return pool, words


def _put(quad: list[int | None], i: int, value: int) -> bool:
    if quad[i] is None:
        quad[i] = value
    return quad[i] == value


def place(pool: list[Any], run: Sequence[Any]) -> int:
    """Offset of ``run`` in ``pool``, appended with overlap when missing."""
    n = len(run)
    for at in range(len(pool) - n + 1):
        if pool[at:at + n] == list(run):
            return at
    for lap in range(min(n, len(pool)), -1, -1):
        if lap == 0 or pool[len(pool) - lap:] == list(run[:lap]):
            pool += run[lap:]
            return len(pool) - n
    raise AssertionError("unreachable")


# explicit operands

def slot_word(**fields: int) -> int:
    word = 0
    for name, value in fields.items():
        shift, width = SLOT[name]
        if value >> width:
            raise OpdError("slot field %s = %d is too wide" % (name, value))
        word |= value << shift
    return word


# XED's visibility against what listings show and the manuals write
# ST0 is written only by the two-register forms:
ST0_WRITTEN = re.compile(r"F(ADD|SUBR?|MUL|DIVR?)P?$|FCMOV|FU?COMIP?$")
# rAX, rCX, rDX are fixed and never written:
FIXED_GPR_UNWRITTEN = frozenset("""VMRUN VMLOAD VMSAVE SKINIT INVLPGA PVALIDATE RMPADJUST
    RMPUPDATE PSMASH""".split())
# the third operand, <XMM0> in the SDM, is suppressed in XED:
XMM0_WRITTEN = frozenset("PBLENDVB BLENDVPS BLENDVPD SHA256RNDS2".split())


def _is_listed(row: Row, slot: dict[str, Any]) -> bool:
    name, key, vis = row.j["mnemonic"], slot["key"], values(slot["vis"])
    if key == "mask":                          # a decoration, not an operand
        return False
    if key == "fixed:XMM0" and name in XMM0_WRITTEN:
        return True
    if key == "fixed:ST0" and not (_has_register_form(row) and ST0_WRITTEN.match(name)):
        return False
    if key.startswith("fixed:") and name in FIXED_GPR_UNWRITTEN:
        return False
    return vis != ["SUPP"]


def _has_register_form(row: Row) -> bool:
    return any("mod" not in c or 1 in c["mod"] for c in row.all_cubes)


def listed(row: Row) -> list[dict[str, Any]]:
    """The operands a listing shows, in Intel order: XED's explicit and
    implicit ones, corrected by the rules above.  Hint NOPs keep only r/m
    (SDM: NOP r/m): XED adds the reg field, which no assembler writes."""
    out = [s for s in row.j["slots"] if _is_listed(row, s)]
    if any(s["key"] == "ptr" for s in out):      # one operand holds both parts
        out = [s for s in out if s["key"] != "imm"]
    if is_hint_nop(row) and len(out) > 1:
        mem = [s for s in out if values(s["desc"])[0][0] == "mem"]
        out = mem or [s for s in out if s["key"] == "rm"]
    return out


def is_hint_nop(row: Row) -> bool:
    return "WIDENOP" in values(row.j["props"]["category"])


def attributes(row: Row) -> set[str]:
    return {a for v in values(row.j["props"]["attributes"]) for a in v}


_IMM_BYTES = {"imm8": 1, "simm8": 1, "imm16": 2, "imm32": 4}


def imm_source(row: Row, slot: dict[str, Any], imm: str) -> dict[str, int]:
    """Slot fields of an immediate.  NUM bit 0: zero-extend (XED's UIMM
    kinds; the SIMM kinds are sign-extended)."""
    if values(slot["vis"]) == ["IMPL"]:
        return dict(SRC=S["ONE"])
    second = slot["key"] == "imm#2"
    if imm in ("imm16_imm8", "imm8_imm8"):
        # NUM: offset in insn.imm and size, both in bytes, of the part
        size = 2 if imm == "imm16_imm8" and not second else 1
        at = 0 if not second else 2 if imm == "imm16_imm8" else 1
        return dict(SRC=S["IMM2"], NUM=at << 2 | size)
    if imm == "imm8_is4":                      # imm[3:0]; the register is imm[7:4]
        return dict(SRC=S["IMM2"], NUM=0)
    # XED has the EVEX form of RORX as SIMM8 and the VEX form as UIMM8
    unsigned = imm in ("imm8", "imm16", "imm32", "immv") or row.j["mnemonic"] == "RORX"
    return dict(SRC=S["IMM"], NUM=int(unsigned))


class Operands:
    """Slots and templates of every row."""

    def __init__(self, widths: dict[str, Any]) -> None:
        self.widths = widths
        self.types = TypePool("operand types", TY_BITS)
        self.over: list[str] = []
        self.descriptors: set[str] = set()

    def row(self, row: Row, states: list[tuple[dict[str, int], dict[str, int]]]
            ) -> tuple[list[int], list[int] | None, int]:
        """-> (slots, slots of the longer form if there is one, AUX_ND or
        AUX_REG: what selects it)."""
        slots = listed(row)
        if len(slots) > MAX_OPS:
            self.over.append(row.label())
        plain = self._template(row, slots, states, 0)
        if any("b" in variables(s["acc"]) for s in slots):
            return plain, self._template(row, slots, states, 1), AUX_ND
        # FADD ST(0), ST(i) and FADD m32fp share a row
        if slots and slots[0]["key"] == "fixed:ST0" and any(k["mem"] for _, k in states):
            return self._template(row, slots[1:], states, 0), plain, AUX_REG
        return plain, None, 0

    def _template(self, row: Row, slots: list[dict[str, Any]],
                  states: list[tuple[dict[str, int], dict[str, int]]], nd: int) -> list[int]:
        out = []
        for i, slot in enumerate(slots):
            acc = lookup(slot["acc"], dict(b=nd, rep=0))
            if acc != "-":
                out.append(self._slot(row, slot, i == 0, acc, states))
        return out

    def _slot(self, row: Row, slot: dict[str, Any], first: bool, acc: Any,
              states: list[tuple[dict[str, int], dict[str, int]]]) -> int:
        key = slot["key"].split("#")[0]
        descs = values(slot["desc"])
        for d in descs:
            self.descriptors.add(repr(d))
        imms = set(values(row.j["props"]["imm"]))
        if key == "imm":
            return slot_word(ACC=ACC["r"], **imm_source(row, slot, imms.pop()))
        if key in ("rel", "abs", "ptr"):
            src = {"rel": "REL", "abs": "ABS", "ptr": "FAR"}[key]
            return slot_word(SRC=S[src], ACC=ACC["r"])
        if key == "imem:INVALID":
            t = self._type(row, slot, states, None)
            return slot_word(SRC=S["MOFFS"], ACC=ACC[acc[0]], T0=t)
        if key.startswith("imem"):
            raise OpdError("%s: listed operand %s" % (row.label(), key))
        a = ACC[acc]
        if is_hint_nop(row):
            a = 0                              # nothing is read or written
        fields = dict(ACC=a, AGEN=int(any(d[0] == "agen" for d in descs)))
        if key.startswith("fixed"):
            fields.update(SRC=S["FIXED"], NUM=_fixed(descs[0][1])[1],
                          T0=self._type(row, slot, states, None))
        elif key == "rm":
            fields.update(self._rm(row, slot, states))
        else:
            fields.update(SRC=S[key.upper()], T0=self._type(row, slot, states, None))
        mods = {m for d in descs if d[0] == "reg" for m in d[4]}
        for m in mods:
            if m.startswith("MULTI"):
                fields["MULTI"] = {2: 1, 4: 2}[int(m[-1])]
        fields["MERGE"] = int(first and self._merges(row, descs, a))
        return slot_word(**fields)

    @staticmethod
    def _merges(row: Row, descs: list[Any], acc: int) -> bool:
        """The destination keeps old elements where the opmask is 0.  Not a
        mask destination (those bits become 0) and not the blends, where the
        mask chooses between two sources."""
        return (any(s["key"] == "mask" for s in row.j["slots"]) and bool(acc & ACC_W)
                and not any(d[0] == "reg" and d[1].startswith("MASK") for d in descs)
                and "MASK_AS_CONTROL" not in attributes(row))

    def _type(self, row: Row, slot: dict[str, Any],
              states: list[tuple[dict[str, int], dict[str, int]]], mem: int | None) -> int:
        points = []
        for st, key in states:
            if mem is None or key["mem"] == mem:
                desc = lookup(slot["desc"], _desc_state(st))
                if desc is None:
                    raise OpdError("%s: no descriptor for %s in %s" % (
                        row.label(), slot["key"], st))
                tup = lookup(row.j["props"]["tuple"], _desc_state(st)) or (None,)
                points.append((key, desc_entry(desc, key, self.widths, tup[0])))
        return self.types.add(points, "%s %s" % (row.label(), slot["key"]))

    def _rm(self, row: Row, slot: dict[str, Any],
            states: list[tuple[dict[str, int], dict[str, int]]]) -> dict[str, int]:
        mems = {key["mem"] for _, key in states}
        out = dict(SRC=S["RM"])
        if 1 in mems and any(d[0] == "reg" for st, k in states if k["mem"]
                             for d in [lookup(slot["desc"], _desc_state(st))]):
            raise OpdError("%s: ModRM.rm is a register in the memory form" % row.label())
        if 1 in mems:
            out["T0"] = self._type(row, slot, states, 1)
        if 0 in mems:
            out["T1"] = self._type(row, slot, states, 0)
        vsib = row.j["props"]["vsib"]
        if any(v is not None for v in values(vsib)):
            if 0 in mems:
                raise OpdError("%s: vector index with a register form" % row.label())
            points = [(key, reg_entry(lookup(vsib, _desc_state(st)).upper(), key))
                      for st, key in states]
            out["T1"] = self.types.add(points, row.label() + " index")
        return out


def _desc_state(st: dict[str, int]) -> dict[str, int]:
    """``st`` with mod as rows.json counts it (3 = register form)."""
    return dict(st, mod=3 if st["mod"] else 0, rep=0)


# detail

def parse_flags(text: str | None) -> dict[str, list[int]]:
    """XED flags text -> {variant: [test, mod, set, clear, undef, x87]}.
    Variants: "" or, for shifts by an immediate, "imm1" and "immx"."""
    out: dict[str, list[int]] = {}
    if text is None:
        return {"": [0] * 6}
    for m in re.finditer(r"(?:(imm1|immx) )?(must|may|readonly) \[ ([^\]]*)\]", text):
        rec = [0] * 6
        for item in m.group(3).split():
            name, act = item.split("-")
            _flag(rec, name, act)
        out[m.group(1) or ""] = rec
    if not out:
        raise OpdError("flags text %r" % text)
    return out


def _flag(rec: list[int], name: str, act: str) -> None:
    if re.fullmatch(r"fc[0-3]", name):
        bit = int(name[2])
        if act not in ("mod", "u"):
            raise OpdError("x87 flag action %s" % act)
        rec[5] |= 1 << bit if act == "mod" else 16 << bit
        return
    bits = IOPL if name == "iopl" else 1 << FL[name]
    # "pop" and "ah": loaded from the stack or from AH
    rec[{"tst": 0, "mod": 1, "pop": 1, "ah": 1, "1": 2, "0": 3, "u": 4}[act]] |= bits


def cc_mask(cc: int) -> int:
    return sum(1 << FL[f] for f in CC_TEST[cc >> 1].split())


class Pool:
    """Deduplicated fixed-size records."""

    def __init__(self, first: Sequence[int] | None = None) -> None:
        self.records: list[tuple[int, ...]] = []
        if first is not None:
            self.add([tuple(first)])

    def add(self, run: Sequence[Sequence[int]]) -> int:
        return place(self.records, [tuple(r) for r in run])

    def flat(self) -> list[int]:
        return [v for r in self.records for v in r]


class Detail:
    """Everything dz_detail reports that is not in the explicit operands."""

    def __init__(self, isa_ids: Sequence[str]) -> None:
        self.isa_ids = isa_ids
        self.isa = TypePool("instruction sets", ISA_BITS)
        self.isa.groups.append(("ZERO", [0, None, None, None]))    # error rows: NONE
        self.implicit = Pool([0] * 4)
        self.flags = Pool([0] * 5)
        self.records = Pool([0] * 6)

    def row(self, row: Row, kind: int, states: list[tuple[dict[str, int], dict[str, int]]],
            mark: int) -> tuple[int, ...]:
        misc = self._misc(row)
        imp, extra = self._implicit(row)
        misc |= extra
        flg, variant, x87 = self._flags(row, kind)
        isa = self.isa.add(
            [(key, self.isa_ids.index(lookup(row.j["props"]["isa"], _desc_state(st))))
             for st, key in states], row.label())
        return (flg | imp << 8, x87 | dz_ids.CATS.index(category(row)) << 8 | mark,
                misc | variant << FV_SHIFT_BY, isa, prefixes(row, 0), prefixes(row, 1))

    def _implicit(self, row: Row) -> tuple[int, int]:
        """-> (implicit register record, misc bits)."""
        both = [self._implicit_in(row, rep) for rep in (0, 2, 3)
                if all(lookup(s["acc"], dict(rep=rep, b=0)) is not None
                       for s in row.j["slots"])]
        misc = both[0][1]
        if len(both) == 3 and both[1] != both[2]:
            raise OpdError("%s: REPE and REPNE touch different registers" % row.label())
        if both[0] != both[-1]:
            cx = 1 << GPR["CX"]
            want = [both[0][0][0] | cx, both[0][0][1] | cx] + both[0][0][2:]
            if both[-1] != (want, misc):
                raise OpdError("%s: a REP prefix changes more than rCX" % row.label())
            misc |= DM_REP
        return self.implicit.add([both[0][0]]), misc

    def _implicit_in(self, row: Row, rep: int) -> tuple[list[int], int]:
        masks = [0, 0, 0, 0]
        misc = 0
        sp = 1 << GPR["SP"]
        shown = [s["key"] for s in listed(row)]
        for slot in row.j["slots"]:
            if slot["key"] in shown or slot["key"] == "mask" or \
                    values(slot["vis"]) != ["SUPP"] and not slot["key"].startswith("fixed:"):
                continue
            acc = lookup(slot["acc"], dict(rep=rep, b=0))
            if acc == "-":
                continue
            desc = values(slot["desc"])[0]
            if desc[0] == "imem":
                parts = dict(acc[1:])
                misc |= _mem_misc(acc[0])
                for comp, name, _ in desc[4]:
                    if comp in ("BASE", "INDEX") and name != "A_GPR_R":
                        _mark(masks, _fixed(name)[1], parts[comp], 0)
                continue
            if desc[0] != "fixed":
                continue                       # XED's BCAST text field
            name = desc[1]
            if name in ("STACKPUSH", "STACKPOP"):
                push = name == "STACKPUSH"
                masks[0] |= sp
                masks[1] |= sp
                misc |= (MISC["PUSH"] | MISC["MEM_WR"]) if push else MISC["POP"] | MISC["MEM_RD"]
                continue
            try:
                cls, num = _fixed(name)
            except OpdError:
                continue                       # no mask holds it (MXCSR, XCR0, ...)
            if cls in ("XMM", "YMM"):
                _mark(masks, num, acc, 2)
            elif cls in ("v", "e", "a") or cls.startswith("GPR"):
                _mark(masks, num - 4 if cls == "GPR8H" else num, acc, 0)
        have = attributes(row)
        # XED carries the whole vector state as attributes
        if "XMM_STATE_R" in have:
            masks[2] |= 0xFFFF
        if have & {"XMM_STATE_W", "XMM_STATE_CW"}:
            masks[3] |= 0xFFFF
        if "VZEROUPPER" == row.j["mnemonic"]:
            masks[2] |= 0xFFFF                 # the low halves survive
        if have & {"XMM_STATE_R", "XMM_STATE_W", "XMM_STATE_CW"}:
            misc |= DM_VEC64
        return masks, misc

    def _misc(self, row: Row) -> int:
        misc = 0
        name = row.j["mnemonic"]
        if values(row.j["props"]["cpl"]) == ["0"]:
            misc |= MISC["PRIV"] | DM_CPL0
        written = any(s["key"] == "reg" and values(s["desc"])[0][1] in ("CR_R", "DR_R")
                      and "w" in values(s["acc"])[0] for s in row.j["slots"])
        if name in SERIAL or written:
            misc |= MISC["SERIAL"]
        for slot in row.j["slots"]:
            if slot["key"] == "mask":
                misc |= DM_MASK | (DM_MASKW if "w" in values(slot["acc"])[0] else 0)
        return misc

    def _flags(self, row: Row, kind: int) -> tuple[int, int, int]:
        """-> (first flag record, variant bits, x87 byte)."""
        table = row.j["props"]["flags"]
        by = variables(table)
        variant = 0
        cc = row.j["cc"]
        if cc:
            variant = FV_SCC if cc["source"] == "scc" else FV_CC
        if by == ("op",):
            for op in range(16):
                rec = parse_flags(lookup(table, dict(op=op)))[""]
                if rec != [cc_mask(op), 0, 0, 0, 0, 0]:
                    raise OpdError("%s: condition %d tests other flags" % (row.label(), op))
            return 0, variant, 0
        if by == ("aaa",):
            if any(lookup(table, dict(aaa=a)) is not None for a in (4,)):
                raise OpdError("%s: flags are written with NF" % row.label())
            variant |= FV_NF
            recs = parse_flags(lookup(table, dict(aaa=0)))
        elif by == ("rep",):
            variant |= FV_REP
            recs = {"": parse_flags(lookup(table, dict(rep=0)))[""],
                    "rep": parse_flags(lookup(table, dict(rep=2)))[""]}
            if lookup(table, dict(rep=3)) != lookup(table, dict(rep=2)):
                raise OpdError("%s: REPE and REPNE differ" % row.label())
        elif not by:
            recs = parse_flags(values(table)[0])
        else:
            raise OpdError("%s: flags depend on %s" % (row.label(), by))
        if any(r[5] for r in recs.values()) and len(recs) > 1:
            raise OpdError("%s: x87 flags in a variant" % row.label())
        if "imm1" in recs:
            if row.j["shape"]["imm_class"]["64"] == 0:      # D0 / D1: the count is 1
                recs = {"": recs["imm1"]}
            else:
                variant |= FV_SHIFT
        order = [recs[k][:5] for k in ("", "rep", "immx", "imm1") if k in recs]
        return self.flags.add(order), variant, next(iter(recs.values()))[5]


def _mark(masks: list[int], num: int, acc: str, at: int) -> None:
    if "r" in acc:
        masks[at] |= 1 << num
    if "w" in acc:
        masks[at + 1] |= 1 << num


def _mem_misc(acc: str) -> int:
    return (MISC["MEM_RD"] if "r" in acc else 0) | (MISC["MEM_WR"] if "w" in acc else 0)


def category(row: Row) -> str:
    """DZ_CAT_* name of a row."""
    name = row.j["mnemonic"]
    cats = set(values(row.j["props"]["category"]))
    if "CALL" in cats:
        return "CALL"
    if "RET" in cats or "SYSRET" in cats or name in RET_CLASSES:
        return "RET"
    if "UNCOND_BR" in cats and name not in NOT_JUMPS:
        return "JMP_IND" if "INDIRECT_BRANCH" in attributes(row) else "JMP"
    if "COND_BR" in cats and name not in NOT_JUMPS:
        return "JCC"
    if name in INT_CLASSES:
        return "INT"
    if cats & {"NOP", "WIDENOP"}:
        return "NOP"
    if cats & SYSTEM_CATEGORIES or values(row.j["props"]["cpl"]) == ["0"]:
        return "SYSTEM"
    return "OTHER"


def _accepts_both(row: Row, var: str) -> bool:
    """Every state of the row stays in it when the bit is flipped."""
    return all(var not in c or len(c[var]) == 2 for c in row.all_cubes)


def _mem_form(row: Row, reg: int) -> bool:
    ignored = True in values(row.j["props"]["mod_ignored"])
    if not row.modrm or ignored:
        return False
    return not reg and any("mod" not in c or 0 in c["mod"] for c in row.all_cubes)


def prefixes(row: Row, reg: int) -> int:
    """DZ_PFX_* bits a prefix may add without changing the instruction, for
    the memory (0) or the register form (1).  A prefix the hardware would
    ignore is not listed.  NOT16: no 16-bit addressing, so 67 is out in
    32-bit mode."""
    props = row.j["props"]
    attrs = set()
    table = props["attributes"]
    want = 3 if reg else 0
    for cond, value in ([({}, table["is"])] if "is" in table else table["cases"]):
        if "mod" not in cond or want in cond["mod"]:
            attrs |= set(value)
    slots = row.j["slots"]
    mem = _mem_form(row, reg)
    descs = [d for s in slots for d in values(s["desc"])]
    imem = [n for d in descs if d[0] == "imem" for c, n, _ in d[4] if c == "SEG"]
    asz = any(d[0] in ("reg", "fixed") and re.match(r"^(A_GPR|Ar)", d[1]) for d in descs)
    asz |= any(d[0] == "imem" for d in descs) or row.j["mnemonic"] in (
        "LOOP", "LOOPE", "LOOPNE")
    out = 0
    if mem or any(n.startswith("FINAL_DSEG") for n in imem):
        out |= PFX["SEG"]
    if mem or asz:
        out |= PFX["67"]
        if any("ma" in c and 2 in c["ma"] and 3 not in c["ma"] for c in row.all_cubes):
            out |= NOT16
    if row.space != "legacy":
        return out
    if attrs & {"LOCKABLE", "LOCKED"}:
        out |= PFX["LOCK"]
    if attrs & {"HLE_ACQ_ABLE", "MPX_PREFIX_ABLE"}:
        out |= PFX["F2"]
    if "HLE_REL_ABLE" in attrs:
        out |= PFX["F3"]
    if "REP" in attrs:
        out |= PFX["F3"] | (PFX["F2"] if re.match(r"CMPS|SCAS", row.j["mnemonic"]) else 0)
    misc = {n for v in values(props["misc_nts"]) for n in v}
    if "BRANCH_HINT" in misc:
        out |= PFX["2E"] | PFX["3E"]
    if "CET_NO_TRACK" in misc:
        out |= PFX["3E"]
    if _accepts_both(row, "p66") and _size_matters(descs):
        out |= PFX["66"]
    if any("ma" not in c or c["ma"] & {4, 5} for c in row.all_cubes):
        out |= PFX["REX"]
        if "optional" in values(props["rex2"]):
            out |= PFX["REX2"]
    return out


def _size_matters(descs: Iterable[Sequence[Any]]) -> bool:
    """An operand's size follows the operand size."""
    for d in descs:
        if d[0] == "reg" and re.match(r"^V?GPR[vz]_", d[1]):
            return True
        if d[0] == "fixed" and re.match(r"^O[re]", d[1]):
            return True
        if d[0] in ("mem", "imem", "imm", "relbr", "farptr") and d[1] in ("v", "z", "p", "p2"):
            return True
    return False


# all tables

class Result:
    """The arrays, their defines and the numbers for the report."""

    def __init__(self) -> None:
        self.arrays: collections.OrderedDict[str, tuple[str, list[int]]] = \
            collections.OrderedDict()
        self.defines: collections.OrderedDict[str, tuple[int, str]] = collections.OrderedDict()
        self.stats: collections.OrderedDict[str, int] = collections.OrderedDict()
        self.over: list[str] = []


def _templates(all_rows: list[tuple[list[int], list[int] | None, int]]
               ) -> tuple[list[int], list[int]]:
    """-> (slot pool, per row the low 18 bits of aux)."""
    pool: list[int] = []
    at: dict[tuple[int, ...], int] = {}
    runs = []
    for plain, longer, _ in all_rows:
        if longer is not None and len(longer) != len(plain) + 1:
            raise OpdError("the longer form does not add exactly one operand")
        runs.append(tuple((longer or []) + plain))
    # longest first, so that short templates find a home inside long ones
    for run in sorted(set(runs), key=lambda r: (-len(r), r)):
        at[run] = place(pool, run)
    aux = []
    for (plain, longer, how), run in zip(all_rows, runs):
        start = at[run] + (len(longer) if longer else 0)
        if start >> 13 or len(plain) > 7:
            raise OpdError("template offset %d" % start)
        aux.append(start | len(plain) << 13 | how)
    return pool, aux


def _resolve(word: int, ty_words: list[int]) -> int:
    """A slot with its type numbers replaced by type words."""
    src = SRC[word & 15]
    typed = {"RM": ("T0", "T1")}.get(src, ("T0",))
    if src in ("IMM", "IMM2", "ONE", "REL", "FAR", "ABS"):
        typed = ()
    for name in typed:
        shift, width = SLOT[name]
        mask = (1 << width) - 1
        word = word & ~(mask << shift) | ty_words[word >> shift & mask] << shift
    return word


def _pad8(arrays: collections.OrderedDict[str, tuple[str, list[int]]],
          size: dict[str, int]) -> None:
    """Zeros at the end of the last array, so that the dz_u64 array that
    follows in the struct starts without padding."""
    total = sum(size[t] * len(v) for t, v in arrays.values())
    ctype, vals = arrays[next(reversed(arrays))]
    vals += [0] * (-total % 8 // size[ctype])


def build(rows: Sequence[Row], kinds: Sequence[int], ligs: Sequence[bool],
          widths: dict[str, Any], isa_ids: Sequence[str], bias: int,
          osz_word: Callable[[Iterable[str]], int],
          marks: Sequence[tuple[int, int]]) -> Result:
    """The tables for ``rows`` (final order; ids start at ``bias``).
    ``marks``: the formatter's bits per row (dz_fmt.marks)."""
    states = RowStates(osz_word)
    ops, det = Operands(widths), Detail(isa_ids)
    templates, records = [], []
    for row, kind, lig, mark in zip(rows, kinds, ligs, marks):
        st = states.of(row, kind, lig)
        templates.append(ops.row(row, st))
        records.append(det.records.add([det.row(row, kind, st, mark[1])]))
    ty, ty_words = ops.types.layout()
    isa, isa_words = det.isa.layout()
    templates = [tuple(p and [_resolve(w, ty_words) for w in p] for p in t[:2]) + t[2:]
                 for t in templates]
    det.records.records = [r[:3] + (isa_words[r[3]],) + r[4:] for r in det.records.records]
    slots, aux = _templates(templates)
    if max(records) >> 12:
        raise OpdError("%d detail records" % len(det.records.records))
    if len(det.implicit.records) > 256 or len(det.flags.records) > 256:
        raise OpdError("more than 256 implicit or flag records")
    r = Result()
    r.over = ops.over
    A = r.arrays
    A["aux"] = ("dz_u32", [0] * bias + [a | m[0] | d << 20
                                          for a, d, m in zip(aux, records, marks)])
    A["tpl"] = ("dz_u32", slots)
    A["flg"] = ("dz_u32", det.flags.flat())
    A["ty"] = ("dz_u16", ty)
    A["det"] = ("dz_u16", det.records.flat())
    A["imp"] = ("dz_u16", det.implicit.flat())
    A["cct"] = ("dz_u16", [cc_mask(2 * i) for i in range(8)])
    A["isa"] = ("dz_u16", isa)
    _pad8(A, {"dz_u32": 4, "dz_u16": 2})
    r.stats.update(
        descriptors=len(ops.descriptors), types=len(ty_words), type_entries=len(ty),
        templates=len({tuple(p) for t in templates for p in t[:2] if p is not None}),
        slots=len(slots), slots_used=sum(len(p) for t in templates for p in t[:2] if p),
        distinct_slots=len(set(slots)), detail_records=len(det.records.records),
        flag_records=len(det.flags.records), implicit_records=len(det.implicit.records),
        isa_groups=len(isa_words), isa_entries=len(isa),
        two_form_rows=sum(t[1] is not None for t in templates))
    _defines(r)
    return r


def _defines(r: Result) -> None:
    D = r.defines
    for i, name in enumerate(SRC):
        D["DZ__SRC_" + name] = (i, "slot: operand source")
    for name, shift in KEY.items():
        D["DZ__KEY_" + name] = (shift, "operand key: first of two bits")
    for name, v in (("CC", FV_CC), ("SCC", FV_SCC), ("NF", FV_NF), ("REP", FV_REP),
                    ("SHIFT", FV_SHIFT)):
        D["DZ__FV_" + name] = (v, "detail: flag-record variant")
    for name, v in (("REP", DM_REP), ("CPL0", DM_CPL0), ("VEC64", DM_VEC64),
                    ("MASK", DM_MASK), ("MASKW", DM_MASKW)):
        D["DZ__DM_" + name] = (v, "detail: bit above DZ_MISC_*")
    D["DZ__OK_NOT16"] = (NOT16, "detail: pfx_ok, no 67 in 32-bit mode")
