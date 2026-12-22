#!/usr/bin/env python3
"""Test vectors for dz_ops, dz_detail and dz_target (tests/ops_test.c).

    python -I tests/ops_vectors.py [--rows build/rows.json] [--xed build/xed_patterns.json]
                                   [--out build/ops_vectors] [--jobs N]

Writes one file per group under ``--out``:

  rows  every reachable (row, mode) encoding of tab_check.py, as it stands
  regs  each of them with random registers: REX / REX2 / VEX / EVEX register
        bits, ModRM.reg and .rm, vvvv, opmask, zeroing, is4
  mem   each memory form with random addressing: mod, SIB, displacement,
        segment and 67 prefixes
  wide  each of them with every vector length, W, EVEX.b and operand size the
        row accepts
  edge  hand-picked structures (byte registers, moffs, far, relative, ...)
  sdm   ops_sdm.py: common instructions with what the Intel SDM documents,
        written by hand

Where the expected values come from
-----------------------------------
``Expect`` works from one XED pattern: the bytes are decoded by the reference
model of dec_vectors.py, the row's pattern that accepts the machine state is
looked up in build/xed_patterns.json, and its OPERANDS, FLAGS and ATTRIBUTES
are read directly.  Nothing of tools/dz_opd.py or of the emitted tables is
used; the rules on top of XED (opmask merging, hint NOPs, ...) are restated
here from README.md section 6 and the SDM.

Each expectation is checked for pfx_ok as well: every prefix it promises is
put in front of the bytes and must leave the row unchanged.

File format: see tests/ops_test.c.
"""
from __future__ import annotations

import argparse
import collections
import json
import multiprocessing
import os
import random
import re
import struct
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import dec_vectors   # noqa: E402
import tab_check     # noqa: E402

GROUPS = ("rows", "regs", "mem", "wide", "edge", "sdm")
Pattern = dict[str, Any]
FIELDS = ("len opc_off modrm_off disp_off imm_off disp_sz imm_sz enc mnem form opcode modrm "
          "sib szs ext pfx seg flags reg rm base index scale vvvv err imm_cls disp imm").split()
Insn = collections.namedtuple("Insn", FIELDS)

OP_REG, OP_MEM, OP_IMM, OP_REL, OP_FAR = 1, 2, 3, 4, 5
R, W, CR, CW = 1, 2, 4, 8
ACCESS = {"r": R, "w": W, "rw": R | W, "cr": CR, "cw": CW, "rcw": R | CW, "crw": CR | W}
CLASS = {n: i for i, n in enumerate(
    "NONE GPR8 GPR8H GPR16 GPR32 GPR64 SEG XMM YMM ZMM MM K ST TMM CR DR BND IP BSR".split())}
CLASS_BYTES = {"GPR8": 1, "GPR8H": 1, "GPR16": 2, "GPR32": 4, "GPR64": 8, "SEG": 2, "XMM": 16,
               "YMM": 32, "ZMM": 64, "MM": 8, "K": 8, "ST": 10, "TMM": 0, "BND": 16, "BSR": 0}
RIP = CLASS["IP"] << 8
ORDER = ("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI")
SEGS = ("ES", "CS", "SS", "DS", "FS", "GS")
PFX_66, PFX_67, PFX_LOCK, PFX_F3, PFX_F2 = 1, 2, 4, 8, 16
PFX_REX, PFX_REX2, PFX_EVEX = 0x100, 0x200, 0x800
FLAG_BIT = {"cf": 0x1, "pf": 0x4, "af": 0x10, "zf": 0x40, "sf": 0x80, "tf": 0x100, "if": 0x200,
            "df": 0x400, "of": 0x800, "iopl": 0x3000, "nt": 0x4000, "rf": 0x10000,
            "vm": 0x20000, "ac": 0x40000, "vif": 0x80000, "vip": 0x100000, "id": 0x200000}
CATS = ("OTHER", "CALL", "RET", "JMP", "JCC", "JMP_IND", "INT", "SYSTEM", "NOP")
MEM_RD, MEM_WR, PUSH, POP, PRIV, SERIAL = 1, 2, 4, 8, 16, 32

# SDM Vol. 3A 9.3
SERIALIZING = ("CPUID IRET IRETD IRETQ RSM SERIALIZE INVEPT INVLPG INVVPID LGDT LIDT LLDT LTR "
               "WBINVD WBNOINVD INVD WRMSR LMSW").split()
# source conditions of CCMP / CTEST, by SCC (APX specification, table of SCC)
SCC_TESTS = ("of", "of", "cf", "cf", "zf", "zf", "cf zf", "cf zf", "sf", "sf", "", "",
             "sf of", "sf of", "sf of zf", "sf of zf")


# where XED's FLAGS line contradicts the SDM (see tools/overlay/flags.dzo)
_PTEST = {"of": "0", "af": "0", "pf": "0", "sf": "0"}
SDM_FLAGS = {"SBB": {"af": "mod"}, "BEXTR": {"cf": "0", "of": "0"}, "BLSI": {"cf": "mod"},
             "VPTEST": _PTEST, "VTESTPS": _PTEST, "VTESTPD": _PTEST}


class VectorError(Exception):
    """The model and the XED data do not fit together."""


def bit(v: int, n: int) -> int:
    return v >> n & 1


class Expect:
    """What dz_ops, dz_detail and dz_target must say about one instruction."""

    def __init__(self, rows: dict[str, Any], xed: dict[str, Any]) -> None:
        self.widths = xed["widths"]
        self._current: Pattern = {}
        self.isa = {n: i for i, n in enumerate(rows["isa"])}
        by_id = {p["id"]: p for p in xed["patterns"]}
        # rows.dzo clones the memory form of the 0F 18 /4 hint NOP
        nop = [p for p in xed["patterns"] if p["iclass"] == "NOP" and p["map"] == 1
               and p["opcode"] == 0x18 and p["reg"] == 4 and p["mod"] == "mem"]
        first = max(by_id) + 1
        for r in rows["rows"]:
            for i in r["patterns"]:
                if i >= first:
                    by_id[i] = dict(nop[0], reg=None, opcode=r["match"][0]["opcodes"][0])
        self.patterns = {r["form"]: [by_id[i] for i in r["patterns"]] for r in rows["rows"]}

    # the pattern

    def pattern(self, x: Insn) -> Pattern:
        hits = [p for p in self.patterns[x.form] if self._accepts(p, x)]
        if not hits:
            raise VectorError("no pattern of row %d accepts the state" % x.form)
        for p in hits[1:]:           # alternatives behind a CPU switch must agree
            if any(p[k] != hits[0][k] for k in ("operands_src", "flags", "iclass")):
                raise VectorError("row %d: patterns %d and %d both match" % (
                    x.form, hits[0]["id"], p["id"]))
        return hits[0]

    @staticmethod
    def _accepts(p: Pattern, x: Insn) -> bool:
        mode = x.szs >> 6
        asz = 8 << (x.szs >> 2 & 3)
        mod = x.modrm >> 6
        if p["mode"] not in ("any", ("16", "32", "64")[mode]) and \
                not (p["mode"] == "not64" and mode != 2):
            return False
        if p["easz"] not in ("any", str(asz)) and not (p["easz"] == "not16" and asz != 16):
            return False
        want = [(p["w"], bit(x.ext, 23)), (p["reg"], x.modrm >> 3 & 7), (p["rm"], x.modrm & 7),
                (p["mod_exact"], mod), (p["asz67"], bit(x.pfx, 1))]
        if p["mod"] in ("mem", "reg"):
            want.append((p["mod"], "reg" if mod == 3 else "mem"))
        if p["reg_range"] and not p["reg_range"][0] <= x.modrm >> 3 & 7 <= p["reg_range"][1]:
            return False
        if p["srm"]:
            low = x.opcode & 7
            if x.opcode & 0xF8 != p["opcode"] or low in (p["srm_not"] or ()):
                return False
            want.append((p["srm_fixed"], low))
        elif p["opcode"] != x.opcode:
            return False
        if p["space"] == "legacy":
            rep = 3 if x.pfx & PFX_F3 else 2 if x.pfx & PFX_F2 else 0
            want += [(p["osz66"], x.pfx & 1), (p["rep"], rep)]
            if rep in (p["rep_not"] or ()):
                return False
            if p["lock"] != "n/a" and (p["lock"] == "required") != bool(x.pfx & PFX_LOCK):
                return False
            rex2 = bool(x.pfx & PFX_REX2)
            if p["rex2"] == "required" and not rex2 or \
                    p["rex2"] in ("absent", "forbidden") and rex2:
                return False
            bits = p["rex_bits"]
            want += [(bits.get("REXB"), bit(x.ext, 13)), (bits.get("REXB4"), bit(x.ext, 11))]
        else:
            b, aaa = bit(x.ext, 28), x.ext >> 24 & 7
            want += [(p["vex_pp"], x.ext >> 16 & 3), (p["evex_b"], b), (p["nd"], b),
                     (p["evex_z"], bit(x.ext, 31))]
            if p["apx_nt"] == "EVAPX":
                want.append((p["nf"], aaa >> 2))
            elif p["apx_nt"] == "EVAPX_SCC_DFV":
                want.append((p["scc"], (x.ext >> 24 & 15) ^ 8))
            else:
                want.append((p["evex_aaa"], aaa))
            if p["vl"]:
                want.append((p["vl"], 128 << (x.ext >> 29 & 3)))
        return all(a is None or a == b for a, b in want)

    # registers

    @staticmethod
    def _class_of(name: str, x: Insn) -> str:
        """Register class of a XED nonterminal or of a sized implicit register."""
        osz, asz = 8 << (x.szs & 3), 8 << (x.szs >> 2 & 3)
        if name.startswith("A_GPR") or name.startswith("Ar"):
            return "GPR%d" % asz
        m = re.match(r"V?GPR(8|16|32|64|v|z|y)_", name)
        if m:
            k = m.group(1)
            return "GPR%d" % {"v": osz, "z": min(osz, 32), "y": max(osz, 32)}.get(
                k, 0 if k in "vzy" else int(k))
        if name.startswith("Or"):
            return "GPR%d" % osz
        if name.startswith("Oe"):
            return "GPR%d" % min(osz, 32)
        if name == "X87":
            return "ST"
        return {"MMX": "MM", "MASK1": "K", "MASK": "K", "MASKNOT0": "K"}.get(
            name.split("_")[0], name.split("_")[0])

    def _reg(self, name: str, src: str, x: Insn, raw_num: int | None = None) -> tuple[str, int]:
        """-> (class name, number) of a register operand."""
        cls = self._class_of(name, x)
        vector = cls in ("XMM", "YMM", "ZMM")
        num = raw_num
        if src == "modrm.reg":
            # legacy xmm registers have no fifth bit, not even with REX2
            high = 0 if vector and x.enc >> 4 != 2 else bit(x.ext, 12)
            num = (x.modrm >> 3 & 7) | bit(x.ext, 15) << 3 | high << 4
        elif src == "modrm.rm":
            high = bit(x.ext, 14) if vector and x.enc >> 4 == 2 else \
                0 if vector else bit(x.ext, 11)
            num = (x.modrm & 7) | bit(x.ext, 13) << 3 | high << 4
        elif src == "vvvv":
            num = (x.ext >> 19 & 15) | bit(x.ext, 27) << 4
            if x.szs >> 6 != 2:
                num &= 7
        elif src == "opcode.low3":
            num = (x.opcode & 7) | bit(x.ext, 13) << 3 | bit(x.ext, 11) << 4
        elif src == "imm8.high4":
            num = x.imm >> 4 & (15 if x.szs >> 6 == 2 else 7)
        if cls in ("SEG", "MM", "K", "ST", "TMM", "BSR"):
            num &= 7
        elif cls in ("CR", "DR"):
            num &= 15
        elif cls == "BND":
            num &= 3
        if any("MULTIDEST2" in o["mods"] for o in self._current["operands"]) and cls == "K":
            num &= 6                     # the pair is named by the even register
        if cls == "GPR8" and 4 <= num < 8 and not x.pfx & (PFX_REX | PFX_REX2 | PFX_EVEX):
            cls = "GPR8H"
        return cls, num

    @staticmethod
    def _fixed(name: str) -> tuple[str, int] | None:
        """Implicit register name -> (class or sized name, number)."""
        if name in SEGS:
            return "SEG", SEGS.index(name)
        m = re.fullmatch(r"(XMM|YMM|ST|BSR)(\d+)", name)
        if m:
            return m.group(1), int(m.group(2))
        if re.fullmatch(r"[ACDB]L", name):
            return "GPR8", "ACDB".index(name[0])
        if name == "AH":
            return "GPR8H", 4
        if name == "R11":
            return "GPR64", 11
        m = re.fullmatch(r"(R|E|Or|Oe|Ar|)([A-Z][A-Z])", name)
        if m and m.group(2) in ORDER:
            cls = {"R": "GPR64", "E": "GPR32", "": "GPR16"}.get(m.group(1), m.group(1))
            return cls, ORDER.index(m.group(2))
        return None

    def _size_of(self, cls: str, x: Insn) -> int:
        if cls in ("CR", "DR"):
            return 8 if x.szs >> 6 == 2 else 4
        return CLASS_BYTES[cls]

    # operands

    def ops(self, p: Pattern, x: Insn) -> list[tuple[int, ...]]:
        """[(kind, size, access, attr, reg, index, value)]"""
        out = []
        self._current = p
        nop = p["category"] == "WIDENOP"
        ops = [o for o in p["operands"] if self._shown(p, o)
               and o["kind"] in ("reg", "reg_fixed", "mem", "agen", "imm", "relbr", "absbr",
                                 "farptr")
               and o.get("reg_src") != "evex.aaa"]
        if nop and len(ops) > 1:                       # only r/m is an operand
            mems = [o for o in ops if o["kind"] == "mem"]
            ops = mems or [o for o in ops if o["reg_src"] == "modrm.rm"]
        if any(o["kind"] == "farptr" for o in ops):
            ops = [o for o in ops if o["kind"] != "imm"]
        for o in ops:
            acc = ACCESS[o["rw"]]
            if nop or o["kind"] == "agen":
                acc = 0
            elif not out:
                acc = self._masked(p, o, acc, x)
            out.append(self._op(p, o, acc, x))
        return out

    @staticmethod
    def _shown(p: Pattern, o: dict[str, Any]) -> bool:
        """Listings and manuals against XED's visibility."""
        reg = o.get("reg") or o.get("reg_nt")
        if o["vis"] == "SUPP":           # PBLENDVB xmm1, xmm2/m128, <XMM0>
            return reg == "XMM0" and p["iclass"] in (
                "PBLENDVB", "BLENDVPS", "BLENDVPD", "SHA256RNDS2")
        if reg == "ST0":                 # FADD ST(0), ST(i) but FADD m32fp, FXCH ST(i)
            return p["mod"] == "reg" and p["iclass"] in (
                "FADD FSUB FSUBR FMUL FDIV FDIVR FADDP FSUBP FSUBRP FMULP FDIVP FDIVRP FCMOVB "
                "FCMOVE FCMOVBE FCMOVU FCMOVNB FCMOVNE FCMOVNBE FCMOVNU FCOMI FCOMIP FUCOMI "
                "FUCOMIP").split()
        if p["iclass"] in ("VMRUN", "VMLOAD", "VMSAVE", "SKINIT", "INVLPGA", "PVALIDATE",
                           "RMPADJUST", "RMPUPDATE", "PSMASH"):
            return False
        return o["vis"] in ("EXPL", "IMPL")

    @staticmethod
    def _masked(p: Pattern, o: dict[str, Any], acc: int, x: Insn) -> int:
        """A destination under a non-zero opmask."""
        masked = any(q.get("reg_src") == "evex.aaa" for q in p["operands"])
        if not masked or not x.ext >> 24 & 7 or not acc & W or \
                "MASK_AS_CONTROL" in p["attributes"] or (o.get("reg_nt") or "").startswith("MASK"):
            return acc
        if o["kind"] == "mem":
            return acc & R | CW
        return acc if x.ext >> 31 else R | CW

    def _op(self, p: Pattern, o: dict[str, Any], acc: int, x: Insn) -> tuple[int, ...]:
        kind = o["kind"]
        if kind in ("reg", "reg_fixed"):
            name = o.get("reg_nt") or o["reg"]
            if kind == "reg_fixed" or o["reg_src"] == "fixed":
                cls, num = self._fixed(name)
                if cls in ("Or", "Oe", "Ar"):
                    cls = self._class_of(name, x)
            else:
                cls, num = self._reg(name, o["reg_src"], x)
            return OP_REG, self._size_of(cls, x), acc, 0, CLASS[cls] << 8 | num, 0, 0
        if kind in ("mem", "agen"):
            return self._mem(p, o, acc, x)
        if kind == "relbr":
            return OP_REL, x.imm_sz, acc, 0, 0, 0, x.imm + x.len
        if kind == "absbr":
            return OP_IMM, 8, acc, 0, 0, 0, x.imm
        if kind == "farptr":
            return OP_FAR, x.imm_sz, acc, 0, 0, 0, x.imm
        return self._imm(p, o, acc, x)

    @staticmethod
    def _imm(p: Pattern, o: dict[str, Any], acc: int, x: Insn) -> tuple[int, ...]:
        if o["vis"] == "IMPL":                         # shift by one
            return OP_IMM, 1, acc, 0, 0, 0, 1
        form = p["imm"]
        first = o["name"] == "IMM0"
        size, value = x.imm_sz, x.imm
        if form == "imm16_imm8":
            size, value = (2, x.imm & 0xFFFF) if first else (1, x.imm >> 16 & 0xFF)
        elif form == "imm8_imm8":
            size, value = 1, (x.imm if first else x.imm >> 8) & 0xFF
        elif form == "imm8_is4":
            size, value = 1, x.imm & 15
        elif form in ("imm8", "imm16", "imm32") or p["iclass"] == "RORX" or form == "immv" and size < 8:
            value = x.imm & ((1 << 8 * size) - 1)      # XED: UIMM, unsigned
        return OP_IMM, size, acc, 0, 0, 0, value

    def _mem(self, p: Pattern, o: dict[str, Any], acc: int, x: Insn) -> tuple[int, ...]:
        size = 0
        if o["width"] is not None:
            bits = self.widths[o["width"]]["bits"][(x.szs & 3) - 1]
            if "TXT=BCASTSTR" in o["mods"] and not bit(x.ext, 28):
                # XED's width "vv": as much as the disp8 tuple says
                bits = (128 << (x.szs >> 4 & 3)) // {"FULL": 1, "HALF": 2, "QUARTER": 4}[
                    p["disp8_tuple"]]
            elif "TXT=BCASTSTR" in o["mods"]:
                xtype = o["xtype"] or self.widths[o["width"]]["xtype"]
                count, kind = re.match(r"(\d*)(\D+)", xtype).groups()
                bits = int(count or 1) * int(xtype[len(count) + len(kind):])
            size = bits // 8 if bits // 8 < 256 else 0
            if o["width"] == "mprefetch":              # SDM: PREFETCHh m8, CLFLUSH m8
                size = 1
        attr = (x.pfx >> 5 & 7) << 2
        if "TXT=BCASTSTR" in o["mods"] and bit(x.ext, 28):
            attr |= 0x20
        if x.pfx & PFX_67:
            attr |= 0x40
        if p["imm"] == "moffs":
            return OP_MEM, size, acc, attr, 0, 0, x.imm
        asz = "GPR%d" % (8 << (x.szs >> 2 & 3))
        reg = index = 0
        disp = x.disp
        if x.base == 0xFE:
            reg = RIP
            disp += x.len
        elif x.base != 0xFF:
            reg = CLASS[asz] << 8 | x.base
        if x.index != 0xFF:
            icls = asz
            if p["vsib"]:
                icls = p["vsib"].upper()
            index = CLASS[icls] << 8 | x.index & (31 if x.szs >> 6 == 2 else 7)
            attr |= x.scale
        return OP_MEM, size, acc, attr, reg, index, disp

    # detail

    def info(self, p: Pattern, ops: list[tuple[int, ...]], x: Insn) -> bytes:
        rd, wr = collections.Counter(), collections.Counter()
        sets = {k: [0, 0] for k in ("gpr", "vec", "k")}

        def touch(cls: str, num: int, acc: int, group: int = 1) -> None:
            bank = "gpr" if cls.startswith("GPR") or cls in ("Or", "Oe", "Ar") else \
                "vec" if cls in ("XMM", "YMM", "ZMM") else "k" if cls == "K" else None
            if bank is None:
                return
            if cls == "GPR8H":
                num -= 4
            for n in range(num // group * group, num // group * group + group):
                if acc & (R | CR):
                    sets[bank][0] |= 1 << n
                if acc & (W | CW):
                    sets[bank][1] |= 1 << n

        misc = 0
        mode = x.szs >> 6
        name = p["iclass"]
        group = {"MULTISOURCE4": 4, "MULTISOURCE2": 2, "MULTIDEST2": 2}
        multi = {}
        for o in p["operands"]:
            for m in o["mods"]:
                if m in group:
                    multi[o["reg_src"]] = group[m]
        srcs = [o.get("reg_src") for o in p["operands"] if self._shown(p, o)
                and o.get("reg_src") != "evex.aaa"]
        names = {v: k for k, v in CLASS.items()}
        for i, op in enumerate(ops):
            if op[0] == OP_REG:
                touch(names[op[4] >> 8], op[4] & 31, op[2],
                      multi.get(srcs[i] if i < len(srcs) else None, 1))
            elif op[0] == OP_MEM:
                misc |= (MEM_RD if op[2] & (R | CR) else 0) | (MEM_WR if op[2] & (W | CW) else 0)
                if p["category"] == "WIDENOP":
                    continue
                if op[4] and op[4] != RIP:
                    touch("GPR64", op[4] & 31, R)
                if op[5]:
                    touch("ZMM" if p["vsib"] else "GPR64", op[5] & 31, R)
        for o in p["operands"]:
            acc = ACCESS.get(o["rw"], 0)
            if o.get("reg_src") == "evex.aaa":
                if x.ext >> 24 & 7:
                    touch("K", x.ext >> 24 & 7, acc)
                continue
            if self._shown(p, o):
                continue
            if o["kind"] == "mem":
                misc |= (MEM_RD if "r" in o["rw"] else 0) | (MEM_WR if "w" in o["rw"] else 0)
                continue
            what = o.get("reg") or o.get("reg_nt")
            if not what:
                continue
            if what in ("STACKPUSH", "STACKPOP"):
                touch("GPR64", 4, R | W)
                misc |= PUSH | MEM_WR if what == "STACKPUSH" else POP | MEM_RD
                continue
            if what.startswith("A_GPR"):
                continue                               # the listed register
            f = self._fixed(what)
            if f:
                touch(f[0], f[1], acc)
        self._vector_state(p, sets["vec"], 0xFFFF if mode == 2 else 0xFF)
        if p["cpl"] == "0":
            misc |= PRIV
        key = name
        for o in ops:
            if o[0] == OP_REG and o[4] >> 8 in (CLASS["CR"], CLASS["DR"]) and o[2] & W:
                key = "to CR or DR"
        if key in SERIALIZING or key == "to CR or DR":
            misc |= SERIAL
        fl = self._flags(p, x)
        return struct.pack("<9IH2B4B2H", *sets["gpr"], *sets["vec"], *fl[:5],
                           self.isa[p["isa_set"]], CATS.index(self._category(p)),
                           0 if p["cpl"] == "0" else 3, *sets["k"], fl[5], misc,
                           self._prefixes(p, x), 0)

    @staticmethod
    def _vector_state(p: Pattern, vec: list[int], every: int) -> None:
        have = p["attributes"]
        if "XMM_STATE_R" in have or p["iclass"] == "VZEROUPPER":
            vec[0] |= every
        if "XMM_STATE_W" in have or "XMM_STATE_CW" in have:
            vec[1] |= every

    @staticmethod
    def _flags(p: Pattern, x: Insn) -> list[int]:
        """[tested, modified, set, cleared, undefined, x87 byte]"""
        out = [0] * 6
        text = " ".join((p["flags"] or "").lower().split())
        for f, act in SDM_FLAGS.get(
                p["iclass"].replace("_LOCK", ""), {}).items() if text else ():
            text = re.sub(r"\b%s-(mod|u|0|1)\b" % f, "", text) + " %s-%s" % (f, act)
        if p["scc"] is not None:
            for f in SCC_TESTS[p["scc"]].split():
                out[0] |= FLAG_BIT[f]
        if "imm1" in text:
            count = 1
            if x.imm_sz:
                count = x.imm & (63 if x.szs & 3 == 3 else 31)
            if not count:
                return out
            first, rest = text.split(", immx")
            text = first if count == 1 else rest
        for f, act in re.findall(r"([a-z0-9]+)-([a-z0-9]+)", text):
            if re.fullmatch(r"fc\d", f):
                out[5] |= {"mod": 1, "u": 16}[act] << int(f[2])
                continue
            slot = {"tst": 0, "mod": 1, "pop": 1, "ah": 1, "1": 2, "0": 3, "u": 4}[act]
            out[slot] |= FLAG_BIT[f]
        return out

    @staticmethod
    def _category(p: Pattern) -> str:
        name, xcat = p["iclass"], p["category"]
        direct = any(o["kind"] in ("relbr", "farptr", "absbr") for o in p["operands"])
        if name in ("CALL_NEAR", "CALL_FAR"):
            return "CALL"
        if name in ("RET_NEAR", "RET_FAR", "IRET", "IRETD", "IRETQ", "SYSRET", "SYSRET64",
                    "SYSRET_AMD", "SYSEXIT", "RSM", "UIRET", "ERETS", "ERETU", "SEAMRET"):
            return "RET"
        if name in ("JMP", "JMP_FAR", "JMPABS"):
            return "JMP" if direct else "JMP_IND"
        if name in ("LOOP", "LOOPE", "LOOPNE", "XBEGIN") or re.fullmatch(
                r"J(N?[OBZSPL]|N?BE|N?LE|R?CXZ|ECXZ)", name):
            return "JCC"
        if name in ("INT", "INT1", "INT3", "INTO", "BOUND", "UD0", "UD1", "UD2", "UDB"):
            return "INT"
        if name == "NOP" or xcat == "WIDENOP":
            return "NOP"
        if p["cpl"] == "0" or xcat in (
                "SYSTEM", "SYSCALL", "VTX", "SGX", "UINTR", "LKGS", "PCONFIG", "MSRLIST",
                "WRMSRNS", "USER_MSR", "PBNDKB", "HRESET", "SMAP"):
            return "SYSTEM"
        return "OTHER"

    def _prefixes(self, p: Pattern, x: Insn) -> int:
        """Prefixes that keep the row and mean something, for this form."""
        reg = bool(x.flags & 1) and not x.flags & 4
        rows = [q for q in self.patterns[x.form]
                if not q["modrm"] or q["mod"] == "any" or (q["mod"] == "reg") == reg]
        every = self.patterns[x.form]
        attrs = {a for q in rows for a in q["attributes"]}
        comps = [o for q in every for o in q["operands"]]
        names = [o.get("reg_nt") or o.get("reg") or "" for o in comps]
        mem = bool(x.flags & 4)
        implicit = any(o["kind"] == "memcomp" for o in comps)
        out = 0
        if mem or any(n.startswith("FINAL_DSEG") for n in names):
            out |= 0xE0
        if mem or implicit or any(re.match(r"A_GPR|Ar[A-Z]", n) for n in names) or \
                p["iclass"] in ("LOOP", "LOOPE", "LOOPNE"):
            wide = all(q["easz"] in ("not16", "32", "64") for q in rows if q["mode"] != "64")
            if not (x.szs >> 6 == 1 and wide and any(q["mode"] != "64" for q in rows)):
                out |= PFX_67
        if p["space"] != "legacy":
            return out
        if attrs & {"LOCKABLE", "LOCKED"}:
            out |= PFX_LOCK
        if attrs & {"HLE_ACQ_ABLE", "MPX_PREFIX_ABLE"}:
            out |= PFX_F2
        if "HLE_REL_ABLE" in attrs:
            out |= PFX_F3
        if "REP" in attrs:
            out |= PFX_F3
            if re.search(r"CMPS|SCAS", p["iclass"]):
                out |= PFX_F2
        nts = {n for q in every for n in q["misc_nts"]}
        out |= 0x6000 if "BRANCH_HINT" in nts else 0x4000 if "CET_NO_TRACK" in nts else 0
        same = ("mode", "easz", "mod", "reg", "rm", "w", "rep", "feature", "opcode", "lock")
        twin = {(q["osz66"],) + tuple(str(q[k]) for k in same) for q in every}
        free = all(t[0] is None or (1 - t[0],) + t[1:] in twin for t in twin)
        sized = any(re.match(r"V?GPR[vz]_|O[re][A-Z]", n) for n in names) or any(
            o["kind"] in ("mem", "imm", "relbr", "farptr") and o["width"] in ("v", "z", "p", "p2")
            for o in comps)
        if free and sized:
            out |= PFX_66
        if any(q["mode"] in ("any", "64") and q["easz"] != "16" for q in every):
            out |= PFX_REX
            if any(q["rex2"] == "optional" for q in every):
                out |= PFX_REX2
        return out

    # target

    @staticmethod
    def target(p: Pattern, x: Insn, addr: int) -> int:
        end = addr + x.len
        long_mode = x.szs >> 6 == 2
        if p["imm"] in ("rel8", "relz", "rel32"):
            if p["iclass"] == "XBEGIN":
                bits = 64 if long_mode else 32
            elif long_mode and x.imm_sz == 2:
                bits = 16
            else:
                bits = 8 << (x.szs & 3)
            return (end + x.imm) % (1 << bits)
        if x.base == 0xFE:
            return (end + x.disp) % (1 << (8 << (x.szs >> 2 & 3)))
        if p["imm"] in ("moffs", "abs64"):
            return x.imm % (1 << 64)
        return 0


# changing registers and addresses in an encoding

def _prefix_at(x: Insn) -> tuple[str, int]:
    """Kind of the register-extension prefix and the offset of its first
    payload byte (legacy: where a REX goes)."""
    space = x.enc >> 4
    if space == 2:
        return "evex", x.opc_off - 3
    if space == 3:
        return "vex3", x.opc_off - 2
    if space == 1:
        return "vex", x.opc_off
    if x.pfx & PFX_REX2:
        return "rex2", x.opc_off - 1
    esc = {0: 0, 1: 1, 2: 2, 3: 2, 15: 1}[x.enc & 15]
    return "rex", x.opc_off - esc


def vary_regs(rng: random.Random, data: bytes, x: Insn, free_v: bool) -> bytes:
    """The same instruction with other register numbers (the caller checks
    that the row did not change).  ``free_v``: vvvv names a register."""
    d = bytearray(data[:x.len])
    kind, at = _prefix_at(x)
    long_mode = x.szs >> 6 == 2
    if x.flags & 1:
        keep = 0xC0 if rng.random() < 0.7 else 0xF8 if rng.random() < 0.5 else 0xC7
        d[x.modrm_off] = d[x.modrm_off] & keep | rng.randrange(256) & ~keep & 0xFF
        if x.flags & 4 and not x.flags & 2 and d[x.modrm_off] & 7 in (4, 5, 6):
            d[x.modrm_off] = d[x.modrm_off] & 0xF8 | 3      # same length: no SIB
    if kind == "evex":
        if long_mode:
            d[at] = d[at] & 0x07 | rng.randrange(32) << 3
        if free_v:
            d[at + 1] = d[at + 1] & 0xC7 | rng.randrange(8) << 3
            if long_mode:
                d[at + 1] = d[at + 1] & 0xBF | rng.randrange(2) << 6
        if rng.random() < 0.6:
            k = rng.choice((0, 1, 1, 2, 5, 7))
            v4 = rng.choice((8, 8, 8, 0)) if long_mode and free_v else 8
            d[at + 2] = d[at + 2] & 0x70 | k | v4 | (rng.choice((0, 0, 0x80)) if k else 0)
    elif kind == "vex3" or kind == "vex" and d[at - 3:at - 2] == b"\xc4":
        at = x.opc_off - 2
        if long_mode:
            d[at] = d[at] & 0x1F | rng.randrange(8) << 5
        if free_v:
            d[at + 1] = d[at + 1] & 0x87 | rng.randrange(16) << 3
    elif kind == "vex":                                     # C5: R vvvv
        if free_v:
            d[at - 1] = d[at - 1] & 0x87 | rng.randrange(16) << 3
        if long_mode:
            d[at - 1] = d[at - 1] & 0x7F | rng.randrange(2) << 7
        else:
            d[at - 1] |= 0x80
    elif kind == "rex2":
        d[at] = d[at] & 0x88 | rng.randrange(256) & 0x77
    elif long_mode and rng.random() < 0.8:
        rex = 0x40 | bit(x.ext, 23) << 3 | rng.randrange(8)
        m = x.enc & 15
        if m in (0, 1) and rng.random() < 0.35:
            pre = at - 1 if x.pfx & PFX_REX else at
            payload = m << 7 | rng.randrange(8) << 4 | rex & 15
            d[pre:x.opc_off] = bytes((0xD5, payload))
        elif x.pfx & PFX_REX:
            d[at - 1] = rex
        else:
            d[at:at] = bytes((rex,))
    if x.imm_sz == 1 and d[-1:] and rng.random() < 0.8:
        d[-1] = rng.randrange(256)                          # is4, counts, signs
    return bytes(d)


def vary_mem(rng: random.Random, data: bytes, x: Insn) -> bytes:
    """The same instruction with another memory operand."""
    d = bytearray(data[:x.modrm_off])
    imm = data[x.imm_off:x.imm_off + x.imm_sz] if x.imm_sz else b""
    suffix = data[x.len - 1:x.len] if x.enc == 15 else b""
    reg = data[x.modrm_off] & 0x38
    kind, at = _prefix_at(x)
    long_mode = x.szs >> 6 == 2
    if kind == "evex" and long_mode:
        d[at] = d[at] & 0x97 | rng.randrange(16) << 3 & 0x68    # X3 B3 B4
        d[at + 1] = d[at + 1] & 0xFB | rng.randrange(2) << 2    # X4
        if rng.random() < 0.5:
            d[at + 2] ^= 8                                      # V4
    elif kind == "rex" and long_mode and not x.pfx & PFX_REX and rng.random() < 0.6:
        d[at:at] = bytes((0x40 | rng.randrange(8),))
    a67 = bit(x.pfx, 1)
    if rng.random() < 0.25:
        d[0:0] = bytes((0x67,))
        a67 = 1
    if rng.random() < 0.3:
        d[0:0] = bytes((rng.choice((0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65)),))
    a16 = {0: not a67, 1: bool(a67), 2: False}[x.szs >> 6]
    mod, rm = rng.randrange(3), rng.randrange(8)
    body = bytes((mod << 6 | reg | rm,))
    dsz = {0: 0, 1: 1, 2: 2 if a16 else 4}[mod]
    if a16:
        dsz = 2 if mod == 0 and rm == 6 else dsz
    else:
        if rm == 4:
            sib = rng.choice((0x24, 0x25, rng.randrange(256), rng.randrange(256)))
            body += bytes((sib,))
            dsz = 4 if mod == 0 and sib & 7 == 5 else dsz
        elif mod == 0 and rm == 5:
            dsz = 4
    disp = bytes(rng.randrange(256) for _ in range(dsz))
    return bytes(d) + body + disp + imm + suffix


def vary_width(data: bytes, x: Insn) -> list[bytes]:
    """The encoding with every value of L'L, W and EVEX.b, or with 66 and
    REX.W added (the caller keeps those that stay in the row)."""
    body = bytes(data[:x.len])
    kind, at = _prefix_at(x)
    out = []
    if kind == "evex":
        for w, high in ((w, ll << 5 | b << 4) for w in (0, 0x80) for ll in range(4)
                        for b in (0, 1)):
            d = bytearray(body)
            d[at + 1] = d[at + 1] & 0x7F | w
            d[at + 2] = d[at + 2] & 0x8F | high
            out.append(bytes(d))
    elif kind == "vex3" or kind == "vex" and body[at - 3:at - 2] == b"\xc4":
        for v in (0, 4, 0x80, 0x84):
            d = bytearray(body)
            d[x.opc_off - 1] = d[x.opc_off - 1] & 0x7B | v
            out.append(bytes(d))
    elif kind == "vex":
        for v in (0, 4):
            d = bytearray(body)
            d[at - 1] = d[at - 1] & 0xFB | v
            out.append(bytes(d))
    else:
        out = [body, b"\x66" + body]
        if x.szs >> 6 == 2 and kind == "rex" and not x.pfx & PFX_REX:
            out += [o[:at + n] + b"\x48" + o[at + n:] for n, o in enumerate(list(out))]
    return sorted(set(out))


# workers

_MODEL: dec_vectors.Model | None = None
_EXPECT: Expect | None = None


def _init(rows: str, xed: str) -> None:
    global _MODEL, _EXPECT
    with open(rows, encoding="utf-8") as f:
        db = json.load(f)
    with open(xed, encoding="utf-8") as f:
        _EXPECT = Expect(db, json.load(f))
    _MODEL = dec_vectors.Model(db)


def _decode(data: bytes, word: int) -> Insn | None:
    rec = _MODEL.decode(data, word)
    return Insn(*dec_vectors.INSN.unpack(rec.insn)) if rec.dec_ret > 0 else None


PREFIX_BYTES = {PFX_66: 0x66, PFX_67: 0x67, PFX_LOCK: 0xF0, PFX_F3: 0xF3, PFX_F2: 0xF2,
                0xE0: 0x64, 0x2000: 0x2E, 0x4000: 0x3E}


def _promised(data: bytes, word: int, x: Insn, ok: int) -> list[str]:
    """Every prefix in ``ok`` must leave the row alone.  An opposite prefix
    already present (66 with 66 required ...) cannot be tried."""
    bad = []
    for bits, byte in PREFIX_BYTES.items():
        if ok & bits != bits or x.len >= 15 or bits in (PFX_F2, PFX_F3) and \
                x.pfx & (PFX_F2 | PFX_F3) or x.pfx & bits or \
                bits == PFX_67 and (x.enc == 15 or x.len > 10):
            # 67 moves a 3DNow! suffix and may lengthen the displacement
            continue
        y = _decode(bytes((byte,)) + data[:x.len] + bytes(8), word)
        if y is None or y.mnem != x.mnem:
            bad.append("%s mode %#x: prefix %02X is promised but changes the instruction"
                       % (data[:x.len].hex(), word, byte))
    return bad


def record(data: bytes, word: int, x: Insn, addr: int) -> tuple[bytes, list[str]]:
    """-> (vector file record, complaints)."""
    p = _EXPECT.pattern(x)
    ops = _EXPECT.ops(p, x)
    info = _EXPECT.info(p, ops, x)
    out = [struct.pack("<IBBHQQ", word, x.len, len(ops), 0, addr,
                       Expect.target(p, x, addr)), data[:x.len]]
    for kind, size, acc, attr, reg, index, value in ops:
        out.append(struct.pack("<4B2HQ", kind, size, acc, attr, reg, index,
                               value % (1 << 64)))
    out.append(info)
    return b"".join(out), _promised(data, word, x, struct.unpack_from("<H", info, 44)[0])


ADDRS = (0, 0x1000, 0x7FFE, 0xFFFFFFF0, 0x7FF6_1234_5678, 0xFFFF_FFFF_FFFF_FFF0,
         0xFFFF_8000_0000_0000)


def _work(task: tuple[str, int, list[tuple[bytes, int, int]]]) -> tuple[Any, ...]:
    group, part, items = task
    rng = random.Random("%s %d" % (group, part))
    chunks, bad, n = [], [], 0
    forms: collections.Counter[int] = collections.Counter()

    def add(data: bytes, word: int, x: Insn) -> None:
        nonlocal n
        rec, complaints = record(data, word, x, rng.choice(ADDRS))
        chunks.append(rec)
        bad.extend(complaints)
        forms[x.form] += 1
        n += 1

    try:
        for data, word, form in items:
            x = _decode(data, word)
            if x is None:
                if form >= 0:
                    bad.append("%s mode %#x: not decoded" % (data.hex(), word))
                continue
            if group in ("rows", "edge"):
                add(data, word, x)
                continue
            if group == "wide":
                for new in vary_width(data, x):
                    y = _decode(new + tab_check.FILLER, word)
                    if y is not None and y.form == form and y.len == len(new) <= 15:
                        add(new, word, y)
                continue
            if group == "mem" and not (x.flags & 1 and x.flags & 4):
                continue
            tries = 0
            got = 0
            free_v = not _EXPECT.pattern(x)["vvvv_1111"]
            while got < 6 and tries < 24:
                tries += 1
                new = vary_regs(rng, data, x, free_v) if group == "regs" else \
                    vary_mem(rng, data, x)
                y = _decode(new + tab_check.FILLER, word)
                if y is not None and y.form == form and y.len == len(new):
                    add(new, word, y)
                    got += 1
    except VectorError as e:
        bad.append("%s: %s" % (group, e))
    except Exception as e:                 # a crash is a failure, not a hang
        bad.append("%s: crash %s: %r" % (group, type(e).__name__, e))
    return group, part, b"".join(chunks), n, bad, forms


EDGE = """2:88e0 2:4088e0 2:8a6424f0 2:4188e4 2:d50088e0 2:62f47c0800e0 1:88e0 0:88e0
2:0fb6f4 2:400fb6f4 2:660fb6c4 2:86e0 2:f6e4 2:b480 2:41b480 2:c0e403 2:0f94c4 2:400f94c4
2:480fc7f0 2:a01122334455667788 2:67a111223344 2:64a01122334455667788 1:a011223344 0:a01122
2:48a31122334455667788 1:66a311223344 2:6548a11122334455667788 1:67a01122
1:9a112233445566 1:669a11223344 0:9a11223344 0:669a112233445566 1:ea112233445566
2:e8fcffffff 2:ebfe 2:7480 2:0f8480000000 2:66e800000000 1:66e80080 1:e8fcffffff 0:e8fcff
0:66e8fcffffff 0:ebfe 1:66ebfe 1:66e2fe 2:e2fe 2:67e2fe 2:e3fe 2:67e3fe 1:67e3fe 2:66ebfe
102:66e80080 102:66ebfe 102:660f84fcff 2:c7f800000080 2:66c7f80080 1:66c7f80080 0:c7f80080
2:d500a11122334455667788 2:48ff2500000080 2:488b05f0ffffff 2:67488b05f0ffffff 2:67488d05f0ffffff
2:c8112233 1:c8f0ff80 2:c2f0ff 2:caf0ff 2:cd80 2:6a80 2:68ffffff80 2:4883c080 2:83c080 2:0480
2:3c80 2:a880 2:b080 2:b8ffffff80 2:48b81122334455667788 2:66b880ff 2:c7c080808080
2:48c7c080808080 2:0fbae0ff 2:e480 2:e680 2:0fc6c180 2:d1e0 2:d0e4 2:d3e0 2:c1e000 2:c1e001
2:c1e020 2:c1e021 2:48c1e020 2:48c1e041 2:c0c801 2:c0d008 2:0fa4c800 2:62f47c0cc1e001
2:62f47c0cc1e005 2:62f47c08c1e000 2:62f47c18c1e001 2:660f78c01122 2:f20f78c11122 2:c4e37148c225
2:c4e3f148c225 1:c4e37148c2f5 2:c4e3714ac2f5 1:c4e3714ac2f5 2:c4e27992048d00000000
2:62f27d49920c887f 2:62d27d4190548880 2:62f27d4190a48880000000 2:62f2fd49a20c88 2:0f20c0
2:440f20c0 2:0f22d8 1:0f22d8 2:0f23f8 2:8ed8 2:8cd8 2:668cd8 2:488cd8 2:8c18 2:8e18 2:d8c1
2:dcc1 2:dec1 2:d9c9 2:dac1 2:dbf1 2:dff1 2:dfe0 2:9bdfe0 2:d9ee 2:db28 2:db38 2:d930 2:66d930
2:dd30 2:0fae00 2:480fae00 2:0fae08 2:0fae20 2:0fae28 2:f30f1ef8 2:f3480f1ec8 2:f30f1efa
2:f390 2:90 2:4190 2:4890 2:6690 2:0f1f00 2:0f1f440000 2:0f0d08 2:0f18c0 2:0f19c0 2:0f1ac0
2:0f1a00 2:0f1b00 1002:0f1a00 1002:0f1b00 1002:f30f1b00 1002:660f1ac1 1002:f20f1a00 1002:f20f1ac0
2:f3a4 2:f2a6 2:f3a6 2:a6 2:67a4 2:64a4 2:ac 2:f3ab 2:f348ab 2:6c 2:f36c 2:6e 2:d7 2:c9 2:c3
2:cb 2:cf 2:48cf 1:60 1:61 1:6660 2:0fa2 2:0f05 2:0f07 2:480f07 2:0f34 2:0f35 2:0f31 2:0f01f9
2:0f32 2:0f30 2:0fc708 2:480fc708 2:f0480fc708 2:0fb10b 2:480fb1cb 2:f30fbdc1 2:ff10 2:ffd0
2:ff20 2:3effe0 2:ff18 2:ff28 2:48ff18 2:66ff18 1:c500 1:c400 2:0fb200 1:62080000 1:6200 2:8d0424
2:678d0424 2:668d4500 2:f0830001 2:f2f0830001 2:c5f877 2:c5fc77 1:c5f877 2:62f4fc1801cb
2:62f4fc1c01cb 2:62f4fc0801cb 2:62f47c1840c1 2:62f4fc0840c1 2:62f4fc0c40c1 2:62f4fc1c40c1
2:62f4840238c8 2:62f4840a39c8 2:62f4c40238c8 2:62f47c18ffc0 2:62f4641801c8 
2:62f17c4958c1 2:62f17cc958c1 2:62f17c4911c1 2:62f17c491100 2:62f17cd95800 2:62f1fdd95800
2:62f17c1958c1 2:62f17e1858c1 2:62f27d4966c1 2:62f1754966c1 2:62f1754976c1
2:62f2774868c1 2:62f25f489a00 2:62a17c4058c1
2:62f37d4925c103 2:62f37d49390002 2:62f27d498a00 2:62f27dc98ac1
2:0f0fc1b4 2:0f0f00b4 2:c4e2f9f7c1 2:c4e2f3f6c1 2:c4e27149049a 
2:c4e27b4b0c98 2:8fe97801c8 2:8fe878c0c105 2:0f01d0 2:0fc7f0 2:660f38f800
2:67660f38f800 1:660f38f800 1:67660f38f800 2:f30fae30 2:0f01c8 2:670f01c8 2:0f00d8 2:0f00c0
2:660f00c0 2:480f00c0 2:0f01e0 2:0f0130 2:0f0110 1:0f0110 2:0f0118 2:0f0138 2:0f01f8
2:0f7ec0 2:480f7ec0 2:f30f7ec0 2:660fd6c0 2:0f7e00 2:480f7e00 2:0fd7c1 2:660fd7c1 2:440fd7c1
2:c5f8ae10 2:0fc300 2:480fc300 2:660f3a14c001 2:660f3a140001 2:660f3a16c001 2:66480f3a16c001
2:0fc4c001 2:0fc40001 2:660f3a17c001 2:f20f38f0c1 2:f2480f38f0c1 2:66f20f38f1c1 2:0f38f000
2:0fc8 2:490fc9 2:0fcf""".split()


def edge_items() -> list[tuple[bytes, int, int]]:
    out = []
    for item in EDGE:
        word, code = item.split(":")
        out.append((bytes.fromhex(code), int(word, 16), 0))
    return out


def sdm_records() -> tuple[bytes, int, list[str]]:
    import ops_sdm
    return ops_sdm.records()


def build(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(args.rows, encoding="utf-8") as f:
        db = json.load(f)
    vectors, want = tab_check.row_vectors(db)
    size = 200
    tasks = [(group, n, vectors[i:i + size])
             for group in ("rows", "regs", "mem", "wide")
             for n, i in enumerate(range(0, len(vectors), size))]
    tasks.append(("edge", 0, edge_items()))
    parts: collections.defaultdict[str, dict[int, bytes]] = collections.defaultdict(dict)
    counts: collections.Counter[str] = collections.Counter()
    forms: collections.defaultdict[str, collections.Counter[int]] = \
        collections.defaultdict(collections.Counter)
    bad: list[str] = []
    with multiprocessing.Pool(args.jobs, _init, (args.rows, args.xed)) as pool:
        for group, part, blob, n, b, seen in pool.imap_unordered(_work, tasks):
            parts[group][part] = blob
            counts[group] += n
            forms[group].update(seen)
            bad += b
    blob, counts["sdm"], b = sdm_records()
    parts["sdm"][0] = blob
    bad += b
    for group in GROUPS:
        with open(out_dir / (group + ".bin"), "wb") as out:
            for n in sorted(parts[group]):
                out.write(parts[group][n])
        print("%-5s %8d vectors, %d rows" % (group, counts[group], len(forms[group])))
    missing = {f for f, _ in want} - set(forms["rows"])
    if missing:
        bad.append("rows without a vector: %s" % sorted(missing)[:20])
    print("ops_vectors: %d vectors in %s, %.0f s" % (
        sum(counts.values()), os.path.relpath(args.out), time.perf_counter() - t0))
    for line in bad[:40]:
        print("PROBLEM " + line)
    if bad:
        print("ops_vectors: FAILED, %d problems" % len(bad))
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--xed", default=str(ROOT / "build" / "xed_patterns.json"))
    ap.add_argument("--out", default=str(ROOT / "build" / "ops_vectors"))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = ap.parse_args(argv)
    try:
        return build(args)
    except (OSError, VectorError) as e:
        print("ops_vectors: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
