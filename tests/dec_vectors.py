#!/usr/bin/env python3
"""Test vectors for dz_len and dz_decode (tests/dec_test.c reads them).

    python -I tests/dec_vectors.py [--header dizam.h] [--rows build/rows.json]
                                   [--out build/dec_vectors] [--jobs N]
                                   [--quick]

Writes one file per group under ``--out``:

  rows    every reachable (row, mode) encoding (tab_check's test (a))
  edge    the cases of PLAN.md 7.6 and tab_check's EDGE list, plus the
          structure cases written below
  flags   the row encodings again under each DZ_F_* flag, one at a time
  mem     the row encodings with every addressing form put into ModRM
  trunc   every proper prefix of the row encodings
  sweep   a strided sample of tab_check's exhaustive enumeration (b)
  rand16 / rand32 / rand64   random prefix-heavy strings

Where the expected values come from
-----------------------------------
``Model`` below is the oracle.  Its structure half (prefixes, the row, the
shape, the length) is the algorithm of tools/dz_refdec.py, which works from
rows.json only and never reads the emitted tables.  Its field half computes
every member of struct dz_insn from the definitions of README.md section 5
and PLAN.md sections 5.2 / 5.3, with plain arithmetic on named bits: no
table of dizam.h and no line of its C is used.  For every vector the
model's (ret, len, row, mnem, pfx) is compared with tools/dz_refdec.py and
with the table-driven decoder of tests/tab_check.py (which runs the fast
and the slow path and compares them); a disagreement fails this script.

File format (little-endian), one record per vector:

  u32 mode word | u8 avail | i8 dz_len result | i8 dz_decode result | u8 0
  | avail bytes | the 48 bytes of struct dz_insn dz_decode must leave
"""
from __future__ import annotations

import argparse
import collections
import json
import multiprocessing
import os
import random
import struct
import sys
import time
import zlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import dz_refdec   # noqa: E402
import tab_check   # noqa: E402

E_TRUNC, E_INVALID, E_LONG = -1, -2, -3
F_AMD, F_STRICT, F_LAX, F_KNC, F_MPX, F_NO_APX = (
    0x100, 0x200, 0x400, 0x800, 0x1000, 0x2000)
F_NO_CET, F_NO_HINTS, F_NO_ABM, F_DOC_ONLY = 0x4000, 0x8000, 0x10000, 0x20000
ALL_FLAGS = (F_AMD, F_STRICT, F_LAX, F_KNC, F_MPX, F_NO_APX, F_NO_CET,
             F_NO_HINTS, F_NO_ABM, F_DOC_ONLY)
FILLER = tab_check.FILLER
GROUPS = ("rows", "edge", "flags", "mem", "trunc", "sweep",
          "rand16", "rand32", "rand64")

# insn.flags
IF_MODRM, IF_SIB, IF_MEM, IF_RIPREL, IF_REL, IF_VSIB, IF_BCST = (
    1, 2, 4, 8, 16, 32, 64)

# XED's operand-size nonterminals (datafiles/xed-eOSZ.txt), transcribed:
# name -> {(mode, has 66, W): operand size in bits}.  A missing key leaves
# the size alone.  OSZ_NONTERM is the starting point.
_M = (0, 1, 2)


def _osz_table(rule: Callable[[int, int, int], Any]) -> dict[tuple[int, int, int], Any]:
    return {(m, p, w): rule(m, p, w) for m in _M for p in (0, 1) for w in (0, 1)
            if (m == 2 or w == 0) and rule(m, p, w)}


OSZ_NONTERM = _osz_table(lambda m, p, w: (
    (32 if p else 16) if m == 0 else (16 if p else 32) if m == 1
    else 64 if w else 16 if p else 32))
OSZ_NT = {
    "DF64": _osz_table(lambda m, p, w: m == 2 and (16 if p and not w else 64)),
    "REFINING66": _osz_table(lambda m, p, w: (
        16 if m == 0 else 32 if m == 1 else None if w else 32)),
    "IGNORE66": _osz_table(lambda m, p, w: (
        16 if m == 0 else 32 if m == 1 else 64 if w else 32)),
    "IMMUNE66": _osz_table(lambda m, p, w: 64 if m == 2 and w else 32),
    "CR_WIDTH": _osz_table(lambda m, p, w: 64 if m == 2 else 32),
    "IMMUNE66_LOOP64": _osz_table(lambda m, p, w: m == 2 and 64),
    "IMMUNE_REXW": _osz_table(lambda m, p, w: m == 2 and (
        16 if p and not w else 32)),
    "FORCE64": _osz_table(lambda m, p, w: m == 2 and 64),
}
# later nonterminals win; this is the order XED's patterns list them in
OSZ_ORDER = ("REFINING66", "IGNORE66", "IMMUNE66", "IMMUNE_REXW", "DF64",
             "IMMUNE66_LOOP64", "FORCE64", "CR_WIDTH")


def disp8_n(name: str, esize: int, vl: int, bcst: int) -> int:
    """XED's NELEM_* tables: bytes one disp8 unit stands for.
    N = NELEM * ELEMENT_SIZE / 8 (datafiles/avx512f/avx512-disp8.txt)."""
    ebytes = esize // 8
    if name in ("FULL", "HALF", "QUARTER"):
        if bcst:
            return ebytes                              # NELEM = 1
        return vl // 8 // {"FULL": 1, "HALF": 2, "QUARTER": 4}[name]
    if name in ("FULLMEM", "HALFMEM", "QUARTERMEM", "EIGHTHMEM"):
        return vl // 8 // {"FULLMEM": 1, "HALFMEM": 2, "QUARTERMEM": 4,
                           "EIGHTHMEM": 8}[name]
    if name == "MEM128":                               # ELEMENT_SIZE=64 NELEM=2
        return 16
    if name == "MOVDDUP":                              # NELEM 1 / 4 / 8 of 64 bits
        return {128: 8, 256: 32, 512: 64}[vl]
    nelem = {"ONE": 1, "TUPLE2": 2, "TUPLE4": 4, "TUPLE8": 8, "TUPLE1_4X": 4}[name]
    return nelem * ebytes


def prop(table: dict[str, Any], st: dict[str, int]) -> Any:
    """Value of a rows.json property table in state ``st`` (name -> value)."""
    if "is" in table:
        return table["is"]
    for cond, value in table["cases"]:
        if all(st[v] in vals for v, vals in cond.items()):
            return value
    raise KeyError("no case of %r for %r" % (table, st))


def s64(v: int) -> int:
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def sext(v: int, nbytes: int) -> int:
    bits = 8 * nbytes
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


INSN = struct.Struct("<8B2H4BIH2B8Bqq")
assert INSN.size == 48
Rec = collections.namedtuple("Rec", "len_ret dec_ret insn res")


def fail_insn(err: int) -> bytes:
    return INSN.pack(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0,
                     0, 0, 0xFF, 0xFF, 0, 0, err, 0, 0, 0)


class Model:
    """The oracle: reference structure, then every field of struct dz_insn."""

    def __init__(self, db: dict[str, Any]) -> None:
        self.ref = dz_refdec.RefDec(db)
        self.rows = {r["form"]: r for r in db["rows"]}
        self.varnames = self.ref.vars

    def decode(self, data: bytes, word: int) -> Rec:
        """-> Rec(dz_len result, dz_decode result, 48 bytes, Result)."""
        ref = self.ref
        mode, flags = word & 3, word & ~3
        avail = len(data)
        Result = dz_refdec.Result

        def fail(ret: int, err: int) -> Rec:
            return Rec(ret, ret, fail_insn(err), Result(ret, 0, err, 0, 0))

        def invalid(used: int, err: int) -> Rec:
            if used > avail:
                return fail(E_TRUNC, 1)
            return fail(E_INVALID, err)

        if not avail:
            return fail(E_TRUNC, 1)
        buf = bytes(data) + bytes(24)
        m64 = mode == 2

        # prefixes (dz_refdec rule 1)
        i = 0
        pfx = 0
        rex = None
        while True:
            if i >= 15:
                return fail(E_TRUNC, 1) if avail < 15 else fail(E_LONG, 2)
            b = buf[i]
            if b in dz_refdec.PREFIXES:
                rex = None
                if b == 0x66:
                    pfx |= 1
                elif b == 0x67:
                    pfx |= 2
                elif b == 0xF0:
                    pfx |= 4
                elif b == 0xF2:
                    pfx = (pfx & ~8) | 16
                elif b == 0xF3:
                    pfx = (pfx & ~16) | 8
                else:
                    if not (m64 and b < 0x64):
                        pfx = (pfx & ~0xE0) | dz_refdec.SEGMENT[b] << 5
                    if b == 0x2E:
                        pfx |= 0x2000
                    if b == 0x3E:
                        pfx |= 0x4000
            elif m64 and 0x40 <= b <= 0x4F:
                rex = b
            else:
                break
            i += 1

        # REX, REX2, VEX, EVEX, XOP (rule 2), bit by bit
        space, mapno = "legacy", 0
        W = R3 = X3 = B3 = R4 = X4 = B4 = V4 = 0
        vvvv = pp = LL = bb = aaa = z = 0
        rex2 = 0
        nxt = buf[i + 1]
        if m64 and b == 0xD5:
            if rex is not None:
                return invalid(i + 1, 3)
            if flags & F_NO_APX:
                return invalid(i + 1, 6)
            rex2, mapno = 1, nxt >> 7
            R4, X4, B4 = nxt >> 6 & 1, nxt >> 5 & 1, nxt >> 4 & 1
            W, R3, X3, B3 = nxt >> 3 & 1, nxt >> 2 & 1, nxt >> 1 & 1, nxt & 1
            pfx |= 0x200
            i += 2
            op = buf[i]
            if mapno == 0 and (op in dz_refdec.PREFIXES or 0x40 <= op <= 0x4F
                               or op in (0x0F, 0xC4, 0xC5, 0x62, 0xD5)):
                return invalid(i + 1, 3)
            if mapno == 1 and op in (0x38, 0x3A, 0x0F):
                return invalid(i + 1, 3)
        elif b in (0xC4, 0xC5, 0x62) and (m64 or nxt & 0xC0 == 0xC0):
            if rex is not None:
                return invalid(i + 1, 3)
            if b == 0xC5:
                space, mapno = "vex", 1
                R3 = ~nxt >> 7 & 1
                vvvv, LL, pp = ~nxt >> 3 & 15, nxt >> 2 & 1, nxt & 3
                pfx |= 0x400
                i += 2
            elif b == 0xC4:
                p1 = buf[i + 2]
                space, mapno = "vex", nxt & 31
                R3, X3, B3 = ~nxt >> 7 & 1, ~nxt >> 6 & 1, ~nxt >> 5 & 1
                W, vvvv, LL, pp = p1 >> 7, ~p1 >> 3 & 15, p1 >> 2 & 1, p1 & 3
                pfx |= 0x400
                i += 3
            else:
                p1, p2 = buf[i + 2], buf[i + 3]
                space, mapno = "evex", nxt & 7
                R3, X3, B3 = ~nxt >> 7 & 1, ~nxt >> 6 & 1, ~nxt >> 5 & 1
                R4, B4 = ~nxt >> 4 & 1, nxt >> 3 & 1
                W, vvvv, X4, pp = p1 >> 7, ~p1 >> 3 & 15, ~p1 >> 2 & 1, p1 & 3
                z, LL, bb, V4, aaa = (p2 >> 7, p2 >> 5 & 3, p2 >> 4 & 1,
                                      ~p2 >> 3 & 1, p2 & 7)
                pfx |= 0x800
                i += 4
            if not m64:                    # PLAN 5.3, outside 64-bit mode
                B3 = B4 = R4 = 0
                vvvv &= 7
            op = buf[i]
            if (space, mapno) not in ref.maps:
                return invalid(i + 1, 3)
        elif b == 0x8F and nxt & 0x1F >= 8:
            if rex is not None:
                return invalid(i + 2, 3)
            p1 = buf[i + 2]
            space, mapno = "xop", nxt & 31
            R3, X3, B3 = ~nxt >> 7 & 1, ~nxt >> 6 & 1, ~nxt >> 5 & 1
            W, vvvv, LL, pp = p1 >> 7, ~p1 >> 3 & 15, p1 >> 2 & 1, p1 & 3
            if not m64:
                R3 = X3 = B3 = 0
                vvvv &= 7
            pfx |= 0x1000
            i += 3
            op = buf[i]
            if (space, mapno) not in ref.maps:
                return invalid(i + 1, 3)
        else:
            op = b
            if rex is not None:
                W, R3, X3, B3 = rex >> 3 & 1, rex >> 2 & 1, rex >> 1 & 1, rex & 1
                pfx |= 0x100
            if op == 0x0F:
                i += 1
                op = buf[i]
                mapno = 1
                if op == 0x38 or op == 0x3A:
                    mapno = 2 if op == 0x38 else 3
                    i += 1
                    op = buf[i]
                elif op == 0x0F:
                    mapno = 15
        legacy = space == "legacy"
        if legacy:                         # mandatory prefix: F3, F2, then 66
            pp = 2 if pfx & 8 else 3 if pfx & 16 else pfx & 1

        # state, row, shape, length (rules 3 and 4)
        a67 = pfx >> 1 & 1
        a16 = (mode == 0) != bool(a67) and not m64
        mo = i + 1
        modrm = buf[mo]
        mod, regf, rmf = modrm >> 6, modrm >> 3 & 7, modrm & 7
        if mapno == 15:
            op = buf[mo + dz_refdec.modrm_len(modrm, buf[mo + 1], a16)]
        p66 = pfx & 1
        rep = 3 if pfx & 8 else 2 if pfx & 16 else 0
        if legacy:
            st = (mode * 2 + a67, mod, regf, rmf, W, p66, rep, rex2, B3, B4,
                  pfx >> 2 & 1, 0, 0, 0, 0, 0, 1, 1)
        else:                              # u and v4 as they are on the wire
            st = (mode * 2 + a67, mod, regf, rmf, W, p66, rep, 0, 0, 0,
                  pfx >> 2 & 1, pp, LL, bb, aaa, z,
                  (X4 ^ 1) if space == "evex" else 1,
                  (V4 ^ 1) if space == "evex" else 1)
        if space == "evex" and not m64:
            # the wire value of V4 is kept (PLAN 5.3); dz_refdec reads it raw
            pass
        st = st + ref.features(flags)
        cell = (space, mapno, op)
        rows = ref.cells.get(cell, ())
        row = ref._match(rows, op, st)
        if row is not None:
            shape = row.shape(mode)
        elif mapno == 15:
            shape = dz_refdec.Shape(True, 0, "3dnow")
        else:
            shape = ref._cell_shape(cell, mode, st)
            if not isinstance(shape, dz_refdec.Shape):
                return invalid(i + 1, shape)
        one_byte = shape.special == "one-byte"
        has_modrm = bool(shape.modrm)
        has_sib = has_modrm and not one_byte and not a16 and mod != 3 and rmf == 4
        sib = buf[mo + 1] if has_sib else 0
        if not has_modrm or one_byte or mod == 3:
            dsz = 0
        elif a16:
            dsz = 2 if (mod == 0 and rmf == 6) else (0, 1, 2)[mod]
        elif mod == 0:
            dsz = 4 if (rmf == 5 or (has_sib and sib & 7 == 5)) else 0
        else:
            dsz = (0, 1, 4)[mod]
        o66 = p66 if legacy else int(pp == 1)
        isz = dz_refdec.imm_len(shape.imm, mode, o66, W and m64, a67,
                                flags & F_AMD)
        disp_off = mo + has_modrm + has_sib
        imm_off = disp_off + dsz
        n = imm_off + isz + (shape.special == "3dnow")
        if n > 15:
            return fail(E_TRUNC, 1) if avail < 15 else fail(E_LONG, 2)
        if n > avail:
            return fail(E_TRUNC, 1)

        # identification (rule 4)
        mnem = form = err = 0
        j = None
        if row is None:
            err = ref._error(cell, rows, st) if rows else 3
        else:
            form = row.form
            j = self.rows[form]
            mnem = row.mnem
            if row.cc == "opcode":
                mnem += op & 15
            elif row.cc == "scc":
                mnem += (V4 ^ 1) << 3 | aaa
        res = Result(n if row is not None else E_INVALID, n,
                     form if row is not None else err, mnem, pfx)

        # the row's attributes in this state
        sv = dict(zip(self.varnames, st))
        kind = None
        osz_nts = ()
        tup = (None, None)
        rel = vsib = 0
        if j is not None:
            props = j["props"]
            kind = prop(props["evex_kind"], sv)
            if kind == "apx" and j["mnemonic"].startswith(("PUSH2", "POP2")):
                kind = "push2"
            osz_nts = prop(props["osz_nts"], sv)
            tup = prop(props["tuple"], sv)
            rel = int(prop(props["imm"], sv) in ("rel8", "relz", "rel32"))
            # a row is a VSIB row as a whole (its memory forms are)
            vt = props["vsib"]
            vsib = int(any(v is not None for v in
                           ([vt["is"]] if "is" in vt else
                            [c[1] for c in vt["cases"]])))

        # sizes
        # the operand-size prefix: 66 for legacy opcodes, pp = 66 for the
        # EVEX forms of legacy instructions (APX map 4)
        osz66 = p66 if legacy else int(kind in ("apx", "scc", "push2") and pp == 1)
        key = (mode, osz66, W if m64 else 0)
        osz = OSZ_NONTERM[key]
        for name in OSZ_ORDER:
            if name in osz_nts:
                osz = OSZ_NT[name].get(key, osz)
        asz = (32 if a67 else 16) if mode == 0 else (16 if a67 else 32) \
            if mode == 1 else (32 if a67 else 64)
        vl_code = min(LL, 2)
        if kind == "avx512" and bb and mod == 3:
            vl_code = 2                    # rounding / SAE: L'L is not a length
        if j is not None and prop(j["props"]["lig"], sv):
            vl_code = 0                    # scalar: the length is ignored
        szs = {16: 1, 32: 2, 64: 3}[osz] | {16: 1, 32: 2, 64: 3}[asz] << 2 \
            | vl_code << 4 | mode << 6

        # ext (PLAN 5.3)
        ext = (mapno & 7) << 8 | B4 << 11 | R4 << 12 | B3 << 13 | X3 << 14 \
            | R3 << 15 | pp << 16 | X4 << 18 | vvvv << 19 | W << 23 \
            | aaa << 24 | V4 << 27 | bb << 28 | LL << 29 | z << 31

        # ModRM, memory operand
        fl = 0
        reg_n = rm_n = scale = 0
        base = index = seg = 0xFF
        mem = has_modrm and not one_byte and mod != 3
        if has_modrm:
            fl |= IF_MODRM
            reg_n = regf | R3 << 3 | R4 << 4
            rm_n = rmf | B3 << 3 | B4 << 4
        if has_sib:
            fl |= IF_SIB
        if mem:
            if a16:
                base = (3, 3, 5, 5, 6, 7, 5, 3)[rmf]
                index = (6, 7, 6, 7, 0xFF, 0xFF, 0xFF, 0xFF)[rmf]
                if mod == 0 and rmf == 6:
                    base = 0xFF
            elif has_sib:
                base = (sib & 7) | B3 << 3 | B4 << 4
                if mod == 0 and sib & 7 == 5:
                    base = 0xFF
                index = (sib >> 3 & 7) | X3 << 3 | (V4 if vsib else X4) << 4
                if index == 4 and not vsib:
                    index = 0xFF
                scale = sib >> 6
            else:
                base = rm_n
                if mod == 0 and rmf == 5:
                    base = 0xFE if m64 else 0xFF
                    if m64:
                        fl |= IF_RIPREL
            if vsib and has_sib:
                fl |= IF_VSIB
            if kind == "avx512" and bb:
                fl |= IF_BCST
        imm_cls = shape.imm
        if shape.special == "3dnow":
            imm_cls = 0
        if mem or imm_cls == 7:
            fl |= IF_MEM
            if pfx >> 5 & 7:
                seg = (pfx >> 5 & 7) - 1
            else:
                seg = 2 if base in (4, 5) else 3
        if rel:
            fl |= IF_REL
        vreg = 0 if kind == "scc" else vvvv | V4 << 4

        # displacement
        disp = 0
        if dsz:
            disp = sext(int.from_bytes(buf[disp_off:disp_off + dsz], "little"), dsz)
            if dsz == 1 and tup[0] is not None:
                disp *= disp8_n(tup[0], tup[1], 128 << min(LL, 2), bb)

        # immediate
        raw = int.from_bytes(buf[imm_off:imm_off + isz], "little")
        if shape.special == "3dnow":
            isz = 0
            imm = 0
        elif imm_cls in (13, 14):
            imm_cls = (1 if imm_cls == 13 else 3) if isz else 0
            imm = sext(raw, isz) if isz else 0
        elif imm_cls in (1, 2, 3, 4, 8, 9, 12):
            imm = sext(raw, isz)
        elif imm_cls == 6:                 # offset | selector << 32
            imm = (raw & ((1 << 8 * (isz - 2)) - 1)) | (raw >> 8 * (isz - 2)) << 32
        else:                              # none, enter, moffs, ib+ib, abs64
            imm = raw

        insn = INSN.pack(
            n, i, mo, disp_off, imm_off, dsz, isz,
            {"legacy": 0, "vex": 1, "evex": 2, "xop": 3}[space] << 4 | mapno,
            mnem, form, op, modrm if has_modrm else 0, sib, szs, ext, pfx,
            seg, fl, reg_n, rm_n, base, index, scale, vreg, err, imm_cls,
            s64(disp), s64(imm))
        dec_ret = n if (row is not None or flags & F_LAX) else E_INVALID
        return Rec(n, dec_ret, insn, res)


# vector sets

EXTRA_EDGE = [
    # (hex, mode word): structure cases beyond tab_check's EDGE list
    ("", 2), ("66", 2), ("f0", 0), ("48", 2), ("d5", 2), ("8f", 1), ("c5", 2),
    ("67e8", 1), ("f2f30f10c1", 2), ("f3f20f10c1", 2), ("2e3e26368b00", 1),
    ("2e3e26368b00", 2), ("64658b00", 2), ("65648b00", 0),
    ("9a112233445566", 1), ("669a11223344", 1), ("9a11223344", 0),
    ("ea112233445566", 1), ("c811223344", 2), ("66c811223344", 1),
    ("48b81122334455667788", 2), ("b811223344", 2), ("66b81122", 2),
    ("a01122334455667788", 2), ("67a011223344", 2), ("a01122", 0),
    ("67a011223344", 0), ("a3112233", 1), ("26a3112233", 1),
    ("e8fcffffff", 2), ("ebfe", 2), ("0f84fcffffff", 2), ("660f84fcff", 1),
    ("7f80", 0), ("e380", 2), ("c7f811223344", 2),
    ("8b0425f0ffffff", 2), ("8b05f0ffffff", 2), ("678b05f0ffffff", 2),
    ("8b05f0ffffff", 1), ("8b442480", 2), ("8b84e480ffffff", 2),
    ("428b04a5f0ffffff", 2), ("438b44e580", 2), ("8b4580", 2), ("8b06f0ff", 0),
    ("8b42f0", 0), ("8b8380ff", 0), ("678b0424", 0), ("678b00", 1),
    ("368b00", 1), ("8b4500", 1), ("8b0424", 1), ("8b042c", 1), ("8b6c2408", 1),
    ("f6001f", 2), ("f6081f", 2), ("f610", 2), ("f70011223344", 2),
    ("66f7001122", 2), ("f718", 2), ("48f70011223344", 2),
    ("62f17c4858487f", 2), ("62f17c5858487f", 2), ("62f1fd4858487f", 2),
    ("62f17c2858487f", 2), ("62f17c0858487f", 2), ("62f1fd5858487f", 2),
    ("62f17e0810487f", 2), ("62f1ff0810487f", 2), ("62f17c1858c1", 2),
    ("62f17c7858c1", 2), ("62f27d49920c887f", 2), ("62f2fd4190548880", 2),
    ("62d27d4190548880", 2), ("62f17c0858487f", 1), ("62f17c4858c1", 0),
    ("c4e27992048d00000000", 2), ("c4a279920c05f0ffffff", 2),
    ("62f4fc0c01c8", 2), ("62f47c1801c8", 2), ("62f47d0801c8", 2),
    ("62f4840238c8", 2), ("62f4c40238c8", 2), ("62f4c40a38c8", 2),
    ("62f47c0238c8", 2), ("62f47c1840c1", 2), ("62f4fc0c8800", 2),
    ("62f47c18ffc0", 2), ("62f47c1850", 2), ("d5184889c8", 2), ("d54089c8", 2),
    ("d5ff89c8", 2), ("d5808ac8", 2), ("d5800f", 2), ("d500d5", 2),
    ("d5ffb81122334455667788", 2), ("d500a11122334455667788", 2),
    ("d508a11122334455667788", 2), ("f0d500a11122334455667788", 2),
    ("8fe878c0c105", 2), ("8fe97801c8", 2), ("8fe878c0c105", 1),
    ("8fea78100011223344", 2), ("8f00", 1), ("8f4424fc", 2),
    ("c5fc58c1", 2), ("c4c17c58c1", 2), ("c4417c58c1", 2), ("c4e3fd00c105", 2),
    ("c4e17c58c1", 1), ("c5f858c1", 1), ("c50424", 1), ("620424", 1),
    ("0f0fc10d", 1), ("0f0f440880b4", 2), ("670f0f4480b4", 1),
    ("0f0f84c800ffffffb4", 2), ("0f0fc1", 2), ("0f20c0", 1), ("0f2305", 2),
    ("440f20c0", 2), ("f00f20c0", 1), ("0f78c1", 1), ("f20f78c11122", 2),
    ("f30f78c1", 2), ("66f20f78c11122", 2), ("66f30f78c11122", 2),
    ("0fff00", 2), ("0fff00", 2 | F_AMD), ("0fff0425f0ffffff", 2),
    ("0f1f440000", 2), ("660f1f840000000000", 2), ("0f01c8", 2), ("0f01f8", 2),
    ("0f01f8", 1), ("cc", 0), ("f1", 2), ("f4", 1), ("c3", 2), ("c21122", 2),
    ("cb", 2), ("48cb", 2), ("cf", 2), ("48cf", 2), ("e80000", 0),
    ("66e800000000", 0), ("6a80", 2), ("6811223344", 2), ("666a80", 2),
    ("50", 2), ("4150", 2), ("6650", 2), ("ff30", 2), ("ffd0", 2), ("66ffd0", 2),
    ("ff2511223344", 2), ("ff18", 2), ("ff38", 2), ("0fb6c0", 2), ("480fbec0", 2),
    ("660fc7f0", 2), ("f30fc7f0", 2), ("0fc708", 2), ("480fc708", 2),
    ("f20f38f1c1", 2), ("66f20f38f1c1", 2), ("0f3a0fc105", 2),
    ("660f3a0fc105", 2), ("0f38", 2), ("0f3a", 2), ("0f3800", 2),
    ("66" * 10 + "48b81122334455667788", 2), ("66" * 5 + "48b811223344556677", 2),
    ("f0" * 14 + "90", 1), ("2e" * 15, 1), ("40" * 15, 2), ("40" * 14 + "90", 2),
    ("67" * 9 + "8b8424f0ffffff", 2), ("67" * 9 + "8b8424f0ffff", 2),
    ("62" * 3, 2), ("c4c4c4", 2), ("d5d5", 2), ("6262", 1),
]


def edge_vectors() -> list[tuple[bytes, int]]:
    out = []
    for item in tab_check.EDGE:
        out.append((bytes.fromhex(item[0]), item[1]))
    for hexs, word in EXTRA_EDGE:
        data = bytes.fromhex(hexs)
        out.append((data, word))
        for f in (F_LAX, F_STRICT, F_KNC):
            out.append((data, word | f))
        if word & 3 == 2:
            out.append((data, word | F_NO_APX))
    # every edge case again with trailing bytes, and cut short
    more = []
    for data, word in out:
        more.append((data + FILLER[:8], word))
        if len(data) > 1:
            more.append((data[:-1], word))
    return out + more


_SIBS = (0x00, 0x24, 0x25, 0x65, 0xE5, 0xA4, 0xEC, 0x2D, 0xFF)
_DISP = bytes((0x80, 0xFF, 0xFF, 0xFF, 0x7F))


def mem_variants(data: bytes, word: int, mo: int) -> list[tuple[bytes, int]]:
    """The encoding with each ModRM mod / rm (and several SIB bytes) put at
    offset ``mo``; reg is kept."""
    reg = data[mo] & 0x38
    out = []
    for mod in (0, 1, 2):
        for rm in (0, 4, 5, 6, 7):
            if rm == 4:
                for sib in _SIBS:
                    out.append(data[:mo] + bytes((mod << 6 | reg | rm, sib))
                               + _DISP + FILLER[:10])
            else:
                out.append(data[:mo] + bytes((mod << 6 | reg | rm,)) + _DISP
                           + FILLER[:10])
    return [(d, word) for d in out]


# workers

_M_: Model | None = None
_TAB: tab_check.TabDec | None = None
_OUT: str | None = None


def _init(header: str, rows: str, out: str) -> None:
    global _M_, _TAB, _OUT
    with open(rows, encoding="utf-8") as f:
        db = json.load(f)
    _M_ = Model(db)
    _TAB = tab_check.TabDec(header)
    _OUT = out


class _Writer:
    def __init__(self, group: str, part: int) -> None:
        self.path = str(Path(_OUT, "%s.%05d.part" % (group, part)))
        self.chunks: list[bytes] = []
        self.n = 0
        self.bad: list[str] = []
        self.kinds: collections.Counter[str] = collections.Counter()

    def add(self, data: bytes, word: int, check_form: int | None = None) -> Rec:
        rec = _M_.decode(data, word)
        r = rec.res
        # the model against the two existing decoders
        ref = _M_.ref.decode(data, word & 3, word & ~3)
        tab = _TAB.decode(data, word, check_tiers=True)
        ln = _TAB.length(data, word)
        ok = (tuple(ref) == tuple(r) == tuple(tab)) and ln == rec.len_ret
        if check_form is not None and (r.ret <= 0 or r.row != check_form):
            ok = False
        if not ok and len(self.bad) < 10:
            self.bad.append("%s mode %#x: model %s len %d, refdec %s, tables %s "
                            "len %d%s" % (data.hex(), word, tuple(r), rec.len_ret,
                                          tuple(ref), tuple(tab), ln,
                                          "" if check_form is None
                                          else ", wanted row %d" % check_form))
        self.kinds["bad" if not ok else "ok" if r.ret > 0 else
                   "trunc" if r.ret == E_TRUNC else "long" if r.ret == E_LONG
                   else "invalid+len" if r.len else "invalid"] += 1
        self.chunks.append(struct.pack("<IBbbB", word, len(data), rec.len_ret,
                                       rec.dec_ret, 0))
        self.chunks.append(data)
        self.chunks.append(rec.insn)
        self.n += 1
        return rec

    def close(self) -> tuple[str, int, list[str], dict[str, int]]:
        with open(self.path, "wb") as f:
            f.write(b"".join(self.chunks))
        return self.path, self.n, self.bad, dict(self.kinds)


def _work(task: tuple[Any, ...]) -> tuple[Any, ...]:
    kind, group, part = task[:3]
    w = _Writer(group, part)
    try:
        if kind == "list":
            for data, word in task[3]:
                w.add(data, word)
        elif kind == "rows":               # (data, word, form)
            for data, word, form in task[3]:
                w.add(data, word, check_form=form)
        elif kind == "flags":
            for data, word, form in task[3]:
                for f in ALL_FLAGS:
                    if not word & f:
                        w.add(data, word | f)
        elif kind == "mem":
            for data, word, form in task[3]:
                rec = _M_.decode(data, word)
                insn = INSN.unpack(rec.insn)
                if rec.len_ret > 0 and insn[17] & IF_MODRM:
                    for d, wd in mem_variants(data, word, insn[2]):
                        w.add(d, wd)
        elif kind == "trunc":
            for data, word, form in task[3]:
                rec = _M_.decode(data, word)
                for cut in range(1, rec.len_ret):
                    r2 = w.add(data[:cut], word)
                    if r2.len_ret != E_TRUNC and len(w.bad) < 10:
                        w.bad.append("%s mode %#x: prefix of %d bytes is not "
                                     "DZ_E_TRUNC" % (data.hex(), word, cut))
        elif kind == "sweep":
            _, _, _, word, head, three_d, stride, phase = task
            a16 = (word & 3 == 0)
            for idx in range(phase, 65536, stride):
                op, modrm = idx >> 8, idx & 0xFF
                if three_d:
                    ml = dz_refdec.modrm_len(modrm, FILLER[0], a16)
                    data = head + bytes([modrm]) + FILLER[:ml - 1] \
                        + bytes([op]) + FILLER
                else:
                    data = head + bytes((op, modrm)) + FILLER
                w.add(data, word)
        elif kind == "rand":
            _, _, _, mode, seed, count = task
            rng = random.Random(seed)
            lead = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0,
                    0xF2, 0xF3, 0x66, 0x67, 0xF2, 0xF3]
            if mode == 2:
                lead += [0x40, 0x41, 0x48, 0x4C, 0x4F]
            special = [0x0F, 0x0F, 0x0F, 0xC4, 0xC5, 0x62, 0x8F, 0xD5]
            flagsets = [F_AMD, F_MPX, F_NO_APX, F_NO_CET, F_NO_HINTS,
                        F_NO_ABM, F_DOC_ONLY, F_KNC, F_LAX, F_STRICT]
            for _ in range(count):
                k = rng.choice((0, 0, 0, 1, 1, 1, 2, 2, 3, 4, 6, 9, 14, 15))
                body = [rng.choice(lead) for _ in range(k)]
                if rng.random() < 0.5:
                    body.append(rng.choice(special))
                body += [rng.randrange(256) for _ in range(40 - len(body))]
                # 24 bytes, sometimes longer (in-place path), sometimes cut
                x = rng.random()
                if x < 0.25:
                    data = bytes(body[:rng.randrange(1, 17)])
                elif x < 0.5:
                    data = bytes(body[:rng.randrange(24, 41)])
                else:
                    data = bytes(body[:24])
                word = mode
                if rng.random() < 0.25:
                    for f in flagsets:
                        if rng.random() < 0.3:
                            word |= f
                w.add(data, word)
    except Exception as exc:               # a crash is a failure, not a hang
        w.bad.append("crash: %s: %r on task %r" % (type(exc).__name__, exc,
                                                    task[:3]))
    return (group,) + w.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--header", default=str(ROOT / "dizam.h"))
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--out", default=str(ROOT / "build" / "dec_vectors"))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--random", type=int, default=2000000,
                    help="random strings per CPU mode")
    ap.add_argument("--stride", type=int, default=19,
                    help="take every N-th (opcode, ModRM) of the sweep")
    ap.add_argument("--quick", action="store_true",
                    help="1/20 of the sweep sample and of the random strings")
    args = ap.parse_args(argv)
    try:
        return write_vectors(args)
    except OSError as e:
        print("dec_vectors: %s" % e, file=sys.stderr)
        return 1


def write_vectors(args: argparse.Namespace) -> int:
    """Build every group, check it against both decoders, write the files."""
    t0 = time.perf_counter()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    for entry in out_dir.iterdir():
        if entry.name.endswith((".part", ".bin")):
            entry.unlink()
    with open(args.rows, encoding="utf-8") as f:
        db = json.load(f)
    vectors, want = tab_check.row_vectors(db)
    chunk = 250
    parts = [vectors[i:i + chunk] for i in range(0, len(vectors), chunk)]
    tasks: list[tuple[Any, ...]] = []
    for n, p in enumerate(parts):
        tasks.append(("rows", "rows", n, p))
        tasks.append(("flags", "flags", n, p))
        tasks.append(("mem", "mem", n, p))
        tasks.append(("trunc", "trunc", n, p))
    edge = edge_vectors()
    tasks.append(("list", "edge", 0, edge))
    stride = args.stride * (20 if args.quick else 1)
    for n, (label, t) in enumerate(tab_check._enum_tasks(False, 0)):
        _, word, head, three_d, _, _ = t
        tasks.append(("sweep", "sweep", n, word, head, three_d, stride,
                      (n * 7 + zlib.crc32(head)) % stride))
    count = args.random // 20 if args.quick else args.random
    per = 20000
    for mode in (0, 1, 2):
        for n in range((count + per - 1) // per):
            tasks.append(("rand", "rand%d" % (16, 32, 64)[mode], n, mode,
                          0xDEC0000 + mode * 100000 + n, min(per, count - n * per)))
    random.Random(1).shuffle(tasks)        # even load
    files: collections.defaultdict[str, list[str]] = collections.defaultdict(list)
    total: collections.Counter[str] = collections.Counter()
    kinds: collections.defaultdict[str, collections.Counter[str]] = \
        collections.defaultdict(collections.Counter)
    bad: list[str] = []
    with multiprocessing.Pool(args.jobs, _init,
                              (args.header, args.rows, args.out)) as pool:
        for group, path, n, b, k in pool.imap_unordered(_work, tasks, chunksize=1):
            files[group].append(path)
            total[group] += n
            kinds[group].update(k)
            bad += ["[%s] %s" % (group, x) for x in b]
    for group in GROUPS:
        with open(out_dir / (group + ".bin"), "wb") as out:
            for path in sorted(files[group]):
                with open(path, "rb") as f:
                    out.write(f.read())
                Path(path).unlink()
        print("%-7s %9d vectors: %s" % (group, total[group], ", ".join(
            "%s %d" % kv for kv in sorted(kinds[group].items()))))
    covered = "%d (row, mode) pairs wanted by the row encodings" % len(want)
    print("total %d vectors in %s, %s, %.0f s" % (
        sum(total.values()), os.path.relpath(args.out), covered,
        time.perf_counter() - t0))
    for line in bad[:40]:
        print("MISMATCH " + line)
    if bad:
        print("dec_vectors: FAILED, %d mismatches between the model, "
              "dz_refdec.py and the tables" % len(bad))
        return 1
    print("dec_vectors: the model, dz_refdec.py and the table decoder agree "
          "on every vector")
    return 0


if __name__ == "__main__":
    sys.exit(main())
