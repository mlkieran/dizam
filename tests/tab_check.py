#!/usr/bin/env python3
"""Proof of the emitted decode tables: a table-driven decoder against the
reference decoder.

    python tests/tab_check.py [--header dizam.h] [--rows build/rows.json]
                              [--jobs N] [--random N] [--quick]
                              [--skip nasm,objdump] [--out build/tab_check.txt]

``TabDec`` reads ONLY the arrays and ``#define``s between the table markers
of the header (parsed back out of the C text) and runs the algorithm the C
decoder will use: the fast path of PLAN.md 7.2 literally, then the slow
path, the root lookup, the filter word, at most two probes and the validity
check.  ``tools/dz_refdec.py`` works only from rows.json.  Both return
(ret, len, row, mnem, pfx); every comparison below is on all five.

  (a) every row: byte encodings synthesised from each cube of the row in
      each CPU mode it accepts; both decoders must return that row;
  (b) every (space, map, opcode, ModRM) with each mandatory prefix / W / L
      combination and fixed filler bytes, in the three modes; REX2 forms;
      the legacy maps again under each feature flag;
  (c) the edge cases of PLAN.md 7.6 and of the flags, with the expected
      result written here by hand;
  (d) random byte strings, prefix-heavy, some with a random ``avail`` and
      random flags;
  (e) every proper prefix of every (a) vector must be DZ_E_TRUNC;
  NASM     lengths (and mnemonics) of assembled instructions;
  objdump  lengths of a sample of (a) and (b) in the three modes.

Exit status 0 only when no comparison fails.  NASM and objdump findings
are listed one by one in the output file; an objdump length that differs
fails the run unless the sample falls in one of the adjudicated classes of
``OBJDUMP_CLASSES`` (each is explained there).
"""
from __future__ import annotations

import argparse
import collections
import importlib.util
import json
import multiprocessing
import os
import random
import re
import subprocess
import sys
import tempfile
import time
import zlib
from collections.abc import Iterator, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
import dz_refdec   # noqa: E402
import dz_tabs     # noqa: E402

M32 = 0xFFFFFFFF
DZ_F_AMD, DZ_F_KNC, DZ_F_MPX, DZ_F_NO_APX = 0x100, 0x800, 0x1000, 0x2000
DZ_F_NO_CET, DZ_F_NO_HINTS, DZ_F_NO_ABM, DZ_F_DOC_ONLY = (
    0x4000, 0x8000, 0x10000, 0x20000)
E_TRUNC, E_INVALID, E_LONG = -1, -2, -3
Result = dz_refdec.Result
TRUNC = Result(E_TRUNC, 0, 1, 0, 0)
LONG = Result(E_LONG, 0, 2, 0, 0)
FILLER = bytes((0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF1, 0x23, 0x45,
                0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x13, 0x24, 0x35, 0x46, 0x57))

Row = dict[str, Any]
Fast = tuple[int, int, int, int, int, int]
Slow = tuple[int, int, int, int, int, int, int, int]


class CheckError(Exception):
    """A tool this check runs failed."""


# the table-driven decoder

class TabDec:
    """The decoder the C will be: every decision comes from the arrays."""

    def __init__(self, header: str) -> None:
        with open(header, encoding="utf-8") as f:
            self.D, A = dz_tabs.parse(f.read())
        D = self.D
        self.lt, self.mrm, self.imm_k = A["lt"], A["mrm"], A["imm_k"]
        self.pfx_set, self.pfx_clr, self.sm = A["pfx_set"], A["pfx_clr"], A["sm"]
        self.sel, self.cls, self.rv, self.vp = A["sel"], A["cls"], A["rv"], A["vp"]
        self.rcp, self.rsh = A["rcp"], A["rsh"]

        def bits(table: Sequence[int], width: int, index: int) -> int:
            bit = index * width
            word = int.from_bytes(bytes(table[bit >> 3:(bit >> 3) + 4]), "little")
            return word >> (bit & 7) & ((1 << width) - 1)

        # unpack the bit-packed tables once, with the C's read formula;
        # width 0: a natural-width array, read as it stands
        def unpack(name: str, width: int) -> list[int]:
            t = A[name]
            if not width:
                return list(t)
            return [bits(t, width, i) for i in range((len(t) - 3) * 8 // width)]

        self.rix = unpack("rix", D["DZ__RIX_BITS"])
        self.root = unpack("root", D["DZ__ROOT_BITS"])
        self.row = unpack("row", D["DZ__ROW_WBITS"])[:D["DZ__NROW"]]
        self.shp = unpack("shp", D["DZ__SHP_BITS"]) if D["DZ__SHP_BITS"] \
            else A["shp"]
        self.rcp_mask = (1 << D["DZ__RCP_BITS"]) - 1
        self.ntop = D["DZ__NTOP"]
        self.feat = (D["DZ__FW_FEAT_L"], D["DZ__FW_FEAT_V"])
        self.modeb = D["DZ__FW_MODE"]
        self.esc_legacy = D["DZ__LT_ESC_LEGACY"]

    # PLAN 7.2, literally
    def fast(self, buf: bytes, avail: int, mode: int) -> Fast | None:
        """dz_len's hot path.  -> None when it hands over to the slow path,
        else (n or DZ_E_TRUNC, sk, esc, pfx word, ext, x)."""
        lt = self.lt
        m64 = mode >> 1 & 1
        a16 = int(mode & 3 == 0) << 5
        w = int.from_bytes(buf[:8], "little")
        b0 = w & 0xFF
        t = (b0 - 0xF0) & M32
        pf = int((b0 - 0x64) & M32 < 3) | (int(t < 4) & (0xD >> (t & 3)))
        o66 = int(b0 == 0x66)
        b1 = w >> (pf << 3) & 0xFF
        rex = (((b1 ^ 0x40) - 0x10) & M32) >> 31 & m64
        esc = int(w >> ((pf + rex) << 3) & 0xFF == 0x0F)
        sk = pf + rex + esc
        l0 = m64 << 8
        l1 = 512
        c0 = lt[l0 + b0] | lt[l0 + (w >> 8 & 0xFF)] << 8 \
            | lt[l0 + (w >> 16 & 0xFF)] << 16
        c1 = lt[l1 + (w >> 8 & 0xFF)] << 8 | lt[l1 + (w >> 16 & 0xFF)] << 16 \
            | lt[l1 + (w >> 24 & 0xFF)] << 24
        la = (c0 ^ ((c0 ^ c1) & (-esc & M32))) >> (sk << 3) & 0xFF
        ks = ((mode & 3) << 2) + o66 + (b1 >> 1 & (rex << 2)) + (mode >> 4 & 16)
        if la >= 0x20:
            return None
        x = w >> (sk << 3) & M32
        mi = self.mrm[a16 + ((x >> 11 & 0x18) | (x >> 8 & 7))]
        ml = ((mi & 15) + (mi >> 3 & 4 & (-int(x >> 16 & 7 == 5) & M32))) \
            & (-(la >> 4) & M32)
        ic = la & 15
        il = (self.imm_k[2 * ks + (ic >> 3)] >> ((ic & 7) << 2) & 15) \
            & ~(-int((ic >= 13) & (x & 0x3000 != 0))) & M32
        n = sk + 1 + ml + il
        pfx = 0
        if pf:
            pfx = self.pfx_set[(lt[l0 + b0] & 31) + 11 * m64]
        e = 0
        if rex:
            e = (b1 & 7) << 13 | (b1 & 8) << 20
            pfx |= 0x100
        return (n if n <= avail else E_TRUNC), sk, esc, pfx, e, x

    # PLAN 7.3
    def slow(self, buf: bytes, avail: int, mode: int) -> Result | Slow:
        """dz__parse.  -> Result on an error without identification, else
        (n, opcode offset, space, map, pfx word, ext, x, special kind)."""
        lt, D = self.lt, self.D
        m64 = mode >> 1 & 1
        row0 = m64 << 8

        def invalid(used: int, err: int) -> Result:
            return TRUNC if used > avail else Result(E_INVALID, 0, err, 0, 0)

        i = 0
        pfx = 0
        rex = 0
        while True:                                   # dz:loop prefix scan
            if i >= 15:
                return TRUNC if avail < 15 else LONG
            b = buf[i]
            la = lt[row0 + b]
            if la >> 5 == 1:
                c = (la & 31) + 11 * m64
                pfx = (pfx & ~self.pfx_clr[c]) | self.pfx_set[c]
                rex = 0
            elif la >> 5 == 2:
                rex = b
            else:
                break
            i += 1
        e = 0
        space = mp = 0
        if la >> 5 == 3:
            code = la & 31
            v = int.from_bytes(buf[i:i + 4], "little")
            nxt = v >> 8 & 0xFF
            if code == D["DZ__ESC_0F"]:
                i += 1
                b = buf[i]
                la = lt[512 + b]
                mp = 1
                if la >> 5 == 3:
                    mp = 2 + (la & 31) - D["DZ__ESC_0F38"]
                    i += 1
                    b = buf[i]
                    la = self._shape(0, mp, b, m64)
            elif code == D["DZ__ESC_D5"]:
                if rex:
                    return invalid(i + 1, 3)
                if mode & DZ_F_NO_APX:
                    return invalid(i + 1, 6)
                e = (nxt & 7) << 13 | (nxt & 8) << 20 | (nxt & 0x40) << 6 \
                    | (nxt & 0x20) << 13 | (nxt & 0x10) << 7 | (nxt & 0x80) << 1
                mp = nxt >> 7
                pfx |= 0x200
                i += 2
                b = buf[i]
                la = lt[(512 if mp else 256) + b]
                cat = la >> 5
                if cat == 3 and la & 31 == D["DZ__ESC_8F"]:
                    la = self.esc_legacy
                elif cat in (1, 2, 3) or la == D["DZ__LT_SPECIAL"] | D["DZ__SK_3DNOW"]:
                    return invalid(i + 1, 3)
            else:
                if code == D["DZ__ESC_8F"]:
                    is_pfx = nxt & 0x1F >= 8
                else:
                    is_pfx = m64 or v & 0xC000 == 0xC000
                if not is_pfx:
                    la = self.esc_legacy
                else:
                    if rex:
                        return invalid(i + (2 if code == D["DZ__ESC_8F"] else 1), 3)
                    if code == D["DZ__ESC_62"]:
                        e = (v ^ 0x087CF000) & 0xFFFFFF00
                        space, full = 2, e >> 8 & 7
                        pfx |= 0x800
                        i += 4
                    else:
                        if code == D["DZ__ESC_C5"]:
                            v = 0xC4 | ((nxt & 0x80) | 0x61) << 8 | (nxt & 0x7F) << 16
                            i += 2
                        else:
                            i += 3
                        t = (v ^ 0x0078E000) & 0xFFFFFF
                        full = t >> 8 & 31
                        e = (t & 0x00FBE000) | (t >> 18 & 1) << 29 | (full & 7) << 8
                        space = 3 if code == D["DZ__ESC_8F"] else 1
                        pfx |= 0x1000 if space == 3 else 0x400
                    if not m64:
                        e &= ~(0x0040E000 if space == 3 else 0x00403800) & M32
                    b = buf[i]
                    if full > 15:
                        return invalid(i + 1, 3)
                    mp = full
                    la = self._shape(space, mp, b, m64)
        if rex:                       # reached only for a legacy opcode
            e |= (rex & 7) << 13 | (rex & 8) << 20
            pfx |= 0x100
        special = -1
        if la >= 0x20:
            cat = la >> 5
            if cat == 7:
                return invalid(i + 1, 4 if la & 31 == D["DZ__NONE_MODE"] else 3)
            if cat != 4:
                return invalid(i + 1, 3)
            special = la & 31
            if special == D["DZ__SK_MODRM1"]:
                la = 0x10
            elif special == D["DZ__SK_IBIB"]:
                t = (pfx & 1) | (pfx >> 2 & 6)
                pp = 0xFA4 >> (t * 2) & 3
                la = 0x1A if 0xA >> pp & 1 else 0x10
            elif special == D["DZ__SK_3DNOW"]:
                la = 0x11                 # ModRM, then the opcode byte
                mp = 15
            elif special == D["DZ__SK_UD0"]:
                la = 0x00 if mode & DZ_F_AMD else 0x10
            elif special == D["DZ__SK_JMPABS"]:
                la = 0x0B if pfx & 0x200 else 0x07
            else:
                return invalid(i + 1, 3)
        x = int.from_bytes(buf[i:i + 4], "little")
        a67 = pfx >> 1 & 1
        a16 = (int(mode & 3 == 0) ^ a67) & (m64 ^ 1)
        mi = self.mrm[(a16 << 5) + ((x >> 11 & 0x18) | (x >> 8 & 7))]
        if special == D["DZ__SK_MODRM1"]:
            ml = 1
        else:
            ml = ((mi & 15) + (mi >> 3 & 4 & (-int(x >> 16 & 7 == 5) & M32))) \
                & (-(la >> 4) & M32)
        ic = la & 15
        o66 = pfx & 1 if space == 0 else int(e >> 16 & 3 == 1)
        ks = ((mode & 3) << 2) + o66 + ((e >> 21 & 4) & (m64 << 2)) \
            + (a67 << 1) + (mode >> 4 & 16)
        il = (self.imm_k[2 * ks + (ic >> 3)] >> ((ic & 7) << 2) & 15) \
            & ~(-int((ic >= 13) & (x & 0x3000 != 0))) & M32
        n = i + 1 + ml + il
        if n > 15:
            return TRUNC if avail < 15 else LONG
        if n > avail:
            return TRUNC
        return n, i, space, mp, pfx, e, x, special

    def _shape(self, space: int, mp: int, op: int, m64: int) -> int:
        code = self.sm[space << 4 | mp] & 0xFF
        if 0x20 <= code < 0x80:
            return self.lt[(code - 0x20 + (m64 if space | mp == 0 else 0)) * 256 + op]
        return code

    # PLAN 7.4, with the two-probe selector
    def identify(self, buf: bytes, mode: int, n: int, i: int, space: int, mp: int, pfx: int,
                 e: int, x: int) -> tuple[int, int]:
        """-> (row or error row, mnemonic id)."""
        m64 = mode >> 1 & 1
        op = x & 0xFF
        if mp == 15:
            op = buf[n - 1]
        r = self.sm[space << 4 | mp] >> 8
        nd = self.root[self.rix[r * 32 + (op >> 3)] + (op & 7)]
        a67 = pfx >> 1 & 1
        a16 = (int(mode & 3 == 0) ^ a67) & (m64 ^ 1)
        mod3 = x >> 14 & x >> 15 & 1
        fw = (x >> 8 & 0x3F) | mod3 << 6 | a67 << 7 | (mode & 3) << 8 \
            | a16 << 10 | (m64 & (a67 ^ 1)) << 11
        if space == 0:
            t = (pfx & 1) | (pfx >> 2 & 6)
            pp = 0xFA4 >> (t * 2) & 3
            mw = mode
            if mw & DZ_F_NO_HINTS:
                mw = (mw | DZ_F_NO_CET) & ~DZ_F_MPX
            fw |= (pfx & 1) << 12 | (pfx >> 4 & 1) << 13 | (pfx >> 3 & 1) << 14 \
                | (pfx >> 9 & 1) << 15 | pp << 16 | (e >> 13 & 1) << 18 \
                | (e >> 11 & 1) << 19 | (e & 0x00800000) \
                | ((mw << self.D["DZ__FW_FLAG_SHIFT"]) & self.D["DZ__FW_FLAG_MASK"])
        else:
            evl3 = int(e >> 29 & 3 == 3) & ~(e >> 28 & mod3) & 1
            fw |= (mode >> 13 & 1) << 12 | int(e >> 24 & 7 != 0) << 13 \
                | evl3 << 14 | (e & self.D["DZ__FW_EXT_MASK"])
        first = nd & 0xFFF
        t = self._probe(nd >> 12, fw)
        if t & 0x80:
            t = self._probe(self.ntop + (t & 0x7F), fw)
        row = t & 7 if t >= 0x78 else first + t
        if row < 8:
            return row, 0
        # the row word carries the class word and both validity records
        word = self.row[row]
        c = word >> self.D["DZ__ROW_CW"]
        rec = word >> (self.D["DZ__ROW_REC1"] if mod3 else self.D["DZ__ROW_REC0"]) & 0x7F
        d = (fw ^ self.rv[2 * rec + 1]) & self.rv[2 * rec]
        if d:
            feat = self.feat[space != 0]
            if not d & ~feat:
                return 6, 0
            return (4 if not d & ~(feat | self.modeb) else 5), 0
        mnem = word & 0x7FF
        if c & 1:
            mnem += ((e >> 24 & 15) ^ 8) if c >> 5 & 7 == 4 else op & 15
        return row, mnem

    def _probe(self, shape: int, fw: int) -> int:
        s = self.shp[shape]
        r = s & self.rcp_mask
        return self.sel[(s >> self.D["DZ__RCP_BITS"])
                        + (((fw & self.rcp[2 * r]) * self.rcp[2 * r + 1] & M32)
                           >> self.rsh[r])]

    def length(self, data: bytes, mode: int) -> int:
        """dz_len: the length or a DZ_E_* code."""
        avail = len(data)
        if not avail:
            return E_TRUNC
        buf = bytes(data) + bytes(24)
        f = self.fast(buf, avail, mode)
        if f is not None:
            return f[0]
        s = self.slow(buf, avail, mode)
        return s.ret if isinstance(s, Result) else s[0]

    def decode(self, data: bytes, mode: int, check_tiers: bool = False) -> Result:
        """dz_decode.  With ``check_tiers`` the slow path also runs where
        the fast path answered, and the two must agree."""
        avail = len(data)
        if not avail:
            return TRUNC
        buf = bytes(data) + bytes(24)
        f = self.fast(buf, avail, mode)
        if f is None or check_tiers:
            s = self.slow(buf, avail, mode)
            if f is not None:
                fast_n = f[0]
                slow_n = s.ret if isinstance(s, Result) else s[0]
                if fast_n != slow_n:
                    raise AssertionError("fast path %d, slow path %d for %s"
                                         % (fast_n, slow_n, data.hex()))
                if not isinstance(s, Result) and \
                        (s[1], s[3], s[4], s[5]) != (f[1], f[2], f[3], f[4]):
                    raise AssertionError("fast and slow state differ for %s"
                                         % data.hex())
            if isinstance(s, Result):
                return s
            n, i, space, mp, pfx, e, x, _ = s
        else:
            n, i, mp, pfx, e, x = f
            space = 0
            if n < 0:
                return TRUNC
        row, mnem = self.identify(buf, mode, n, i, space, mp, pfx, e, x)
        if row < 8:
            return Result(E_INVALID, n, row, 0, pfx)
        return Result(n, n, row, mnem, pfx)


# byte encodings from row cubes (test (a))

_DEFAULT = dict(reg=0, rm=0, w=0, p66=0, rep=0, rex2=0, b3=0, b4=0, lock=0,
                pp=0, ll=0, b=0, aaa=0, z=0, u=1, v4=1)
_README_BIT = dz_refdec.FLAG


def _mode_word(db: dict[str, Any], st: dict[str, int], mode: int) -> int:
    word = mode
    for name, (readme, default) in db["meta"]["flags"].items():
        if st["f." + name] != default:
            word |= _README_BIT[readme]
    return word


def _states(db: dict[str, Any], row: Row, cube: dict[str, list[int]],
            mode: int) -> Iterator[dict[str, int]]:
    """Reachable states of one cube in one CPU mode (a few per cube)."""
    ma = cube.get("ma", list(range(6)))
    if mode * 2 in ma:
        a67 = 0
    elif mode * 2 + 1 in ma:
        a67 = 1
    else:
        return
    st = dict(_DEFAULT)
    st.update(db["meta"]["features"])
    for var, vals in cube.items():
        if var not in ("ma", "mod"):
            st[var] = vals[0]
    st["ma"] = mode * 2 + a67
    if row["space"] == "legacy":
        if mode != 2 and (st["w"] or st["rex2"] or st["b3"] or st["b4"]):
            return
        if st["b4"] and not st["rex2"]:
            return
        if st["rex2"] and row["map"] not in (0, 1):
            return
    for a, av, b, bv in db["meta"].get("implies", []):
        if st["f." + a] == av and st["f." + b] != bv:
            if "f." + b in cube:
                return
            st["f." + b] = bv
    if not row["shape"]["modrm"]:
        mods = (0,)
    elif "mod" in cube:
        mods = tuple(cube["mod"])
    else:
        mods = (0, 3)
    for mod in mods:
        yield dict(st, mod=mod)


def _encode(row: Row, st: dict[str, int], op: int) -> Iterator[bytes]:
    """Byte strings (without trailing filler) that put ``st`` on the wire."""
    space, mp = row["space"], row["map"]
    pre: list[int] = [0x67] if st["ma"] & 1 else []
    modrm = [st["mod"] << 6 | st["reg"] << 3 | st["rm"]] \
        if row["shape"]["modrm"] else []
    if space == "legacy":
        if st["p66"]:
            pre.append(0x66)
        if st["rep"]:
            pre.append(0xF0 | st["rep"])
        if st["rex2"]:
            pre += [0xD5, mp << 7 | st["b4"] << 4 | st["w"] << 3 | st["b3"]]
            esc: list[int] = []
        else:
            if st["w"] or st["b3"]:
                pre.append(0x40 | st["w"] << 3 | st["b3"])
            esc = {0: [], 1: [0x0F], 2: [0x0F, 0x38], 3: [0x0F, 0x3A],
                   15: [0x0F, 0x0F]}[mp]
        if mp == 15:
            ml = dz_refdec.modrm_len(modrm[0], FILLER[0],
                                     st["ma"] in (0, 3))
            yield bytes(pre + esc + modrm) + FILLER[:ml - 1] + bytes([op])
        else:
            yield bytes(pre + esc + [op] + modrm)
        return
    tail = bytes([op] + modrm)
    if space == "evex":
        yield bytes(pre + [0x62, 0xF0 | mp, st["w"] << 7 | 0x78 | st["u"] << 2
                           | st["pp"],
                           st["z"] << 7 | st["ll"] << 5 | st["b"] << 4
                           | st["v4"] << 3 | st["aaa"]]) + tail
        return
    p1 = st["w"] << 7 | 0x78 | st["ll"] << 2 | st["pp"]
    yield bytes(pre + [0x8F if space == "xop" else 0xC4, 0xE0 | mp, p1]) + tail
    if space == "vex" and mp == 1 and not st["w"]:
        yield bytes(pre + [0xC5, 0x80 | p1]) + tail


def row_vectors(db: dict[str, Any]
                ) -> tuple[list[tuple[bytes, int, int]], set[tuple[int, int]]]:
    """[(bytes + filler, mode word, form)] and the (form, mode) pairs that
    should be covered."""
    out: list[tuple[bytes, int, int]] = []
    want: set[tuple[int, int]] = set()
    for row in db["rows"]:
        for m in row["match"]:
            for cube in m["cubes"]:
                for mode in (0, 1, 2):
                    for st in _states(db, row, cube, mode):
                        want.add((row["form"], mode))
                        word = _mode_word(db, st, mode)
                        for op in m["opcodes"]:
                            for enc in _encode(row, st, op):
                                out.append((enc + FILLER, word, row["form"]))
    return out, want


# workers

_REF: dz_refdec.RefDec | None = None
_TAB: TabDec | None = None


def _init(header: str, rows: str) -> None:
    global _REF, _TAB
    _REF = dz_refdec.RefDec(rows)
    _TAB = TabDec(header)


def _both(data: bytes, word: int) -> tuple[Result, Result]:
    return (_REF.decode(data, word & 3, word & ~3),
            _TAB.decode(data, word, check_tiers=True))


class _Tally:
    def __init__(self) -> None:
        self.n = self.ok = self.inv_len = self.inv = self.trunc = self.long = 0
        self.fast = 0
        self.bad: list[tuple[str, int, tuple[int, ...], tuple[int, ...]] | None] = []
        self.forms: set[int] = set()
        self.sample: list[tuple[Any, ...]] = []

    def add(self, data: bytes, word: int, ref: Result, tab: Result) -> None:
        self.n += 1
        if ref != tab:
            if len(self.bad) < 20:
                self.bad.append((data.hex(), word, tuple(ref), tuple(tab)))
            else:
                self.bad.append(None)
        if ref.ret > 0:
            self.ok += 1
            self.forms.add(ref.row)
        elif ref.ret == E_TRUNC:
            self.trunc += 1
        elif ref.ret == E_LONG:
            self.long += 1
        elif ref.len:
            self.inv_len += 1
        else:
            self.inv += 1

    def result(self) -> dict[str, Any]:
        return dict(n=self.n, ok=self.ok, inv_len=self.inv_len, inv=self.inv,
                    trunc=self.trunc, long=self.long,
                    nbad=len(self.bad), bad=[b for b in self.bad if b],
                    forms=self.forms, sample=self.sample)


def _work(task: tuple[Any, ...]) -> dict[str, Any]:
    kind = task[0]
    t = _Tally()
    try:
        if kind == "enum":                 # head + op + modrm + filler
            _, word, head, three_d, step, keep = task
            rng = random.Random(zlib.crc32(head) ^ word)
            a16 = (word & 3 == 0)
            for op in range(256):
                for modrm in range(0, 256, step):
                    if three_d:
                        ml = dz_refdec.modrm_len(modrm, FILLER[0], a16)
                        data = head + bytes([modrm]) + FILLER[:ml - 1] \
                            + bytes([op]) + FILLER
                    else:
                        data = head + bytes((op, modrm)) + FILLER
                    ref, tab = _both(data, word)
                    t.add(data, word, ref, tab)
                    if keep and ref.ret > 0 and rng.random() < keep:
                        t.sample.append((data[:ref.ret].hex(), word, ref.ret))
        elif kind == "rand":
            _, mode, seed, count = task
            rng = random.Random(seed)
            lead = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0,
                    0xF2, 0xF3, 0x66, 0x67, 0xF2, 0xF3]
            if mode == 2:
                lead += [0x40, 0x41, 0x48, 0x4C, 0x4F]
            special = [0x0F, 0x0F, 0x0F, 0xC4, 0xC5, 0x62, 0x8F, 0xD5]
            flagsets = [DZ_F_AMD, DZ_F_MPX, DZ_F_NO_APX, DZ_F_NO_CET,
                        DZ_F_NO_HINTS, DZ_F_NO_ABM, DZ_F_DOC_ONLY, DZ_F_KNC]
            for _ in range(count):
                k = rng.choice((0, 0, 0, 1, 1, 1, 2, 2, 3, 4, 6, 9, 14, 15))
                body = [rng.choice(lead) for _ in range(k)]
                if rng.random() < 0.5:
                    body.append(rng.choice(special))
                body += [rng.randrange(256) for _ in range(24 - len(body))]
                data = bytes(body[:24])
                if rng.random() < 0.25:
                    data = data[:rng.randrange(1, 17)]
                word = mode
                if rng.random() < 0.25:
                    for f in flagsets:
                        if rng.random() < 0.3:
                            word |= f
                ref, tab = _both(data, word)
                t.add(data, word, ref, tab)
        elif kind == "vec":                # (a) and (e)
            _, items = task
            out: list[tuple[Any, ...]] = []
            for data, word, form in items:
                ref, tab = _both(data, word)
                t.add(data, word, ref, tab)
                good = ref == tab and ref.ret > 0 and ref.row == form
                ntr = 0
                if good:
                    for cut in range(1, ref.ret):
                        r2, t2 = _both(data[:cut], word)
                        ntr += 1
                        if r2 != TRUNC or t2 != TRUNC:
                            good = False
                            out.append(("trunc", data[:cut].hex(), word,
                                        tuple(r2), tuple(t2)))
                    whole = _both(data[:ref.ret], word)
                    if whole[0] != ref or whole[1] != tab:
                        out.append(("exact", data[:ref.ret].hex(), word,
                                    tuple(whole[0]), tuple(whole[1])))
                else:
                    out.append(("row", data.hex(), word, tuple(ref), tuple(tab),
                                form))
                t.sample.append((data[:max(ref.ret, 0)].hex(), word, form,
                                 ref.ret, ntr, good))
            res = t.result()
            res["issues"] = out
            return res
    except Exception as exc:                # a crash is a failure, not a hang
        res = t.result()
        res["crash"] = "%s: %r on task %r" % (type(exc).__name__, exc,
                                              task[:3])
        return res
    return t.result()


def _enum_tasks(quick: bool, sample_rate: float) -> list[tuple[str, tuple[Any, ...]]]:
    """The enumeration of test (b) as worker tasks, with a label each."""
    step = 37 if quick else 1
    tasks = []

    def add(label: str, word: int, head: list[int], three_d: bool = False) -> None:
        tasks.append((label, ("enum", word, bytes(head), three_d, step,
                              sample_rate)))

    esc: dict[int, list[int]] = {0: [], 1: [0x0F], 2: [0x0F, 0x38], 3: [0x0F, 0x3A]}
    for mode in (0, 1, 2):
        for p in ([], [0x66], [0xF3], [0xF2]):
            for w in ((0, 1) if mode == 2 else (0,)):
                rex = [0x48] if w else []
                for mp in range(4):
                    add("legacy", mode, p + rex + esc[mp])
                add("legacy", mode, p + rex + [0x0F, 0x0F], True)
        for mp in (1, 2, 3, 5, 7):
            for pp in range(4):
                for w in (0, 1):
                    for ll in (0, 1):
                        add("vex", mode, [0xC4, 0xE0 | mp,
                                          w << 7 | 0x78 | ll << 2 | pp])
        for pp in range(4):
            for ll in (0, 1):
                add("vex", mode, [0xC5, 0xF8 | ll << 2 | pp])
        for mp in (0, 4, 6, 8, 31):                # maps without rows
            add("vex", mode, [0xC4, 0xE0 | mp, 0x78])
        for mp in (8, 9, 10):
            for pp in range(4):
                for w in (0, 1):
                    for ll in (0, 1):
                        add("xop", mode, [0x8F, 0xE0 | mp,
                                          w << 7 | 0x78 | ll << 2 | pp])
        add("xop", mode, [0x8F, 0xE0 | 11, 0x78])
        for mp in range(1, 8):
            for pp in range(4):
                for w in (0, 1):
                    for ll in range(4):
                        add("evex", mode, [0x62, 0xF0 | mp, w << 7 | 0x7C | pp,
                                           ll << 5 | 0x08])
        add("evex", mode, [0x62, 0xF0, 0x7C, 0x08])
    for payload in (0x00, 0x08, 0x80, 0x88, 0x01, 0x10, 0x19, 0x98):
        for p in ([], [0x66], [0xF3], [0xF2]):
            add("rex2", 2, p + [0xD5, payload])
    singles = (DZ_F_AMD, DZ_F_MPX, DZ_F_NO_APX, DZ_F_NO_CET, DZ_F_NO_HINTS,
               DZ_F_NO_ABM, DZ_F_DOC_ONLY, DZ_F_KNC, DZ_F_MPX | DZ_F_NO_HINTS,
               DZ_F_AMD | DZ_F_MPX | DZ_F_NO_APX | DZ_F_NO_CET | DZ_F_NO_ABM
               | DZ_F_DOC_ONLY)
    for flags in singles:
        for mode in (0, 1, 2):
            for p in ([], [0x66], [0xF3], [0xF2]):
                for w in ((0, 1) if mode == 2 else (0,)):
                    rex = [0x48] if w else []
                    for mp in (0, 1):
                        add("flags", mode | flags, p + rex + esc[mp])
    for pp in range(4):
        for w in (0, 1):
            for ll in range(4):
                add("flags", 2 | DZ_F_NO_APX, [0x62, 0xF4, w << 7 | 0x7C | pp,
                                               ll << 5 | 0x08])
    for payload in (0x00, 0x08, 0x80):
        add("flags", 2 | DZ_F_NO_APX, [0xD5, payload])
    return tasks


# (c) edge cases: expectations written by hand

P8 = "1122334455667788"
# (hex bytes, mode word, expected ret, expected len, mnemonic id name or
#  error row, note[, (pfx mask, pfx value)])
EDGE = [
    ("486689c8", 2, 4, 4, "MOV", "REX voided by the later prefix",
     (0x100, 0)),
    ("652e8b00", 2, 4, 4, "MOV", "the null segment never replaces GS",
     (0x20E0, 0x20C0)),
    ("66f30fb8c1", 2, 5, 5, "POPCNT", "pp = F3, 66 stays operand size"),
    ("66e8" + P8, 2, 6, 6, "CALL", "66 E8, Intel: rel32"),
    ("66e8" + P8, 2 | DZ_F_AMD, 4, 4, "CALL", "66 E8, AMD: rel16"),
    ("66c7f8" + P8, 2, 5, 5, "XBEGIN", "xbegin rel16"),
    ("66c7f8" + P8, 2 | DZ_F_AMD, 5, 5, "XBEGIN", "xbegin rel16, AMD"),
    ("664805" + P8, 2, 7, 7, "ADD", "W beats 66: imm32"),
    ("67a1" + P8, 2, 6, 6, "MOV", "moffs follows address size"),
    ("a1" + P8 + "99", 2, 9, 9, "MOV", "moffs64"),
    ("c40424", 1, 3, 3, "LES", "C4 without the top bits is LES"),
    ("c5f877", 1, 3, 3, "VZEROUPPER", "VEX2 in 32-bit mode"),
    ("8fc0", 2, 2, 2, "POP", "8F /0 is POP"),
    ("8f20", 2, E_INVALID, 2, 5, "8F /4 with low five bits < 8: invalid POP"),
    ("0f2000", 2, 3, 3, "MOV_CR", "mod ignored: no SIB, no displacement"),
    ("0f2004" + P8, 2, 3, 3, "MOV_CR", "mod ignored with rm = 4"),
    ("62f17f0878c1", 2, 6, 6, "VCVTTSD2USI", "EVEX 78: no double imm8"),
    ("660f78c11122", 2, 6, 6, "EXTRQ", "legacy 66 0F 78: two imm8"),
    ("0f78c1", 2, 3, 3, "VMREAD", "legacy 0F 78 without 66 / F2"),
    ("90", 2, 1, 1, "NOP", ""), ("4190", 2, 2, 2, "XCHG", "xchg r8d, eax"),
    ("f390", 2, 2, 2, "PAUSE", ""),
    ("9b", 2, 1, 1, "FWAIT", "an instruction, not a prefix"),
    ("9bd9c0", 2, 1, 1, "FWAIT", "not fused with the x87 opcode"),
    ("498b0424", 2, 4, 4, "MOV", "R12 base needs SIB"),
    ("498b4500", 2, 4, 4, "MOV", "R13 base needs disp8"),
    ("d500a1" + P8, 2, 11, 11, "JMPABS", ""),
    ("d500a1" + P8, 2 | DZ_F_NO_APX, E_INVALID, 0, 6, "D5 without APX"),
    ("0fffc0", 2, 3, 3, "UD0", "UD0 has ModRM"),
    ("0fffc0", 2 | DZ_F_AMD, 2, 2, "UD0", "UD0 without ModRM on AMD"),
    ("488b442408", 2, 5, 5, "MOV", "the worked check of PLAN 7.2"),
    # structure
    ("66" * 15, 2, E_LONG, 0, 2, "15 prefixes"),
    ("66" * 14, 2, E_TRUNC, 0, 1, "14 prefixes: more bytes needed"),
    ("66" * 14 + "90", 2, 15, 15, "NOP", "15 bytes"),
    ("66" * 14 + "89c8", 2, E_LONG, 0, 2, "16 bytes"),
    ("c4", 2, E_TRUNC, 0, 1, "a lone C4 is truncated, not invalid"),
    ("62", 1, E_TRUNC, 0, 1, ""), ("0f", 2, E_TRUNC, 0, 1, ""),
    ("06", 2, E_INVALID, 0, 4, "PUSH ES does not exist in 64-bit mode"),
    ("06", 1, 1, 1, "PUSH", ""),
    ("0f0b", 2, 2, 2, "UD2", ""), ("0f04", 2, E_INVALID, 0, 3, "no such opcode"),
    ("48c4e17877", 2, E_INVALID, 0, 3, "REX before VEX"),
    ("c4e07810c0", 2, E_INVALID, 0, 3, "VEX map 0"),
    ("d5000f0b", 2, E_INVALID, 0, 3, "REX2 followed by 0F"),
    ("d58038c0", 2, E_INVALID, 0, 3, "REX2 map 1 followed by 38"),
    ("d5008fc0", 2, 4, 4, "POP", "REX2 + 8F /0 is POP"),
    ("0f0fc0bb", 2, 4, 4, "PSWAPD", "3DNow!: the opcode is the last byte"),
    ("0f0fc000", 2, E_INVALID, 4, 3, "3DNow! suffix without a row"),
    ("0f38ffc0", 2, E_INVALID, 4, 3, "0F 38 opcode without a row: length known"),
    ("f20f38f0c1", 2, 5, 5, "CRC32", ""),
    ("40", 1, 1, 1, "INC", "40 is INC outside 64-bit mode"),
    ("4040", 2, E_TRUNC, 0, 1, "REX REX needs an opcode"),
    ("62f27d48c6", 2, E_TRUNC, 0, 1, "EVEX needs its ModRM"),
    # flags
    ("f30f1efa", 2, 4, 4, "ENDBR64", ""),
    ("f30f1efa", 2 | DZ_F_NO_CET, 4, 4, "NOP", "CET off: the hint NOP"),
    ("f30f1efa", 2 | DZ_F_NO_HINTS, 4, 4, "NOP", "NO_HINTS covers 0F 1E"),
    ("0f0d08", 2, 3, 3, "PREFETCHW", ""),
    ("0f0d08", 2 | DZ_F_NO_HINTS, 3, 3, "NOP", "overlay row"),
    ("0f1808", 2, 3, 3, "PREFETCHT0", ""),
    ("0f1808", 2 | DZ_F_NO_HINTS, 3, 3, "NOP", "overlay row"),
    ("0f1c00", 2, 3, 3, "CLDEMOTE", ""),
    ("0f1c00", 2 | DZ_F_NO_HINTS, 3, 3, "NOP", ""),
    ("f30fb8c1", 2, 4, 4, "POPCNT", ""),
    ("f30fb8c1", 2 | DZ_F_NO_ABM, E_INVALID, 4, 6, "POPCNT gated"),
    ("f30fbcc1", 2, 4, 4, "TZCNT", ""),
    ("f30fbcc1", 2 | DZ_F_NO_ABM, 4, 4, "BSF", ""),
    ("f30fbdc1", 2 | DZ_F_NO_ABM, 4, 4, "BSR", ""),
    ("660f1a00", 2, 4, 4, "NOP", "MPX off by default"),
    ("660f1a00", 2 | DZ_F_MPX, 4, 4, "BNDMOV", ""),
    ("660f1a00", 2 | DZ_F_MPX | DZ_F_NO_HINTS, 4, 4, "NOP", "NO_HINTS wins"),
    ("82c005", 1, 3, 3, "ADD", "82 /0 alias"),
    ("82c005", 1 | DZ_F_DOC_ONLY, E_INVALID, 3, 6, ""),
    ("d6", 1, 1, 1, "SALC", ""),
    ("d6", 1 | DZ_F_DOC_ONLY, E_INVALID, 1, 6, ""),
    ("f6c805", 2, 3, 3, "TEST", "F6 /1 alias"),
    ("f6c805", 2 | DZ_F_DOC_ONLY, E_INVALID, 3, 6, "length keeps the imm8"),
    ("c0f005", 2 | DZ_F_DOC_ONLY, E_INVALID, 3, 6, "shift /6"),
    ("62f47c080111", 2, 6, 6, "ADD", "APX EVEX map 4"),
    ("62f47c080111", 2 | DZ_F_NO_APX, E_INVALID, 6, 6, "map 4 without APX"),
    ("0f05", 1, 2, 2, "SYSCALL_AMD", "0F 05 outside 64-bit mode"),
    ("0f05", 2, 2, 2, "SYSCALL", ""),
    ("c5f858c1", 0, 4, 4, "VADDPS", "VEX in 16-bit mode"),
]


def run_edge(ref: dz_refdec.RefDec, tab: TabDec, ids: list[str]) -> list[str]:
    fails = []
    for item in EDGE:
        hexs, word, ret, ln, what, note = item[:6]
        data = bytes.fromhex(hexs)
        r = ref.decode(data, word & 3, word & ~3)
        t = tab.decode(data, word, check_tiers=True)
        if isinstance(what, str):
            ok = lambda x: (x.ret, x.len, ids[x.mnem]) == (ret, ln, what)
        else:
            ok = lambda x: (x.ret, x.len, x.row, x.mnem) == (ret, ln, what, 0)
        good = ok(r) and ok(t) and r == t
        if good and len(item) > 6:
            good = t.pfx & item[6][0] == item[6][1]
        if not good:
            fails.append("%s mode %#x (%s): want ret %d len %d %s; refdec %s, "
                         "tables %s" % (hexs, word, note, ret, ln, what,
                                        tuple(r), tuple(t)))
    return fails


# NASM

def nasm_tests(gen_check: ModuleType) -> list[tuple[int, str, str | None]]:
    """gen_check's instruction list plus addressing-form variations."""
    tests = [(t[0], t[1], t[2] if len(t) > 2 else None)
             for t in gen_check.TESTS]
    mem = {
        64: ["[rax]", "[rax+8]", "[rax+0x1000]", "[rsp]", "[rbp]", "[r12]",
             "[r13]", "[rsp+8]", "[rbp+0x100]", "[rax+rcx*4]",
             "[rax+rcx*4+8]", "[rbp+rcx*2+0x1000]", "[rcx*8+0x1000]",
             "[rel $+0x100]", "[abs 0x1000]", "[ebx]", "[ebx+esi*2+4]",
             "[fs:rax]", "[r8+r9*8-4]"],
        32: ["[eax]", "[ebp+8]", "[esp]", "[esp+eax*2+0x100]", "[0x1000]",
             "[bx+si]", "[bp+di+4]", "[bx+0x1234]", "[gs:eax]",
             "[ebp+ecx*4]"],
        16: ["[bx+si]", "[bp+8]", "[0x1234]", "[di]", "[bp]", "[bx+di+0x100]",
             "[eax]", "[esp+8]", "[eax+ecx*4+0x1000]", "[es:bx]"],
    }
    forms = {
        64: ["mov eax, %s", "add byte %s, 5", "add qword %s, 0x12345",
             "imul ecx, %s, 0x1234", "vaddps ymm1, ymm2, %s",
             "vaddps zmm1{k1}, zmm2, %s", "movaps xmm3, %s",
             "lea rdx, %s", "test dword %s, 0x11223344", "shl dword %s, 3"],
        32: ["mov eax, %s", "add byte %s, 5", "imul cx, %s, 0x1234",
             "vaddps ymm1, ymm2, %s", "movaps xmm3, %s", "lea edx, %s",
             "test dword %s, 0x11223344"],
        16: ["mov ax, %s", "add byte %s, 5", "imul ecx, %s, 0x12345",
             "movaps xmm3, %s", "lea dx, %s", "test word %s, 0x1122"],
    }
    for bits in (64, 32, 16):
        for form in forms[bits]:
            for m in mem[bits]:
                if "rel" in m and bits != 64:
                    continue
                tests.append((bits, form % m, None))
    return tests


def run_nasm(ref: dz_refdec.RefDec, tab: TabDec, texts: list[str],
             workdir: str) -> tuple[int, list[str], list[str]]:
    spec = importlib.util.spec_from_file_location("gen_check", HERE / "gen_check.py")
    gen_check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen_check)
    tests = nasm_tests(gen_check)
    fails: list[str] = []
    skipped: list[str] = []
    done = 0
    for bits in (16, 32, 64):
        mode = {16: 0, 32: 1, 64: 2}[bits]
        mine = [t for t in tests if t[0] == bits]
        try:
            codes = gen_check.assemble(bits, [t[1] for t in mine], workdir)
        except gen_check.NasmError as e:
            raise CheckError(str(e)) from e
        for i, (_, src, text) in enumerate(mine):
            code = codes[i]
            if isinstance(code, str) or not code:
                skipped.append("[%d] %s: %s" % (bits, src, code or "no bytes"))
                continue
            done += 1
            want = text or gen_check.expected_text(src)
            for label, r in (("refdec", ref.decode(code, mode, 0)),
                             ("tables", tab.decode(code, mode, True)),
                             ("tables+pad", tab.decode(code + bytes(8), mode, True))):
                if r.ret != len(code):
                    fails.append("[%d] %s = %s: NASM %d bytes, %s %d"
                                 % (bits, src, code.hex(), len(code), label, r.ret))
                elif texts[r.mnem] != want:
                    fails.append("[%d] %s = %s: %s says %s"
                                 % (bits, src, code.hex(), label, texts[r.mnem]))
    return done, fails, skipped


# GNU objdump

SLOT = 32
_OBJ_LINE = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(?:\t(.*))?$")
_OBJ_ARGS = {0: ["-m", "i8086", "-M", "intel"],
             1: ["-m", "i386", "-M", "intel"],
             2: ["-m", "i386:x86-64", "-M", "intel,intel64"]}


def _pad_byte(code: bytes) -> int:
    """CC (int3) after the instruction, or 90 (nop) when the instruction
    itself ends in CC and the CC run could not be told from it."""
    return 0x90 if code[-1] == 0xCC else 0xCC


def objdump_lengths(samples: Sequence[tuple[str, int]], mode: int,
                    workdir: str) -> list[tuple[str, int, int | None, str]]:
    """[(hex, our length)] -> [(hex, ours, objdump length or None, text)].

    Each instruction sits at the start of a 32-byte slot, followed by
    one-byte padding instructions.  Following PLAN.md 10.2 the objdump
    length is the offset of the first line of the padding run that reaches
    the end of the slot, not the extent of the first listing line (objdump
    prints a voided REX and some prefixes on a line of their own).  None:
    objdump lost the slot (no line starts at it or the padding run is cut).
    """
    blob = bytearray()
    for hexs, _ in samples:
        code = bytes.fromhex(hexs)
        blob += code + bytes([_pad_byte(code)]) * (SLOT - len(code))
    path = Path(workdir, "o%d.bin" % mode)
    with open(path, "wb") as f:
        f.write(blob)
    run = subprocess.run(["objdump", "-D", "-b", "binary", "--insn-width=16"]
                         + _OBJ_ARGS[mode] + [path],
                         capture_output=True, text=True)
    if run.returncode:
        raise CheckError("objdump failed: " + run.stderr.strip())
    slots: collections.defaultdict[int, list[tuple[int, list[str], str]]] = \
        collections.defaultdict(list)
    for line in run.stdout.splitlines():
        m = _OBJ_LINE.match(line)
        if m:
            addr = int(m.group(1), 16)
            slots[addr // SLOT].append((addr, m.group(2).split(),
                                        (m.group(3) or "").strip()))
    out = []
    for i, (hexs, ours) in enumerate(samples):
        lines = slots.get(i, [])
        base = i * SLOT
        pad = "%02x" % _pad_byte(bytes.fromhex(hexs))
        k = len(lines)
        while k > 0 and lines[k - 1][1] == [pad]:
            k -= 1
        text = " | ".join(t for _, _, t in lines[:k])
        length = None
        if lines and lines[0][0] == base and k < len(lines) and \
                lines[-1][0] + len(lines[-1][1]) == base + SLOT:
            length = lines[k][0] - base
        out.append((hexs, ours, length, text))
    return out


_LEGACY_PREFIX = frozenset((0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67,
                            0xF0, 0xF2, 0xF3))
OBJDUMP_CLASSES = collections.OrderedDict((
    ("equal", "objdump prints no (bad) and the same length"),
    ("DIFFERENT", "objdump prints no (bad) and another length, or loses "
     "the slot: unexplained, fails the run"),
    ("voided REX", "a REX byte followed by another legacy prefix.  The REX "
     "is void and the prefixes before it still apply (SDM vol. 2, 2.2.1); "
     "objdump prints the prefixes up to the REX as a line of their own and "
     "decodes the rest without them, so a 66 or 67 before the REX is lost "
     "and its length differs (PLAN 7.6 notes the two-line listing)"),
    ("EVEX L'L = 3", "objdump rejects L'L = 3; XED's patterns for scalar "
     "(LIG) and rounding forms accept it, so both decoders do (PLAN 13, "
     "open validity question)"),
    ("prefix before VEX", "66 / F2 / F3 / F0 before VEX, EVEX or XOP: #UD "
     "on hardware and (bad) in objdump; ignored here below DZ_F_STRICT"),
    ("operand (bad), same extent", "objdump knows the opcode and marks an "
     "operand (bad) (the synthesised encoding repeats a register, uses "
     "mask 0 ...); the bytes it lists are the length found here"),
    ("operand (bad), other extent", "as above, but objdump stops inside "
     "the instruction: register forms of 0F 0D and MPX forms it rejects, "
     "which XED defines as NOPs or full instructions"),
    ("unknown to objdump", "objdump 2.47 prints (bad) for the opcode: "
     "instructions newer than it, undocumented x87 aliases, or prefix "
     "combinations it rejects (F2 0F BD, 66 / F2 0F 09)"),
))


# Always in the objdump sample (CPU mode, hex): the PLAN 7.6 voided-REX case
# and the two cases where a 66 / 67 precedes the voided REX.
OBJDUMP_EXTRA = ((2, "486689c8"), (2, "664864251234"), (2, "664867a91234"))


def _objdump_class(code: bytes, mode: int, ours: int, theirs: int | None, text: str) -> str:
    i = 0
    rex_then_prefix = False
    while i < len(code) and (code[i] in _LEGACY_PREFIX
                             or (mode == 2 and 0x40 <= code[i] <= 0x4F)):
        if mode == 2 and 0x40 <= code[i] <= 0x4F and i + 1 < len(code) \
                and code[i + 1] in _LEGACY_PREFIX:
            rex_then_prefix = True
        i += 1
    vec = i < len(code) - 1 and (
        (code[i] in (0xC4, 0xC5, 0x62) and (mode == 2 or code[i + 1] >= 0xC0))
        or (code[i] == 0x8F and code[i + 1] & 0x1F >= 8))
    if "(bad)" not in text:
        if theirs == ours:
            return "equal"
        return "voided REX" if rex_then_prefix and theirs is not None \
            else "DIFFERENT"
    if vec and code[i] == 0x62 and i + 3 < len(code) and code[i + 3] >> 5 & 3 == 3:
        return "EVEX L'L = 3"
    if vec and i and any(b in (0x66, 0xF2, 0xF3, 0xF0) for b in code[:i]):
        return "prefix before VEX"
    if not text.startswith("(bad)"):
        return "operand (bad), same extent" if theirs == ours \
            else "operand (bad), other extent"
    return "unknown to objdump"


def run_objdump(samples: dict[int, list[tuple[str, int]]],
                workdir: str) -> tuple[list[str], list[str], int]:
    """samples: {mode: [(hex, our length)]}.
    -> (summary lines, itemised lines, number of unexplained differences).

    PLAN.md 10.2: "an input that either tool prints as (bad) has no length
    from that tool".  Every sample is put in one class of OBJDUMP_CLASSES;
    every sample outside "equal" is listed on its own line.
    """
    summary: list[str] = []
    detail: list[str] = []
    unexplained = 0
    for mode in (0, 1, 2):
        items = sorted(set(samples[mode]))
        res = objdump_lengths(items, mode, workdir)
        count: collections.Counter[str] = collections.Counter()
        groups: collections.defaultdict[tuple[str, str], list[str]] = \
            collections.defaultdict(list)
        for hexs, ours, theirs, text in res:
            kind = _objdump_class(bytes.fromhex(hexs), mode, ours, theirs, text)
            count[kind] += 1
            if kind != "equal":
                groups[(kind, _key(hexs, mode))].append(
                    "%s ours %d objdump %s [%s]" % (hexs, ours, theirs, text))
        unexplained += count["DIFFERENT"]
        summary.append("  %d-bit: %d sampled: %s" % (
            (16, 32, 64)[mode], len(items), ", ".join(
                "%s %d" % (k, count[k]) for k in OBJDUMP_CLASSES)))
        by_kind: collections.defaultdict[str, list[str]] = collections.defaultdict(list)
        for (kind, key), lst in sorted(groups.items()):
            by_kind[kind].append("%s x%d" % (key, len(lst)))
            detail += ["  %d-bit %s, %s: %s" % ((16, 32, 64)[mode], kind, key, x)
                       for x in lst]
        for kind in OBJDUMP_CLASSES:
            if kind in by_kind:
                detail.append("  %d-bit %s, by mnemonic: %s" % (
                    (16, 32, 64)[mode], kind, " ".join(by_kind[kind])))
    summary += ["  %s: %s" % kv for kv in OBJDUMP_CLASSES.items()]
    return summary, detail, unexplained


_REF_FOR_KEY: dz_refdec.RefDec | None = None


def _key(hexs: str, mode: int) -> str:
    """Group label of a sample: the mnemonic the reference decoder gives."""
    r = _REF_FOR_KEY.decode(bytes.fromhex(hexs), mode, 0)
    return _REF_FOR_KEY.ids[r.mnem]


def tool_versions() -> list[str]:
    out = []
    for cmd in (["nasm", "-v"], ["objdump", "--version"]):
        try:
            run = subprocess.run(cmd, capture_output=True, text=True)
            out.append(run.stdout.splitlines()[0].strip())
        except (OSError, IndexError):
            out.append("%s: not found" % cmd[0])
    return out


# driver

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--header", default=str(ROOT / "dizam.h"))
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--random", type=int, default=2000000,
                    help="random byte strings per CPU mode")
    ap.add_argument("--quick", action="store_true",
                    help="every 37th ModRM value and 5%% of the random strings")
    ap.add_argument("--skip", default="", help="nasm,objdump")
    ap.add_argument("--out", default=str(ROOT / "build" / "tab_check.txt"))
    args = ap.parse_args(argv)
    try:
        return run_checks(args)
    except CheckError as e:
        print(e, file=sys.stderr)
        return 1
    except OSError as e:
        print("tab_check: %s" % e, file=sys.stderr)
        return 1


def run_checks(args: argparse.Namespace) -> int:
    """Every comparison of the module docstring.  -> exit status."""
    skip = set(filter(None, args.skip.split(",")))
    t0 = time.perf_counter()
    lines: list[str] = []
    failed: list[str] = []

    def say(text: str) -> None:
        print(text, flush=True)
        lines.append(text)

    def verdict(label: str, ok: bool) -> str:
        if not ok:
            failed.append(label)
        return "ok  " if ok else "FAIL"

    with open(args.rows, encoding="utf-8") as f:
        db = json.load(f)
    ref = dz_refdec.RefDec(db)
    tab = TabDec(args.header)
    global _REF_FOR_KEY
    _REF_FOR_KEY = ref
    say("tab_check: %s (%d rows, %d bytes of tables) against %s%s" % (
        os.path.relpath(args.header), tab.D["DZ__NROW"],
        _table_bytes(args.header),
        os.path.relpath(args.rows), ", QUICK" if args.quick else ""))
    say("inputs: XED %s, %d patterns; %s; Python %s" % (
        db["meta"]["xed_tag"], db["meta"]["patterns"],
        "; ".join(tool_versions()), sys.version.split()[0]))

    pool = multiprocessing.Pool(args.jobs, _init, (args.header, args.rows))
    crashes: list[str] = []

    def run(tasks: list[tuple[Any, ...]]) -> dict[str, Any]:
        total = _Tally().result()
        total["issues"] = []
        total["forms"] = set()
        for res in pool.imap_unordered(_work, tasks, chunksize=1):
            for k in ("n", "ok", "inv_len", "inv", "trunc", "long", "nbad"):
                total[k] += res[k]
            total["bad"] += res["bad"]
            total["forms"] |= res["forms"]
            total["sample"] += res["sample"]
            total["issues"] += res.get("issues", [])
            if "crash" in res:
                crashes.append(res["crash"])
        return total

    def show_bad(total: dict[str, Any]) -> None:
        for hexs, word, r, t in total["bad"][:12]:
            say("      %s mode %#x: refdec %s, tables %s" % (hexs, word, r, t))

    # (c) first: it is quick and the clearest when something basic is wrong
    fails = run_edge(ref, tab, ref.ids)
    say("%s (c) edge cases: %d of %d as expected by both decoders" % (
        verdict("edge", not fails), len(EDGE) - len(fails), len(EDGE)))
    for f in fails:
        say("      " + f)

    # (a) and (e)
    vectors, want = row_vectors(db)
    chunk = 400
    res = run([("vec", vectors[i:i + chunk]) for i in range(0, len(vectors), chunk)])
    covered = {(form, word & 3) for hexs, word, form, ret, ntr, good in res["sample"]
               if good}
    forms = {r["form"] for r in db["rows"]}
    missing = sorted(want - covered)
    no_vector = sorted(forms - {f for f, _ in want})
    ntrunc = sum(s[4] for s in res["sample"])
    bad_row = [i for i in res["issues"] if i[0] == "row"]
    bad_exact = [i for i in res["issues"] if i[0] == "exact"]
    bad_trunc = [i for i in res["issues"] if i[0] == "trunc"]
    # modes rows.json lists for a row but no machine state can reach: a
    # legacy row that needs REX.W, REX2 or a REX.B bit outside 64-bit mode
    by_form = {r["form"]: r for r in db["rows"]}
    declared = {(r["form"], {"16": 0, "32": 1, "64": 2}[m])
                for r in db["rows"] for m in r["shape"]["imm_class"]}
    unreachable = sorted(declared - want)
    odd = [fm for fm in unreachable if fm[1] == 2
           or by_form[fm[0]]["space"] != "legacy"
           or not all(any(c.get(v) == [1] for v in ("w", "rex2", "b3", "b4"))
                      for m in by_form[fm[0]]["match"] for c in m["cubes"])]
    say("%s (a) every row: %d encodings of %d rows; %d of %d reachable "
        "(row, mode) pairs decoded to their row by both decoders; rows "
        "without any encoding: %d; %d (row, mode) pairs of rows.json are "
        "unreachable (the row needs REX.W outside 64-bit mode), %d of them "
        "unexplained" % (
            verdict("rows", not bad_row and not bad_exact and not missing
                    and not no_vector and not res["nbad"] and not odd
                    and want <= declared),
            len(vectors), len(forms), len(want) - len(missing), len(want),
            len(no_vector), len(unreachable), len(odd)))
    for i in (bad_row + bad_exact)[:12]:
        say("      %s" % (i,))
    if missing:
        say("      uncovered (form, mode): %s" % missing[:12])
    say("%s (e) truncation: %d proper prefixes of the (a) encodings, %d not "
        "DZ_E_TRUNC" % (verdict("trunc", not bad_trunc), ntrunc, len(bad_trunc)))
    for i in bad_trunc[:12]:
        say("      %s" % (i,))
    row_samples: collections.defaultdict[int, list[tuple[str, int]]] = \
        collections.defaultdict(list)
    for hexs, word, form, ret, ntr, good in res["sample"]:
        if good and not word & ~3:
            row_samples[word & 3].append((hexs, ret))

    # (b)
    tasks = _enum_tasks(args.quick, 0.0015)
    by_label: collections.OrderedDict[str, list[tuple[Any, ...]]] = collections.OrderedDict()
    for label, task in tasks:
        by_label.setdefault(label, []).append(task)
    enum_samples: collections.defaultdict[int, list[tuple[str, int]]] = \
        collections.defaultdict(list)
    seen_forms: set[int] = set()
    for label, group in by_label.items():
        res = run(group)
        seen_forms |= res["forms"]
        say("%s (b) %-6s %9d encodings (%d prefix settings x 256 opcodes x "
            "%d ModRM): %d rows found, %d valid, %d invalid with a length, "
            "%d invalid without, %d other; mismatches %d" % (
                verdict("enum " + label, not res["nbad"]), label, res["n"],
                len(group), 256 // (37 if args.quick else 1) + bool(args.quick),
                len(res["forms"]), res["ok"], res["inv_len"], res["inv"],
                res["trunc"] + res["long"], res["nbad"]))
        show_bad(res)
        for hexs, word, ret in res["sample"]:
            if not word & ~3:
                enum_samples[word & 3].append((hexs, ret))
    say("     (b) rows reached by the enumeration: %d of %d" % (
        len(seen_forms), len(forms)))

    # (d)
    count = args.random // 20 if args.quick else args.random
    per = 20000
    for mode in (0, 1, 2):
        res = run([("rand", mode, 0xD12A0000 + mode * 100000 + i, per)
                   for i in range((count + per - 1) // per)])
        say("%s (d) random, %d-bit: %d strings: %d valid, %d invalid with a "
            "length, %d invalid without, %d truncated, %d too long; "
            "mismatches %d" % (
                verdict("random %d" % mode, not res["nbad"]), (16, 32, 64)[mode],
                res["n"], res["ok"], res["inv_len"], res["inv"], res["trunc"],
                res["long"], res["nbad"]))
        show_bad(res)
    pool.close()
    pool.join()
    for c in crashes[:10]:
        say("FAIL worker crashed: " + c)
    if crashes:
        failed.append("crash")

    with tempfile.TemporaryDirectory() as work:
        if "nasm" not in skip:
            done, fails, skipped = run_nasm(ref, tab, ref.texts, work)
            say("%s NASM: %d instructions assembled; length and mnemonic "
                "equal for %d; %d not assembled" % (
                    verdict("nasm", not fails and done >= 500), done,
                    done - len({f.split(":")[0] for f in fails}), len(skipped)))
            for f in fails + skipped:
                say("      " + f)
        if "objdump" not in skip:
            samples = {m: row_samples[m] + enum_samples[m] for m in (0, 1, 2)}
            for mode, hexs in OBJDUMP_EXTRA:
                samples[mode].append(
                    (hexs, tab.decode(bytes.fromhex(hexs), mode).ret))
            summary, detail, unexplained = run_objdump(samples, work)
            say("%s objdump: lengths of the (a) encodings and of a sample of "
                "(b), default flags; %d unexplained differences (itemised "
                "list in %s)" % (verdict("objdump", not unexplained),
                                 unexplained, os.path.relpath(args.out)))
            for line in summary:
                say(line)
            lines.append("objdump, every sample that is not 'equal':")
            lines.extend(detail)

    say("tab_check: %s in %.0f s%s" % (
        "all comparisons hold" if not failed else "FAILED: " + ", ".join(failed),
        time.perf_counter() - t0, " (quick run)" if args.quick else ""))
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 1 if failed else 0


def _table_bytes(header: str) -> int:
    with open(header, encoding="utf-8") as f:
        text = f.read()
    a, b = dz_tabs.region(text)
    width = {"dz_u8": 1, "dz_u16": 2, "dz_u32": 4, "dz_u64": 8}
    return sum(width[m.group(1)] * int(m.group(3), 0)
               for m in dz_tabs._MEMBER.finditer(text[a:b]))


if __name__ == "__main__":
    sys.exit(main())
