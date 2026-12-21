#!/usr/bin/env python3
"""dz_refdec.py - slow, plain reference decoder for dizam.

    python -I tools/dz_refdec.py [--rows build/rows.json] [--mode 64]
                                 [--flags AMD,NO_APX] HEXBYTES ...

It works only from ``rows.json`` (the row model of generator stages 1 to 6)
and from the decoding rules of PLAN.md section 7.  It never reads the
emitted C tables: tests/tab_check.py compares the two.

Result of ``RefDec.decode(data, mode, flags)``: ``Result(ret, len, row,
mnem, pfx)``

  ret   the instruction length, or DZ_E_TRUNC (-1), DZ_E_INVALID (-2),
        DZ_E_LONG (-3);
  len   the length when the structure is known (also on DZ_E_INVALID with
        a known structure), else 0;
  row   the form id of the matching row (rows.json ``form``), or the error
        row: DZ_ERR_TRUNC 1, DZ_ERR_LONG 2, DZ_ERR_UD_OPCODE 3,
        DZ_ERR_UD_MODE 4, DZ_ERR_UD_FILTER 5, DZ_ERR_UD_FEATURE 6;
  mnem  the mnemonic id (0 on an error);
  pfx   the prefix word of README section 5 (0 when ``len`` is 0).

Rules (each is PLAN.md section 7 or a decision recorded with this tool)
------------------------------------------------------------------------
Bytes beyond ``len(data)`` read as zero.  ``used`` is the number of leading
bytes a result depends on; a result with ``used > len(data)`` is
DZ_E_TRUNC.  For a length ``n`` it is ``n``; for DZ_E_LONG it is 15; for
DZ_E_INVALID without a length it runs through the opcode byte (or through
the byte that decided it).

1. Prefixes.  26 2E 36 3E 64 65 66 67 F0 F2 F3 are prefixes in every mode.
   Of F2 / F3 the later one counts.  In 64-bit mode 26 / 2E / 36 / 3E never
   replace a segment; 2E and 3E are remembered as hints.  40..4F are REX in
   64-bit mode: a REX followed by another prefix or REX is dropped.  No
   opcode within the first 15 bytes is DZ_E_LONG.
2. D5 in 64-bit mode is REX2 (invalid under DZ_F_NO_APX).  C4, C5 and 62
   are VEX3, VEX2 and EVEX in 64-bit mode, and elsewhere when the top two
   bits of the next byte are set (otherwise LES / LDS / BOUND).  8F is XOP
   when the low five bits of the next byte are 8 or more (otherwise POP).
   A REX before any of them, a map above 15 or a map with no rows is
   DZ_E_INVALID (UD_OPCODE).  After REX2 the next byte is the opcode: a
   prefix, REX, 0F, C4, C5, 62 or D5 there (map 0) and 38, 3A or 0F (map 1)
   are UD_OPCODE.  66 / F2 / F3 / F0 before VEX, EVEX or XOP are ignored.
3. Structure.  The matching row gives ModRM presence and immediate class.
   When no row matches, the structure is that of the opcode cell:
   legacy map 0 is judged per mode group (16/32-bit, 64-bit) and a cell
   with no row in the group is DZ_E_INVALID (UD_MODE when another mode has
   rows, else UD_OPCODE); every other map is judged over all modes.  An
   empty cell takes the shape of its map when all cells of the map have one
   shape; an empty VEX / EVEX cell otherwise takes the shape of the EVEX /
   VEX cell with the same map and opcode; else it is UD_OPCODE without a
   length.  Where the rows of a cell disagree: an immediate only for some
   /digit values follows ModRM.reg; 0F FF (UD0) follows DZ_F_AMD; A1 follows
   REX2 (JMPABS); 0F 78 has two imm8 when the mandatory prefix is 66 or F2.
4. Identification.  A row matches when its opcode cell is the
   instruction's and one of its cubes accepts the state.  Otherwise the
   error is UD_OPCODE (empty cell), UD_FEATURE (a row matches under other
   feature flags), UD_MODE (a row matches in another CPU mode, with the 67
   prefix kept and any feature flags) or UD_FILTER.
5. DZ_F_NO_HINTS also acts as DZ_F_NO_CET and cancels DZ_F_MPX (the
   ``implies`` list of rows.json).
"""
from __future__ import annotations

import collections
import json
import os
import sys
from collections.abc import Iterable, Sequence
from typing import Any

DZ_16, DZ_32, DZ_64 = 0, 1, 2
FLAG = collections.OrderedDict((
    ("DZ_F_AMD", 0x00100), ("DZ_F_KNC", 0x00800), ("DZ_F_MPX", 0x01000),
    ("DZ_F_NO_APX", 0x02000), ("DZ_F_NO_CET", 0x04000),
    ("DZ_F_NO_HINTS", 0x08000), ("DZ_F_NO_ABM", 0x10000),
    ("DZ_F_DOC_ONLY", 0x20000)))
E_TRUNC, E_INVALID, E_LONG = -1, -2, -3
ERR_TRUNC, ERR_LONG, ERR_UD_OPCODE, ERR_UD_MODE, ERR_UD_FILTER, \
    ERR_UD_FEATURE = 1, 2, 3, 4, 5, 6

PFX_66, PFX_67, PFX_LOCK, PFX_F3, PFX_F2 = 1, 2, 4, 8, 16
PFX_REX, PFX_REX2, PFX_VEX, PFX_EVEX, PFX_XOP = 0x100, 0x200, 0x400, 0x800, 0x1000
PFX_2E, PFX_3E = 0x2000, 0x4000
SEGMENT = {0x26: 1, 0x2E: 2, 0x36: 3, 0x3E: 4, 0x64: 5, 0x65: 6}
PREFIXES = frozenset(SEGMENT) | {0x66, 0x67, 0xF0, 0xF2, 0xF3}

Result = collections.namedtuple("Result", "ret len row mnem pfx")
Shape = collections.namedtuple("Shape", "modrm imm special")
# special: None, "one-byte" (ModRM.mod ignored: no SIB, no displacement),
# "3dnow" (the opcode byte follows the ModRM bytes)


def imm_len(ic: int, mode: int, o66: int, w: int, a67: int, amd: int) -> int:
    """Byte length of immediate class ``ic`` (PLAN 5.4).

    ``o66`` is the operand-size prefix (66, or pp = 66 under VEX / EVEX),
    ``w`` is REX.W / VEX.W and counts only in 64-bit mode.
    """
    if mode == DZ_64:
        osz = 8 if w else 2 if o66 else 4
        asz = 4 if a67 else 8
    elif mode == DZ_32:
        osz, asz = (2 if o66 else 4), (2 if a67 else 4)
    else:
        osz, asz = (4 if o66 else 2), (4 if a67 else 2)
    iz = min(osz, 4)
    if ic in (0, 15):
        return 0
    if ic in (1, 8, 13):
        return 1
    if ic == 2:
        return 2
    if ic in (3, 14):
        return iz
    if ic == 4:
        return osz
    if ic == 5:
        return 3
    if ic == 6:
        return 2 + iz
    if ic == 7:
        return asz
    if ic == 9:                       # near branch: 32 bits in 64-bit mode,
        if mode == DZ_64:             # 16 with 66 on AMD (W wins)
            return 2 if (amd and o66 and not w) else 4
        return iz
    if ic == 10:
        return 2
    if ic == 11:
        return 8
    if ic == 12:
        return 4
    raise ValueError(ic)


def modrm_len(modrm: int, sib: int, a16: bool) -> int:
    """Bytes of ModRM + SIB + displacement."""
    mod, rm = modrm >> 6, modrm & 7
    if mod == 3:
        return 1
    if a16:
        return 1 + (2 if (mod == 0 and rm == 6) else (0, 1, 2)[mod])
    n = 1 + (0, 1, 4)[mod]
    if rm == 4:
        n += 1
        if mod == 0 and sib & 7 == 5:
            n += 4
    elif mod == 0 and rm == 5:
        n += 4
    return n


class _Row:
    __slots__ = ("form", "mnem", "cc", "modrm", "imm", "special", "cubes",
                 "modes", "name")

    def __init__(self, j: dict[str, Any], ids: list[str], var_index: dict[str, int]) -> None:
        self.form = j["form"]
        self.name = j["mnemonic"]
        self.mnem = ids.index(j["mnemonic"])
        self.cc = j["cc"]["source"] if j["cc"] else None
        self.modrm = j["shape"]["modrm"]
        self.imm = {int(m): c for m, c in j["shape"]["imm_class"].items()}
        ignored = j["props"]["mod_ignored"]
        if "is" not in ignored:
            raise ValueError("row %d: mod_ignored varies" % j["id"])
        self.special = ("3dnow" if (j["space"], j["map"]) == ("legacy", 15)
                        else "one-byte" if ignored["is"] else None)
        # opcode -> [((var index, value bit mask), ...)]
        self.cubes: dict[int, list[tuple[tuple[int, int], ...]]] = {}
        self.modes: dict[int, set[int]] = {}   # opcode -> set of DZ_16 / DZ_32 / DZ_64
        for m in j["match"]:
            comp = []
            modes = set()
            for cube in m["cubes"]:
                if not self.modrm and set(cube) & {"mod", "reg", "rm"}:
                    raise ValueError("row %d filters on ModRM without one"
                                     % j["id"])
                comp.append(tuple((var_index[v], sum(1 << x for x in vals))
                                  for v, vals in cube.items()))
                ma = cube.get("ma", range(6))
                modes |= {x >> 1 for x in ma}
            for op in m["opcodes"]:
                self.cubes[op] = comp
                self.modes[op] = modes

    def shape(self, mode: int) -> Shape:
        return Shape(self.modrm, self.imm[(16, 32, 64)[mode]], self.special)

    def shapes(self, modes: Iterable[int]) -> set[Shape]:
        return {Shape(self.modrm, self.imm[(16, 32, 64)[m]], self.special)
                for m in modes if (16, 32, 64)[m] in self.imm}


VARS = ("ma", "mod", "reg", "rm", "w", "p66", "rep", "rex2", "b3", "b4",
        "lock", "pp", "ll", "b", "aaa", "z", "u", "v4")


class RefDec:
    """The reference decoder.  ``rows`` is a path or the parsed rows.json."""

    def __init__(self, rows: str | dict[str, Any] = "build/rows.json") -> None:
        if isinstance(rows, str):
            with open(rows, encoding="utf-8") as f:
                rows = json.load(f)
        meta = rows["meta"]
        self.meta = meta
        self.ids = rows["ids"]
        self.texts = rows["texts"]
        self.fnames = list(meta["flags"])
        self.vars = VARS + tuple("f." + n for n in self.fnames)
        vi = {v: i for i, v in enumerate(self.vars)}
        self.vi = vi
        self.cells: collections.defaultdict[tuple[str, int, int], list[_Row]] = \
            collections.defaultdict(list)
        self.maps: set[tuple[str, int]] = set()
        self.by_form: dict[int, _Row] = {}
        for j in rows["rows"]:
            row = _Row(j, self.ids, vi)
            self.by_form[row.form] = row
            self.maps.add((j["space"], j["map"]))
            for op in row.cubes:
                self.cells[(j["space"], j["map"], op)].append(row)
        self.implies = [tuple(i) for i in meta.get("implies", [])]
        # per cell: which feature variables its cubes read, and whether mode
        self.cell_feats: dict[tuple[str, int, int], list[int]] = {}
        self.cell_ma: dict[tuple[str, int, int], bool] = {}
        for cell, rws in self.cells.items():
            used = {i for r in rws for c in r.cubes[cell[2]] for i, _ in c}
            self.cell_feats[cell] = sorted(i for i in used if i >= len(VARS))
            self.cell_ma[cell] = vi["ma"] in used
        self.uniform: dict[tuple[str, int], Shape] = {}
        for sm in self.maps:
            shapes: set[Shape] = set()
            for cell, rws in self.cells.items():
                if cell[:2] == sm:
                    for r in rws:
                        shapes |= r.shapes(r.modes[cell[2]])
            if len(shapes) == 1 and sm not in (("legacy", 0), ("legacy", 1)):
                self.uniform[sm] = shapes.pop()
        self._fcache: dict[int, tuple[int, ...]] = {}

    # feature flags
    def features(self, flags: int) -> tuple[int, ...]:
        """Mode-word flags -> tuple of feature values in ``self.fnames``
        order, with the imply rules applied."""
        key = flags & 0x3F900
        if key not in self._fcache:
            f: dict[str, int] = {}
            for name in self.fnames:
                readme, default = self.meta["flags"][name]
                f[name] = default ^ int(bool(flags & FLAG[readme]))
            for a, av, b, bv in self.implies:
                if f[a] == av:
                    f[b] = bv
            self._fcache[key] = tuple(f[n] for n in self.fnames)
        return self._fcache[key]

    def _feature_choices(self, idxs: list[int]) -> list[list[tuple[int, int]]]:
        """Every reachable assignment of the feature variables ``idxs``."""
        out = []
        names = [self.vars[i][2:] for i in idxs]
        for bits in range(1 << len(idxs)):
            f = {name: bits >> k & 1 for k, name in enumerate(names)}
            ok = True
            for a, av, b, bv in self.implies:
                if a in f and b in f and f[a] == av and f[b] != bv:
                    ok = False
            if ok:
                out.append([(i, f[self.vars[i][2:]]) for i in idxs])
        return out

    # matching
    @staticmethod
    def _match(rows: Iterable[_Row], op: int, st: Sequence[int]) -> _Row | None:
        for row in rows:
            for cube in row.cubes[op]:
                for i, mask in cube:
                    if not mask >> st[i] & 1:
                        break
                else:
                    return row
        return None

    def _error(self, cell: tuple[str, int, int], rows: Iterable[_Row],
               st: Sequence[int]) -> int:
        """Why no row of a populated cell matches ``st``."""
        op = cell[2]
        feats = self._feature_choices(self.cell_feats[cell])
        for choice in feats:
            t = list(st)
            for i, v in choice:
                t[i] = v
            if self._match(rows, op, t):
                return ERR_UD_FEATURE
        if self.cell_ma[cell]:
            a67 = st[0] & 1
            for mode in (0, 1, 2):
                for choice in feats:
                    t = list(st)
                    t[0] = mode * 2 + a67
                    for i, v in choice:
                        t[i] = v
                    if self._match(rows, op, t):
                        return ERR_UD_MODE
        return ERR_UD_FILTER

    # structure of a cell when no row matches
    def _cell_shape(self, cell: tuple[str, int, int], mode: int,
                    st: Sequence[int]) -> Shape | int:
        """-> Shape, or the DZ_ERR_* of a cell without structure."""
        space, mapno, op = cell
        rows: Sequence[_Row] = self.cells.get(cell, ())
        if (space, mapno) == ("legacy", 0):
            group = (DZ_64,) if mode == DZ_64 else (DZ_16, DZ_32)
            cand = [r for r in rows if r.modes[op] & set(group)]
            if not cand:
                return ERR_UD_MODE if rows else ERR_UD_OPCODE
            shapes: set[Shape] = set()
            for r in cand:
                shapes |= r.shapes(r.modes[op] & set(group))
        else:
            cand = list(rows)
            if not cand:
                if (space, mapno) in self.uniform:
                    return self.uniform[(space, mapno)]
                if space in ("vex", "evex"):
                    other = ("evex" if space == "vex" else "vex", mapno, op)
                    shapes = set()
                    for r in self.cells.get(other, ()):
                        shapes |= r.shapes(r.modes[op])
                    if len(shapes) == 1:
                        return shapes.pop()
                return ERR_UD_OPCODE
            shapes = set()
            for r in cand:
                shapes |= r.shapes(r.modes[op])
        if len(shapes) == 1:
            return next(iter(shapes))
        # the rows disagree: follow the one variable that decides
        for var in ("reg", "f.amd", "rex2"):
            i = self.vi[var]
            got: set[Shape] = set()
            for r in cand:
                for cube in r.cubes[op]:
                    if all(mask >> st[j] & 1 for j, mask in cube if j == i):
                        got |= r.shapes(r.modes[op])
                        break
            if len(got) == 1:
                return got.pop()
        if shapes == {Shape(True, 0, None), Shape(True, 10, None)}:
            pp = 2 if st[self.vi["rep"]] == 3 else 3 if st[self.vi["rep"]] == 2 \
                else st[self.vi["p66"]]
            return Shape(True, 10 if pp in (1, 3) else 0, None)
        raise ValueError("cell %s: no rule for shapes %s" % (cell, shapes))

    # the decoder
    def decode(self, data: bytes, mode: int, flags: int = 0) -> Result:
        avail = len(data)
        if not avail:
            return Result(E_TRUNC, 0, ERR_TRUNC, 0, 0)
        buf = bytes(data) + bytes(24)
        m64 = mode == DZ_64

        def invalid(used: int, err: int) -> Result:
            if used > avail:
                return Result(E_TRUNC, 0, ERR_TRUNC, 0, 0)
            return Result(E_INVALID, 0, err, 0, 0)

        # 1. prefixes
        i = 0
        pfx = 0
        rex: int | None = None
        while True:
            if i >= 15:
                if avail < 15:
                    return Result(E_TRUNC, 0, ERR_TRUNC, 0, 0)
                return Result(E_LONG, 0, ERR_LONG, 0, 0)
            b = buf[i]
            if b in PREFIXES:
                rex = None
                if b == 0x66:
                    pfx |= PFX_66
                elif b == 0x67:
                    pfx |= PFX_67
                elif b == 0xF0:
                    pfx |= PFX_LOCK
                elif b == 0xF2:
                    pfx = (pfx & ~PFX_F3) | PFX_F2
                elif b == 0xF3:
                    pfx = (pfx & ~PFX_F2) | PFX_F3
                else:
                    if not (m64 and b < 0x64):
                        pfx = (pfx & ~0xE0) | SEGMENT[b] << 5
                    if b == 0x2E:
                        pfx |= PFX_2E
                    if b == 0x3E:
                        pfx |= PFX_3E
            elif m64 and 0x40 <= b <= 0x4F:
                rex = b
            else:
                break
            i += 1

        # 2. REX, REX2, VEX, EVEX, XOP
        space, mapno = "legacy", 0
        w = b3 = b4 = rex2 = 0
        pp = ll = eb = aaa = z = 0
        u = v4 = 1
        nxt = buf[i + 1]
        if m64 and b == 0xD5:
            if rex is not None:
                return invalid(i + 1, ERR_UD_OPCODE)
            if flags & FLAG["DZ_F_NO_APX"]:
                return invalid(i + 1, ERR_UD_FEATURE)
            rex2, mapno = 1, nxt >> 7
            w, b3, b4 = nxt >> 3 & 1, nxt & 1, nxt >> 4 & 1
            pfx |= PFX_REX2
            i += 2
            op = buf[i]
            if mapno == 0 and (op in PREFIXES or 0x40 <= op <= 0x4F
                               or op in (0x0F, 0xC4, 0xC5, 0x62, 0xD5)):
                return invalid(i + 1, ERR_UD_OPCODE)
            if mapno == 1 and op in (0x38, 0x3A, 0x0F):
                return invalid(i + 1, ERR_UD_OPCODE)
        elif b in (0xC4, 0xC5, 0x62) and (m64 or nxt & 0xC0 == 0xC0):
            if rex is not None:
                return invalid(i + 1, ERR_UD_OPCODE)
            if b == 0xC5:
                space, mapno = "vex", 1
                ll, pp = nxt >> 2 & 1, nxt & 3
                pfx |= PFX_VEX
                i += 2
            elif b == 0xC4:
                p1 = buf[i + 2]
                space, mapno = "vex", nxt & 31
                w, ll, pp = p1 >> 7, p1 >> 2 & 1, p1 & 3
                pfx |= PFX_VEX
                i += 3
            else:
                p1, p2 = buf[i + 2], buf[i + 3]
                space, mapno = "evex", nxt & 7
                w, u, pp = p1 >> 7, p1 >> 2 & 1, p1 & 3
                z, ll, eb, v4, aaa = (p2 >> 7, p2 >> 5 & 3, p2 >> 4 & 1,
                                      p2 >> 3 & 1, p2 & 7)
                pfx |= PFX_EVEX
                i += 4
            op = buf[i]
            if (space, mapno) not in self.maps:
                return invalid(i + 1, ERR_UD_OPCODE)
        elif b == 0x8F and nxt & 0x1F >= 8:
            if rex is not None:
                return invalid(i + 2, ERR_UD_OPCODE)
            p1 = buf[i + 2]
            space, mapno = "xop", nxt & 31
            w, ll, pp = p1 >> 7, p1 >> 2 & 1, p1 & 3
            pfx |= PFX_XOP
            i += 3
            op = buf[i]
            if (space, mapno) not in self.maps:
                return invalid(i + 1, ERR_UD_OPCODE)
        else:
            op = b
            if rex is not None:
                w, b3 = rex >> 3 & 1, rex & 1
                pfx |= PFX_REX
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

        # 3. state
        a67 = pfx >> 1 & 1
        a16 = (mode == DZ_16) != bool(a67) and mode != DZ_64
        mo = i + 1                               # where ModRM would be
        modrm = buf[mo]
        if mapno == 15:
            op = buf[mo + modrm_len(modrm, buf[mo + 1], a16)]
        p66 = pfx & 1
        rep = 3 if pfx & PFX_F3 else 2 if pfx & PFX_F2 else 0
        st = (mode * 2 + a67, modrm >> 6, modrm >> 3 & 7, modrm & 7, w,
              p66, rep, rex2, b3, b4, pfx >> 2 & 1, pp, ll, eb, aaa, z, u,
              v4) + self.features(flags)
        cell = (space, mapno, op)
        rows: Sequence[_Row] = self.cells.get(cell, ())
        row = self._match(rows, op, st)

        # 4. structure and length
        if row is not None:
            shape = row.shape(mode)
        elif mapno == 15:
            shape = Shape(True, 0, "3dnow")
        else:
            found = self._cell_shape(cell, mode, st)
            if not isinstance(found, Shape):
                return invalid(i + 1, found)
            shape = found
        n = mo
        if shape.special == "one-byte":
            n += 1
        elif shape.modrm:
            n += modrm_len(modrm, buf[mo + 1], a16)
        o66 = p66 if space == "legacy" else int(pp == 1)
        n += imm_len(shape.imm, mode, o66, w and m64, a67,
                     flags & FLAG["DZ_F_AMD"])
        if shape.special == "3dnow":
            n += 1
        if n > 15:
            if avail < 15:
                return Result(E_TRUNC, 0, ERR_TRUNC, 0, 0)
            return Result(E_LONG, 0, ERR_LONG, 0, 0)
        if n > avail:
            return Result(E_TRUNC, 0, ERR_TRUNC, 0, 0)

        # 5. identification
        if row is None:
            err = self._error(cell, rows, st) if rows else ERR_UD_OPCODE
            return Result(E_INVALID, n, err, 0, pfx)
        mnem = row.mnem
        if row.cc == "opcode":
            mnem += op & 15
        elif row.cc == "scc":
            mnem += v4 << 3 | aaa
        return Result(n, n, row.form, mnem, pfx)


def parse_flags(text: str) -> int:
    """"AMD,NO_APX" -> mode-word flag bits."""
    out = 0
    for name in filter(None, text.replace("|", ",").split(",")):
        name = name.strip().upper()
        out |= FLAG[name if name.startswith("DZ_F_") else "DZ_F_" + name]
    return out


def main(argv: list[str]) -> int:
    rows, mode, flags = "build/rows.json", DZ_64, 0
    items: list[str] = []
    args = argv[1:]
    while args:
        a = args.pop(0)
        try:
            if a == "--rows":
                rows = args.pop(0)
            elif a == "--mode":
                mode = {"16": DZ_16, "32": DZ_32, "64": DZ_64}[args.pop(0)]
            elif a == "--flags":
                flags = parse_flags(args.pop(0))
            else:
                items.append(a)
        except (IndexError, KeyError) as e:
            print("dz_refdec: %s needs a value (mode 16, 32 or 64; flags DZ_F_* names): %s"
                  % (a, e), file=sys.stderr)
            return 2
    if not items:
        print(__doc__.split("\n\n")[1])
        return 2
    try:
        dec = RefDec(rows)
    except (OSError, ValueError) as e:
        print("dz_refdec: %s: %s" % (rows, e), file=sys.stderr)
        return 1
    for item in items:
        try:
            code = bytes.fromhex(item)
        except ValueError:
            print("dz_refdec: %r is not a hex byte string" % item, file=sys.stderr)
            return 1
        r = dec.decode(code, mode, flags)
        what = dec.ids[r.mnem] if r.mnem else "error row %d" % r.row
        print("%-32s ret %d len %d row %d %s pfx %04X" % (
            item, r.ret, r.len, r.row, what, r.pfx))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
