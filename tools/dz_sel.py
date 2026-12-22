#!/usr/bin/env python3
"""Stages 7 and 8 of the dizam table generator, decode side.

Input: ``rows.json`` and ``shapes.tsv`` as written by stages 1 to 6
(dz_gen.py).  Output: a ``Tables`` object holding every decode-side table as
plain integer lists, the final row numbering, and the stage-8 findings.
dz_tabs.py turns it into C.

    python -I tools/dz_sel.py build/          (stand-alone: build and verify)

What the tables decide
----------------------
Length (tier 1) never depends on identification: the shape byte ``lt`` of an
opcode cell gives ModRM presence and immediate class, or names a slow kind.
Identification (tier 2) is exact: for an instruction whose structure is
known, the tables return the row whose cubes accept the machine state, and
otherwise an error row.  The error row is, in this order,

  DZ_ERR_UD_OPCODE   the opcode cell has no row at all;
  DZ_ERR_UD_FEATURE  a row would match under other DZ_F_* feature flags;
  DZ_ERR_UD_MODE     a row would match in another CPU mode (16/32/64, the
                     67 prefix kept) and possibly other feature flags;
  DZ_ERR_UD_FILTER   anything else.

How identification is stored
----------------------------
One 32-bit *filter word* ``fw`` is built per instruction (layout below).

  root entry   [11:0] first row of the cell, [..:12] shape.
  shape        recipe + offset into the byte table ``sel``.
  recipe       (mask, mul, shift): h = ((fw & mask) * mul) >> shift.
  sel byte     0x00..0x77 row = first row + byte; 0x78..0x7F error row
               (byte & 7); 0x80..0xFF probe once more with shape
               DZ__NTOP + (byte & 0x7F).  At most two probes, no loop.
  row word     [10:0] mnemonic base id, [..:11] class.
  class word   [19:0] decode attributes; the generator keeps the validity
               class above them.
  validity     two record numbers per class, one for ModRM.mod != 3 and one
               for mod == 3; a record is a (mask, value) pair:
               d = (fw ^ value) & mask.  d == 0: the row stands.
               Else the result is an error row: UD_FEATURE when d has only
               feature bits, UD_MODE when it has only feature and mode
               bits, UD_FILTER otherwise.

The probe key of a cell holds the ``fw`` bits needed to pick the candidate
row and to give the right error where the validity check alone would give a
wrong one.  ModRM fields, the mandatory prefix and W are always resolved by
the key (``KEY_ONLY``), which keeps the validity records few; mode, feature
flags and the EVEX payload bits are left to the validity check where it is
exact.  Stage 8 replays
the finished arrays over every reachable state of every cell and compares
with the definition above, so the split between key and check is a size
decision, never a correctness one.

Filter word
-----------
All spaces:   0-2 ModRM.rm, 3-5 ModRM.reg, 6 mod == 3, 7 prefix 67 present,
              8-9 CPU mode (0, 1, 2 = 16, 32, 64-bit), 10 effective address
              size is 16, 11 effective address size is 64, 16-17 pp
              (0 none, 1 66, 2 F3, 3 F2), 23 W.
Legacy:       12 prefix 66 present, 13 F2 is the active repeat prefix,
              14 F3 is, 15 REX2, 18 REX.B / REX2.B3, 19 REX2.B4,
              22 DZ_F_AMD, 25 DZ_F_KNC (reserved, no row uses it),
              26 DZ_F_MPX, 27 DZ_F_NO_APX, 28 DZ_F_NO_CET,
              29 DZ_F_NO_HINTS, 30 DZ_F_NO_ABM, 31 DZ_F_DOC_ONLY.
              Bits 22 and 25-31 are (mode << 14) & 0xFE400000 after the
              ``imply`` rules of vendor.dzo have been applied to the mode
              word (DZ_F_NO_HINTS sets DZ_F_NO_CET and clears DZ_F_MPX).
              pp: F3 -> 2, F2 -> 3, else the 66 bit.
VEX/EVEX/XOP: 12 DZ_F_NO_APX, 13 aaa != 0, 14 "L'L is 3 and this is not
              the register form with b set" (EVL3), and straight from
              ``ext`` (PLAN 5.3): 18 X4 (= ~U), 24-26 aaa, 27 V4, 28 b,
              29-30 L'L, 31 z.  VEX and XOP have L at 29 and zeros in the
              EVEX-only bits.
"""
from __future__ import annotations

import collections
import itertools
import json
import random
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dz_fmt  # noqa: E402
import dz_opd  # noqa: E402

State = dict[str, int]
Cube = dict[str, frozenset[int]]
Cell = tuple[str, int, int]
Rec = tuple[int, int]
Content = tuple[str, int] | None
Solved = dict[Cell, tuple[tuple[int, ...], list[Content]]]
ShapeRows = dict[Cell, dict[int, dict[str, str]]]

SPACES = ("legacy", "vex", "evex", "xop")
MODES = (16, 32, 64)

ERR_TRUNC, ERR_LONG = 1, 2
ERR_UD_OPCODE, ERR_UD_MODE, ERR_UD_FILTER, ERR_UD_FEATURE = 3, 4, 5, 6
ERR_NAME = {3: "UD_OPCODE", 4: "UD_MODE", 5: "UD_FILTER", 6: "UD_FEATURE"}
ROW_BIAS = 8                 # rows 0..7 are error rows: row id = DZ_ERR_*

SEL_ERR = 0x78               # sel byte 0x78 | DZ_ERR_*
SEL_LINK = 0x80              # sel byte 0x80 | second-level shape
SEL_MAX_ROWS = 0x78

# lt shape bytes (PLAN 5.4)
LT_MODRM = 0x10
CAT_PREFIX, CAT_REX, CAT_ESC, CAT_SPECIAL, CAT_NONE = 1, 2, 3, 4, 7
PREFIX_CODE = collections.OrderedDict((
    (0x26, 0), (0x2E, 1), (0x36, 2), (0x3E, 3), (0x64, 4), (0x65, 5),
    (0x66, 6), (0x67, 7), (0xF0, 8), (0xF2, 9), (0xF3, 10)))
ESC_0F, ESC_0F38, ESC_0F3A, ESC_C4, ESC_C5, ESC_62, ESC_8F, ESC_D5 = range(8)
SK_MODRM1, SK_IBIB, SK_3DNOW, SK_UD0, SK_JMPABS = range(5)
SK_NAME = ("MODRM1", "IBIB", "3DNOW", "UD0", "JMPABS")
NONE_OPCODE, NONE_MODE = 0, 1

IMM_CLASS_NAMES = ("none", "ib", "iw", "iz", "iv", "iw+ib", "far", "moffs",
                   "rel8", "relz", "ib+ib", "abs64", "id", "grp3-ib",
                   "grp3-iz", "unused")

# README flag -> bit of the mode word (dizam.h)
DZ_F = collections.OrderedDict((
    ("DZ_F_AMD", 0x00100), ("DZ_F_KNC", 0x00800), ("DZ_F_MPX", 0x01000),
    ("DZ_F_NO_APX", 0x02000), ("DZ_F_NO_CET", 0x04000),
    ("DZ_F_NO_HINTS", 0x08000), ("DZ_F_NO_ABM", 0x10000),
    ("DZ_F_DOC_ONLY", 0x20000)))
FW_FLAG_SHIFT = 14           # fw feature bits = (mode << 14) & FW_FLAG_MASK
FW_FLAG_MASK = 0xFE400000


class BuildError(Exception):
    """The data breaks a rule the decode-side tables rely on."""


# filter word layout

def _easz(ma: int) -> int:
    return ((16, 32), (32, 16), (64, 32))[ma >> 1][ma & 1]


def _pp_legacy(s: State) -> int:
    return 2 if s["rep"] == 3 else 3 if s["rep"] == 2 else s["p66"]


Bit = collections.namedtuple("Bit", "name pos src fn kind")
# kind: "f" feature bit, "m" mode bit, "o" other (decides the error class)

_COMMON = (
    Bit("RM0", 0, ("rm",), lambda s: s["rm"] & 1, "o"),
    Bit("RM1", 1, ("rm",), lambda s: s["rm"] >> 1 & 1, "o"),
    Bit("RM2", 2, ("rm",), lambda s: s["rm"] >> 2 & 1, "o"),
    Bit("REG0", 3, ("reg",), lambda s: s["reg"] & 1, "o"),
    Bit("REG1", 4, ("reg",), lambda s: s["reg"] >> 1 & 1, "o"),
    Bit("REG2", 5, ("reg",), lambda s: s["reg"] >> 2 & 1, "o"),
    Bit("MOD3", 6, ("mod",), lambda s: s["mod"], "o"),
    Bit("A67", 7, ("ma",), lambda s: s["ma"] & 1, "o"),
    Bit("MODE0", 8, ("ma",), lambda s: int(s["ma"] >> 1 == 1), "m"),
    Bit("MODE1", 9, ("ma",), lambda s: int(s["ma"] >> 1 == 2), "m"),
    Bit("EA16", 10, ("ma",), lambda s: int(_easz(s["ma"]) == 16), "m"),
    Bit("EA64", 11, ("ma",), lambda s: int(_easz(s["ma"]) == 64), "m"),
)
_LEGACY = _COMMON + (
    Bit("P66", 12, ("p66",), lambda s: s["p66"], "o"),
    Bit("F2", 13, ("rep",), lambda s: int(s["rep"] == 2), "o"),
    Bit("F3", 14, ("rep",), lambda s: int(s["rep"] == 3), "o"),
    Bit("REX2", 15, ("rex2",), lambda s: s["rex2"], "o"),
    Bit("PP0", 16, ("p66", "rep"), lambda s: _pp_legacy(s) & 1, "o"),
    Bit("PP1", 17, ("p66", "rep"), lambda s: _pp_legacy(s) >> 1, "o"),
    Bit("B3", 18, ("b3",), lambda s: s["b3"], "o"),
    Bit("B4", 19, ("b4",), lambda s: s["b4"], "o"),
    Bit("AMD", 22, ("f.amd",), lambda s: s["f.amd"], "f"),
    Bit("W", 23, ("w",), lambda s: s["w"], "o"),
    Bit("MPX", 26, ("f.mpx",), lambda s: s["f.mpx"], "f"),
    Bit("NO_APX", 27, ("f.apx",), lambda s: 1 - s["f.apx"], "f"),
    Bit("NO_CET", 28, ("f.cet",), lambda s: 1 - s["f.cet"], "f"),
    Bit("NO_HINTS", 29, ("f.hints",), lambda s: 1 - s["f.hints"], "f"),
    Bit("NO_ABM", 30, ("f.abm",), lambda s: 1 - s["f.abm"], "f"),
    Bit("DOC_ONLY", 31, ("f.undoc",), lambda s: 1 - s["f.undoc"], "f"),
)
_VEX = _COMMON + (
    Bit("NO_APX", 12, ("f.apx",), lambda s: 1 - s["f.apx"], "f"),
    Bit("PP0", 16, ("pp",), lambda s: s["pp"] & 1, "o"),
    Bit("PP1", 17, ("pp",), lambda s: s["pp"] >> 1, "o"),
    Bit("W", 23, ("w",), lambda s: s["w"], "o"),
    Bit("L0", 29, ("ll",), lambda s: s["ll"] & 1, "o"),
)
_EVEX = _VEX + (
    Bit("AAANZ", 13, ("aaa",), lambda s: int(s["aaa"] != 0), "o"),
    Bit("EVL3", 14, ("ll", "b", "mod"),
        lambda s: int(s["ll"] == 3 and not (s["b"] and s["mod"])), "o"),
    Bit("X4", 18, ("u",), lambda s: 1 - s["u"], "o"),
    Bit("AAA0", 24, ("aaa",), lambda s: s["aaa"] & 1, "o"),
    Bit("AAA1", 25, ("aaa",), lambda s: s["aaa"] >> 1 & 1, "o"),
    Bit("AAA2", 26, ("aaa",), lambda s: s["aaa"] >> 2, "o"),
    Bit("V4", 27, ("v4",), lambda s: 1 - s["v4"], "o"),
    Bit("B", 28, ("b",), lambda s: s["b"], "o"),
    Bit("L1", 30, ("ll",), lambda s: s["ll"] >> 1, "o"),
    Bit("Z", 31, ("z",), lambda s: s["z"], "o"),
)
LAYOUT = {"legacy": _LEGACY, "vex": _VEX, "xop": _VEX, "evex": _EVEX}
# bits a key or a validity mask is tried without first (redundant ones)
_DROP_FIRST = ("P66", "F2", "F3", "AAA0", "AAA1", "AAA2", "EA16", "EA64",
               "MODE0")
_KEY_PRIO = ("PP0", "PP1", "W", "MOD3", "REG0", "REG1", "REG2", "RM0", "RM1",
             "RM2", "L0", "L1", "B", "MODE1", "MODE0", "REX2")


# Filter bits that never go into a validity record: a constraint on them is
# always resolved by the probe key.  Keeping the ModRM fields, the mandatory
# prefix and W out of the records is what makes the records few (measured:
# 609 distinct records with every bit allowed, 89 with this set).
KEY_ONLY = frozenset(
    "RM0 RM1 RM2 REG0 REG1 REG2 PP0 PP1 P66 F2 F3 W".split())


def fw_masks(space: str) -> tuple[int, int]:
    """-> (feature bits, mode bits) of the filter word of ``space``."""
    feat = sum(1 << b.pos for b in LAYOUT[space] if b.kind == "f")
    mode = sum(1 << b.pos for b in LAYOUT[space] if b.kind == "m")
    return feat, mode


def fw_of(space: str, state: State) -> int:
    """The filter word of a full state (dict var -> value, mod as 0 / 1)."""
    return sum(b.fn(state) << b.pos for b in LAYOUT[space])


# bitsets over the states of a cell

class States:
    """The product of some variables' domains, one bit per state.

    A set of states is a Python integer; set algebra is integer algebra.
    """

    def __init__(self, names: Iterable[str], doms: dict[str, Sequence[int]]) -> None:
        self.names = list(names)
        self.dom = {n: tuple(doms[n]) for n in self.names}
        self.stride: dict[str, int] = {}
        size = 1
        for n in self.names:
            self.stride[n] = size
            size *= len(self.dom[n])
        self.n = size
        self.full = (1 << size) - 1
        self._eq: dict[tuple[str, int], int] = {}

    def eq(self, var: str, val: int) -> int:
        """States where ``var`` is ``val``."""
        key = (var, val)
        if key not in self._eq:
            dom = self.dom[var]
            s = self.stride[var]
            period = len(dom) * s
            unit = ((1 << s) - 1) << (dom.index(val) * s)
            self._eq[key] = unit * (self.full // ((1 << period) - 1))
        return self._eq[key]

    def member(self, var: str, vals: Iterable[int]) -> int:
        out = 0
        for v in self.dom[var]:
            if v in vals:
                out |= self.eq(var, v)
        return out

    def cube(self, cube: Cube) -> int:
        out = self.full
        for var, vals in cube.items():
            out &= self.member(var, vals)
        return out

    def where(self, src: Sequence[str], fn: Callable[[State], int]) -> int:
        """States where ``fn`` of the variables ``src`` is true."""
        out = 0
        for combo in itertools.product(*(self.dom[v] for v in src)):
            if fn(dict(zip(src, combo))):
                part = self.full
                for v, val in zip(src, combo):
                    part &= self.eq(v, val)
                out |= part
        return out

    def exists(self, x: int, var: str,
               groups: Sequence[Sequence[int]] | None = None) -> int:
        """States that are in ``x`` after changing ``var`` (within the
        value group it is in, when ``groups`` is given)."""
        dom = self.dom[var]
        s = self.stride[var]
        out = 0
        for group in (groups or [dom]):
            idx = [dom.index(v) for v in group]
            low = 0
            for i in idx:
                low |= (x & self.eq(var, dom[i])) >> (i * s)
            for i in idx:
                out |= low << (i * s)
        return out

    def state(self, index: int) -> State:
        """The variable assignment of state number ``index``."""
        return {n: self.dom[n][index // self.stride[n] % len(self.dom[n])]
                for n in self.names}


# the row model as stage 7 sees it

def _norm_cube(cube: dict[str, list[int]]) -> Cube:
    """rows.json cube -> {var: frozenset}; mod becomes 0 (memory) / 1."""
    out: Cube = {}
    for var, given in cube.items():
        vals: Sequence[int] = given
        if var == "mod":
            if sorted(vals) == [0, 1, 2]:
                vals = (0,)
            elif sorted(vals) == [3]:
                vals = (1,)
            else:
                raise BuildError("a cube constrains mod to %s; the filter "
                                 "word only has mod == 3" % vals)
        out[var] = frozenset(vals)
    return out


def _cube_key(cube: Cube) -> tuple[tuple[str, tuple[int, ...]], ...]:
    return tuple(sorted((v, tuple(sorted(s))) for v, s in cube.items()))


class Row:
    """One rows.json row with normalised cubes."""

    def __init__(self, j: dict[str, Any]) -> None:
        self.j = j
        self.id = j["id"]
        self.space, self.map = j["space"], j["map"]
        self.cubes: dict[int, list[Cube]] = {}            # opcode -> [cube]
        for m in j["match"]:
            cubes = [_norm_cube(c) for c in m["cubes"]]
            for op in m["opcodes"]:
                self.cubes[op] = cubes
        allc: dict[tuple[tuple[str, tuple[int, ...]], ...], Cube] = {}
        for cubes in self.cubes.values():
            for c in cubes:
                allc[_cube_key(c)] = c
        self.all_cubes = [allc[k] for k in sorted(allc)]
        self.vars = sorted({v for c in self.all_cubes for v in c})
        self.modrm = j["shape"]["modrm"]
        self.rec: tuple[Rec, ...] | None = None   # ((mask, value) memory, (mask, value) reg)
        self.form: int | None = None               # final row id

    def imm_class(self, mode: int) -> int | None:
        return self.j["shape"]["imm_class"].get(str(mode))

    def modes(self, op: int) -> set[int]:
        """CPU modes (16, 32, 64) some cube of this opcode accepts."""
        out = set()
        for c in self.cubes[op]:
            for m in range(3):
                if "ma" not in c or c["ma"] & {m * 2, m * 2 + 1}:
                    out.add(MODES[m])
        return out

    def label(self) -> str:
        return "%s %s/%d/%02X (row %d)" % (
            self.j["mnemonic"], self.space, self.map, min(self.cubes), self.id)


class Db:
    """rows.json plus the indexes stage 7 needs."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.meta = data["meta"]
        self.ids = data["ids"]
        self.texts = data["texts"]
        self.isa = data["isa"]
        self.rows = [Row(j) for j in data["rows"]]
        self.doms: dict[str, dict[str, tuple[int, ...]]] = {}
        for space, doms in self.meta["variables"].items():
            d = {v: tuple(vals) for v, vals in doms.items()}
            d["mod"] = (0, 1)
            self.doms[space] = d
        self.cells: collections.defaultdict[Cell, list[Row]] = collections.defaultdict(list)
        for row in self.rows:
            for op in row.cubes:
                self.cells[(row.space, row.map, op)].append(row)
        self.implies = [tuple(i) for i in self.meta.get("implies", [])]
        self.flags = self.meta["flags"]          # name -> [README flag, default]

    def cell_order(self) -> list[Cell]:
        return sorted(self.cells, key=lambda c: (SPACES.index(c[0]), c[1], c[2]))

    def maps(self) -> list[tuple[str, int]]:
        return sorted({c[:2] for c in self.cells},
                      key=lambda c: (SPACES.index(c[0]), c[1]))


def load(outdir: str | Path) -> tuple[Db, ShapeRows]:
    """-> (Db, shapes) from ``outdir``/rows.json and shapes.tsv."""
    with open(Path(outdir, "rows.json"), encoding="utf-8") as f:
        db = Db(json.load(f))
    shapes: ShapeRows = {}
    with open(Path(outdir, "shapes.tsv"), encoding="utf-8") as f:
        head = f.readline().rstrip("\n").split("\t")
        for line in f:
            r = dict(zip(head, line.rstrip("\n").split("\t")))
            cell = (r["space"], int(r["map"]), int(r["opcode"], 16))
            shapes.setdefault(cell, {})[int(r["mode"])] = r
    return db, shapes


# state spaces: variables, reachability

def _closure(db: Db, space: str, variables: Iterable[str]) -> list[str]:
    """Add the variables that the filter bits of ``variables`` and the
    reachability rules also read."""
    out = set(variables)
    if space == "legacy":
        if out & {"w", "rex2", "b3", "b4"}:
            out |= {"ma", "rex2"}
        if out & {"p66", "rep"}:
            out |= {"p66", "rep"}
    if space == "evex" and "ll" in out:
        out |= {"b", "mod"}
    for a, _, b, _ in db.implies:
        if "f." + b in out:
            out.add("f." + a)
    order = list(db.doms[space])
    return sorted(out, key=order.index)


def _reachable(db: Db, st: States, space: str, mapno: int) -> int:
    """The states that can occur (see dz_rows.reachable_boxes)."""
    out = st.full
    have = set(st.names)

    def implies(a: int, b: int) -> int:
        return (st.full ^ a) | b

    if space == "legacy":
        if "ma" in have:
            not64 = st.member("ma", (0, 1, 2, 3))
            for v in ("w", "rex2", "b3", "b4"):
                if v in have:
                    out &= implies(not64, st.eq(v, 0))
        if "rex2" in have:
            if "b4" in have:
                out &= implies(st.eq("rex2", 0), st.eq("b4", 0))
            if mapno not in (0, 1):
                out &= st.eq("rex2", 0)
    for a, av, b, bv in db.implies:
        if "f." + a in have and "f." + b in have:
            out &= implies(st.eq("f." + a, av), st.eq("f." + b, bv))
    return out


def _avail_bits(space: str, st: States) -> list[tuple[Bit, int]]:
    """[(Bit, set of states where it is 1)] for the bits ``st`` determines."""
    have = set(st.names)
    return [(b, st.where(b.src, b.fn)) for b in LAYOUT[space]
            if set(b.src) <= have]


def _check_vars(db: Db) -> None:
    """Every variable a cube constrains must be visible in the filter word."""
    for space in SPACES:
        seen = {v for b in LAYOUT[space] for v in b.src}
        for row in db.rows:
            if row.space == space:
                bad = set(row.vars) - seen
                if bad:
                    raise BuildError("%s constrains %s, which the filter word "
                                     "of %s does not carry"
                                     % (row.label(), sorted(bad), space))


# validity records

MOD3_BIT = 1 << 6


def _pass_set(bits: list[tuple[Bit, int]], base: int, mask: int, value: int) -> int:
    out = base
    for b, ones in bits:
        if mask >> b.pos & 1:
            out &= ones if value >> b.pos & 1 else ~ones
    return out


def _record(bits: list[tuple[Bit, int]], reach_h: int, match_h: int) -> Rec:
    """The smallest (mask, value) whose pass set over ``reach_h`` is the
    bounding box of ``match_h`` in filter-word bits."""
    mask = value = 0
    for b, ones in bits:
        if b.name == "MOD3" or b.name in KEY_ONLY:
            continue
        if not match_h & ~ones:
            mask |= 1 << b.pos
            value |= 1 << b.pos
        elif not match_h & ones:
            mask |= 1 << b.pos
    want = _pass_set(bits, reach_h, mask, value)
    order = sorted((b for b, _ in bits if mask >> b.pos & 1),
                   key=lambda b: (b.name not in _DROP_FIRST,
                                  _DROP_FIRST.index(b.name)
                                  if b.name in _DROP_FIRST else b.pos))
    for b in order:
        trial = mask & ~(1 << b.pos)
        if _pass_set(bits, reach_h, trial, value & trial) == want:
            mask, value = trial, value & trial
    return mask, value


def build_records(db: Db) -> None:
    """Give every row its validity pair ``row.rec``."""
    cache: dict[tuple[Any, ...], tuple[Rec, ...]] = {}
    for row in db.rows:
        key = (row.space, row.map in (0, 1),
               tuple(_cube_key(c) for c in row.all_cubes))
        if key not in cache:
            st = States(_closure(db, row.space, row.vars), db.doms[row.space])
            reach = _reachable(db, st, row.space, row.map)
            match = 0
            for c in row.all_cubes:
                match |= st.cube(c)
            match &= reach
            if not match:
                raise BuildError("%s matches no reachable state" % row.label())
            bits = _avail_bits(row.space, st)
            recs: list[Rec] = []
            for half in (0, 1):
                sel = st.eq("mod", half) if "mod" in st.names else st.full
                if not match & sel:
                    recs.append((MOD3_BIT, 0 if half else MOD3_BIT))
                else:
                    recs.append(_record(bits, reach & sel, match & sel))
            cache[key] = tuple(recs)
        row.rec = cache[key]


# the definition: what each state of a cell must decode to

class CellTruth:
    """State sets of one cell: reachable, per-row matches, error classes."""

    def __init__(self, db: Db, cell: Cell, rows: list[Row]) -> None:
        space, mapno, op = cell
        self.space = space
        variables: set[str] = set()
        for row in rows:
            variables |= set(row.vars)
        self.st = st = States(_closure(db, space, variables), db.doms[space])
        self.reach = reach = _reachable(db, st, space, mapno)
        self.bits = _avail_bits(space, st)
        raw = 0
        self.match: list[int] = []
        for row in rows:
            m = 0
            for c in row.cubes[op]:
                m |= st.cube(c)
            raw |= m
            self.match.append(m & reach)
        for a, b in itertools.combinations(range(len(rows)), 2):
            if self.match[a] & self.match[b]:
                raise BuildError("rows %s and %s overlap" % (
                    rows[a].label(), rows[b].label()))
        allm = 0
        for m in self.match:
            allm |= m
        un = reach & ~allm
        feats = [n for n in st.names if n.startswith("f.")]
        feat_reach = _reachable(db, st, "", -1)      # the imply rules only
        relaxed = allm
        for f in feats:
            relaxed = st.exists(relaxed, f)
        e_feat = un & relaxed
        relaxed = raw & feat_reach
        for f in feats:
            relaxed = st.exists(relaxed, f)
        if "ma" in st.names:
            relaxed = st.exists(relaxed, "ma", [(0, 2, 4), (1, 3, 5)])
        e_mode = un & ~e_feat & relaxed
        self.err = {ERR_UD_FEATURE: e_feat, ERR_UD_MODE: e_mode,
                    ERR_UD_FILTER: un & ~e_feat & ~e_mode}
        self.matched = allm

    def residual(self, row: Row) -> dict[int, int]:
        """-> {error class: states where the validity check of ``row`` fails
        with that class}."""
        st = self.st
        fail = {"f": 0, "m": 0, "o": 0}
        for half in (0, 1):
            mask, value = row.rec[half]
            sel = st.eq("mod", half) if "mod" in st.names else st.full
            for b, ones in self.bits:
                if mask >> b.pos & 1:
                    wrong = ~ones if value >> b.pos & 1 else ones
                    fail[b.kind] |= wrong & sel
            if mask & MOD3_BIT and "mod" not in st.names:
                raise BuildError("%s needs ModRM.mod but its cell has no "
                                 "mod variable" % row.label())
            left = mask & ~sum(1 << b.pos for b, _ in self.bits)
            if left:
                raise BuildError("%s: validity bits %08X are not determined "
                                 "by the cell's variables" % (row.label(), left))
        full = st.full
        return {ERR_UD_FILTER: fail["o"] & full,
                ERR_UD_MODE: fail["m"] & ~fail["o"] & full,
                ERR_UD_FEATURE: fail["f"] & ~fail["m"] & ~fail["o"] & full}

    def good(self, i: int, row: Row) -> int:
        """States for which probing to row ``i`` gives the defined result."""
        res = self.residual(row)
        ok = self.match[i]
        for e, states in res.items():
            ok |= states & self.err[e]
        return ok & self.reach


# probe keys

def _prio(bit: Bit) -> int:
    return (_KEY_PRIO.index(bit.name) if bit.name in _KEY_PRIO
            else len(_KEY_PRIO) + bit.pos)


class _Solver:
    """Find the probe key and table of one cell."""

    def __init__(self, truth: CellTruth, rows: list[Row]) -> None:
        self.t = truth
        self.n = len(rows)
        self.bad_row = [truth.reach & ~truth.good(i, r)
                        for i, r in enumerate(rows)]
        self.bad_err = {e: truth.reach & ~s for e, s in truth.err.items()}

    def content(self, q: int) -> Content:
        """What the table slot holding the states ``q`` must contain:
        ("r", row index), ("e", error) or None when nothing fits."""
        t = self.t
        if q & t.matched:
            hit = -1
            for i in range(self.n):
                if q & t.match[i]:
                    if hit >= 0:
                        return None
                    hit = i
            return ("r", hit) if not q & self.bad_row[hit] else None
        for e in (ERR_UD_FILTER, ERR_UD_MODE, ERR_UD_FEATURE):
            if not q & self.bad_err[e]:
                return ("e", e)
        for i in range(self.n):
            if not q & self.bad_row[i]:
                return ("r", i)
        return None

    def _slots(self, key: list[tuple[Bit, int]]) -> list[int]:
        slots = [self.t.reach]
        for _, ones in key:
            slots = [q & ~ones for q in slots] + [q & ones for q in slots]
        return slots

    def _consistent(self, key: list[tuple[Bit, int]]) -> bool:
        return all(not q or self.content(q) is not None
                   for q in self._slots(key))

    def solve(self) -> tuple[tuple[int, ...], list[Content]]:
        """-> (key positions ascending, table of contents / None)."""
        cands = sorted(self.t.bits, key=lambda bo: _prio(bo[0]))
        key: list[tuple[Bit, int]] = []
        bad = [q for q in [self.t.reach] if self.content(q) is None]
        while bad:
            best: tuple[int, Bit, int] | None = None
            for b, ones in cands:
                if any(b is k for k, _ in key):
                    continue
                left, splits = 0, False
                for q in bad:
                    a = q & ones
                    c = q ^ a
                    splits |= bool(a and c)
                    for part in (a, c):
                        if part and self.content(part) is None:
                            left += part.bit_count()
                if splits and (best is None or left < best[0]):
                    best = (left, b, ones)
            if best is None:
                raise BuildError("no filter bit separates the states of a cell")
            _, b, ones = best
            key.append((b, ones))
            parts = []
            for q in bad:
                parts += [q & ones, q & ~ones]
            bad = [q for q in parts if q and self.content(q) is None]
        for item in list(reversed(key)):
            trial = [k for k in key if k is not item]
            if self._consistent(trial):
                key = trial
        key.sort(key=lambda bo: bo[0].pos)
        table = [self.content(q) if q else None for q in self._slots(key)]
        return tuple(b.pos for b, _ in key), table


def solve_cells(db: Db) -> Solved:
    """-> {cell: (key positions, table)} with table entries ("r", index into
    the cell's rows) / ("e", error) / None (no reachable state)."""
    cache: dict[tuple[Any, ...], tuple[tuple[int, ...], list[Content]]] = {}
    out: Solved = {}
    for cell in db.cell_order():
        rows = db.cells[cell]
        op = cell[2]
        sig = (cell[0], cell[1] in (0, 1), tuple(
            (tuple(_cube_key(c) for c in r.cubes[op]),
             tuple(_cube_key(c) for c in r.all_cubes)) for r in rows))
        if sig not in cache:
            truth = CellTruth(db, cell, rows)
            cache[sig] = _Solver(truth, rows).solve()
        out[cell] = cache[sig]
    return out


# row numbering

def number_rows(db: Db, solved: Solved
                ) -> tuple[list[Row], int, dict[Cell, int], dict[Cell, list[int]]]:
    """Cell-major numbering: the rows of every multi-row cell consecutive.

    -> (forms: [row] by final id - ROW_BIAS, copies: number of duplicates,
    first: {cell: first row id}, offs: {cell: [offset per cell row]}).
    A row that would have to sit in two different runs is duplicated; the
    copy keeps a reference to the same Row.
    """
    forms: list[Row] = []
    number: dict[int, int] = {}   # row id -> final index (canonical copy)
    first: dict[Cell, int] = {}
    offs: dict[Cell, list[int]] = {}
    copies = 0
    for cell in db.cell_order():
        rows = db.cells[cell]
        _, table = solved[cell]
        order: list[int] = []
        for item in table:
            if item and item[0] == "r" and item[1] not in order:
                order.append(item[1])
        order += [i for i in range(len(rows)) if i not in order]
        have = [number.get(rows[i].id) for i in order]
        if all(h is None for h in have):
            base = len(forms)
            for i in order:
                number[rows[i].id] = len(forms)
                forms.append(rows[i])
            nums = {i: number[rows[i].id] for i in order}
        elif None not in have and max(have) - min(have) + 1 == len(have):
            nums = {i: number[rows[i].id] for i in order}
            base = min(have)
        else:
            base = len(forms)
            nums: dict[int, int] = {}
            for i in order:
                nums[i] = len(forms)
                forms.append(rows[i])
                if rows[i].id in number:
                    copies += 1
                else:
                    number[rows[i].id] = nums[i]
        first[cell] = base + ROW_BIAS
        offs[cell] = [nums[i] - base for i in range(len(rows))]
    for row in db.rows:
        row.form = number[row.id] + ROW_BIAS
    return forms, copies, first, offs


def sharing_report(db: Db) -> dict[str, Any]:
    """Rows that sit in more than one multi-row cell, and what the two
    plan options would cost.  -> dict of counts."""
    lists: collections.defaultdict[tuple[int, ...], list[Cell]] = \
        collections.defaultdict(list)       # row tuple -> cells
    for cell in db.cell_order():
        rows = db.cells[cell]
        if len(rows) > 1:
            lists[tuple(r.id for r in rows)].append(cell)
    in_cells: collections.Counter[int] = collections.Counter()
    in_lists: collections.Counter[int] = collections.Counter()
    for ids, cells in lists.items():
        for i in ids:
            in_cells[i] += len(cells)
            in_lists[i] += 1
    shared = sorted(i for i, n in in_cells.items() if n > 1)
    per_cell_copies = sum((len(cells) - 1) * len(ids)
                          for ids, cells in lists.items() if len(cells) > 1)
    return dict(shared_rows=shared,
                rows_in_two_lists=sorted(i for i, n in in_lists.items() if n > 1),
                lists=len(lists),
                per_cell_copies=per_cell_copies,
                list_entries=sum(len(ids) for ids in lists),
                multi_cells=sum(len(c) for c in lists.values()))


# shapes, recipes, the byte table

M32 = 0xFFFFFFFF
ROW_REC0 = 11          # row word: validity record for mod != 3
ROW_REC1 = 18          # row word: validity record for mod == 3
ATTR_MASK = 0xFFFFF    # class word: the decode attributes, without the validity class


def _deposit(index: int, positions: Sequence[int]) -> int:
    out = 0
    for i, p in enumerate(positions):
        out |= (index >> i & 1) << p
    return out


_gather_cache: dict[tuple[int, ...], tuple[int, int, int]] = {}


def gather(positions: Iterable[int]) -> tuple[int, int, int]:
    """(mul, shift, table length) with h = ((fw & mask) * mul) >> shift
    injective over every value of the bits ``positions``."""
    positions = tuple(positions)
    if positions in _gather_cache:
        return _gather_cache[positions]
    k = len(positions)
    res: tuple[int, int, int] | None
    if k == 0:
        res = (0, 0, 1)
    else:
        keys = [_deposit(i, positions) for i in range(1 << k)]
        runs: list[list[int]] = []
        for p in positions:
            if runs and runs[-1][0] + runs[-1][1] == p:
                runs[-1][1] += 1
            else:
                runs.append([p, 1])
        res = None
        if len(runs) == 1:
            res = (1, runs[0][0], 1 << k)
        rng = random.Random(0xD12A * 65536 + sum(1 << p for p in positions))
        for extra in (0, 1, 2, 3):
            if res:
                break
            kk = k + extra
            shift = 32 - kk
            perms: Iterable[Sequence[int]]
            if len(runs) <= 6:
                perms = itertools.permutations(range(len(runs)))
            else:
                perms = (rng.sample(range(len(runs)), len(runs))
                         for _ in range(2000))
            trials: list[int] = []
            for pm in perms:
                tgt: int = shift
                mul: int | None = 0
                for ri in pm:
                    p, ln = runs[ri]
                    if tgt < p:
                        mul = None
                        break
                    mul |= 1 << (tgt - p)
                    tgt += ln
                if mul:
                    trials.append(mul)
            trials += [rng.randrange(1, 1 << 32) for _ in range(4000)]
            for mul in trials:
                hs = {(key * mul & M32) >> shift for key in keys}
                if len(hs) == len(keys):
                    res = (mul, shift, 1 << kk)
                    break
        if res is None:
            raise BuildError("no multiplier gathers bits %s" % (positions,))
    _gather_cache[positions] = res
    return res


def _hash_table(positions: tuple[int, ...], table: Sequence[Any]) -> list[Any]:
    """Lay a table indexed by compact key out by the recipe's hash."""
    mul, shift, n = gather(positions)
    out: list[Any] = [None] * n
    for i, v in enumerate(table):
        if v is None:
            continue
        h = (_deposit(i, positions) * mul & M32) >> shift
        if out[h] not in (None, v):
            raise BuildError("hash collision")
        out[h] = v
    return out


def _reduce(positions: Iterable[int],
            table: Iterable[Any]) -> tuple[tuple[int, ...], tuple[Any, ...]]:
    """Drop key bits a table does not depend on (None is a wildcard)."""
    positions = list(positions)
    table = list(table)
    j = len(positions) - 1
    while j >= 0:
        lo_mask = (1 << j) - 1
        merged = []
        ok = True
        for i in range(len(table) >> 1):
            a = (i & lo_mask) | (i >> j << (j + 1))
            x, y = table[a], table[a | 1 << j]
            if x is not None and y is not None and x != y:
                ok = False
                break
            merged.append(x if x is not None else y)
        if ok:
            table = merged
            del positions[j]
        j -= 1
    return tuple(positions), tuple(table)


SUB_COST = 2          # bytes one more shape word costs


def _split(positions: tuple[int, ...], table: tuple[Any, ...], first: list[int]
           ) -> tuple[int, tuple[int, ...], tuple[Any, ...], dict[Any, bool]]:
    """Two-probe plan with the key bits ``first`` (indexes) probed first.
    -> (cost, first positions, first table, {sub key: sub}) ."""
    k = len(positions)
    rest = [i for i in range(k) if i not in first]
    ftab: list[Any] = []
    subs: dict[Any, bool] = {}
    fpos = tuple(positions[i] for i in first)
    cost = gather(fpos)[2]
    for a in range(1 << len(first)):
        base = _deposit(a, first)
        sub = [table[base | _deposit(b, rest)] for b in range(1 << len(rest))]
        vals = {v for v in sub if v is not None}
        if not vals:
            ftab.append(None)
        elif len(vals) == 1:
            ftab.append(vals.pop())
        else:
            key = _reduce([positions[i] for i in rest], sub)
            if key not in subs:
                subs[key] = True
                cost += gather(key[0])[2] + SUB_COST
            ftab.append(("L", key))
    return cost, fpos, tuple(ftab), subs


def plan_shape(positions: Sequence[int],
               table: Sequence[Any]) -> tuple[tuple[int, ...], tuple[Any, ...]]:
    """Choose one probe or two for a cell table.
    -> (first positions, first table with ("L", sub key) links)."""
    positions, table = _reduce(positions, table)
    flat = gather(positions)[2]
    best = (flat, positions, table)
    if flat < 32:
        return best[1], best[2]
    chosen: list[int] = []
    k = len(positions)
    while len(chosen) < k - 1:
        step: tuple[int, int, tuple[int, ...], tuple[Any, ...]] | None = None
        for i in range(k):
            if i in chosen:
                continue
            first = sorted(chosen + [i])
            cost, fpos, ftab, _ = _split(positions, table, first)
            if step is None or cost < step[0]:
                step = (cost, i, fpos, ftab)
        chosen.append(step[1])
        if step[0] + 4 < best[0]:
            best = (step[0], step[2], step[3])
    return best[1], best[2]


RCP_COST = 9          # bytes of one recipe: mask, multiplier, shift


def _widen(pos: Sequence[int], table: Sequence[Any], wide: Sequence[int]) -> list[Any]:
    """Re-key a table from the bits ``pos`` to the superset ``wide``."""
    at = [wide.index(p) for p in pos]
    return [table[sum((i >> a & 1) << k for k, a in enumerate(at))]
            for i in range(1 << len(wide))]


def _merge_recipes(nodes: Iterable[tuple[Sequence[int], Sequence[Any]]]
                   ) -> list[tuple[tuple[int, ...], list[Any]]]:
    """Move tables onto a wider recipe that already exists when the bytes
    the repeated entries cost are fewer than the recipe saved."""
    out = [(tuple(pos), list(tab)) for pos, tab in nodes]
    while True:
        groups: collections.defaultdict[tuple[int, ...], list[int]] = \
            collections.defaultdict(list)
        for i, (pos, _) in enumerate(out):
            groups[pos].append(i)
        best: tuple[int, tuple[int, ...], tuple[int, ...]] | None = None
        for m in sorted(groups):
            if not m:
                continue
            for m2 in sorted(groups):
                if m2 != m and set(m) < set(m2):
                    delta = len(groups[m]) * (gather(m2)[2] - gather(m)[2]) \
                        - RCP_COST
                    if best is None or delta < best[0]:
                        best = (delta, m, m2)
        if best is None or best[0] >= 0:
            return out
        _, m, m2 = best
        for i in groups[m]:
            out[i] = (m2, _widen(m, out[i][1], m2))


def _place(pool: list[Any], table: Sequence[Any]) -> int:
    """First offset where ``table`` fits ``pool`` (None matches anything)."""
    n = len(table)
    for off in range(len(pool) + 1):
        for j in range(n):
            if off + j >= len(pool):
                break
            a, b = pool[off + j], table[j]
            if a is not None and b is not None and a != b:
                break
        else:
            return off
    return len(pool)


class Selector:
    """Shapes, recipes and the byte table for all cells."""

    def __init__(self, db: Db, solved: Solved, offs: dict[Cell, list[int]]) -> None:
        # 1. every cell's table in bytes, keyed on its probe bits
        self.cell_shape: dict[Cell, tuple[tuple[int, ...], tuple[Any, ...]]] = {}
        tops: collections.OrderedDict[tuple[tuple[int, ...], tuple[Any, ...]], None] = \
            collections.OrderedDict()
        tops[((), (0,))] = None                  # shape 0: one row, no probe
        for cell in db.cell_order():
            positions, table = solved[cell]
            o = offs[cell]
            if max(o) >= SEL_MAX_ROWS:
                raise BuildError("cell %s has %d rows; a sel byte holds %d"
                                 % (cell, max(o) + 1, SEL_MAX_ROWS))
            byt = [None if t is None else o[t[1]] if t[0] == "r"
                   else SEL_ERR | t[1] for t in table]
            key: tuple[tuple[int, ...], tuple[Any, ...]] = _reduce(positions, byt)
            if all(v in (None, 0) for v in key[1]):
                key = ((), (0,))
            tops.setdefault(key, None)
            self.cell_shape[cell] = key
        # 2. one probe or two
        subs: collections.OrderedDict[tuple[tuple[int, ...], tuple[Any, ...]], int] = \
            collections.OrderedDict()
        plans: collections.OrderedDict[tuple[tuple[int, ...], tuple[Any, ...]],
                                       tuple[tuple[int, ...], tuple[Any, ...]]] = \
            collections.OrderedDict()
        for key in tops:
            fpos, ftab = plan_shape(*key)
            for v in ftab:
                if isinstance(v, tuple):
                    subs.setdefault(v[1], len(subs))
            plans[key] = (fpos, ftab)
        if len(subs) > 0x80:
            raise BuildError("%d second-level shapes; a sel byte links 128"
                             % len(subs))
        self.ntop = len(plans)
        self.top_id = {key: i for i, key in enumerate(plans)}
        nodes: list[tuple[Sequence[int], Sequence[Any]]] = []   # (positions, byte table)
        for fpos, ftab in plans.values():
            nodes.append((fpos, [SEL_LINK | subs[v[1]] if isinstance(v, tuple)
                                 else v for v in ftab]))
        nodes += [(pos, list(tab)) for pos, tab in subs]
        self.two_probe = sum(
            1 for cell, key in self.cell_shape.items()
            if any(isinstance(v, tuple) for v in plans[key][1]))
        self.recipes_before_merge = len({pos for pos, _ in nodes})
        merged = _merge_recipes(nodes)
        # 3. recipes
        self.recipes: list[tuple[int, int, int]] = []   # (mask, mul, shift)
        rid: dict[tuple[int, int, int], int] = {}
        laid: list[tuple[int, list[Any]]] = []
        for pos, tab in merged:
            mul, shift, _ = gather(pos)
            rcp = (sum(1 << p for p in pos), mul, shift)
            if rcp not in rid:
                rid[rcp] = len(self.recipes)
                self.recipes.append(rcp)
            laid.append((rid[rcp], _hash_table(pos, tab)))
        # 4. the byte table, overlapped
        pool: list[Any] = [0]
        offsets: list[int | None] = [None] * len(laid)
        offsets[0] = 0
        for i in sorted(range(1, len(laid)), key=lambda i: (-len(laid[i][1]), i)):
            tab = laid[i][1]
            off = _place(pool, tab)
            pool += [None] * (off + len(tab) - len(pool))
            for j, v in enumerate(tab):
                if v is not None:
                    pool[off + j] = v
            offsets[i] = off
        self.sel = [SEL_ERR | ERR_UD_FILTER if v is None else v for v in pool]
        self.shapes = [(laid[i][0], offsets[i]) for i in range(len(laid))]
        self.raw_bytes = sum(len(t) for _, t in laid)

    def probe(self, shape: int, fw: int) -> int:
        """The sel byte shape ``shape`` gives for filter word ``fw``."""
        r, off = self.shapes[shape]
        mask, mul, shift = self.recipes[r]
        return self.sel[off + (((fw & mask) * mul & M32) >> shift)]

    def select(self, first: int, shape: int, fw: int) -> int:
        """Root entry + filter word -> candidate row or error row."""
        t = self.probe(shape, fw)
        if t & SEL_LINK:
            t = self.probe(self.ntop + (t & 0x7F), fw)
        return t & 7 if t >= SEL_ERR else first + t


# length tier

def mrm_table() -> list[int]:
    """mrm[a16 << 5 | mod << 3 | rm] (PLAN 5.4)."""
    out = []
    for a16 in (0, 1):
        for mod in range(4):
            for rm in range(8):
                if mod == 3:
                    out.append(0x81)
                    continue
                disp = (0, 1, 2 if a16 else 4)[mod]
                sib = int(not a16 and rm == 4)
                nobase = mod == 0 and rm == (6 if a16 else 5)
                if nobase:
                    disp = 2 if a16 else 4
                out.append(1 + sib + disp | sib << 4
                           | (sib and mod == 0) << 5 | nobase << 6)
    return out


MRM_PLAN = (                 # the constants PLAN 7.2 states
    [0x01, 0x01, 0x01, 0x01, 0x32, 0x45, 0x01, 0x01]
    + [0x02] * 4 + [0x13] + [0x02] * 3 + [0x05] * 4 + [0x16] + [0x05] * 3
    + [0x81] * 8
    + [0x01] * 6 + [0x43, 0x01] + [0x02] * 8 + [0x03] * 8 + [0x81] * 8)


def imm_sizes(ks: int) -> list[int]:
    """Byte length of each immediate class in size state ``ks``:
    bit 0 operand-size prefix, bit 1 prefix 67, bits 3:2 CPU mode + W
    (0 16-bit, 1 32-bit, 2 64-bit, 3 64-bit with W), bit 4 DZ_F_AMD."""
    o66, a67, mw, amd = ks & 1, ks >> 1 & 1, ks >> 2 & 3, ks >> 4
    if mw == 0:
        osz, asz = (4 if o66 else 2), (4 if a67 else 2)
    elif mw == 1:
        osz, asz = (2 if o66 else 4), (2 if a67 else 4)
    else:
        osz = 8 if mw == 3 else 2 if o66 else 4
        asz = 4 if a67 else 8
    iz = min(osz, 4)
    relz = iz
    if mw >= 2:
        relz = 2 if (amd and o66 and mw == 2) else 4
    return [0, 1, 2, iz, osz, 3, 2 + iz, asz, 1, relz, 2, 8, 4, 1, iz, 0]


def imm_k_table() -> list[int]:
    """imm_k: 32 size states x (lo, hi), one nibble per immediate class."""
    out: list[int] = []
    for ks in range(32):
        word = sum(n << (4 * c) for c, n in enumerate(imm_sizes(ks)))
        out += [word & M32, word >> 32]
    return out


IMM_K_PLAN = {               # size state -> word, from PLAN 7.2
    0: 0x0214822124322210, 1: 0x0414824126344210, 4: 0x0414824146344210,
    5: 0x0214822144322210, 8: 0x0414824186344210, 12: 0x0414824186384210,
    9: 0x0214824184322210, 25: 0x0214822184322210,
}


def pfx_tables() -> tuple[list[int], list[int]]:
    """pfx_set / pfx_clr, index = prefix code + 11 * (64-bit mode)."""
    sets: list[int] = []
    clrs: list[int] = []
    for m64 in (0, 1):
        for code in range(11):
            s = c = 0
            if code < 6:
                seg = code + 1
                if m64 and code < 4:
                    pass                          # null segment in 64-bit mode
                else:
                    s, c = seg << 5, 0xE0
                if code == 1:
                    s |= 1 << 13                  # 2E seen
                if code == 3:
                    s |= 1 << 14                  # 3E seen
            elif code == 6:
                s = 1
            elif code == 7:
                s = 2
            elif code == 8:
                s = 4
            elif code == 9:
                s, c = 16, 8                      # F2 clears F3
            else:
                s, c = 8, 16                      # F3 clears F2
            sets.append(s)
            clrs.append(c)
    return sets, clrs


_SLOW_RULES = collections.OrderedDict((
    # kind -> (variables, state -> (has ModRM, immediate class))
    (SK_IBIB, (("p66", "rep"),
               lambda s: (True, 10 if _pp_legacy(s) in (1, 3) else 0))),
    (SK_UD0, (("f.amd",), lambda s: (not s["f.amd"], 0))),
    (SK_JMPABS, (("rex2",), lambda s: (False, 11 if s["rex2"] else 7))),
))


def _prove_slow_kind(db: Db, cell: Cell, modes: Iterable[int]) -> int:
    """The slow kind whose rule reproduces the shape of every row of
    ``cell`` in the CPU modes ``modes``."""
    doms = db.doms[cell[0]]
    for kind, (variables, rule) in _SLOW_RULES.items():
        ok = True
        for row in db.cells[cell]:
            for mode in modes:
                if mode not in row.modes(cell[2]):
                    continue
                want = (row.modrm, row.imm_class(mode))
                for c in row.cubes[cell[2]]:
                    lo = MODES.index(mode) * 2
                    if "ma" in c and not c["ma"] & {lo, lo + 1}:
                        continue
                    for combo in itertools.product(*(
                            sorted(c.get(v, doms[v])) for v in variables)):
                        if rule(dict(zip(variables, combo))) != want:
                            ok = False
        if ok:
            return kind
    raise BuildError("cell %s/%d/%02X: the rows disagree on the length shape "
                     "and no slow kind reproduces them" % cell)


class Length:
    """lt, sm and the constants of the length tier."""

    def __init__(self, db: Db, shapes: ShapeRows) -> None:
        self.db, self.shapes = db, shapes
        self.esc_fallback: int | None = None
        maps = db.maps()
        self.root_row = {sm: i for i, sm in enumerate(maps)}
        need = {("legacy", 0), ("legacy", 1), ("legacy", 2), ("legacy", 3),
                ("legacy", 15)}
        if not need <= set(maps):
            raise BuildError("legacy maps 0, 1, 2, 3 and 15 must have rows")
        rows = [self._map0((16, 32)), self._map0((64,)), self._map1()]
        self.lt_names = ["legacy map 0, 16/32-bit", "legacy map 0, 64-bit",
                         "legacy map 1"]
        code = {("legacy", 0): 0x20, ("legacy", 1): 0x22}
        self.uniform: dict[tuple[str, int], int] = {}
        for sm in maps:
            if sm in code:
                continue
            row = self._plain_row(sm)
            vals = {v for v in row if v is not None}
            if len(vals) == 1:
                code[sm] = vals.pop()
                self.uniform[sm] = code[sm]
        for sm in maps:
            if sm in code:
                continue
            own = self._plain_row(sm)
            sib: list[int | None] | None = None
            if sm[0] in ("vex", "evex"):
                other = ("evex" if sm[0] == "vex" else "vex", sm[1])
                if other in self.root_row:
                    sib = self._plain_row(other)
            row = [own[op] if own[op] is not None
                   else sib[op] if sib and sib[op] is not None
                   else CAT_NONE << 5 | NONE_OPCODE for op in range(256)]
            if row in rows[3:]:
                idx = rows.index(row, 3)
                self.lt_names[idx] += ", %s map %d" % sm
            else:
                idx = len(rows)
                rows.append(row)
                self.lt_names.append("%s map %d" % sm)
            code[sm] = 0x20 + idx
        self.lt = [v for row in rows for v in row]
        self.lt_rows = len(rows)
        self.sm: list[int] = []
        for space in range(4):
            for mapno in range(16):
                sm = (SPACES[space], mapno)
                if sm in code:
                    self.sm.append(code[sm] | self.root_row[sm] << 8)
                else:
                    self.sm.append(CAT_NONE << 5 | NONE_OPCODE | 0xFF << 8)
        self.sm_code = code

    # one cell
    def _entry(self, cell: Cell, modes: Iterable[int]) -> int | None:
        """The shape byte of ``cell`` over the CPU modes ``modes`` (those
        the cell has rows in), or None when it has none."""
        per_mode = self.shapes.get(cell, {})
        got: list[int] = []
        for mode in modes:
            r = per_mode.get(mode)
            if r is None:
                continue
            if r["kind"] in ("uniform", "group3"):
                got.append(int(r["modrm"]) << 4 | int(r["imm_class"]))
                if r["kind"] == "group3" and r["detail"] != \
                        "immediate for /digit [0, 1]":
                    raise BuildError("cell %s: %s; classes 13 / 14 mean /0 "
                                     "and /1" % (cell, r["detail"]))
            elif r["detail"] == "modrm-one-byte":
                if (r["modrm"], r["imm_class"]) != ("1", "0"):
                    raise BuildError("cell %s: mod-ignored with an immediate"
                                     % (cell,))
                got.append(CAT_SPECIAL << 5 | SK_MODRM1)
            elif r["detail"] == "opcode-after-modrm":
                got.append(CAT_SPECIAL << 5 | SK_3DNOW)
            else:
                got.append(CAT_SPECIAL << 5
                           | _prove_slow_kind(self.db, cell, [mode]))
        if not got:
            return None
        if len(set(got)) != 1:
            raise BuildError("cell %s/%d/%02X has different length shapes in "
                             "CPU modes %s that share an lt row" % (cell + (modes,)))
        return got[0]

    def _plain_row(self, sm: tuple[str, int]) -> list[int | None]:
        """256 shape bytes of a map judged over all CPU modes; None where
        the cell has no row."""
        return [self._entry(sm + (op,), MODES) for op in range(256)]

    def _fallback(self, entry: int | None, what: str) -> None:
        if entry is None:
            raise BuildError("%s has no legacy row to fall back to" % what)
        if self.esc_fallback not in (None, entry):
            raise BuildError("escape candidates fall back to different shapes")
        self.esc_fallback = entry

    def _map0(self, modes: tuple[int, ...]) -> list[int]:
        m64 = modes == (64,)
        row = []
        cells = self.db.cells
        for op in range(256):
            cell = ("legacy", 0, op)
            e = self._entry(cell, modes)
            special = None
            if op in PREFIX_CODE:
                special = CAT_PREFIX << 5 | PREFIX_CODE[op]
            elif op == 0x0F:
                special = CAT_ESC << 5 | ESC_0F
            elif m64 and 0x40 <= op <= 0x4F:
                special = CAT_REX << 5
            elif m64 and op == 0xD5:
                special = CAT_ESC << 5 | ESC_D5
            elif m64 and op in (0xC4, 0xC5, 0x62):
                special = CAT_ESC << 5 | (ESC_C4, ESC_C5, ESC_62)[
                    (0xC4, 0xC5, 0x62).index(op)]
            if special is not None:
                if e is not None:
                    raise BuildError("legacy opcode %02X is a prefix or escape "
                                     "in %s-bit mode but has rows there"
                                     % (op, modes))
                row.append(special)
            elif op in (0xC4, 0xC5, 0x62, 0x8F):
                self._fallback(e, "opcode %02X" % op)
                row.append(CAT_ESC << 5 | (ESC_C4, ESC_C5, ESC_62, ESC_8F)[
                    (0xC4, 0xC5, 0x62, 0x8F).index(op)])
            elif e is not None:
                row.append(e)
            else:
                other = cell in cells
                row.append(CAT_NONE << 5 | (NONE_MODE if other else NONE_OPCODE))
        return row

    def _map1(self) -> list[int]:
        row = []
        for op in range(256):
            e = self._entry(("legacy", 1, op), MODES)
            special = {0x38: CAT_ESC << 5 | ESC_0F38,
                       0x3A: CAT_ESC << 5 | ESC_0F3A,
                       0x0F: CAT_SPECIAL << 5 | SK_3DNOW}.get(op)
            if special is not None:
                if e is not None:
                    raise BuildError("0F %02X is an escape but has rows" % op)
                row.append(special)
            else:
                row.append(e if e is not None else CAT_NONE << 5 | NONE_OPCODE)
        return row

    def fast_max(self) -> int:
        """Longest instruction the PLAN 7.2 fast path can report."""
        worst = 0
        mrm = max(max(v & 15 for v in mrm_table()), 2 + 4)   # SIB base 5, mod 0
        for r, pre in ((0, 2), (1, 3), (2, 3)):          # prefix, REX, 0F
            if r == 2:
                pre = 4
            for la in self.lt[r * 256:r * 256 + 256]:
                if la >= 0x20:
                    continue
                ic = la & 15
                il = max(imm_sizes(ks)[ic] for ks in range(32)
                         if not (r == 0 and ks >> 2 & 2)
                         and not (r == 1 and not ks >> 2 & 2)
                         and not ks & 2)
                worst = max(worst, pre + (mrm if la & LT_MODRM else 0) + il)
        return worst


# row words and classes

def _prop_values(table: dict[str, Any]) -> list[Any]:
    if "is" in table:
        return [table["is"]]
    return [v for _, v in table["cases"]]


class Classes:
    """Per-row decode attributes, deduplicated."""

    FIELDS = (("cc", 0, 1), ("osz", 1, 4), ("evex", 5, 3), ("d8", 8, 6),
              ("rel", 14, 1), ("vsib", 15, 1), ("modign", 16, 1),
              ("rmign", 17, 1), ("is4", 18, 1), ("lig", 19, 1))
    VAL_SHIFT = 20               # above it the validity class (not emitted)
    EVEX_KIND = {None: 0, "avx512": 1, "vex-promoted": 2, "apx": 3, "scc": 4}

    def __init__(self, db: Db, forms: list[Row]) -> None:
        osz: set[tuple[str, ...]] = set()
        d8: set[tuple[tuple[str, int], ...]] = set()
        raw = []
        for row in forms:
            props = row.j["props"]
            o = tuple(sorted({n for v in _prop_values(props["osz_nts"]) for n in v}))
            t = tuple(sorted({(v[0], v[1]) for v in _prop_values(props["tuple"])
                              if v[0] is not None}))
            osz.add(o)
            d8.add(t)
            kinds = set(_prop_values(props["evex_kind"]))
            if len(kinds) != 1:
                raise BuildError("%s mixes EVEX kinds" % row.label())
            kind = self.EVEX_KIND[kinds.pop()]
            if kind == 3 and row.j["mnemonic"].startswith(("PUSH2", "POP2")):
                kind = 5
            imms = set(_prop_values(props["imm"]))
            rm_used = any(s["key"].split("#")[0] == "rm" for s in row.j["slots"])
            rm_fixed = any("rm" in c for c in row.all_cubes)
            raw.append(dict(
                cc=int(row.j["cc"] is not None), osz=o, evex=kind, d8=t,
                rel=int(bool(imms & {"rel8", "relz", "rel32"})),
                vsib=int(any(v is not None for v in _prop_values(props["vsib"]))),
                modign=int(True in _prop_values(props["mod_ignored"])),
                rmign=int(row.modrm and not rm_used and not rm_fixed),
                is4=int("imm8_is4" in imms),
                lig=int(self._ignores_length(row))))
        self.osz = sorted(osz)
        self.d8 = sorted(d8)
        if self.osz[0] != () or self.d8[0] != ():
            raise BuildError("no row with the default operand size / no tuple")
        self.recs: list[Rec] = [(0, 0)]      # validity record 0 always passes
        self.vals: list[tuple[int, ...]] = [(0, 0)]   # validity class: (memory, reg)
        rec_id: dict[Rec, int] = {(0, 0): 0}
        val_id: dict[tuple[int, ...], int] = {(0, 0): 0}
        self.words = [0]                     # class 0: error rows
        word_id = {0: 0}
        self.row_class: list[int] = []
        self.row_attr: list[int] = []
        for row, a in zip(forms, raw):
            ids = []
            for rec in row.rec:
                if rec not in rec_id:
                    rec_id[rec] = len(self.recs)
                    self.recs.append(rec)
                ids.append(rec_id[rec])
            pair = tuple(ids)
            if pair not in val_id:
                val_id[pair] = len(self.vals)
                self.vals.append(pair)
            a = dict(a, osz=self.osz.index(a["osz"]), d8=self.d8.index(a["d8"]))
            word = 0
            for name, shift, width in self.FIELDS:
                if a[name] >> width:
                    raise BuildError("class field %s = %d needs more than %d "
                                     "bits" % (name, a[name], width))
                word |= a[name] << shift
            self.row_attr.append(word)
            if val_id[pair] >> (32 - self.VAL_SHIFT):
                raise BuildError("too many validity classes")
            word |= val_id[pair] << self.VAL_SHIFT
            if word not in word_id:
                word_id[word] = len(self.words)
                self.words.append(word)
            self.row_class.append(word_id[word])
        self.vp = [i for pair in self.vals for i in pair]
        self.rv = [v for rec in self.recs for v in rec]

    @staticmethod
    def _ignores_length(row: Row) -> bool:
        """XED's data against the row itself: L'L is ignored exactly when no
        cube, operand or property of the row depends on it."""
        lig = _prop_values(row.j["props"]["lig"]) == [True]
        used = any("ll" in c for c in row.all_cubes) or any(
            "ll" in t.get("by", ()) for t in list(row.j["props"].values())
            + [s[k] for s in row.j["slots"] for k in ("acc", "vis", "family", "desc")])
        if row.space != "legacy" and lig == used:
            raise BuildError("%s: vector length ignored (%s) but used (%s)" % (
                row.label(), lig, used))
        return lig


# root

def _bits(n: int) -> int:
    """Bits needed for values 0 .. n - 1."""
    return max(1, (n - 1).bit_length())


def root_tables(db: Db, length: Length, first: dict[Cell, int], sel: Selector,
                shape_shift: int) -> tuple[list[Any], list[int], int, list[list[int]]]:
    """-> (rix, pool, distinct blocks).  Entry = first row | shape << 12."""
    grid: list[list[int]] = []
    for sm in db.maps():
        row = []
        for op in range(256):
            cell = sm + (op,)
            if cell in first:
                row.append(first[cell]
                           | sel.top_id[sel.cell_shape[cell]] << shape_shift)
            else:
                row.append(ERR_UD_OPCODE)
        grid.append(row)
    blocks: collections.OrderedDict[tuple[int, ...], int | None] = collections.OrderedDict()
    for row in grid:
        for i in range(0, 256, 8):
            blocks.setdefault(tuple(row[i:i + 8]), None)
    pool: list[int] = []
    for block in sorted(blocks,
                        key=lambda b: (-sum(1 for x in b if x != ERR_UD_OPCODE), b)):
        b = list(block)
        for off in range(len(pool) + 1):
            ov = min(8, len(pool) - off)
            if pool[off:off + ov] == b[:ov]:
                break
        blocks[tuple(b)] = off
        pool += b[len(pool) - off:] if off + 8 > len(pool) else []
    rix = [blocks[tuple(row[i:i + 8])] for row in grid for i in range(0, 256, 8)]
    return rix, pool, len(blocks), grid


# the result

def pack_bits(values: Sequence[int], width: int) -> list[int]:
    """LSB-first bit stream of ``width``-bit values, plus 3 slack bytes so
    that any entry can be read with one unaligned 32-bit load."""
    acc = 0
    for i, v in enumerate(values):
        if v >> width:
            raise BuildError("value %d does not fit %d bits" % (v, width))
        acc |= v << (i * width)
    n = (len(values) * width + 7) // 8 + 3
    return list(acc.to_bytes(n, "little"))


def unpack_bits(data: Sequence[int], width: int, index: int) -> int:
    """Entry ``index`` of a pack_bits stream, read the way the C reads it.
    Width 0: a natural-width array, entry ``index`` as it stands."""
    if not width:
        return data[index]
    bit = index * width
    word = int.from_bytes(bytes(data[bit >> 3:(bit >> 3) + 4]), "little")
    return word >> (bit & 7) & ((1 << width) - 1)


class Tables:
    """Everything stages 7 and 8 produce."""

    def __init__(self) -> None:
        # name -> (ctype, values)
        self.arrays: collections.OrderedDict[str, tuple[str, list[int]]] = \
            collections.OrderedDict()
        # name -> (value, comment)
        self.defines: collections.OrderedDict[str, tuple[Any, str]] = collections.OrderedDict()
        self.notes: list[str] = []                     # report lines
        self.checks: list[tuple[str, bool, str]] = []  # (label, ok, note)
        self.sizes: collections.OrderedDict[str, int] = collections.OrderedDict()
        self.errors: list[str] = []
        # set by build()
        self.db: Db
        self.forms: list[Row]
        self.sel: Selector
        self.length: Length
        self.classes: Classes
        self.first: dict[Cell, int]
        self.offs: dict[Cell, list[int]]
        self.solved: Solved
        self.grid: list[list[int]]
        self.widths: dict[str, int]
        self.logical_widths: dict[str, int]
        self.packing: list[tuple[str, int, int, int, int, str]]
        self.validity_direct: int
        self.detail: tuple[str, ...]          # arrays of the detail tier
        self.detail_stats: collections.OrderedDict[str, int]
        self.format: tuple[str, ...]          # arrays of the formatter
        self.lookup: tuple[str, ...]          # arrays of dz_mnem_find
        self.format_stats: collections.OrderedDict[str, int]
        self.share: dict[str, Any]
        self.copies: int
        self.stats: collections.OrderedDict[str, int]
        self.verified_states: int

    def check(self, label: str, ok: Any, note: str = "") -> None:
        self.checks.append((label, bool(ok), note))
        if not ok:
            self.errors.append("[stage 8] %s%s" % (label, " - " + note if note else ""))


_CTYPE_BYTES = {"dz_u8": 1, "dz_u16": 2, "dz_u32": 4, "dz_u64": 8}


def osz_word(names: Iterable[str]) -> int:
    """Operand-size policy -> dz_u16 of eight 2-bit fields, log2 of the
    operand size in bytes.  Field index: mode * 2 + operand-size prefix,
    + 2 with W in 64-bit mode.  The rules are XED's OSZ_NONTERM followed by
    the policy's nonterminals (datafiles/xed-eOSZ.txt)."""
    nameset = set(names)
    unknown = nameset - {"CR_WIDTH", "REFINING66", "IGNORE66", "DF64", "FORCE64",
                       "IMMUNE66", "IMMUNE66_LOOP64", "IMMUNE_REXW"}
    if unknown:
        raise BuildError("operand-size policy %s has no rule" % sorted(unknown))
    word = 0
    for state in range(8):
        mode, p66, w = (state >> 1, state & 1, 0) if state < 4 \
            else (2, state & 1, state >> 1 & 1)
        if mode == 2:
            size = 3 if w else 1 if p66 else 2
        else:
            size = (1 if mode == 0 else 2) ^ (3 if p66 else 0)
        if nameset & {"REFINING66", "IGNORE66"}:
            size = 3 if mode == 2 and w else 1 if mode == 0 else 2
        if "IMMUNE66" in nameset:
            size = 3 if mode == 2 and w else 2
        if "IMMUNE_REXW" in nameset and mode == 2:
            size = 1 if p66 and not w else 2
        if "DF64" in nameset and mode == 2:
            size = 1 if p66 and not w else 3
        if nameset & {"FORCE64", "IMMUNE66_LOOP64"} and mode == 2:
            size = 3
        if "CR_WIDTH" in nameset:
            size = 3 if mode == 2 else 2
        word |= size << 2 * state
    return word


D8_W = 1 << 12          # d8 word: one more doubling with W in 64-bit mode
D8_BCST = 1 << 13       # d8 word: field 3 applies when EVEX.b is set


def d8_word(tup: tuple[tuple[str, int], ...]) -> int:
    """disp8*N tuple -> dz_u16: four 3-bit fields holding log2 N for
    L'L = 0, 1, 2 and for an embedded broadcast, then D8_W and D8_BCST.
    N = NELEM * ELEMENT_SIZE / 8 of XED's NELEM_* tables
    (datafiles/avx512f/avx512-disp8.txt and the later extensions)."""
    if not tup:
        return 0
    words = set()
    sizes = sorted(e for _, e in tup)
    for name, esize in tup:
        e = esize.bit_length() - 4                  # log2 of the element bytes
        frac: dict[str, int] = {"FULL": 0, "FULLMEM": 0, "HALF": 1, "HALFMEM": 1, "QUARTER": 2,
                "QUARTERMEM": 2, "EIGHTHMEM": 3}
        fixed = {"ONE": 0, "TUPLE2": 1, "TUPLE4": 2, "TUPLE8": 3, "TUPLE1_4X": 2}
        bc: int | None
        if name in frac:
            if esize & (esize - 1) or (name in ("FULL", "HALF", "QUARTER")
                                       and esize < 8):
                raise BuildError("disp8 tuple %s/%d" % (name, esize))
            ll = [4 + i - frac[name] for i in range(3)]
            bc = e if name in ("FULL", "HALF", "QUARTER") else None
        elif name in fixed:
            if esize < 8 or esize & (esize - 1):
                raise BuildError("disp8 tuple %s/%d" % (name, esize))
            ll, bc = [e + fixed[name]] * 3, None
        elif name == "MEM128":                      # always 2 x 64 bits
            ll, bc = [4] * 3, None
        elif name == "MOVDDUP":                     # 1, 4, 8 x 64 bits
            ll, bc = [3, 5, 6], None
        else:
            raise BuildError("disp8 tuple %s has no rule" % name)
        if min(ll) < 0 or max(ll) > 7 or (bc is not None and not 0 <= bc <= 7):
            raise BuildError("disp8 tuple %s/%d does not fit" % (name, esize))
        word = ll[0] | ll[1] << 3 | ll[2] << 6
        word |= (bc << 9 | D8_BCST) if bc is not None else ll[0] << 9
        words.add(word)
    if len(words) == 1:
        return words.pop()
    # one tuple at two element sizes: the size follows W (64-bit mode only)
    if len(tup) == 2 and len({n for n, _ in tup}) == 1 and tup[0][0] == "ONE" \
            and sizes[1] == 2 * sizes[0]:
        return d8_word((("ONE", sizes[0]),)) | D8_W
    raise BuildError("disp8 tuples %s have no common rule" % (tup,))


def build(db: Db, shapes: ShapeRows, log: Callable[[str], None] = lambda s: None) -> Tables:
    """Run stages 7 and 8.  -> Tables."""
    T = Tables()
    _check_vars(db)
    build_records(db)
    log("validity records")
    solved = solve_cells(db)
    log("probe keys")
    forms, copies, first, offs = number_rows(db, solved)
    sel = Selector(db, solved, offs)
    log("shapes and recipes")
    length = Length(db, shapes)
    classes = Classes(db, forms)
    nrow = len(forms) + ROW_BIAS
    T.db, T.forms, T.sel, T.length, T.classes = db, forms, sel, length, classes
    T.first, T.offs, T.solved = first, offs, solved

    # widths
    row_bits = _bits(nrow)
    shape_bits = _bits(sel.ntop)
    root_bits = 12 + shape_bits
    rcp_bits = _bits(len(sel.recipes))
    off_bits = _bits(len(sel.sel))
    mn_bits = 11
    cls_bits = _bits(len(classes.words))
    rw_bits = mn_bits + cls_bits
    rix, pool, nblocks, grid = root_tables(db, length, first, sel, 12)
    rix_bits = _bits(len(pool))
    T.grid = grid

    mnem = [0] * ROW_BIAS + [db.ids.index(r.j["mnemonic"]) for r in forms]
    rowcls = [0] * ROW_BIAS + classes.row_class
    # row word, one natural load per row: [10:0] mnemonic, [17:11] validity
    # record for mod != 3, [24:18] for mod == 3, [63:32] class word.  The
    # class index of the packed layout is not needed once the word is inline.
    row_words: list[int] = []
    for m, c in zip(mnem, rowcls):
        w = classes.words[c]
        v = w >> Classes.VAL_SHIFT
        row_words.append(m | classes.vp[2 * v] << ROW_REC0
                         | classes.vp[2 * v + 1] << ROW_REC1
                         | (w & ATTR_MASK) << 32)
    shp_words = [r | off << rcp_bits for r, off in sel.shapes]
    sets, clrs = pfx_tables()

    A = T.arrays
    A["imm_k"] = ("dz_u32", imm_k_table())
    A["rcp"] = ("dz_u32", [v for m, mul, _ in sel.recipes for v in (m, mul)])
    A["rv"] = ("dz_u32", classes.rv)
    A["osz"] = ("dz_u16", [osz_word(o) for o in classes.osz])
    A["d8"] = ("dz_u16", [d8_word(t) for t in classes.d8])
    A["pfx_set"] = ("dz_u16", sets)
    A["pfx_clr"] = ("dz_u16", clrs)
    A["sm"] = ("dz_u16", length.sm)
    # the tables read on every decode are natural-width arrays: a packed
    # entry costs a multiply, two shifts and a mask per read (PLAN 11.2)
    A["shp"] = ("dz_u16" if rcp_bits + off_bits <= 16 else "dz_u32", shp_words)
    shp_packed = 0
    A["lt"] = ("dz_u8", length.lt)
    A["mrm"] = ("dz_u8", mrm_table())
    A["rsh"] = ("dz_u8", [s for _, _, s in sel.recipes])
    A["sel"] = ("dz_u8", sel.sel)
    A["rix"] = ("dz_u16", rix)
    A["root"] = ("dz_u32", pool)
    A["row"] = ("dz_u64", row_words)

    D = T.defines
    D["DZ__NROW"] = (nrow, "rows, the 8 error rows included")
    D["DZ__ROW_BIAS"] = (ROW_BIAS, "first real row; rows below are DZ_ERR_* values")
    for e, name in ERR_NAME.items():
        D["DZ__ROW_" + name] = (e, "error row = DZ_ERR_" + name)
    D["DZ__NMNEM"] = (len(db.ids), "mnemonic ids, DZ_MN_INVALID included")
    D["DZ__LT_ROWS"] = (length.lt_rows, "256-byte rows of lt")
    D["DZ__LT_MAP1"] = (512, "offset of the legacy map 1 row in lt")
    D["DZ__LT_ROW_MAP1"] = (2, "lt row of legacy map 1")
    D["DZ__LT_ROW_M64"] = (1, "lt row of legacy map 0 in 64-bit mode")
    D["DZ__LT_MODRM"] = (LT_MODRM, "lt byte below 0x20: has ModRM")
    for name, cat in (("PREFIX", CAT_PREFIX), ("REX", CAT_REX), ("ESC", CAT_ESC),
                      ("SPECIAL", CAT_SPECIAL), ("NONE", CAT_NONE)):
        D["DZ__LT_" + name] = (cat << 5, "lt category %d" % cat)
    for i, name in enumerate(("0F", "0F38", "0F3A", "C4", "C5", "62", "8F", "D5")):
        D["DZ__ESC_" + name] = (i, "lt escape code")
    D["DZ__LT_ESC_LEGACY"] = (
        length.esc_fallback, "shape of C4 / C5 / 62 / 8F when not a prefix")
    for i, name in enumerate(SK_NAME):
        D["DZ__SK_" + name] = (i, "slow kind")
    D["DZ__NONE_OPCODE"] = (NONE_OPCODE, "lt category 7: no such opcode")
    D["DZ__NONE_MODE"] = (NONE_MODE, "lt category 7: other CPU modes only")
    D["DZ__SM_ROW"] = (0x20, "sm low byte 0x20..0x7F: lt row + 0x20")
    D["DZ__NROOT"] = (len(db.maps()), "root rows (space, map)")
    D["DZ__RIX_BITS"] = (0, "rix: dz_u16 array (0 = natural width)")
    D["DZ__ROOT_BITS"] = (0, "root: dz_u32 array (0 = natural width)")
    D["DZ__ROOT_SHAPE"] = (12, "root entry: shape = entry >> 12")
    D["DZ__ROOT_FIRST"] = (0xFFF, "root entry: first row = entry & this")
    D["DZ__NSHP"] = (len(sel.shapes), "shapes")
    D["DZ__NTOP"] = (sel.ntop, "first-probe shapes; the rest are second-probe")
    D["DZ__SHP_BITS"] = (shp_packed, "width of a packed shp entry, 0 = dz_u16")
    D["DZ__RCP_BITS"] = (rcp_bits, "shape: recipe = low bits, offset above")
    D["DZ__NRCP"] = (len(sel.recipes), "recipes")
    D["DZ__NSEL"] = (len(sel.sel), "bytes of sel")
    D["DZ__SEL_ERR"] = (SEL_ERR, "sel byte >= this: error row (byte & 7)")
    D["DZ__SEL_LINK"] = (SEL_LINK, "sel byte bit: second probe")
    D["DZ__ROW_WBITS"] = (0, "row: dz_u64 array (0 = natural width)")
    D["DZ__ROW_MNEM"] = ((1 << mn_bits) - 1, "row word: mnemonic base id")
    D["DZ__ROW_REC0"] = (ROW_REC0, "row word: validity record, mod != 3")
    D["DZ__ROW_REC1"] = (ROW_REC1, "row word: validity record, mod == 3")
    D["DZ__ROW_CW"] = (32, "row word: class word = word >> 32")
    for name, shift, width in Classes.FIELDS:
        D["DZ__CL_" + name.upper()] = (shift, "class word: %d bit%s" % (
            width, "" if width == 1 else "s"))
    D["DZ__NOSZ"] = (len(classes.osz), "operand-size policies (osz)")
    D["DZ__ND8"] = (len(classes.d8), "disp8 tuples (d8)")
    D["DZ__D8_W"] = (D8_W, "d8 word: one more doubling with W in 64-bit mode")
    D["DZ__D8_BCST"] = (D8_BCST, "d8 word: field 3 applies when EVEX.b is set")
    D["DZ__NREC"] = (len(classes.recs), "validity records (2 dz_u32 each in rv)")
    for b in _LEGACY:
        D["DZ__FW_" + b.name] = (b.pos, "fw bit")
    for b in _EVEX[len(_COMMON):]:
        if b.name not in ("PP0", "PP1", "W"):
            D["DZ__FW_V_" + b.name] = (b.pos, "fw bit, VEX / EVEX / XOP")
    D["DZ__FW_FLAG_SHIFT"] = (FW_FLAG_SHIFT, "legacy flag bits = mode << this")
    D["DZ__FW_FLAG_MASK"] = (FW_FLAG_MASK, "... & this")
    D["DZ__FW_EXT_MASK"] = (0xFF870000, "vector fw bits taken from ext")
    for space, tag in (("legacy", "L"), ("evex", "V")):
        feat, mode = fw_masks(space)
        D["DZ__FW_FEAT_" + tag] = (feat, "validity: feature bits")
    D["DZ__FW_MODE"] = (fw_masks("legacy")[1], "validity: mode bits")

    T.widths = dict(row=0, root=0, rix=0, shp=shp_packed, rcp=rcp_bits, mnem=mn_bits)
    T.logical_widths = dict(row=rw_bits, root=root_bits, rix=rix_bits)

    def packed(n: int, w: int) -> int:
        return (n * w + 7) // 8 + 3

    def aligned(n: int, w: int) -> int:
        return n * (1 if w <= 8 else 2 if w <= 16 else 3 if w <= 24 else 4)

    # (table, entries, bits, bytes bit-packed, bytes byte-aligned, chosen)
    T.packing = [
        (name, n, w, packed(n, w), aligned(n, w),
         "bit-packed" if packed(n, w) < aligned(n, w) else "byte-aligned")
        for name, n, w in (
            ("row", nrow, rw_bits), ("root", len(pool), root_bits),
            ("rix", len(rix), rix_bits),
            ("shp", len(shp_words), rcp_bits + off_bits),
            ("cls", len(classes.words),
             Classes.VAL_SHIFT + _bits(len(classes.vals))),
            ("sm", 64, 16), ("vp", len(classes.vp), _bits(len(classes.recs))))]
    T.validity_direct = len(classes.vals) * 16   # 2 inline records per class
    words = [classes.words[c] for c in classes.row_class]
    kinds, ligs = [w >> 5 & 7 for w in words], [bool(w >> 19 & 1) for w in words]
    marks = dz_fmt.marks(forms, kinds, ligs, db.meta["widths"], dict(zip(db.ids, db.texts)),
                         dz_opd.RowStates(osz_word))
    detail = dz_opd.build(forms, kinds, ligs, db.meta["widths"], db.isa, ROW_BIAS, osz_word,
                          marks)
    A.update(detail.arrays)
    D.update(detail.defines)
    T.detail, T.detail_stats = tuple(detail.arrays), detail.stats
    text = dz_fmt.build(db.texts)
    A.update(text.arrays)
    A.update(text.lookup)
    D.update(text.defines)
    T.format, T.lookup, T.format_stats = tuple(text.arrays), tuple(text.lookup), text.stats
    T.check("no row lists more than %d operands" % dz_opd.MAX_OPS, not detail.over,
            ", ".join(detail.over))
    for name, (ctype, values) in A.items():
        T.sizes[name] = len(values) * _CTYPE_BYTES[ctype]
    log("tables")

    # report
    share = sharing_report(db)
    T.share = share
    T.copies = copies
    one = sum(1 for c in db.cells if sel.cell_shape[c] == ((), (0,)))
    T.stats = collections.OrderedDict(
        rows=len(forms), copies=copies, cells=len(db.cells),
        cells_no_probe=one, cells_two_probes=sel.two_probe,
        top_shapes=sel.ntop, sub_shapes=len(sel.shapes) - sel.ntop,
        recipes=len(sel.recipes),
        recipes_before_merge=sel.recipes_before_merge, sel_bytes=len(sel.sel),
        sel_bytes_before_overlap=sel.raw_bytes,
        root_blocks=nblocks, root_pool=len(pool),
        classes=len(classes.words), attr_words=len(set(classes.row_attr)),
        validity_classes=len(classes.vals), validity_records=len(classes.recs),
        osz_policies=len(classes.osz), d8_tuples=len(classes.d8),
        lt_rows=length.lt_rows, max_key_bits=max(
            len(k[0]) for k in sel.cell_shape.values()))
    verify(T, log)
    return T


# stage 8

def _lookup_root(T: Tables, sm_index: int, op: int) -> int:
    """Read the root entry the way the C does: sm -> rix -> root."""
    A = T.arrays
    r = A["sm"][1][sm_index] >> 8
    off = unpack_bits(A["rix"][1], T.widths["rix"], r * 32 + (op >> 3))
    return unpack_bits(A["root"][1], T.widths["root"], off + (op & 7))


def _shape_of(T: Tables, shape: int) -> tuple[int, int, int, int]:
    A = T.arrays
    if T.widths["shp"]:
        w = unpack_bits(A["shp"][1], T.widths["shp"], shape)
    else:
        w = A["shp"][1][shape]
    r = w & ((1 << T.widths["rcp"]) - 1)
    return (A["rcp"][1][2 * r], A["rcp"][1][2 * r + 1], A["rsh"][1][r],
            w >> T.widths["rcp"])


def _probe_sets(T: Tables, truth: CellTruth, shape: int,
                base: int) -> Iterable[tuple[int, int]]:
    """[(sel byte, states)]: the states of ``base`` by the byte that shape
    ``shape`` of the emitted arrays gives them.

    A probed bit that the cell's variables do not determine (a recipe
    shared with wider cells) may take either value: the byte must then be
    the same for both.
    """
    mask, mul, shift, off = _shape_of(T, shape)
    sel = T.arrays["sel"][1]
    byname = {b.pos: ones for b, ones in truth.bits}
    positions = [p for p in range(32) if mask >> p & 1]
    known = [p for p in positions if p in byname]
    free = [p for p in positions if p not in byname]
    out: collections.defaultdict[int, int] = collections.defaultdict(int)
    for i in range(1 << len(known)):
        q = base
        key = _deposit(i, known)
        for p in known:
            q &= byname[p] if key >> p & 1 else ~byname[p]
            if not q:
                break
        if not q:
            continue
        got = {sel[off + (((key | _deposit(j, free)) * mul & M32) >> shift)]
               for j in range(1 << len(free))}
        if len(got) != 1:
            raise BuildError("shape %d depends on filter bits %s, which the "
                             "variables of a cell using it do not determine"
                             % (shape, free))
        out[got.pop()] |= q
    return out.items()


def verify_cell(T: Tables, cell: Cell,
                rows: list[Row]) -> list[str] | tuple[list[str], int]:
    """Replay the emitted arrays over every reachable state of ``cell``.
    -> list of error texts (empty when every state decodes as defined)."""
    db = T.db
    truth = CellTruth(db, cell, rows)
    sm_index = SPACES.index(cell[0]) << 4 | cell[1]
    nd = _lookup_root(T, sm_index, cell[2])
    first, shape = nd & 0xFFF, nd >> 12
    got: collections.defaultdict[int, int] = collections.defaultdict(int)  # final row -> states
    cand: collections.defaultdict[int, int] = collections.defaultdict(int)
    for byte, q in _probe_sets(T, truth, shape, truth.reach):
        if byte & SEL_LINK:
            for b2, q2 in _probe_sets(T, truth, T.sel.ntop + (byte & 0x7F), q):
                if b2 & SEL_LINK:
                    return ["cell %s: a second probe links again" % (cell,)]
                cand[b2] |= q2
        else:
            cand[byte] |= q
    by_form: dict[int, tuple[int, Row]] = {}
    for i, row in enumerate(rows):
        by_form[T.first[cell] + T.offs[cell][i]] = (i, row)
    feat, modeb = fw_masks(cell[0])
    rv = T.arrays["rv"][1]
    for byte, q in cand.items():
        if byte >= SEL_ERR:
            got[byte & 7] |= q
            continue
        form = first + byte
        if form not in by_form:
            return ["cell %s: sel byte %02X selects row %d, not a row of the "
                    "cell" % (cell, byte, form)]
        i, row = by_form[form]
        word = unpack_bits(T.arrays["row"][1], T.widths["row"], form)
        recs = (word >> ROW_REC0 & 0x7F, word >> ROW_REC1 & 0x7F)
        st = truth.st
        for half in (0, 1):
            rec = recs[half]
            mask, value = rv[2 * rec], rv[2 * rec + 1]
            qh = q & (st.eq("mod", half) if "mod" in st.names else st.full)
            if "mod" not in st.names and recs[0] != recs[1]:
                return ["cell %s: no ModRM but the validity halves differ"
                        % (cell,)]
            fail = {"f": 0, "m": 0, "o": 0}
            for b, ones in truth.bits:
                if mask >> b.pos & 1:
                    fail[b.kind] |= ~ones if value >> b.pos & 1 else ones
            if mask & ~sum(1 << b.pos for b, _ in truth.bits):
                return ["cell %s: validity mask has undetermined bits" % (cell,)]
            anyf = fail["f"] | fail["m"] | fail["o"]
            got[form] |= qh & ~anyf
            got[ERR_UD_FILTER] |= qh & fail["o"]
            got[ERR_UD_MODE] |= qh & fail["m"] & ~fail["o"]
            got[ERR_UD_FEATURE] |= qh & fail["f"] & ~fail["m"] & ~fail["o"]
    errors = []
    want = dict(truth.err)
    for form, (i, row) in by_form.items():
        want[form] = truth.match[i]
    for k in set(want) | set(got):
        w, g = want.get(k, 0), got.get(k, 0) & truth.reach
        if w != g:
            diff = w ^ g
            idx = (diff & -diff).bit_length() - 1
            errors.append("cell %s/%d/%02X: outcome %s differs in %d states, "
                          "e.g. %s" % (cell + (k, diff.bit_count(),
                                               truth.st.state(idx))))
    return errors, truth.reach.bit_count()


def verify(T: Tables, log: Callable[[str], None] = lambda s: None) -> None:
    """Stage 8: assertions on everything emitted."""
    db, A, sel, length, classes = T.db, T.arrays, T.sel, T.length, T.classes
    nrow = len(T.forms) + ROW_BIAS

    # ranges and widths
    T.check("mnemonic ids fit 11 bits", len(db.ids) <= 1 << 11,
            "%d ids" % len(db.ids))
    T.check("row ids fit 12 bits", nrow <= 1 << 12, "%d rows" % nrow)
    T.check("every cell has fewer rows than a sel byte can offset",
            all(max(o) < SEL_MAX_ROWS for o in T.offs.values()),
            "largest cell %d rows" % (max(max(o) for o in T.offs.values()) + 1))
    T.check("second-probe shapes fit 7 bits", len(sel.shapes) - sel.ntop <= 0x80,
            "%d" % (len(sel.shapes) - sel.ntop))
    T.check("sel[0] is 0 (shape 0 selects the first row)", A["sel"][1][0] == 0)
    T.check("every shape's table lies inside sel", all(
        off + (((mask * mul) & M32) >> shift if mask else 0) < len(sel.sel)
        and off + gather([p for p in range(32) if mask >> p & 1])[2] <= len(sel.sel)
        for (r, off) in sel.shapes for (mask, mul, shift) in [sel.recipes[r]]),
        "%d shapes, %d bytes" % (len(sel.shapes), len(sel.sel)))
    ok = True
    for mask, mul, shift in sel.recipes:
        pos = [p for p in range(32) if mask >> p & 1]
        hs = {(_deposit(i, pos) * mul & M32) >> shift for i in range(1 << len(pos))}
        ok &= len(hs) == 1 << len(pos)
    T.check("every recipe is injective on its key", ok,
            "%d recipes" % len(sel.recipes))
    nsub = len(sel.shapes) - sel.ntop
    pool_n = len(A["root"][1])
    roots = [unpack_bits(A["root"][1], T.widths["root"], i) for i in range(pool_n)]
    rixes = [unpack_bits(A["rix"][1], T.widths["rix"], i)
             for i in range(len(db.maps()) * 32)]
    T.check("index ranges: rix into root, root into rows and shapes, sel "
            "links, sm into lt and root",
            all(v + 8 <= pool_n for v in rixes)
            and all(v & 0xFFF < nrow and v >> 12 < sel.ntop for v in roots)
            and all(v < SEL_LINK or v & 0x7F < nsub for v in A["sel"][1])
            and all((v >> 8 == 0xFF or v >> 8 < len(db.maps()))
                    and (not 0x20 <= v & 0xFF < 0x80
                         or (v & 0xFF) - 0x20 < length.lt_rows)
                    for v in A["sm"][1])
            and len(A["lt"][1]) == 256 * length.lt_rows,
            "%d rix, %d root, %d sel, %d sm entries" % (
                len(rixes), pool_n, len(A["sel"][1]), len(A["sm"][1])))
    T.check("pool sizes", len(A["sel"][1]) <= 8192 and T.sizes["root"] <= 0x4000
            and T.sizes["row"] <= 0x8000,
            "sel %d, root %d, row %d bytes" % (
                len(A["sel"][1]), T.sizes["root"], T.sizes["row"]))
    T.check("entries fit their natural width: rix 16, root 32, shp %d, row 64 bits"
            % (8 * _CTYPE_BYTES[A["shp"][0]]),
            T.logical_widths["rix"] <= 16 and T.logical_widths["root"] <= 32
            and all(v >> (8 * _CTYPE_BYTES[A["shp"][0]]) == 0 for v in A["shp"][1])
            and T.widths["shp"] == 0, str(T.logical_widths))
    T.check("class index, validity class and attribute fields in range", all(
        (w >> Classes.VAL_SHIFT) < len(classes.vals) for w in classes.words)
        and len(classes.recs) <= 256 and max(classes.vp) < len(classes.recs),
        "%d classes, %d validity classes, %d records" % (
            len(classes.words), len(classes.vals), len(classes.recs)))
    def row_word(i: int) -> int:
        w = classes.words[classes.row_class[i]]
        v = w >> Classes.VAL_SHIFT
        return (db.ids.index(T.forms[i].j["mnemonic"]) | classes.vp[2 * v] << ROW_REC0
                | classes.vp[2 * v + 1] << ROW_REC1 | (w & ATTR_MASK) << 32)

    T.check("row words decode back: mnemonic, both validity records, class word",
            all(unpack_bits(A["row"][1], T.widths["row"], ROW_BIAS + i) == row_word(i)
                for i in range(len(T.forms)))
            and len(classes.recs) <= 0x80 and ROW_REC1 + 7 <= 32,
            "%d rows" % len(T.forms))
    # the hand-written fast path of dz_decode folds these away for legacy rows
    legacy = [i for i, r in enumerate(T.forms) if r.space == "legacy"]
    T.check("legacy rows: EVEX kind 0, disp8 tuple 0, no VSIB",
            all(classes.words[classes.row_class[i]] >> 5 & 7 == 0
                and classes.words[classes.row_class[i]] >> 8 & 63 == 0
                and classes.words[classes.row_class[i]] >> 15 & 1 == 0 for i in legacy),
            "%d legacy rows" % len(legacy))
    T.check("error rows have mnemonic 0 and the always-valid class", all(
        unpack_bits(A["row"][1], T.widths["row"], i) == 0 for i in range(ROW_BIAS))
        and classes.words[0] == 0 and classes.vp[:2] == [0, 0]
        and A["aux"][1][:ROW_BIAS] == [0] * ROW_BIAS
        and A["rv"][1][:2] == [0, 0])

    # condition-code rows
    bad = []
    for r in T.forms:
        cc = r.j["cc"]
        if cc:
            base = db.ids.index(r.j["mnemonic"])
            if db.ids[base:base + 16] != cc["ids"]:
                bad.append(r.label())
    T.check("every folded row's 16 mnemonic ids are consecutive", not bad,
            ", ".join(bad[:4]))
    kinds: collections.defaultdict[str, set[int]] = collections.defaultdict(set)
    for r, a in zip(T.forms, classes.row_attr):
        kinds[r.j["mnemonic"]].add(a >> 5 & 7)
    both = [m for m, k in kinds.items() if 1 in k and 4 in k]
    T.check("no mnemonic has both a native-EVEX and a CCMP/CTEST row", not both,
            ", ".join(both))

    # feature switches and the imply rules
    for a, av, b, bv in db.implies:
        cells = sorted({c for c, rows in db.cells.items()
                        for r in rows if "f." + b in r.vars})
        ok = all(c[0] == "legacy" and c[1] == 1 and 0x18 <= c[2] <= 0x1F
                 for c in cells)
        T.check("imply %s=%d -> %s=%d: every row switched by %s is in "
                "0F 18..0F 1F" % (a, av, b, bv, b), ok,
                " ".join("%s/%d/%02X" % c for c in cells))
    ok = all(DZ_F[db.flags[b.src[0][2:]][0]] << FW_FLAG_SHIFT == 1 << b.pos
             for b in _LEGACY if b.kind == "f")
    T.check("legacy feature bits of fw are (mode << %d) & 0x%08X" % (
        FW_FLAG_SHIFT, FW_FLAG_MASK), ok)

    # length tier
    T.check("mrm equals the constants of PLAN 7.2", A["mrm"][1] == MRM_PLAN)
    words = A["imm_k"][1]
    bad = ["state %d" % ks for ks, want in IMM_K_PLAN.items()
           if words[2 * ks] | words[2 * ks + 1] << 32 != want]
    T.check("imm_k equals the eight reference words of PLAN 7.2", not bad,
            ", ".join(bad))
    T.check("lt rows 0, 1 and offset 512 are legacy map 0 (16/32), map 0 (64) "
            "and map 1", length.sm[0] & 0xFF == 0x20 and length.sm[1] & 0xFF == 0x22
            and length.lt_names[:3] == ["legacy map 0, 16/32-bit",
                                        "legacy map 0, 64-bit", "legacy map 1"])
    fm = length.fast_max()
    T.check("the longest fast-path instruction is at most 14 bytes", fm <= 14,
            "%d bytes" % fm)
    bad = []
    for cell, rows in db.cells.items():
        for r in rows:
            if not r.modrm and set(r.vars) & {"mod", "reg", "rm"}:
                bad.append(r.label())
    T.check("rows without ModRM do not filter on ModRM fields", not bad,
            ", ".join(bad[:4]))
    bad = []
    for cell, rows in db.cells.items():
        sm = cell[:2]
        code = length.sm_code[sm]
        for mode in MODES:
            live = [r for r in rows if mode in r.modes(cell[2])]
            if not live:
                continue
            if 0x20 <= code < 0x80:
                r = code - 0x20 + (1 if sm == ("legacy", 0) and mode == 64 else 0)
                la = length.lt[r * 256 + cell[2]]
            else:
                la = code
            if sm == ("legacy", 0) and la >> 5 == CAT_ESC:
                la = length.esc_fallback
            if sm == ("legacy", 15):     # ModRM, then the opcode byte
                la = LT_MODRM if la == CAT_SPECIAL << 5 | SK_3DNOW else None
            for row in live:
                want = (row.modrm, row.imm_class(mode))
                if la is not None and la < 0x20:
                    ic = la & 15
                    have = [(bool(la & LT_MODRM), ic)]
                    if ic in (13, 14):
                        have = [(True, ic - 12 if ic == 13 else 3), (True, 0)]
                    if want not in have:
                        bad.append("%s in %d-bit mode" % (row.label(), mode))
                elif la is None or la >> 5 != CAT_SPECIAL:
                    bad.append("%s in %d-bit mode: lt %s" % (row.label(), mode, la))
    T.check("every row's own ModRM / immediate class agrees with its cell's "
            "lt byte (special cells aside)", not bad, "; ".join(bad[:4]))

    # root: every cell reads back
    bad = 0
    for i, sm in enumerate(db.maps()):
        idx = SPACES.index(sm[0]) << 4 | sm[1]
        for op in range(256):
            if _lookup_root(T, idx, op) != T.grid[i][op]:
                bad += 1
    T.check("every root cell reads back through sm, rix and root", not bad,
            "%d cells" % (len(db.maps()) * 256))
    log("assertions")

    # the selector, exhaustively
    cache: dict[tuple[Any, ...], list[str] | tuple[list[str], int]] = {}
    errors: list[str] = []
    states, cells = 0, 0
    for cell in db.cell_order():
        rows = db.cells[cell]
        op = cell[2]
        sig = (cell[0], cell[1] in (0, 1), tuple(
            (tuple(_cube_key(c) for c in r.cubes[op]),
             tuple(_cube_key(c) for c in r.all_cubes)) for r in rows),
            T.sel.top_id[T.sel.cell_shape[cell]], tuple(T.offs[cell]),
            tuple(classes.row_class[T.first[cell] - ROW_BIAS + o]
                  for o in T.offs[cell]))
        if sig not in cache:
            cache[sig] = verify_cell(T, cell, rows)
        res = cache[sig]
        if isinstance(res, list):
            errors += res
            continue
        errors += res[0]
        states += res[1]
        cells += 1
    T.verified_states = states
    T.check("every reachable filter state of every cell selects the defined "
            "row or error row (emitted arrays replayed)", not errors,
            "%d cells, %d states, %d distinct cell structures%s" % (
                cells, states, len(cache),
                "; " + "; ".join(errors[:5]) if errors else ""))
    log("selector states")


# stand-alone

def main(argv: list[str]) -> int:
    import time
    outdir = argv[1] if len(argv) > 1 else "build"
    t0 = time.perf_counter()
    try:
        db, shapes = load(outdir)
        T = build(db, shapes, lambda s: print("  %-22s %6.1f s" % (
            s, time.perf_counter() - t0)))
    except (BuildError, dz_opd.OpdError, dz_fmt.FmtError) as e:
        print("dz_sel: build error: %s" % e, file=sys.stderr)
        return 1
    except OSError as e:
        print("dz_sel: %s" % e, file=sys.stderr)
        return 1
    for label, ok, note in T.checks:
        print("  %-4s %s%s" % ("ok" if ok else "FAIL", label,
                               " - " + note if note else ""))
    print("stats: " + ", ".join("%s %s" % kv for kv in T.stats.items()))
    print("bytes: " + ", ".join("%s %d" % kv for kv in T.sizes.items()),
          "= %d" % sum(T.sizes.values()))
    return 1 if T.errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
