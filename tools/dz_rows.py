#!/usr/bin/env python3
"""Stages 2 to 6 of the dizam table generator: the row model.

Input: the pattern records of dz_xed.py and two overlay files,
``tools/overlay/vendor.dzo`` (feature switches) and ``tools/overlay/names.dzo``
(mnemonic ids and printed text).  Output: a ``Model`` holding the rows, the
coverage ledger, the proofs' findings, the refused folds and the length
shapes.  dz_gen.py writes them out.

Machine state and cubes
-----------------------
A *state* assigns a value to every filter variable of an encoding space:

  all spaces  ma (mode * 2 + "67 present", mode 0/1/2 = 16/32/64-bit),
              mod, reg, rm (ModRM fields), w
  legacy      p66, rep (0 none, 2 F2, 3 F3; the later of F2/F3 wins),
              rex2, b3 (REX.B / REX2.B3), b4 (REX2.B4), lock
  vex, xop    pp (0 none, 1 66, 2 F3, 3 F2), ll (VEX.L)
  evex        pp, ll (L'L), b, aaa, z, u (P1 bit 2, the U / X4 bit as
              encoded), v4 (P2 bit 3 as encoded)
  features    f.<flag>, one per flag of vendor.dzo (the run-time DZ_F_*
              switches)

Operand size and address size are functions of (ma, p66, w) and are not
separate variables.  ND is ``b`` and NF is bit 2 of ``aaa``: under an APX
EVEX kind the same payload bits are read differently, so a pattern's ND / NF
constraints become constraints on ``b`` and ``aaa``.  The source condition
code of CCMP / CTEST is ``v4 << 3 | aaa``.

A *cube* maps some variables to the set of values it accepts; a variable it
does not mention is unconstrained.  A pattern is one cube.  Not every state
can occur (REX.W, REX2 and the B bits exist only in 64-bit mode, B4 only
with REX2, REX2 only before maps 0 and 1); ``reachable_boxes`` lists the
reachable region as cubes and every overlap test is made inside it.

Rows
----
A row is a set of patterns that the decoder can serve from one table entry
(PLAN.md section 6, "What one row is").  Patterns are fold candidates when
they share a *group*: encoding space, map, opcode (condition-code and
opcode+register families share one), mnemonic id, ModRM /digit, a fixed rm,
and the pp field outside the legacy space (in EVEX map 4 "no prefix" and
``66`` share a group, because there 66 is the operand-size prefix).

Inside a group two patterns may share a row only if every property that
differs between them is a function of decoded bits that the fold rules allow
that property to depend on.  ``SANCTION`` is that rule table.  Example: an
operand's register class and width may depend on mod, vector length, W, the
operand-size inputs and EVEX.b, but not on a mandatory prefix; an operand's
presence may depend only on ND and on a REP prefix.  When no sanctioned bit
separates two patterns with different values the fold is refused, the
patterns stay in separate rows and the reason is recorded.

Each row stores every property as a decision table over the bits it depends
on.  ``verify_rows`` then re-derives every pattern's operand list and
attributes from its row and the pattern's own bits and compares: that is the
legality check of the folds, made on the result rather than assumed.

Normalisations made before patterns are compared: XED's REGn / MEMn
numbering is replaced by slot keys (reg, rm, vvvv, mask, is4, opreg,
fixed:<register>, imem:<base>, imm, rel, abs, ptr); BASEn / SEGn / INDEX /
SCALE are attached to their memory operand; an implicit register is keyed by
its size-independent name (EAX, RAX and OrAX are all ``fixed:AX``) so the
16-, 32- and 64-bit forms of one instruction share a slot; the flags text is
lower-cased with single spaces.  Nothing else is rewritten.

Proofs
------
``prove_disjoint_patterns`` / ``prove_disjoint_rows``: within one (space,
map, opcode) cell no reachable state matches two patterns / two rows.  Both
are exact cube intersections.  ``verify_rows`` also proves that a row's
merged cubes cover exactly the states of its patterns.

Everything here is deterministic; nothing depends on dict or set order.
"""
from __future__ import annotations

import collections
import itertools
import re
from collections.abc import Callable, Iterable, Sequence
from typing import TYPE_CHECKING, AbstractSet, Any

if TYPE_CHECKING:
    from dz_xed import Database

Pattern = dict[str, Any]
Cube = dict[str, frozenset[int]]
Cell = tuple[str, int, int]
Group = tuple[Any, ...]
Table = tuple[tuple[str, ...], list[tuple[Cube, Any]]]
Entry = dict[str, Any]
Slot = tuple[str, Any, str, str, tuple[Any, ...]]

SPACES = ("legacy", "vex", "evex", "xop")

CC = ("O", "NO", "B", "NB", "Z", "NZ", "BE", "NBE",
      "S", "NS", "P", "NP", "L", "NL", "LE", "NLE")
CC_TF = CC[:10] + ("T", "F") + CC[12:]
CC_FAMILIES = collections.OrderedDict((
    ("CFCMOV", CC), ("CMOV", CC), ("CCMP", CC_TF), ("CTEST", CC_TF),
    ("SET", CC), ("J", CC)))

_COMMON_VARS = (("ma", range(6)), ("mod", range(4)), ("reg", range(8)),
                ("rm", range(8)), ("w", range(2)))
_VEX_VARS = (("pp", range(4)), ("ll", range(2)))
_SPACE_VARS = {
    "legacy": (("p66", range(2)), ("rep", (0, 2, 3)), ("rex2", range(2)),
               ("b3", range(2)), ("b4", range(2)), ("lock", range(2))),
    "vex": _VEX_VARS,
    "xop": _VEX_VARS,
    "evex": (("pp", range(4)), ("ll", range(4)), ("b", range(2)),
             ("aaa", range(8)), ("z", range(2)), ("u", range(2)),
             ("v4", range(2))),
}
OP_VAR = "op"      # pseudo variable: low opcode bits inside a folded family

# Which decoded bits a property may depend on inside one row.  A property
# missing here must be equal for all patterns of a row.  Slot properties are
# looked up by their kind ("desc:rm" -> "desc").
SANCTION = {
    # XED class name: X / X_LOCK, X / REP_X, and the condition-code members.
    # A LOCK prefix selects X_LOCK only on the memory form.
    "class": ("lock", "rep", "mod", OP_VAR, "aaa", "v4"),
    # operand presence and access: the NDD destination, the REP counter.
    "acc": ("b", "rep"),
    # register family of the r/m operand: register form against memory form.
    "family": ("mod",),
    # register class, width, element type: mod, vector length, W, the
    # operand-size inputs (mode, 66) and EVEX.b (embedded rounding forces a
    # length).
    "desc": ("mod", "ll", "w", "p66", "ma", "b"),
    # flags: per condition code; none with NF; REP forms.
    "flags": (OP_VAR, "aaa", "v4", "rep"),
    # ISA set: AVX512F_128 / _256 / _512; APX_F against the NDD / NF forms.
    "isa": ("ll", "b", "aaa", "mod"),
    # XED extension and category: the 128-bit VEX integer forms are AVX, the
    # 256-bit ones AVX2; VBROADCASTSS from a register is AVX2, from memory AVX.
    "extension": ("ll", "mod"),
    "category": ("ll", "mod"),
    # XED attribute list: LOCKED / LOCKABLE, REP, APX_NDD / APX_NF,
    # memory-form-only attributes (DISP8_*, alignment), per-length ones.
    "attributes": ("lock", "rep", "mod", "b", "aaa", "ll", "ma", "p66", "w"),
    # immediate kind: relz outside 64-bit mode, rel32 inside.
    "imm": ("ma",),
    # operand-size nonterminals (DF64, FORCE64 ...) are per mode.
    "osz_nts": ("ma", "mod"),
    # disp8*N tuple and element size exist on memory forms only.
    "tuple": ("mod", "ll", "b", "w", "ma"),
    "vsib": ("mod", "ll"),
    # checks on unused fields: the NDD form uses vvvv, the others do not.
    "vvvv_1111": ("b", "mod", "ll"),
    "v4_unused": ("b", "mod", "ll"),
    # EVEX.R4 must be 1 for a GPR destination, checked in 64-bit mode only.
    "r4_one": ("ma", "w"),
    # REX2 policy (optional / forbidden / absent / required) is per mode.
    "rex2": ("ma", "rex2", "mod", "w"),
    # BRANCH_HINT, CET_NO_TRACK, segment-override nonterminals.
    "misc_nts": ("mod", "ma", "rep"),
    # ENC_DELETE marks an alias the encoder must not emit.
    "enc_delete": ("mod", "ma", "p66", "rep", "w"),
    "need_sib": ("mod",),
    # XED's exception class is carried as it is; the decoder does not use
    # it, so it may follow any fold bit and never blocks a fold.
    "exceptions": ("mod", "ll", "b", "aaa", "ma", "w", "lock", "rep", "p66"),
}
SLOT_PROPS = ("acc", "vis", "family", "desc")
ABSENT = "-"

IMM_CLASS = {  # XED immediate kind -> PLAN 5.4 immediate class
    "none": 0, "imm8": 1, "simm8": 1, "imm8_is4": 1, "imm16": 2, "simmz": 3,
    "immv": 4, "imm16_imm8": 5, "farptr": 6, "moffs": 7, "rel8": 8,
    "imm8_imm8": 10, "abs64": 11, "imm32": 12,
}
IMM_CLASS_NAMES = ("none", "ib", "iw", "iz", "iv", "iw+ib", "far", "moffs",
                   "rel8", "relz", "ib+ib", "abs64", "id", "grp3-ib",
                   "grp3-iz")
MODES = (16, 32, 64)


class BuildError(Exception):
    """An overlay file or the database breaks a rule that stops the build."""


# overlay files

def read_dzo(path: str) -> list[tuple[int, list[str]]]:
    """Lines of an overlay file as (line number, [fields])."""
    out = []
    with open(path, encoding="utf-8") as f:
        for no, line in enumerate(f, 1):
            fields = line.split("#", 1)[0].split()
            if fields:
                out.append((no, fields))
    return out


class Features:
    """vendor.dzo: run-time flags, XED switch mapping and gates.

    ``flag NAME README_FLAG DEFAULT``     a state variable f.NAME
    ``switch XED_FIELD flag NAME``        XED_FIELD=v constrains f.NAME to v
    ``switch XED_FIELD pin VALUE``        patterns with another value drop
    ``gate KIND VALUE NAME``              patterns of that kind need f.NAME=1
                                          (KIND: extension, isa-prefix,
                                          attribute, rex2, class, cell)
    ``imply NAME VALUE NAME2 VALUE2``     f.NAME=VALUE forces f.NAME2=VALUE2
                                          (the decoder derives f.NAME2; the
                                          other combination cannot occur)
    """

    def __init__(self, path: str) -> None:
        self.path = path
        # name -> (readme, default)
        self.flags: collections.OrderedDict[str, tuple[str, int]] = collections.OrderedDict()
        self.switch: dict[str, tuple[str, Any]] = {}    # XED field -> (kind, arg)
        self.gates: list[tuple[str, str, str]] = []     # (kind, value, flag)
        self.implies: list[tuple[str, int, str, int]] = []  # (name, value, name2, value2)
        for no, f in read_dzo(path):
            try:
                self._line(f)
            except (IndexError, ValueError, KeyError):
                raise BuildError("%s:%d: bad line %s" % (path, no, " ".join(f)))

    def _line(self, f: list[str]) -> None:
        if f[0] == "flag" and len(f) == 4:
            self.flags[f[1]] = (f[2], int(f[3]))
        elif f[0] == "switch" and len(f) == 4 and f[2] == "flag":
            self.flags[f[3]]
            self.switch[f[1]] = ("flag", f[3])
        elif f[0] == "switch" and len(f) == 4 and f[2] == "pin":
            self.switch[f[1]] = ("pin", int(f[3]))
        elif f[0] == "gate" and len(f) == 4:
            self.flags[f[3]]
            self.gates.append((f[1], f[2], f[3]))
        elif f[0] == "imply" and len(f) == 5:
            self.flags[f[1]], self.flags[f[3]]
            self.implies.append((f[1], int(f[2]), f[3], int(f[4])))
        else:
            raise ValueError

    def defaults(self) -> dict[str, int]:
        return {"f." + n: d for n, (_, d) in self.flags.items()}

    def constrain(self, p: Pattern, cube: dict[str, AbstractSet[int]]) -> str | None:
        """Add the feature constraints of pattern ``p`` to ``cube``.

        Returns a drop reason when a pinned switch excludes the pattern.
        """
        for field, value in p["feature"].items():
            if field not in self.switch:
                raise BuildError("XED switch %s is not in %s" % (field, self.path))
            kind, arg = self.switch[field]
            if kind == "pin":
                if value != arg:
                    return "XED switch %s pinned to %d (pattern needs %d)" % (
                        field, arg, value)
            else:
                cube["f." + arg] = frozenset((value,))
        for kind, value, flag in self.gates:
            if _gate_applies(p, kind, value):
                cube["f." + flag] = frozenset((1,))
        return None


def _gate_applies(p: Pattern, kind: str, value: str) -> bool:
    if kind == "extension":
        return p["extension"] == value
    if kind == "isa-prefix":
        return p["isa_set"].startswith(value)
    if kind == "attribute":
        return value in p["attributes"]
    if kind == "rex2":
        return p["rex2"] == value
    if kind == "class":
        return p["iclass"] == value
    if kind == "cell":
        return value == "%s/%d/%02X" % (p["space"], p["map"], p["opcode"])
    raise BuildError("unknown gate kind " + kind)


REP_CLASS = re.compile(r"^(REP|REPE|REPNE)_")


def default_id(iclass: str) -> str:
    """README section 8 rules 1 and 2: the id name of a XED class."""
    name = REP_CLASS.sub("", iclass)
    name = re.sub(r"_LOCK$", "", name)
    return re.sub(r"_NEAR$", "", name)


def cc_family(idname: str) -> tuple[str, int] | None:
    """-> (family, slot) when ``idname`` is a condition-code family member."""
    for family, codes in CC_FAMILIES.items():
        if idname.startswith(family) and idname[len(family):] in codes:
            return family, codes.index(idname[len(family):])
    return None


class Names:
    """names.dzo: ``XED_CLASS  ID_NAME  printed_text`` per line."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.id_of: dict[str, str] = {}        # XED class -> id name
        self.text_of: dict[str, str] = {}      # id name -> printed text
        for no, f in read_dzo(path):
            if len(f) != 3:
                raise BuildError("%s:%d: want CLASS ID text" % (path, no))
            iclass, idname, text = f
            if iclass in self.id_of:
                raise BuildError("%s:%d: %s listed twice" % (path, no, iclass))
            if idname != default_id(iclass):
                raise BuildError("%s:%d: id %s breaks the naming rules (want %s)"
                                 % (path, no, idname, default_id(iclass)))
            if not re.fullmatch(r"[a-z0-9]+", text):
                raise BuildError("%s:%d: bad printed text %r" % (path, no, text))
            if self.text_of.setdefault(idname, text) != text:
                raise BuildError("%s:%d: id %s has two texts" % (path, no, idname))
            self.id_of[iclass] = idname

    def check_classes(self, classes: Iterable[str]) -> tuple[list[str], list[str]]:
        """-> (missing classes, entries no class uses)."""
        present = set(classes)
        missing = sorted(present - set(self.id_of))
        unused = sorted(set(self.id_of) - present)
        return missing, unused

    def ordered_ids(self, classes: Iterable[str]) -> list[str]:
        """Id names in id order; index 0 is INVALID.

        Alphabetical, except that each condition-code family is one block of
        16 in condition-code order, placed where its first member sorts.
        """
        ids = sorted({self.id_of[c] for c in classes})
        blocks: collections.OrderedDict[str, dict[int, str]] = collections.OrderedDict()
        singles: list[tuple[str, list[str]]] = []
        for name in ids:
            fam = cc_family(name)
            if fam:
                blocks.setdefault(fam[0], {})[fam[1]] = name
            else:
                singles.append((name, [name]))
        for family, members in blocks.items():
            if sorted(members) != list(range(16)):
                raise BuildError("condition-code family %s is incomplete: %s"
                                 % (family, sorted(members.values())))
            singles.append((members[0], [members[i] for i in range(16)]))
        singles.sort(key=lambda t: t[0])
        return ["INVALID"] + [n for _, block in singles for n in block]


# cubes

def space_domain(space: str, features: Features) -> Cube:
    """variable -> frozenset of its values, for one encoding space."""
    dom: Cube = collections.OrderedDict()
    for var, values in _COMMON_VARS + _SPACE_VARS[space]:
        dom[var] = frozenset(values)
    for flag in features.flags:
        dom["f." + flag] = frozenset((0, 1))
    return dom


def cube_get(cube: Cube, var: str, dom: Cube) -> frozenset[int]:
    return cube.get(var, dom[var])


def cube_and(a: Cube, b: Cube) -> Cube | None:
    """Intersection of two cubes, or None when it is empty."""
    out = dict(a)
    for var, values in b.items():
        both = out[var] & values if var in out else values
        if not both:
            return None
        out[var] = both
    return out


def cube_within(a: Cube, b: Cube) -> bool:
    """True when cube ``a`` lies inside cube ``b``."""
    return all(var in a and a[var] <= values for var, values in b.items())


def cube_covered(cube: Cube, cover: Iterable[Cube], dom: Cube) -> bool:
    """True when every state of ``cube`` is in some cube of ``cover``."""
    for other in cover:
        if cube_and(cube, other) is None:
            continue
        if cube_within(cube, other):
            return True
        for var, values in other.items():
            mine = cube_get(cube, var, dom)
            if not mine <= values:
                inside, outside = dict(cube), dict(cube)
                inside[var] = mine & values
                outside[var] = mine - values
                return (cube_covered(inside, cover, dom)
                        and cube_covered(outside, cover, dom))
    return False


def _cube_key(cube: Cube) -> tuple[tuple[str, tuple[int, ...]], ...]:
    return tuple(sorted((v, tuple(sorted(s))) for v, s in cube.items()))


def merge_cubes(cubes: Iterable[Cube], dom: Cube) -> list[Cube]:
    """Join cubes that differ in one variable until none can be joined.

    The result covers exactly the same states (each step is a union of two
    cubes that agree everywhere else).
    """
    todo = {_cube_key(c): dict(c) for c in cubes}
    changed = True
    while changed:
        changed = False
        keys = sorted(todo)
        for ka, kb in itertools.combinations(keys, 2):
            if ka not in todo or kb not in todo:
                continue
            joined = _join(todo[ka], todo[kb], dom)
            if joined is not None:
                del todo[ka], todo[kb]
                todo[_cube_key(joined)] = joined
                changed = True
    return [todo[k] for k in sorted(todo)]


def _join(a: Cube, b: Cube, dom: Cube) -> Cube | None:
    """The union of two cubes when it is itself a cube, else None."""
    if cube_within(a, b):
        return dict(b)
    if cube_within(b, a):
        return dict(a)
    diff = [v for v in set(a) | set(b) if a.get(v) != b.get(v)]
    if len(diff) != 1:
        return None
    var = diff[0]
    out = dict(a)
    union = cube_get(a, var, dom) | cube_get(b, var, dom)
    if union == dom[var]:
        out.pop(var, None)
    else:
        out[var] = union
    return out


def reachable_boxes(space: str, mapno: int) -> list[Cube]:
    """The reachable part of the state space as a list of cubes."""
    if space != "legacy":
        return [{}]
    zero = frozenset((0,))
    not64, in64 = frozenset(range(4)), frozenset((4, 5))
    boxes = [{"ma": not64, "w": zero, "rex2": zero, "b3": zero, "b4": zero},
             {"ma": in64, "rex2": zero, "b4": zero}]
    if mapno in (0, 1):
        boxes.append({"ma": in64, "rex2": frozenset((1,))})
    return boxes


def reachable_overlap(a: Cube, b: Cube, boxes: list[Cube]) -> Cube | None:
    """A reachable cube inside both ``a`` and ``b``, or None."""
    both = cube_and(a, b)
    if both is None:
        return None
    for box in boxes:
        hit = cube_and(both, box)
        if hit is not None:
            return hit
    return None


def _effective_asize(ma: int) -> int:
    return ((16, 32), (32, 16), (64, 32))[ma >> 1][ma & 1]


_MODE_SET = {"any": (0, 1, 2), "not64": (0, 1), "16": (0,), "32": (1,),
             "64": (2,)}
_EASZ_SET = {"any": (16, 32, 64), "not16": (32, 64), "16": (16,),
             "32": (32,), "64": (64,)}
_REP_VALUE = {0: 0, 2: 2, 3: 3}


def _legacy_constraints(p: Pattern, c: dict[str, AbstractSet[int]]) -> None:
    if p["osz66"] is not None:
        c["p66"] = {p["osz66"]}
    if p["rep"] is not None:
        c["rep"] = {_REP_VALUE[p["rep"]]}
    if p["rep_not"]:
        c["rep"] = {0, 2, 3} - set(p["rep_not"])
    if p["rex2"] == "required":
        c["rex2"] = {1}
    elif p["rex2"] in ("absent", "forbidden"):
        c["rex2"] = {0}
    if "REXB" in p["rex_bits"]:
        c["b3"] = {p["rex_bits"]["REXB"]}
    if "REXB4" in p["rex_bits"]:
        c["b4"] = {p["rex_bits"]["REXB4"]}
    if p["lock"] == "required":
        c["lock"] = {1}
    elif p["lock"] == "forbidden":
        c["lock"] = {0}


def _evex_constraints(p: Pattern, c: dict[str, AbstractSet[int]]) -> None:
    # ND shares the b bit; NF is aaa bit 2 with aaa[1:0] = 0 (XED's EVAPX);
    # the source condition code of CCMP / CTEST is v4 << 3 | aaa.
    for value in (p["evex_b"], p["nd"]):
        if value is not None:
            if c.setdefault("b", {value}) != {value}:
                raise BuildError("pattern %d: BCRC and ND disagree" % p["id"])
    if p["apx_nt"] == "EVAPX":
        c["aaa"] = {p["nf"] << 2}
    elif p["apx_nt"] == "EVAPX_SCC_DFV":
        c["aaa"] = {p["scc"] & 7}
        c["v4"] = {p["scc"] >> 3}
    else:
        if p["evex_aaa"] is not None:
            c["aaa"] = {p["evex_aaa"]}
        if any(o.get("reg_nt") == "MASKNOT0" for o in p["operands"]):
            c["aaa"] = c.get("aaa", set(range(8))) - {0}
    if p["evex_vprime_1"] and p["apx_nt"] != "EVAPX_SCC_DFV":
        c["v4"] = {1}
    if p["evex_z"] is not None:
        c["z"] = {p["evex_z"]}
    if p["evex_u"] is not None:
        c["u"] = {p["evex_u"]}


def pattern_cube(p: Pattern, features: Features, dom: Cube) -> tuple[Cube, str | None]:
    """-> (cube, drop reason).  The cube of one pattern over ``dom``."""
    c: dict[str, AbstractSet[int]] = {}
    c["ma"] = {m * 2 + a for m in _MODE_SET[p["mode"]] for a in (0, 1)
               if p["asz67"] in (None, a)
               and _effective_asize(m * 2 + a) in _EASZ_SET[p["easz"]]}
    if p["mod_exact"] is not None:
        c["mod"] = {p["mod_exact"]}
    elif p["mod"] == "mem":
        c["mod"] = {0, 1, 2}
    elif p["mod"] == "reg":
        c["mod"] = {3}
    if p["reg"] is not None:
        c["reg"] = {p["reg"]}
    elif p["reg_range"]:
        c["reg"] = set(range(p["reg_range"][0], p["reg_range"][1] + 1))
    if p["rm"] is not None:
        c["rm"] = {p["rm"]}
    if p["w"] is not None:
        c["w"] = {p["w"]}
    if p["space"] == "legacy":
        _legacy_constraints(p, c)
    else:
        if p["lock"] != "n/a" or p["feature"]:
            raise BuildError("pattern %d: LOCK or a CPU switch outside the "
                             "legacy space" % p["id"])
        if p["vex_pp"] is not None:
            c["pp"] = {p["vex_pp"]}
        if p["vl"] is not None:
            c["ll"] = {{128: 0, 256: 1, 512: 2}[p["vl"]]}
        if p["space"] == "evex":
            _evex_constraints(p, c)
    reason = features.constrain(p, c)
    cube: Cube = {}
    for var, given in c.items():
        values = frozenset(given)
        if not values <= dom[var]:
            raise BuildError("pattern %d: %s=%s outside its domain"
                             % (p["id"], var, sorted(values)))
        if not values:
            reason = reason or "no state satisfies the pattern (%s)" % var
        if values != dom[var]:
            cube[var] = values
    return cube, reason


def pattern_opcodes(p: Pattern) -> list[int]:
    """The opcode bytes (cells) a pattern occupies."""
    if not p["srm"]:
        return [p["opcode"]]
    if p["srm_fixed"] is not None:
        return [p["opcode"] | p["srm_fixed"]]
    return [p["opcode"] | i for i in range(8) if i not in (p["srm_not"] or ())]


# canonical operands and pattern properties

_FAMILY = ((r"^[XYZ]MM_", "vec"), (r"^MASK", "k"), (r"^GPR8_", "g8"),
           (r"^(V?GPR(16|32|64|v|y|z)|A_GPR)_", "g"), (r"^MMX_", "mm"),
           (r"^SEG", "seg"), (r"^X87$", "st"), (r"^CR_", "cr"),
           (r"^DR_", "dr"), (r"^BND_", "bnd"), (r"^TMM_", "tmm"))
_REG_KEY = {"modrm.reg": "reg", "modrm.rm": "rm", "vvvv": "vvvv",
            "evex.aaa": "mask", "imm8.high4": "is4", "opcode.low3": "opreg"}
_PLAIN_KEY = {"imm": "imm", "relbr": "rel", "absbr": "abs", "farptr": "ptr"}
_FIXED_BASE = (
    (r"^(?:[RE]?|O[re]|Ar)(AX|CX|DX|BX|SP|BP|SI|DI)$", r"\1"),
    (r"^([ACDB])L$", r"\1X"), (r"^(SP|BP|SI|DI)L$", r"\1"),
    (r"^(?:[RE]?|r)IP$", "IP"), (r"^[RE]?FLAGS$", "FLAGS"))


def fixed_base(name: str) -> str:
    """The size-independent name of an implicit register (EAX, OrAX -> AX),
    so that the 16-, 32- and 64-bit forms of an instruction share a slot."""
    for rx, base in _FIXED_BASE:
        if re.match(rx, name):
            return re.sub(rx, base, name)
    return name


def reg_family(nt: str) -> str:
    for rx, family in _FAMILY:
        if re.search(rx, nt):
            return family
    return nt


def _width_of(o: dict[str, Any],
              widths: dict[str, dict[str, Any]]) -> tuple[str | None, str | None]:
    width = o["width"] or o.get("width_implied")
    xtype = o["xtype"] or (widths[width]["xtype"] if width in widths else None)
    return width, xtype


def _memory_components(p: Pattern) -> dict[str, dict[str, tuple[Any, str, str]]]:
    """MEMn index -> {component: (register or value, access, visibility)}."""
    comps: collections.defaultdict[str, dict[str, tuple[Any, str, str]]] = \
        collections.defaultdict(dict)
    for o in p["operands"]:
        if o["kind"] == "memcomp":
            m = re.match(r"^([A-Z]+?)([01]?)$", o["name"])
            what = o.get("reg_nt") or o.get("reg") or o.get("value")
            comps[m.group(2) or "0"][m.group(1)] = (what, o["rw"], o["vis"])
    return comps


def _slot(p: Pattern, o: dict[str, Any], comps: dict[str, dict[str, tuple[Any, str, str]]],
          widths: dict[str, dict[str, Any]]) -> Slot:
    """-> (key, access, visibility, family, descriptor) of one operand."""
    width, xtype = _width_of(o, widths)
    mods = tuple(o["mods"])
    kind = o["kind"]
    if kind == "reg":
        nt = o["reg_nt"]
        if o["reg_src"] == "fixed":
            return ("fixed:" + fixed_base(nt), o["rw"], o["vis"], "fixed",
                    ("fixed", nt, width, xtype))
        return (_REG_KEY[o["reg_src"]], o["rw"], o["vis"], reg_family(nt),
                ("reg", nt, width, xtype, mods))
    if kind == "reg_fixed":
        return ("fixed:" + fixed_base(o["reg"]), o["rw"], o["vis"], "fixed",
                ("fixed", o["reg"], width, xtype))
    if kind == "agen":
        return "rm", o["rw"], o["vis"], "mem", ("agen", width, xtype, mods)
    if kind == "mem":
        parts = comps.get(o["name"][-1], {})
        if "BASE" not in parts:
            if p["mod"] != "mem":
                raise BuildError("pattern %d: ModRM memory operand without a "
                                 "memory mod" % p["id"])
            return "rm", o["rw"], o["vis"], "mem", ("mem", width, xtype, mods)
        names = tuple(sorted((c, v[0], v[2]) for c, v in parts.items()))
        access = (o["rw"],) + tuple(sorted((c, v[1]) for c, v in parts.items()))
        return ("imem:" + str(parts["BASE"][0]), access, o["vis"], "mem",
                ("imem", width, xtype, mods, names))
    if kind in _PLAIN_KEY:
        return (_PLAIN_KEY[kind], o["rw"], o["vis"], kind,
                (kind, width, xtype, o.get("value")))
    if kind == "field":
        return ("field:" + o["name"], o["rw"], o["vis"], "field",
                ("field", o["name"], o.get("value")))
    raise BuildError("pattern %d: operand kind %s" % (p["id"], kind))


def canonical_operands(p: Pattern, widths: dict[str, dict[str, Any]]) -> list[Slot]:
    """The operand list as slots, independent of XED's REGn / MEMn numbering.

    Memory components (BASEn, SEGn, INDEX, SCALE) are attached to their
    memory operand.  A slot key names where the operand comes from; a repeat
    of a key gets a ``#n`` suffix.
    """
    comps = _memory_components(p)
    slots: list[Slot] = []
    seen: collections.Counter[str] = collections.Counter()
    for o in p["operands"]:
        if o["kind"] == "memcomp":
            continue
        key, acc, vis, family, desc = _slot(p, o, comps, widths)
        seen[key] += 1
        if seen[key] > 1:
            key = "%s#%d" % (key, seen[key])
        slots.append((key, acc, vis, family, desc))
    return slots


def _check_derived_fields(p: Pattern, slots: list[Slot]) -> None:
    """Fields this module does not carry because the operands imply them."""
    mods = {m for s in slots for m in (s[4][4] if s[4][0] == "reg" else ())}
    if p["rounding"] != ("TXT=ROUNDC" in mods) or p["sae"] != ("TXT=SAESTR" in mods):
        raise BuildError("pattern %d: rounding / SAE nonterminal without the "
                         "matching operand text" % p["id"])
    one = any(s[0].startswith("imm") and s[2] == "IMPL" for s in slots)
    if p["implicit_one"] != one:
        raise BuildError("pattern %d: ONE() without an implicit immediate"
                         % p["id"])


def pattern_props(p: Pattern, slots: list[Slot]) -> dict[str, Any]:
    """property name -> value: what a row must reproduce for this pattern."""
    props: dict[str, Any] = collections.OrderedDict()
    props["class"] = p["iclass"]
    for key, acc, vis, family, desc in slots:
        props["acc:" + key] = acc
        props["vis:" + key] = vis
        props["family:" + key] = family
        props["desc:" + key] = desc
    props["modrm"] = p["modrm"]
    props["mod_ignored"] = p["mod"] == "any"
    props["imm"] = p["imm"]
    props["osz_nts"] = tuple(p["osz_nts"])
    props["evex_kind"] = evex_kind(p)
    props["tuple"] = (p["disp8_tuple"], p["disp8_esize_bits"])
    # the vector length is ignored: no VL constraint, and embedded rounding
    # does not force 512 bits (XED's FIX_ROUND_LEN128 on scalar forms)
    props["lig"] = (p["space"] != "legacy" and p["vl"] is None
                    and p["vl_fix_round"] in (None, 128))
    props["vsib"] = p["vsib"]
    props["need_sib"] = p["need_sib"]
    props["vvvv_1111"] = p["vvvv_1111"]
    props["v4_unused"] = p["evex_vprime_1"]
    props["r4_one"] = p["evexr4_one"]
    props["rex2"] = p["rex2"]
    props["misc_nts"] = tuple(p["misc_nts"])
    props["enc_delete"] = p["enc_delete"]
    props["isa"] = p["isa_set"]
    props["extension"] = p["extension"]
    props["category"] = p["category"]
    props["cpl"] = p["cpl"]
    props["flags"] = " ".join(p["flags"].lower().split()) if p["flags"] else None
    props["attributes"] = tuple(p["attributes"])
    props["exceptions"] = p["exceptions"]
    return props


def evex_kind(p: Pattern) -> str | None:
    """How the EVEX payload of a pattern is read (PLAN 7.4)."""
    if p["space"] != "evex":
        return None
    if p["apx_nt"] == "EVAPX_SCC_DFV":
        return "scc"
    if p["apx_nt"] == "EVAPX":
        return "apx" if p["map"] == 4 else "vex-promoted"
    return "avx512"


def prop_kind(name: str) -> str:
    return name.split(":", 1)[0]


class Fact:
    """One kept pattern: its cube, group and properties."""

    def __init__(self, p: Pattern, cube: Cube, idname: str,
                 widths: dict[str, dict[str, Any]]) -> None:
        self.p = p
        self.id = p["id"]
        self.cube = cube
        self.opcodes = pattern_opcodes(p)
        self.idname = idname
        slots = canonical_operands(p, widths)
        _check_derived_fields(p, slots)
        self.order = [s[0] for s in slots]
        self.props = pattern_props(p, slots)
        self.family = cc_family(idname)
        self.cc_source: str | None = None
        self.group = self._group()
        # the cube used to tell patterns of one row apart: the opcode's low
        # bits count as a decoded field inside a folded opcode family.
        self.sep = dict(cube)
        if self.cc_source == "opcode":
            self.sep[OP_VAR] = frozenset((p["opcode"] & 15,))
        elif p["srm"]:
            self.sep[OP_VAR] = frozenset(o & 7 for o in self.opcodes)

    def _group(self) -> Group:
        p = self.p
        opcode, mnemonic = p["opcode"], self.idname
        if self.family:
            family, slot = self.family
            code = p["scc"] if p["scc"] is not None else opcode & 15
            if code != slot:
                raise BuildError("pattern %d: class %s is not at condition "
                                 "code %d" % (p["id"], p["iclass"], slot))
            self.cc_source = "scc" if p["scc"] is not None else "opcode"
            mnemonic = family + "cc"
            if self.cc_source == "opcode":
                opcode &= ~15
        pp: int | str | None = None
        if p["space"] != "legacy":
            pp = p["vex_pp"]
            if p["space"] == "evex" and p["map"] == 4 and pp in (0, 1):
                pp = "osz"
        return (p["space"], p["map"], opcode, mnemonic, p["reg"],
                tuple(p["reg_range"] or ()), p["rm"], pp)


def make_facts(db: Database, features: Features,
               names: Names) -> tuple[list[Fact], list[tuple[int, str]], dict[str, Cube]]:
    """-> (facts, dropped [(pattern id, reason)])."""
    doms = {s: space_domain(s, features) for s in SPACES}
    facts: list[Fact] = []
    dropped: list[tuple[int, str]] = []
    for p in db.patterns:
        cube, reason = pattern_cube(p, features, doms[p["space"]])
        if reason:
            dropped.append((p["id"], reason))
        else:
            facts.append(Fact(p, cube, names.id_of[p["iclass"]], db.widths))
    return facts, dropped, doms


# stage 2: disjointness

def _show_cube(cube: Cube) -> str:
    return " ".join("%s=%s" % (v, ",".join(map(str, sorted(s))))
                    for v, s in sorted(cube.items())) or "(any)"


def prove_disjoint_patterns(facts: list[Fact]) -> list[str]:
    """No reachable state of a cell matches two patterns.  -> error list."""
    cells: collections.defaultdict[Cell, list[Fact]] = collections.defaultdict(list)
    for f in facts:
        for op in f.opcodes:
            cells[(f.p["space"], f.p["map"], op)].append(f)
    errors = []
    for (space, mapno, op), members in sorted(
            cells.items(), key=lambda kv: cell_sort_key(kv[0])):
        boxes = reachable_boxes(space, mapno)
        for a, b in itertools.combinations(members, 2):
            hit = reachable_overlap(a.cube, b.cube, boxes)
            if hit is not None:
                errors.append(
                    "overlap in %s map %d opcode %02X at {%s}:\n    %d %s: %s\n"
                    "    %d %s: %s" % (space, mapno, op, _show_cube(hit),
                                       a.id, a.p["iclass"], a.p["pattern"],
                                       b.id, b.p["iclass"], b.p["pattern"]))
    return errors


def cell_sort_key(cell: Cell) -> tuple[int, int, int]:
    return SPACES.index(cell[0]), cell[1], cell[2]


def prove_disjoint_rows(rows: list[Row]) -> list[str]:
    """No reachable state of a cell matches two rows.  -> error list."""
    cells: collections.defaultdict[Cell, list[tuple[Row, list[Cube]]]] = \
        collections.defaultdict(list)
    for row in rows:
        for op, cubes in row.match.items():
            cells[(row.space, row.map, op)].append((row, cubes))
    errors = []
    for cell in sorted(cells, key=cell_sort_key):
        boxes = reachable_boxes(cell[0], cell[1])
        for (ra, ca), (rb, cb) in itertools.combinations(cells[cell], 2):
            for a, b in itertools.product(ca, cb):
                hit = reachable_overlap(a, b, boxes)
                if hit is not None:
                    errors.append(
                        "rows overlap in %s map %d opcode %02X at {%s}: "
                        "%s (patterns %s) and %s (patterns %s)"
                        % (cell[0], cell[1], cell[2], _show_cube(hit),
                           ra.label(), ra.pattern_ids()[:4],
                           rb.label(), rb.pattern_ids()[:4]))
                    break
    return errors


# stage 4: folding

def separated(a: Cube, b: Cube, variables: Iterable[str]) -> bool:
    """True when a variable in ``variables`` tells cubes a and b apart."""
    return any(v in a and v in b and not (a[v] & b[v]) for v in variables)


def conflict(f: Fact, g: Fact) -> tuple[str, Any, Any] | None:
    """Why facts f and g cannot share a row, or None when they can."""
    names = list(f.props)
    names += [n for n in g.props if n not in f.props]
    for name in names:
        kind = prop_kind(name)
        if (name in f.props) != (name in g.props) and kind != "acc":
            continue          # a slot only one has: judged through its "acc"
        vf, vg = f.props.get(name, ABSENT), g.props.get(name, ABSENT)
        if vf == vg:
            continue
        allowed = SANCTION.get(kind, ())
        if not separated(f.sep, g.sep, allowed):
            return name, vf, vg
    return None


def merge_order(order: list[str], seq: list[str]) -> list[str] | None:
    """Insert ``seq`` into ``order`` keeping both orders, or None."""
    pos = {k: i for i, k in enumerate(order)}
    last = -1
    for k in seq:
        if k in pos:
            if pos[k] < last:
                return None
            last = pos[k]
    out = list(order)
    at = 0
    for k in seq:
        if k in pos:
            at = out.index(k) + 1
        else:
            out.insert(at, k)
            at += 1
    return out


class _Cluster:
    def __init__(self, fact: Fact) -> None:
        self.facts = [fact]
        self.order = list(fact.order)

    def try_add(self, fact: Fact) -> tuple[tuple[str, Any, Any], Fact] | None:
        """Add the fact, or return why it does not fit."""
        order = merge_order(self.order, fact.order)
        if order is None:
            return ("operand order", tuple(self.order), tuple(fact.order)), self.facts[0]
        for member in self.facts:
            why = conflict(member, fact)
            if why:
                return why, member
        self.facts.append(fact)
        self.order = order
        return None


class Refusal:
    """A fold that was refused: two rows of one group stay separate."""

    def __init__(self, group: Group, a: Fact, b: Fact, why: tuple[str, Any, Any]) -> None:
        self.group, self.a, self.b = group, a, b
        self.prop, self.value_a, self.value_b = why

    def kind(self) -> str:
        return prop_kind(self.prop)

    def text(self) -> str:
        allowed = SANCTION.get(self.kind(), ())
        rule = ("may depend only on " + ", ".join(allowed)) if allowed \
            else "must be equal within a row"
        return ("%s: %s differs (%s | %s); it %s, and no such bit separates "
                "pattern %d from %d"
                % (self.a.p["iclass"] if self.a.p["iclass"] == self.b.p["iclass"]
                   else self.a.p["iclass"] + " / " + self.b.p["iclass"],
                   self.prop, _short(self.value_a), _short(self.value_b),
                   rule, self.a.id, self.b.id))


def _short(value: Any) -> str:
    if isinstance(value, tuple):
        return "(" + " ".join(_short(v) for v in value) + ")"
    return str(value)


def fold(facts: list[Fact], doms: dict[str, Cube]) -> tuple[list[Row], list[Refusal]]:
    """Greedy first-fit clustering inside each group.  -> (rows, refusals)."""
    groups: collections.OrderedDict[Group, list[Fact]] = collections.OrderedDict()
    for f in facts:
        groups.setdefault(f.group, []).append(f)
    rows: list[Row] = []
    refusals: list[Refusal] = []
    for group, members in groups.items():
        clusters: list[_Cluster] = []
        for f in members:
            reasons: list[tuple[tuple[str, Any, Any], Fact]] = []
            for c in clusters:
                bad = c.try_add(f)
                if bad is None:
                    break
                reasons.append(bad)
            else:
                clusters.append(_Cluster(f))
                refusals += [Refusal(group, member, f, why)
                             for why, member in reasons]
        for c in clusters:
            rows.append(Row(group, c.facts, c.order, doms[group[0]]))
    return rows, refusals


def build_table(entries: list[tuple[Cube, Any]], allowed: Sequence[str], dom: Cube) -> Table:
    """A decision table for one property.

    ``entries`` is [(cube, value)].  Returns (variables, cases) where cases
    is [(condition cube over the variables, value)]; a property with one
    value has no variables and one case.  The variables are the smallest
    subset of ``allowed`` that tells every two different values apart.
    """
    values: list[Any] = []
    for _, v in entries:
        if v not in values:
            values.append(v)
    if len(values) == 1:
        return (), [({}, values[0])]
    need: set[frozenset[str]] = set()
    for (ca, va), (cb, vb) in itertools.combinations(entries, 2):
        if va != vb:
            need.add(frozenset(v for v in allowed
                               if v in ca and v in cb and not (ca[v] & cb[v])))
    chosen = _hitting_set(need, allowed)
    cases: list[tuple[Cube, Any]] = []
    for value in values:
        conds = [{v: cube[v] for v in chosen if v in cube}
                 for cube, val in entries if val == value]
        cases += [(cond, value) for cond in merge_cubes(conds, dom)]
    return chosen, cases


def _hitting_set(need: set[frozenset[str]], allowed: Sequence[str]) -> tuple[str, ...]:
    """The smallest subset of ``allowed`` meeting every set in ``need``."""
    for size in range(1, len(allowed) + 1):
        for combo in itertools.combinations(allowed, size):
            if all(s & set(combo) for s in need):
                return combo
    raise AssertionError("no separating variables: fold() let a conflict in")


def table_lookup(table: Table, cube: Cube) -> set[Any]:
    """The values a table can give for the states of ``cube``."""
    return {value for cond, value in table[1] if cube_and(cond, cube) is not None}


class Row:
    """One row: the patterns it folds and everything needed to undo the fold."""

    def __init__(self, group: Group, facts: list[Fact], order: list[str], dom: Cube) -> None:
        self.group = group
        self.space, self.map = group[0], group[1]
        self.facts = facts
        self.order = order
        self.dom = dict(dom)
        self.dom[OP_VAR] = frozenset(range(16))
        self.id: int | None = None
        first = facts[0]
        self.family = first.family[0] if first.family else None
        self.cc_source = first.cc_source
        self.mnemonic = (self.family + CC_FAMILIES[self.family][0]
                         if self.family else first.idname)
        self.match = self._match()
        self.tables = self._tables()

    def _match(self) -> collections.OrderedDict[int, list[Cube]]:
        by_op: collections.defaultdict[int, list[Cube]] = collections.defaultdict(list)
        for f in self.facts:
            for op in f.opcodes:
                by_op[op].append(f.cube)
        return collections.OrderedDict(
            (op, merge_cubes(by_op[op], self.dom)) for op in sorted(by_op))

    def _tables(self) -> collections.OrderedDict[str, Table]:
        names: list[str] = []
        for f in self.facts:
            names += [n for n in f.props if n not in names]
        tables: collections.OrderedDict[str, Table] = collections.OrderedDict()
        for name in names:
            kind = prop_kind(name)
            entries: list[tuple[Cube, Any]] = []
            for f in self.facts:
                if name in f.props:
                    entries.append((f.sep, f.props[name]))
                elif kind == "acc":
                    entries.append((f.sep, ABSENT))
            tables[name] = build_table(entries, SANCTION.get(kind, ()), self.dom)
        return tables

    def label(self) -> str:
        return "%s %s/%d/%02X" % (self.mnemonic, self.space, self.map,
                                  min(self.match))

    def pattern_ids(self) -> list[int]:
        return [f.id for f in self.facts]

    def sort_key(self) -> tuple[int, int, int, int]:
        return (SPACES.index(self.space), self.map, min(self.match),
                min(self.pattern_ids()))

    def value(self, name: str) -> Any:
        """The value of a property that is constant in this row."""
        variables, cases = self.tables[name]
        if variables:
            raise KeyError("%s varies in row %s" % (name, self.label()))
        return cases[0][1]

    def values(self, name: str) -> list[Any]:
        return [v for _, v in self.tables[name][1]]


def verify_rows(rows: list[Row]) -> list[str]:
    """Undo every fold: each pattern must come back from its row.

    Checks (1) every property table gives exactly the pattern's value for
    the pattern's own bits, (2) the row's slot order contains the pattern's
    operand order, (3) the row's merged cubes equal the union of its
    patterns' cubes.  -> error list.
    """
    errors: list[str] = []
    for row in rows:
        for f in row.facts:
            errors += _verify_fact(row, f)
        errors += _verify_match(row)
    return errors


def _verify_fact(row: Row, f: Fact) -> list[str]:
    out = []
    present = []
    for key in row.order:
        got = table_lookup(row.tables["acc:" + key], f.sep)
        want = f.props.get("acc:" + key, ABSENT)
        if got != {want}:
            out.append("row %s: slot %s access %s, pattern %d has %s"
                       % (row.label(), key, sorted(map(str, got)), f.id, want))
        if want != ABSENT:
            present.append(key)
    if present != f.order:
        out.append("row %s: operand order %s, pattern %d has %s"
                   % (row.label(), present, f.id, f.order))
    for name, value in f.props.items():
        got = table_lookup(row.tables[name], f.sep)
        if got != {value}:
            out.append("row %s: %s gives %s, pattern %d has %s"
                       % (row.label(), name, sorted(map(str, got)), f.id, value))
    return out


def _verify_match(row: Row) -> list[str]:
    out = []
    by_op: collections.defaultdict[int, list[Cube]] = collections.defaultdict(list)
    for f in row.facts:
        for op in f.opcodes:
            by_op[op].append(f.cube)
    for op, cubes in row.match.items():
        for c in by_op[op]:
            if not cube_covered(c, cubes, row.dom):
                out.append("row %s opcode %02X: a pattern cube is not covered"
                           % (row.label(), op))
        for c in cubes:
            if not cube_covered(c, by_op[op], row.dom):
                out.append("row %s opcode %02X: the merged cubes match a "
                           "state no pattern matches" % (row.label(), op))
    return out


# row summaries (derived from the tables; convenience for later stages)

def _values_seen(row: Row, var: str) -> list[int]:
    """The values of ``var`` the row can match, over all its cubes."""
    seen: set[int] = set()
    for cubes in row.match.values():
        for c in cubes:
            seen |= cube_get(c, var, row.dom)
    return sorted(seen)


def fold_summary(row: Row) -> dict[str, Any]:
    """What was folded into the row, in the terms of PLAN section 6."""
    out: dict[str, Any] = collections.OrderedDict()
    mods = _values_seen(row, "mod")
    if not row.value("modrm"):
        out["mod"] = "none"
    elif row.values("mod_ignored") == [True]:
        out["mod"] = "ignored"
    else:
        out["mod"] = {(3,): "reg"}.get(tuple(mods), "both" if 3 in mods else "mem")
    out["w"] = _values_seen(row, "w")
    if row.space == "legacy":
        out["p66"] = _values_seen(row, "p66")
        out["rep"] = _values_seen(row, "rep")
        classes = row.values("class")
        out["lock"] = ("required" if all(c.endswith("_LOCK") for c in classes)
                       else "accepted" if any(c.endswith("_LOCK") for c in classes)
                       else "no")
        out["rep_class"] = sorted({c.split("_")[0] for c in classes
                                   if REP_CLASS.match(c)})
    else:
        out["pp"] = _values_seen(row, "pp")
        out["vl"] = _values_seen(row, "ll")
    if row.space == "evex":
        kinds = row.values("evex_kind")
        out["evex_kind"] = kinds[0] if len(kinds) == 1 else kinds
        out["b"] = _values_seen(row, "b")
        if kinds == ["apx"]:
            out["nd"] = sorted({f.p["nd"] for f in row.facts})
            out["nf"] = sorted({f.p["nf"] for f in row.facts})
            ndd = any(f.p["nd"] == 1 and "vvvv" in f.order for f in row.facts)
            out["zu"] = 1 in out["nd"] and not ndd
        mods_text = {m for f in row.facts for o in f.p["operands"] for m in o["mods"]}
        out["mask"] = any("mask" in f.order for f in row.facts)
        out["zeroing"] = "TXT=ZEROSTR" in mods_text
        out["broadcast"] = "TXT=BCASTSTR" in mods_text
        out["rounding"] = "TXT=ROUNDC" in mods_text
        out["sae"] = "TXT=SAESTR" in mods_text
    if row.family:
        out["cc"] = row.cc_source
    if any(f.p["srm"] for f in row.facts):
        out["opcode_reg"] = True
    return out


# stage 6: length shapes

def imm_class(fact: Fact, mode: int) -> int:
    """PLAN 5.4 immediate class of a pattern in one CPU mode.

    A relative branch that XED writes as BRDISPz outside 64-bit mode and as
    BRDISP32 inside it is class 9 (relz) in every mode.  A BRDISPz pattern
    that is itself valid in 64-bit mode keeps its operand-size dependence
    there (XBEGIN): class 3, and the row is relative.
    """
    kind = fact.p["imm"]
    if kind == "relz":
        return 3 if 64 in _modes_of(fact.cube) else 9
    if kind == "rel32":
        if mode != 64:
            raise BuildError("pattern %d: BRDISP32 outside 64-bit mode has no "
                             "immediate class" % fact.id)
        return 9
    return IMM_CLASS[kind]


def _modes_of(cube: Cube) -> list[int]:
    return [MODES[m] for m in range(3)
            if cube.get("ma") is None or cube["ma"] & {m * 2, m * 2 + 1}]


class Shape(collections.namedtuple("Shape", "modrm imm special")):
    """ModRM presence, immediate class and a special-shape tag."""

    def text(self) -> str:
        s = ("M" if self.modrm else "-") + ":" + IMM_CLASS_NAMES[self.imm]
        return s + ("!" + self.special if self.special else "")


def fact_shape(fact: Fact, mode: int) -> Shape:
    special = None
    if fact.p["amd3dnow"]:
        special = "opcode-after-modrm"
    elif fact.p["mod"] == "any":
        special = "modrm-one-byte"
    return Shape(fact.p["modrm"], imm_class(fact, mode), special)


def _group3(by_shape: dict[Shape, list[Cube]]) -> tuple[Shape, list[int]] | None:
    """Recognise "immediate only for some /digits": -> class 13 / 14 or None."""
    if len(by_shape) != 2:
        return None
    (sa, ca), (sb, cb) = sorted(by_shape.items(), key=lambda kv: kv[0].imm)
    if not (sa.modrm and sb.modrm and sa.imm == 0 and sb.imm in (1, 3)
            and sa.special is None and sb.special is None):
        return None
    regs_a = set().union(*(c.get("reg", frozenset(range(8))) for c in ca))
    regs_b = set().union(*(c.get("reg", frozenset(range(8))) for c in cb))
    if regs_a & regs_b:
        return None
    return Shape(True, 13 if sb.imm == 1 else 14, None), sorted(regs_b)


def cell_shapes(rows: list[Row]) -> collections.OrderedDict[Cell, dict[int, Entry]]:
    """Per (space, map, opcode, mode): the shape, or how the rows disagree.

    -> {cell: {mode: entry}} with entry = dict(kind, shape, detail, rows):
    kind "uniform" (all rows agree), "group3" (classes 13 / 14: the
    immediate exists only for some /digit values) or "slow" (the rows
    disagree in another way; ``detail`` lists shape -> separating bits).
    """
    cells: collections.defaultdict[Cell, collections.defaultdict[int, list[tuple[Row, Fact]]]] = \
        collections.defaultdict(lambda: collections.defaultdict(list))
    for row in rows:
        for f in row.facts:
            for op in f.opcodes:
                for mode in _modes_of(f.cube):
                    cells[(row.space, row.map, op)][mode].append((row, f))
    out: collections.OrderedDict[Cell, dict[int, Entry]] = collections.OrderedDict()
    for cell in sorted(cells, key=cell_sort_key):
        out[cell] = collections.OrderedDict(
            (mode, _cell_entry(cells[cell][mode], mode))
            for mode in MODES if mode in cells[cell])
    return out


def _cell_entry(members: list[tuple[Row, Fact]], mode: int) -> Entry:
    by_shape: collections.defaultdict[Shape, list[Cube]] = collections.defaultdict(list)
    for _, f in members:
        by_shape[fact_shape(f, mode)].append(f.cube)
    row_ids = sorted({row.id for row, _ in members})
    if len(by_shape) == 1:
        shape = next(iter(by_shape))
        kind = "slow" if shape.special else "uniform"
        detail = shape.special or ""
        return dict(kind=kind, shape=shape, detail=detail, rows=row_ids)
    g3 = _group3(by_shape)
    if g3:
        return dict(kind="group3", shape=g3[0],
                    detail="immediate for /digit %s" % g3[1], rows=row_ids)
    return dict(kind="slow", shape=None, rows=row_ids,
                detail=_slow_detail(by_shape, members[0][0].dom))


def _slow_detail(by_shape: dict[Shape, list[Cube]], dom: Cube) -> str:
    """Name the bits that select between the shapes of a disagreeing cell."""
    entries = [(c, s) for s, cubes in by_shape.items() for c in cubes]
    variables = sorted({v for c, _ in entries for v in c})
    need: set[frozenset[str]] = set()
    for (ca, sa), (cb, sb) in itertools.combinations(entries, 2):
        if sa != sb:
            need.add(frozenset(v for v in variables
                               if v in ca and v in cb and not (ca[v] & cb[v])))
    chosen = _hitting_set(need, variables)
    parts = []
    for shape in sorted(by_shape, key=lambda s: s.text()):
        conds = merge_cubes([{v: c[v] for v in chosen if v in c}
                             for c in by_shape[shape]], dom)
        parts.append("%s when %s" % (shape.text(), " or ".join(
            "{%s}" % _show_cube(c) for c in conds)))
    return "by " + ",".join(chosen) + ": " + "; ".join(parts)


def slow_kinds(shapes: dict[Cell, dict[int, Entry]]) -> collections.OrderedDict[str, int]:
    """Number the distinct slow-cell descriptions.  -> {detail: kind id}."""
    kinds: collections.OrderedDict[str, int] = collections.OrderedDict()
    for modes in shapes.values():
        for entry in modes.values():
            if entry["kind"] == "slow" and entry["detail"] not in kinds:
                kinds[entry["detail"]] = len(kinds)
    return kinds


def map_uniformity(shapes: dict[Cell, dict[int, Entry]]
                   ) -> collections.OrderedDict[tuple[str, int], dict[str, Entry]]:
    """Per (space, map, mode group): is one shape enough for the whole map?

    Mode groups are "16/32" and "64" (the two map-0 ``lt`` rows of the
    plan).  -> {(space, map): {group: dict(cells, uniform, dominant, counts,
    exceptions)}} where exceptions lists (opcode, text) of the cells whose
    shape is not the map's most common one.
    """
    out: collections.OrderedDict[tuple[str, int], dict[str, Entry]] = collections.OrderedDict()
    for (space, mapno, op), modes in shapes.items():
        for group, entry in _mode_groups(modes).items():
            slot = out.setdefault((space, mapno), collections.OrderedDict()) \
                .setdefault(group, dict(cells=[]))
            slot["cells"].append((op, entry))
    for groups in out.values():
        for slot in groups.values():
            _summarise_map(slot)
    return out


def _mode_groups(modes: dict[int, Entry]) -> collections.OrderedDict[str, Entry]:
    """Collapse the per-mode entries of a cell to the groups 16/32 and 64."""
    out: collections.OrderedDict[str, Entry] = collections.OrderedDict()
    low = [modes[m] for m in (16, 32) if m in modes]
    if low:
        same = all(_entry_text(e) == _entry_text(low[0]) for e in low)
        out["16/32"] = low[0] if same else dict(
            kind="slow", shape=None, rows=sorted({r for e in low for r in e["rows"]}),
            detail="16-bit and 32-bit mode differ: " + " / ".join(
                _entry_text(e) for e in low))
    if 64 in modes:
        out["64"] = modes[64]
    return out


def _entry_text(entry: Entry) -> str:
    if entry["kind"] == "uniform":
        return entry["shape"].text()
    if entry["kind"] == "group3":
        return entry["shape"].text() + " (" + entry["detail"] + ")"
    return "slow: " + entry["detail"]


def _summarise_map(slot: Entry) -> None:
    counts = collections.Counter(_entry_text(e) for _, e in slot["cells"])
    dominant = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    slot["dominant"] = dominant
    slot["counts"] = counts
    slot["exceptions"] = [(op, _entry_text(e)) for op, e in slot["cells"]
                          if _entry_text(e) != dominant]
    slot["uniform"] = not slot["exceptions"]


# the model

class Model:
    """Everything stages 2 to 6 produce.  ``errors`` empty means success."""

    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.features: Features | None = None
        self.names: Names | None = None
        self.ids: list[str] = []
        self.facts: list[Fact] = []
        self.dropped: list[tuple[int, str]] = []
        self.rows: list[Row] = []
        self.refusals: list[Refusal] = []
        self.shapes: dict[Cell, dict[int, Entry]] = {}
        self.slow: dict[str, int] = {}
        self.maps: dict[tuple[str, int], dict[str, Entry]] = {}
        self.ledger: list[tuple[int, str, int | None, str]] = []
        self.timing: collections.OrderedDict[str, float] = collections.OrderedDict()

    def fail(self, stage: str, messages: Iterable[str]) -> None:
        self.errors += ["[%s] %s" % (stage, m) for m in messages]

    def cells(self) -> collections.defaultdict[Cell, list[Row]]:
        """(space, map, opcode) -> rows of that cell, in row order."""
        out: collections.defaultdict[Cell, list[Row]] = collections.defaultdict(list)
        for row in self.rows:
            for op in row.match:
                out[(row.space, row.map, op)].append(row)
        return out


def cell_kind(rows_in_cell: list[Row], op: int) -> str:
    """"one" row, a pure "/digit" group (ModRM.reg alone picks the row), or
    "multi" (more filters are needed)."""
    if len(rows_in_cell) == 1:
        return "one"
    seen: set[int] = set()
    for row in rows_in_cell:
        regs: set[int] = set()
        for cube in row.match[op]:
            regs |= cube.get("reg", row.dom["reg"])
        if seen & regs:
            return "multi"
        seen |= regs
    return "digit"


def number_rows(rows: list[Row]) -> None:
    """Cell-major numbering: by space, map, lowest opcode, first pattern."""
    rows.sort(key=Row.sort_key)
    for i, row in enumerate(rows):
        row.id = i


def build_ledger(db: Database, rows: list[Row],
                 dropped: list[tuple[int, str]]) -> list[tuple[int, str, int | None, str]]:
    """One line per XED pattern: (pattern id, class, row id or None, reason)."""
    where: dict[int, int | None] = {}
    for row in rows:
        for f in row.facts:
            if f.id in where:
                raise BuildError("pattern %d is in two rows" % f.id)
            where[f.id] = row.id
    reasons = dict(dropped)
    ledger = []
    for p in db.patterns:
        if (p["id"] in where) == (p["id"] in reasons):
            raise BuildError("pattern %d is neither in exactly one row nor "
                             "dropped with a reason" % p["id"])
        ledger.append((p["id"], p["iclass"], where.get(p["id"]),
                       reasons.get(p["id"], "")))
    return ledger


def check_names(model: Model) -> list[str]:
    """Stage 5 checks on the finished rows.  -> error list."""
    errors = []
    if len(model.ids) >= 4096:
        errors.append("%d mnemonic ids do not fit 12 bits" % len(model.ids))
    position = {name: i for i, name in enumerate(model.ids)}
    for family, codes in CC_FAMILIES.items():
        got = [position.get(family + c) for c in codes]
        if got != list(range(got[0], got[0] + 16)):
            errors.append("family %s ids are not 16 consecutive in "
                          "condition-code order" % family)
    for row in model.rows:
        for f in row.facts:
            want = model.names.id_of[f.p["iclass"]]
            have = row.mnemonic
            if row.family:
                code = f.p["scc"] if row.cc_source == "scc" else f.p["opcode"] & 15
                have = model.ids[position[row.mnemonic] + code]
            if want != have:
                errors.append("row %s yields %s for pattern %d (%s)"
                              % (row.label(), have, f.id, want))
    return errors


def build(db: Database, features_path: str, names_path: str,
          clock: Callable[[str], None] | None = None) -> Model:
    """Run stages 2 to 6 on a parsed database.  -> Model."""
    tick = clock or (lambda label: None)
    m = Model()
    m.features = Features(features_path)
    m.names = Names(names_path)
    missing, unused = m.names.check_classes(db.classes)
    if missing:
        raise BuildError("classes missing from %s: %s"
                         % (names_path, " ".join(missing)))
    m.warnings += ["names.dzo entry %s matches no XED class" % u for u in unused]
    m.ids = m.names.ordered_ids(db.classes)
    m.facts, m.dropped, doms = make_facts(db, m.features, m.names)
    tick("cubes")
    m.fail("disjoint patterns", prove_disjoint_patterns(m.facts))
    tick("disjointness of patterns")
    m.rows, m.refusals = fold(m.facts, doms)
    number_rows(m.rows)
    tick("fold")
    m.fail("fold legality", verify_rows(m.rows))
    tick("fold legality")
    m.fail("disjoint rows", prove_disjoint_rows(m.rows))
    tick("disjointness of rows")
    m.ledger = build_ledger(db, m.rows, m.dropped)
    if len(m.ledger) != len(db.patterns):
        m.fail("coverage", ["ledger has %d lines for %d patterns"
                            % (len(m.ledger), len(db.patterns))])
    m.fail("names", check_names(m))
    tick("ledger and names")
    m.shapes = cell_shapes(m.rows)
    m.slow = slow_kinds(m.shapes)
    m.maps = map_uniformity(m.shapes)
    tick("shapes")
    return m
