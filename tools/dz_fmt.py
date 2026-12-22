#!/usr/bin/env python3
"""Stage 8c of the dizam table generator: the tables dz_format reads.

Three things, all absent under DZ_NO_FORMAT:

- ``marks``: what the text of a row needs beyond its operands.  The bits live
  in words dz_format loads anyway: aux (rounding, no size keyword) and
  half-word 1 of the detail record (``D1``).
- ``names``: mnemonic text.  Every printed name is a substring of one byte
  pool, found by a dz_u16 offset and a dz_u8 length, so a name is two loads
  and one 24-byte move.  The pool is a greedy shortest superstring: ``addps``
  lies inside ``vaddps``.  The fixed texts of the formatter (``lock``,
  ``{sae}``, ...) follow the mnemonics as extra entries (``WORDS``).
- ``chunks``: register names, size keywords and broadcast counts, none longer
  than 7 characters, as dz_u64 words: the text from bit 0, its length in the
  top byte.

``find``: the perfect hash behind dz_mnem_find, only with DZ_CFG_NAME_LOOKUP.
"""
from __future__ import annotations

import collections
import re
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

import dz_ids
import dz_opd

if TYPE_CHECKING:
    from dz_sel import Row

# aux bits 19:18
AUX_MARK = 18
MARK_RC, MARK_SAE, MARK_NOKW = 1, 2, 3
# detail half-word 1, above DZ_CAT_*
D1 = collections.OrderedDict((
    ("SIZE", 0x1000), ("OSZ", 0x2000), ("NF", 0x4000), ("ZU", 0x8000)))

# instructions whose operand size is not visible in their operands
OSZ_HIDDEN = frozenset("""PUSH POP CALL JMP CALL_FAR JMP_FAR XBEGIN ENTER LEAVE RET RET_FAR
    LGDT LIDT SYSEXIT SYSRET SYSRET64 LOOP LOOPE LOOPNE JCXZ JECXZ JRCXZ FLDENV FNSTENV
    FRSTOR FNSAVE PCMPESTRI64 PCMPESTRM64 PCMPISTRI64""".split())
# XED widths no size keyword fits: descriptor-table and segment:offset pairs, bounds
NO_KEYWORD = frozenset("s s64 p p2 a16 a32".split())
# a 32-bit integer to double needs no rounding, a 64-bit one does
ROUND_64 = frozenset("VCVTSI2SD VCVTUSI2SD".split())

# texts that are not names: DZ__W_<key> is the entry number
WORDS = collections.OrderedDict((
    ("LOCK", "lock "), ("REP", "rep "), ("REPE", "repe "), ("REPNE", "repne "),
    ("XACQ", "xacquire "), ("XREL", "xrelease "), ("BND", "bnd "), ("NOTRACK", "notrack "),
    ("PT", "{pt} "), ("PN", "{pn} "),
    ("O16", "o16 "), ("O32", "o32 "), ("O64", "o64 "),
    ("A16", "a16 "), ("A32", "a32 "),
    ("NF", "{nf} "), ("ZU", "{zu} "),
    ("RN", "{rn-sae}"), ("RD", "{rd-sae}"), ("RU", "{ru-sae}"), ("RZ", "{rz-sae}"),
    ("SAE", "{sae}"), ("FAR", "far ")))
KEYWORDS = ("", "byte ", "word ", "dword ", "qword ", "tword ", "oword ", "yword ", "zword ")
KW_OF_SIZE = {1: 1, 2: 2, 4: 3, 8: 4, 10: 5, 16: 6, 32: 7, 64: 8}
BCST = ("{1to2}", "{1to4}", "{1to8}", "{1to16}", "{1to32}")
BAD = "(bad)"                     # the text of DZ_MN_INVALID
NAME_MAX = 24                     # DZ_NAME_MAX: a name is moved as 24 bytes

HASH_MUL = (0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1)
FIND_SHIFT = 21                   # 2,048 slots
FIND_SLOTS, FIND_BUCKETS = 1 << 32 - FIND_SHIFT, 512


class FmtError(Exception):
    """A name or a row does not fit the formatter's tables."""


# what a row needs beyond its operands

View = tuple[tuple[Any, ...], int, int]


def _view(row: Row, st: dict[str, int], key: dict[str, int], widths: dict[str, Any]) -> View:
    """-> (operands as printed without the memory size, memory size, size of
    the register operand next to it) in one state.  Next to it is in front of
    it, or behind it when memory comes first, as in dz__fmt."""
    ops: list[Any] = []
    size, near, at = 0, 0, -1
    regs: list[int] = []
    state = dz_opd._desc_state(st)
    tup = dz_opd.lookup(row.j["props"]["tuple"], state) or (None,)
    for slot in dz_opd.listed(row):
        if dz_opd.lookup(slot["acc"], dict(b=st["b"], rep=0)) == "-":
            continue
        desc = dz_opd.lookup(slot["desc"], state)
        if desc[0] not in ("reg", "fixed", "mem", "agen", "imem"):
            ops.append(desc[0])
            regs.append(0)
            continue
        entry = dz_opd.desc_entry(desc, key, widths, tup[0])
        if entry >> 8 & 31:
            ops.append((entry, desc[1] if desc[0] == "fixed" else ""))
            regs.append(entry & 0xFF)
        else:
            at = len(ops)
            ops.append("mem")
            regs.append(0)
            size = entry
    if at >= 0 and len(regs) > 1:
        near = regs[at - 1 if at else 1]
    return tuple(ops), size, near


def marks(rows: Sequence[Row], kinds: Sequence[int], ligs: Sequence[bool],
          widths: dict[str, Any], text_of: dict[str, str],
          states: dz_opd.RowStates) -> list[tuple[int, int]]:
    """Per row: (bits for aux, bits for detail half-word 1)."""
    sizes: collections.defaultdict[Any, set[int]] = collections.defaultdict(set)
    views = []
    for row, kind, lig in zip(rows, kinds, ligs):
        mine = []
        for st, key in states.of(row, kind, lig):
            view = _view(row, st, key, widths)
            mine.append((key, view))
            if view[1] and key["VLB"] != 3:
                sizes[text_of[row.j["mnemonic"]], key["MODE"], view[0]].add(view[1])
        views.append(mine)
    kind_of = {row.id: (kind, lig) for row, kind, lig in zip(rows, kinds, ligs)}
    out = []
    for row, mine in zip(rows, views):
        text = text_of[row.j["mnemonic"]]
        # one state is enough: ROL [m], CL needs the size, ROL AL, [m], CL (the
        # same row with ND = 1) does not and prints it too
        is_open = any(len(sizes[text, key["MODE"], v[0]]) > 1
                      for key, v in mine if v[1] and v[1] == v[2] and key["VLB"] != 3)
        d1 = D1["SIZE"] if is_open else 0
        d1 |= _hidden(row, mine) | _apx(row)
        mark = _aux_mark(row)
        if mark in (MARK_RC, MARK_SAE):
            _check_round(row, states.of(row, *kind_of[row.id]))
        out.append((mark << AUX_MARK, d1))
    return out


def _hidden(row: Row, mine: list[tuple[dict[str, int], View]]) -> int:
    name = row.j["mnemonic"]
    if name not in OSZ_HIDDEN and not re.fullmatch(r"JN?[OBZSPL]|JN?BE|JN?LE", name):
        return 0
    seen: collections.defaultdict[Any, set[Any]] = collections.defaultdict(set)
    for key, view in mine:
        # a size without a keyword is not visible
        size = view[1] if view[1] in KW_OF_SIZE or name.endswith("_FAR") else 0
        seen[key["MODE"], key["mem"], key["ASZ"]].add((view[0], size))
    return D1["OSZ"] if all(len(v) == 1 for v in seen.values()) else 0


def _apx(row: Row) -> int:
    """{nf} where the bit means that (CFCMOVcc uses it for another purpose),
    {zu} where ND = 1 adds no operand (SETcc, IMUL with an immediate)."""
    out = 0
    if "APX_NF" in dz_opd.attributes(row):
        out |= D1["NF"]
    if row.space == "evex" and row.map == 4 and row.j["props"]["evex_kind"] == {"is": "apx"}:
        two = any("b" in dz_opd.variables(s["acc"]) for s in row.j["slots"])
        name = row.j["mnemonic"]
        takes = any("b" not in c or 1 in c["b"] for c in row.all_cubes)
        if takes and not two and (name.startswith("SET") or name == "IMUL"):
            out |= D1["ZU"]
    return out


def _aux_mark(row: Row) -> int:
    mods = {m for s in row.j["slots"] for d in dz_opd.values(s["desc"])
            if d[0] == "reg" for m in d[4]}
    rc, sae = "TXT=ROUNDC" in mods, "TXT=SAESTR" in mods
    kw = any(d[0] == "mem" and d[1] in NO_KEYWORD for s in dz_opd.listed(row)
             for d in dz_opd.values(s["desc"])) and row.j["mnemonic"] not in (
                 "CALL_FAR", "JMP_FAR")
    if rc + sae + kw > 1:
        raise FmtError("%s: two text marks" % row.label())
    return MARK_RC if rc else MARK_SAE if sae else MARK_NOKW if kw else 0


def _check_round(row: Row, states: list[tuple[dict[str, int], dict[str, int]]]) -> None:
    """A row marked for rounding takes it in every register form with EVEX.b,
    but for ``ROUND_64``, where dz_format looks at the operand size."""
    for st, key in states:
        if not st["b"] or key["mem"]:
            continue
        descs = [dz_opd.lookup(s["desc"], dz_opd._desc_state(st)) for s in row.j["slots"]]
        takes = any(m.startswith(("TXT=ROUNDC", "TXT=SAESTR")) for d in descs
                    if d and d[0] == "reg" for m in d[4])
        want = row.j["mnemonic"] not in ROUND_64 or key["OSZ"] == 3
        if takes != want:
            raise FmtError("%s: rounding depends on the state %s" % (row.label(), st))


# the name pool

def superstring(texts: Sequence[str]) -> str:
    """A short string that contains every text: greedy, longest overlap
    first; ties in alphabetical order, so the result is reproducible."""
    every = sorted(set(texts), key=lambda t: (-len(t), t))
    parts: list[str] = []
    for t in every:                            # drop what lies inside another
        if not any(t in p for p in parts):
            parts.append(t)
    parts.sort()
    after: dict[int, tuple[int, int]] = {}     # part -> (next part, overlap)
    has_left: set[int] = set()
    chain = list(range(len(parts)))            # union-find: no cycles

    def root(i: int) -> int:
        while chain[i] != i:
            chain[i] = chain[chain[i]]
            i = chain[i]
        return i

    for lap in range(max(map(len, parts)) - 1, 0, -1):
        heads: collections.defaultdict[str, list[int]] = collections.defaultdict(list)
        for i, p in enumerate(parts):
            if i not in has_left and len(p) > lap:
                heads[p[:lap]].append(i)
        for i, p in enumerate(parts):
            if i in after or len(p) <= lap:
                continue
            for j in heads.get(p[-lap:], ()):
                if j not in has_left and root(i) != root(j):
                    after[i] = (j, lap)
                    has_left.add(j)
                    chain[root(i)] = root(j)
                    break
    out = ""
    for i in range(len(parts)):
        if i in has_left:
            continue
        out += parts[i]
        while i in after:
            i, lap = after[i]
            out += parts[i][lap:]
    return out


def names(texts: Sequence[str]) -> tuple[list[int], list[int], list[int]]:
    """-> (offsets, lengths, pool bytes) of the mnemonics and ``WORDS``."""
    every = [BAD] + list(texts[1:]) + list(WORDS.values())
    for t in texts[1:]:
        if not re.fullmatch(r"[a-z0-9]+", t) or len(t) >= NAME_MAX:
            raise FmtError("mnemonic text %r" % t)
    pool = superstring(every)
    offs = [pool.index(t) for t in every]
    if len(pool) > 0xFFFF:
        raise FmtError("the name pool has %d bytes" % len(pool))
    # a name is read as 24 bytes
    return offs, [len(t) for t in every], list(pool.encode("ascii")) + [0] * (NAME_MAX - 1)


def chunk(text: str) -> int:
    raw = text.encode("ascii")
    if len(raw) > 7:
        raise FmtError("%r is longer than 7 characters" % text)
    return int.from_bytes(raw, "little") | len(raw) << 56


def chunks() -> tuple[list[int], list[int], int]:
    """-> (words, first word of each register class plus the end, number of
    the first word that is no register).  Class 0 is empty, so an unknown
    class reads as no register."""
    by: collections.defaultdict[int, dict[int, str]] = collections.defaultdict(dict)
    for name, rid in dz_ids.regs():
        by[rid >> 8][rid & 0xFF] = name.lower()
    # MOV can encode segment registers 6 and 7, which #UD; the names NASM has
    by[dz_ids.RC.index("SEG")].update({6: "segr6", 7: "segr7"})
    words: list[int] = []
    first = []
    for cls in range(len(dz_ids.RC)):
        first.append(len(words))
        have = by.get(cls, {})
        words += [chunk(have.get(i, "")) for i in range(max(have, default=-1) + 1)]
    first.append(len(words))
    return words + [chunk(t) for t in KEYWORDS + BCST], first, len(words)


# dz_mnem_find

def name_hash(text: str) -> int:
    raw = text.encode("ascii").ljust(20, b"\0")
    h = 0
    for i, mul in enumerate(HASH_MUL):
        h += int.from_bytes(raw[4 * i:4 * i + 4], "little") * mul
    return h & 0xFFFFFFFF


def find_slot(h: int, disp: int) -> int:
    """The slot of hash ``h`` when its bucket has displacement ``disp``."""
    x = (h ^ disp) * HASH_MUL[0] & 0xFFFFFFFF
    return x >> FIND_SHIFT


def find(texts: Sequence[str]) -> tuple[list[int], list[int]]:
    """-> (displacement per bucket, id per slot): a perfect hash of the
    distinct texts; the lowest id of a text is stored."""
    lowest: dict[str, int] = {}
    for i, t in enumerate([BAD] + list(texts[1:])):
        lowest.setdefault(t, i)
    if max(map(len, lowest)) > 4 * len(HASH_MUL):
        raise FmtError("a name is longer than the hash reads")
    buckets: collections.defaultdict[int, list[int]] = collections.defaultdict(list)
    for t in lowest:
        buckets[name_hash(t) % FIND_BUCKETS].append(name_hash(t))
    ids = {name_hash(t): i for t, i in lowest.items()}
    if len(ids) != len(lowest):
        raise FmtError("two names share a hash")
    disp, slots = [0] * FIND_BUCKETS, [0] * FIND_SLOTS
    used: set[int] = set()
    for b, members in sorted(buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        for d in range(0x10000):
            at = {find_slot(h, d) for h in members}
            if len(at) == len(members) and not at & used:
                break
        else:
            raise FmtError("no displacement for bucket %d" % b)
        disp[b] = d
        used |= at
        for h in members:
            slots[find_slot(h, d)] = ids[h]
    return disp, slots


# all tables

class Result:
    """The arrays of the two optional blocks, their defines, the numbers."""

    def __init__(self) -> None:
        self.arrays: collections.OrderedDict[str, tuple[str, list[int]]] = \
            collections.OrderedDict()
        self.lookup: collections.OrderedDict[str, tuple[str, list[int]]] = \
            collections.OrderedDict()
        self.defines: collections.OrderedDict[str, tuple[int, str]] = collections.OrderedDict()
        self.stats: collections.OrderedDict[str, int] = collections.OrderedDict()


def build(texts: Sequence[str]) -> Result:
    """``texts``: printed text per mnemonic id."""
    r = Result()
    words, first, fixed = chunks()
    offs, lens, pool = names(texts)
    kw = [0] * 65
    for size, i in KW_OF_SIZE.items():
        kw[size] = i
    A = r.arrays
    A["txt"] = ("dz_u64", words)
    A["mno"] = ("dz_u16", offs)
    A["rgo"] = ("dz_u16", first)
    A["mnl"] = ("dz_u8", lens)
    A["kwi"] = ("dz_u8", kw)
    A["mnt"] = ("dz_u8", pool)
    pad8(A)
    disp, slots = find(texts)
    r.lookup["fnd"] = ("dz_u16", disp)
    r.lookup["fns"] = ("dz_u16", slots)
    pad8(r.lookup)
    D = r.defines
    D["DZ__NRC"] = (len(dz_ids.RC), "register classes")
    D["DZ__TXT_KW"] = (fixed, "txt: first size keyword")
    D["DZ__KW_QWORD"] = (KW_OF_SIZE[8], "size keyword number of 8 bytes")
    D["DZ__TXT_BCST"] = (fixed + len(KEYWORDS), "txt: first broadcast count, {1to2}")
    for i, name in enumerate(WORDS):
        D["DZ__W_" + name] = (len(texts) + i, "name entry: %r" % WORDS[name])
    for name, bit in D1.items():
        D["DZ__D1_" + name] = (bit, "detail: text mark above DZ_CAT_*")
    for i, mul in enumerate(HASH_MUL):
        D["DZ__HASH_%d" % i] = (mul, "dz_mnem_find: hash multiplier")
    D["DZ__FIND_BUCKETS"] = (FIND_BUCKETS, "dz_mnem_find: entries of fnd")
    D["DZ__FIND_SHIFT"] = (FIND_SHIFT, "dz_mnem_find: slot = top bits of the product")
    D["DZ__MARK_RC"] = (MARK_RC, "aux text mark: takes a rounding mode")
    D["DZ__MARK_SAE"] = (MARK_SAE, "aux text mark: takes {sae}")
    D["DZ__MARK_NOKW"] = (MARK_NOKW, "aux text mark: memory without size keyword")
    r.stats.update(
        names=len(texts) - 1, distinct=len(set(texts[1:])),
        characters=sum(map(len, texts)), pool=len(pool),
        chunks=len(words), longest=max(map(len, texts)),
        lookup_bytes=2 * (len(disp) + len(slots)))
    return r


def pad8(arrays: collections.OrderedDict[str, tuple[str, list[int]]]) -> None:
    """Zeros after the last array: the block that follows in the struct
    starts with a dz_u64 array and may be all that is left."""
    size = {"dz_u8": 1, "dz_u16": 2, "dz_u32": 4, "dz_u64": 8}
    total = sum(size[t] * len(v) for t, v in arrays.values())
    ctype, vals = arrays[next(reversed(arrays))]
    vals += [0] * (-total % 8 // size[ctype])
