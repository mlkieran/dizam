#!/usr/bin/env python3
"""dizam table generator (PLAN.md section 6): stages 1 to 9, decode side.

    python -I tools/dz_gen.py --xed <XED checkout> --out build/ [--header dizam.h]

reads Intel XED's datafiles (stage 1, dz_xed.py), builds the row model
(stages 2 to 6, dz_rows.py), builds and verifies the decode-side tables
(stages 7 and 8, dz_sel.py) and emits them as C (stage 9, dz_tabs.py).
Written into the output directory:

    rows.json      the row table with every field (schema below)
    coverage.tsv   one line per pattern: its row, or "dropped" + reason
    shapes.tsv     one line per (cell, mode): length shape and its kind
    dz_tables.h    the generated region of dizam.h
    tables.json    the same arrays and the generator's metadata
    report.txt     counts, proofs, table sizes, refused folds, timing
    xed_patterns.json   the stage-1 cache

``--header FILE`` also splices the tables between ``/* DZ_TABLES_BEGIN */``
and ``/* DZ_TABLES_END */`` of FILE (only when every assertion holds).
It also rewrites the DZ_IDS region of FILE (tools/dz_ids.py) so that the
DZ_MN_* constants are the mnemonic ids of the row table.
The exit status is 0 only when every proof and assertion of every stage
holds.  The encoder-side tables are not part of this tool yet.

``--update-names`` appends XED classes that are missing from
tools/overlay/names.dzo, with the default id and printed text, and exits;
review the added lines by hand.

rows.json
---------
{"meta": {...}, "ids": [mnemonic id names, index = id], "texts": [...],
 "rows": [row, ...]}
row: id (stage-4 order), form (the final row id the tables and the decoder
use, assigned by stage 7; 0..7 are error rows), space, map, mnemonic (id
name; for a condition-code row the name of condition 0), cc (null, or family
/ source "opcode" | "scc" / the 16 id names), match ([{opcodes, cubes}]: the
row matches a state when the opcode is listed and one cube accepts the
state; a cube maps a variable to the values it accepts and leaves
unconstrained variables out; variables are described in dz_rows.py), fold
(summary of what was folded), shape (ModRM presence, immediate class per CPU
mode), slots (operand template: key and the decision tables acc / vis /
family / desc), props (decision tables of the other properties) and patterns
(the XED pattern ids).
A decision table is {"is": value} or {"by": [variables], "cases": [[cube,
value], ...]}: the value is that of the case whose cube accepts the state.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

HERE = Path(os.path.abspath(__file__)).parent
OVERLAY = HERE / "overlay"

sys.path.insert(0, str(HERE))
import dz_ids    # noqa: E402
import dz_fmt    # noqa: E402
import dz_opd    # noqa: E402
import dz_rows   # noqa: E402
import dz_sel    # noqa: E402
import dz_tabs   # noqa: E402
import dz_xed    # noqa: E402


class Clock:
    """Wall-clock time per stage."""

    def __init__(self) -> None:
        self.laps: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._last = self._start = time.perf_counter()

    def __call__(self, label: str) -> None:
        now = time.perf_counter()
        self.laps[label] = now - self._last
        self._last = now

    def total(self) -> float:
        return time.perf_counter() - self._start


# names.dzo maintenance

def default_text(idname: str) -> str:
    """Printed text when names.dzo does not say otherwise: the id in lower
    case without a XED disambiguation suffix (MOVSD_XMM -> movsd)."""
    return idname.lower().split("_")[0]


def update_names(db: dz_xed.Database, path: str) -> int:
    """Append the classes names.dzo lacks.  -> number of lines added."""
    known: dict[str, list[str]] = {}
    if Path(path).exists():
        known = {f[0]: f for _, f in dz_rows.read_dzo(path)}
    texts = {f[1]: f[2] for f in known.values()}
    missing = [c for c in db.classes if c not in known]
    if not missing:
        return 0
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        if not known:
            f.write(NAMES_HEADER)
        for iclass in missing:
            idname = dz_rows.default_id(iclass)
            text = texts.setdefault(idname, default_text(idname))
            f.write("%-24s %-20s %s\n" % (iclass, idname, text))
    return len(missing)


NAMES_HEADER = """\
# names.dzo - mnemonic ids and printed text for every XED instruction class.
# Read by tools/dz_rows.py (class Names); a XED class missing here stops the
# build.  New classes are appended by "dz_gen.py --update-names".
#
#   XED_CLASS  ID_NAME  printed_text
#
# ID_NAME follows README.md section 8 and is checked: _NEAR is dropped, and
# *_LOCK and REP_ / REPE_ / REPNE_ classes share the id of their base name.
# A suffix XED adds to tell two instructions apart stays in the id.
# printed_text is the assembler spelling; two ids may print the same text.
# Ids are numbered alphabetically by ID_NAME, except that each
# condition-code family (Jcc SETcc CMOVcc CFCMOVcc CCMPcc CTESTcc) is 16
# consecutive ids in condition-code order.
"""


# rows.dzo: encoding forms XED lacks

def _clone_source(db: dz_xed.Database, no: int, iclass: str, cell: str,
                  want: dict[str, Any]) -> dict[str, Any]:
    """The one XED pattern a rows.dzo clone line selects."""
    hits = [p for p in db.patterns
            if p["iclass"] == iclass and not p.get("overlay")
            and "%s/%d/%02X" % (p["space"], p["map"], p["opcode"]) == cell
            and all(p[k] == v for k, v in want.items())]
    if len(hits) != 1:
        raise dz_rows.BuildError("rows.dzo:%d: selects %d patterns, want 1"
                                 % (no, len(hits)))
    return hits[0]


def overlay_patterns(db: dz_xed.Database, path: str) -> int:
    """Append the clones of rows.dzo to ``db.patterns``.  -> number added.

    A clone is a deep copy of one XED pattern with its opcode and / or
    ModRM.reg constraint replaced; it is marked ``overlay`` and takes the
    next free pattern id.  The XED pattern count in ``db.meta`` is unchanged.
    """
    if not Path(path).exists():
        return 0
    added = 0
    for no, f in dz_rows.read_dzo(path):
        if f[0] != "clone" or ":" not in f or len(f) < 4:
            raise dz_rows.BuildError("%s:%d: bad line" % (path, no))
        cut = f.index(":")
        want: dict[str, Any] = {}
        sets: dict[str, Any] = {}
        try:
            for item in f[3:cut]:
                key, value = item.split("=")
                want[{"reg": "reg", "mod": "mod"}[key]] = \
                    int(value) if key == "reg" else value
            for item in f[cut + 1:]:
                key, value = item.split("=")
                if key == "opcode":
                    sets["opcode"] = int(value, 16)
                elif key == "reg" and value == "*":
                    sets.update(reg=None, reg_range=None)
                elif key == "reg" and ".." in value:
                    lo, hi = value.split("..")
                    sets.update(reg=None, reg_range=[int(lo), int(hi)])
                elif key == "reg":
                    sets.update(reg=int(value), reg_range=None)
                else:
                    raise ValueError(key)
        except (ValueError, KeyError):
            raise dz_rows.BuildError("%s:%d: bad field" % (path, no))
        src = _clone_source(db, no, f[1], f[2], want)
        new = json.loads(json.dumps(src),
                         object_pairs_hook=collections.OrderedDict)
        new.update(sets)
        new.update(id=len(db.patterns), overlay=True,
                   file="tools/overlay/rows.dzo",
                   iform="%s_OVERLAY_%d" % (src["iform"], no),
                   pattern="%s  [rows.dzo:%d %s]" % (
                       src["pattern"], no, " ".join(f[cut + 1:])))
        db.patterns.append(new)
        added += 1
    return added


# JSON

def overlay_flags(db: dz_xed.Database, path: str) -> int:
    """Apply flags.dzo: written flag actions XED has wrong.  -> patterns changed."""
    changed = 0
    for no, fields in dz_rows.read_dzo(path):
        iclass, fixes = fields[0], [f.split("-") for f in fields[1:]]
        if not fixes or any(len(f) != 2 or f[1] not in ("mod", "0", "1", "u") for f in fixes):
            raise dz_rows.BuildError("%s:%d: bad line" % (path, no))
        hits = [p for p in db.patterns
                if p["iclass"] in (iclass, iclass + "_LOCK") and p["flags"]]
        if not hits:
            raise dz_rows.BuildError("%s:%d: no pattern of %s has flags" % (path, no, iclass))
        for p in hits:
            head, _, items = p["flags"].lower().partition("[")
            keep = [i for i in items.rstrip(" ]").split()
                    if i.endswith("-tst") or i.split("-")[0] not in [n for n, _ in fixes]]
            p["flags"] = "%s[ %s ]" % (head, " ".join(keep + ["-".join(f) for f in fixes]))
            changed += 1
    return changed


def _plain(value: Any) -> Any:
    """Tuples and frozensets -> lists, for JSON."""
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def cube_json(cube: dz_rows.Cube) -> collections.OrderedDict[str, list[int]]:
    return collections.OrderedDict((v, sorted(cube[v])) for v in sorted(cube))


def table_json(table: dz_rows.Table) -> dict[str, Any]:
    variables, cases = table
    if not variables:
        return {"is": _plain(cases[0][1])}
    return {"by": list(variables),
            "cases": [[cube_json(c), _plain(v)] for c, v in cases]}


def match_json(row: dz_rows.Row) -> list[dict[str, Any]]:
    groups: collections.OrderedDict[str, list[int]] = collections.OrderedDict()
    for op, cubes in row.match.items():
        key = json.dumps([cube_json(c) for c in cubes])
        groups.setdefault(key, []).append(op)
    return [{"opcodes": ops, "cubes": json.loads(key)}
            for key, ops in groups.items()]


def shape_json(row: dz_rows.Row) -> dict[str, Any]:
    classes: collections.OrderedDict[str, int | list[int]] = collections.OrderedDict()
    for mode in dz_rows.MODES:
        got = sorted({dz_rows.imm_class(f, mode) for f in row.facts
                      if mode in dz_rows._modes_of(f.cube)})
        if got:
            classes[str(mode)] = got[0] if len(got) == 1 else got
    return {"modrm": row.value("modrm"), "imm_class": classes}


def row_json(row: dz_rows.Row,
             model: dz_rows.Model) -> collections.OrderedDict[str, Any]:
    out: collections.OrderedDict[str, Any] = collections.OrderedDict(
        id=row.id, space=row.space, map=row.map, mnemonic=row.mnemonic)
    out["cc"] = None
    if row.family:
        base = model.ids.index(row.mnemonic)
        out["cc"] = {"family": row.family, "source": row.cc_source,
                     "ids": model.ids[base:base + 16]}
    out["match"] = match_json(row)
    out["fold"] = dz_rows.fold_summary(row)
    out["shape"] = shape_json(row)
    out["slots"] = [collections.OrderedDict(
        [("key", key)] + [(kind, table_json(row.tables[kind + ":" + key]))
                          for kind in dz_rows.SLOT_PROPS])
        for key in row.order]
    out["props"] = collections.OrderedDict(
        (name, table_json(t)) for name, t in row.tables.items()
        if dz_rows.prop_kind(name) not in dz_rows.SLOT_PROPS)
    out["patterns"] = row.pattern_ids()
    return out


def rows_data(db: dz_xed.Database, model: dz_rows.Model) -> collections.OrderedDict[str, Any]:
    """The content of rows.json as a dict (``form`` is added by stage 7)."""
    meta = collections.OrderedDict(
        xed_tag=db.meta["xed_tag"], patterns=len(db.patterns),
        overlay_patterns=db.meta.get("n_overlay", 0),
        flags=collections.OrderedDict(
            (n, list(v)) for n, v in model.features.flags.items()),
        implies=[list(i) for i in model.features.implies],
        classes=len(db.classes), rows=len(model.rows),
        features=model.features.defaults(),
        variables={s: {v: sorted(vals) for v, vals in
                       dz_rows.space_domain(s, model.features).items()}
                   for s in dz_rows.SPACES},
        widths=db.widths)
    texts = [""] + [model.names.text_of[n] for n in model.ids[1:]]
    # one JSON round trip: stage 7 sees exactly what a reader of the file sees
    rows = [json.loads(json.dumps(row_json(r, model)),
                       object_pairs_hook=collections.OrderedDict)
            for r in model.rows]
    # DZ_ISA_* names, index = id: XED's instruction-set names
    isa = ["NONE"] + sorted({v for r in model.rows for v in r.values("isa")})
    return collections.OrderedDict(meta=meta, ids=list(model.ids), texts=texts,
                                   isa=isa, rows=rows)


def write_rows(path: Path, data: dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write('{"meta": %s,\n"ids": %s,\n"texts": %s,\n"isa": %s,\n"rows": [\n'
                % tuple(json.dumps(data[k]) for k in ("meta", "ids", "texts", "isa")))
        f.write(",\n".join(json.dumps(r) for r in data["rows"]))
        f.write("\n]}\n")


def write_coverage(path: Path, model: dz_rows.Model) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("pattern\tclass\trow\treason\n")
        for pid, iclass, row, reason in model.ledger:
            f.write("%d\t%s\t%s\t%s\n" % (
                pid, iclass, "dropped" if row is None else row, reason))


SHAPE_COLUMNS = ("space", "map", "opcode", "mode", "kind", "modrm",
                 "imm_class", "slow_kind", "rows", "detail")


def shape_rows(model: dz_rows.Model) -> list[tuple[str, ...]]:
    """The lines of shapes.tsv as tuples of strings (SHAPE_COLUMNS)."""
    out = []
    for (space, mapno, op), modes in model.shapes.items():
        for mode, e in modes.items():
            shape = e["shape"]
            slow = model.slow.get(e["detail"], "") if e["kind"] == "slow" else ""
            out.append((space, "%d" % mapno, "%02X" % op, "%d" % mode, e["kind"],
                        "" if shape is None else "%d" % int(shape.modrm),
                        "" if shape is None else "%d" % shape.imm, "%s" % slow,
                        ",".join(map(str, e["rows"])), e["detail"]))
    return out


def write_shapes(path: Path, lines: Iterable[Sequence[str]]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\t".join(SHAPE_COLUMNS) + "\n")
        for line in lines:
            f.write("\t".join(line) + "\n")


def shapes_dict(lines: Iterable[Sequence[str]]) -> dz_sel.ShapeRows:
    """shapes.tsv lines -> the structure dz_sel.load() returns."""
    out: dz_sel.ShapeRows = {}
    for line in lines:
        r = dict(zip(SHAPE_COLUMNS, line))
        cell = (r["space"], int(r["map"]), int(r["opcode"], 16))
        out.setdefault(cell, {})[int(r["mode"])] = r
    return out


# report

def _space_of_row(row: dz_rows.Row) -> str:
    return "evex map 4" if (row.space, row.map) == ("evex", 4) else row.space


def _space_of_pattern(p: dict[str, Any]) -> str:
    return "evex map 4" if (p["space"], p["map"]) == ("evex", 4) else p["space"]


def report_counts(db: dz_xed.Database, model: dz_rows.Model) -> list[str]:
    out = ["COUNTS", ""]
    s1 = db.meta["stage1"]
    out.append("XED tag %s: %d raw PATTERN lines, %d removed by UDELETE, %d by "
               "VERSION override" % (db.meta["xed_tag"], s1["raw_patterns"],
                                     s1["udelete_dropped"], s1["version_dropped"]))
    out.append("patterns %d (%d from XED + %d from rows.dzo), classes %d, "
               "kept %d, dropped %d, rows %d, mnemonic ids %d (plus INVALID = 0)"
               % (len(db.patterns),
                  len(db.patterns) - db.meta.get("n_overlay", 0),
                  db.meta.get("n_overlay", 0), len(db.classes),
                  len(model.facts), len(model.dropped), len(model.rows),
                  len(model.ids) - 1))
    pats: collections.Counter[str] = collections.Counter()
    classes: collections.defaultdict[str, set[str]] = collections.defaultdict(set)
    rows: collections.Counter[str] = collections.Counter()
    for p in db.patterns:
        pats[_space_of_pattern(p)] += 1
        classes[_space_of_pattern(p)].add(p["iclass"])
    for row in model.rows:
        rows[_space_of_row(row)] += 1
    out.append("")
    out.append("  %-12s %9s %8s %6s" % ("space", "patterns", "classes", "rows"))
    for space in ("legacy", "vex", "evex", "evex map 4", "xop"):
        out.append("  %-12s %9d %8d %6d" % (space, pats[space],
                                            len(classes[space]), rows[space]))
    out.append("  (evex excludes map 4, which is listed on its own line)")
    by_map = collections.Counter((r.space, r.map) for r in model.rows)
    out.append("")
    out.append("  rows per (space, map): " + ", ".join(
        "%s/%d %d" % (s, m, n) for (s, m), n in sorted(
            by_map.items(), key=lambda kv: (dz_rows.SPACES.index(kv[0][0]), kv[0][1]))))
    return out


def report_dropped(db: dz_xed.Database, model: dz_rows.Model) -> list[str]:
    out = ["DROPPED PATTERNS (%d)" % len(model.dropped), ""]
    for pid, reason in model.dropped:
        p = db.patterns[pid]
        out.append("  %5d %-10s %s  [%s]" % (pid, p["iclass"], reason, p["pattern"]))
    return out


def report_proofs(model: dz_rows.Model, checks: list[tuple[str, bool, str]]) -> list[str]:
    out = ["PROOFS AND ASSERTIONS", ""]
    for label, ok, note in checks:
        out.append("  %-4s %s%s" % ("ok" if ok else "FAIL", label,
                                    " - " + note if note else ""))
    if model.errors:
        out += ["", "  failures:"]
        out += ["  " + e for e in model.errors]
    return out


def report_cells(model: dz_rows.Model) -> list[str]:
    cells = model.cells()
    kinds: collections.Counter[str] = collections.Counter()
    sizes: collections.Counter[int] = collections.Counter()
    for (space, mapno, op), rows in cells.items():
        kinds[dz_rows.cell_kind(rows, op)] += 1
        sizes[len(rows)] += 1
    out = ["CELLS", ""]
    out.append("populated (space, map, opcode) cells: %d" % len(cells))
    out.append("by kind: one row %d, pure /digit group %d, more filters %d"
               % (kinds["one"], kinds["digit"], kinds["multi"]))
    out.append("rows per cell: " + ", ".join(
        "%d:%d" % kv for kv in sorted(sizes.items())))
    worst = sorted(cells.items(), key=lambda kv: (-len(kv[1]),
                                                  dz_rows.cell_sort_key(kv[0])))[:8]
    out.append("largest cells: " + ", ".join(
        "%s/%d/%02X %d" % (c[0], c[1], c[2], len(r)) for c, r in worst))
    multi: collections.Counter[int] = collections.Counter()
    for cell, rows in cells.items():
        if len(rows) > 1:
            for row in rows:
                multi[row.id] += 1
    shared = sorted(i for i, n in multi.items() if n > 1)
    out.append("rows that sit in more than one multi-row cell: %d%s"
               % (len(shared), "" if not shared else " (" + ", ".join(
                   model.rows[i].label() for i in shared[:12]) + ")"))
    return out


def report_names(model: dz_rows.Model) -> list[str]:
    texts = [model.names.text_of[n] for n in model.ids[1:]]
    out = ["MNEMONICS", ""]
    out.append("ids: %d (1..%d; 0 is INVALID); distinct printed texts: %d; "
               "longest text %d characters"
               % (len(texts), len(texts), len(set(texts)), max(map(len, texts))))
    for family, codes in dz_rows.CC_FAMILIES.items():
        first = model.ids.index(family + codes[0])
        out.append("  %-7s ids %4d..%4d  %s" % (family + "cc", first, first + 15,
                                               " ".join(model.ids[first:first + 16])))
    shared: collections.defaultdict[str, list[str]] = collections.defaultdict(list)
    for n in model.ids[1:]:
        shared[model.names.text_of[n]].append(n)
    out.append("ids that share a printed text: " + "; ".join(
        "%s = %s" % (t, " ".join(v)) for t, v in sorted(shared.items())
        if len(v) > 1))
    return out


def _stated(row: dz_rows.Row, field: str) -> set[Any]:
    """The distinct values the row's patterns state for a pattern field."""
    return {f.p[field] for f in row.facts if f.p[field] is not None}


def _folds_used(row: dz_rows.Row) -> list[tuple[str, bool]]:
    """[(fold name, True when the row merges patterns along it)]."""
    classes = row.values("class")
    rep = {bool(dz_rows.REP_CLASS.match(c)) for c in classes}
    return [
        ("mod (register and memory forms)", _stated(row, "mod") >= {"reg", "mem"}),
        ("vector length", len(_stated(row, "vl")) > 1),
        ("W", len(_stated(row, "w")) > 1),
        ("raw 66 (legacy space)", len(_stated(row, "osz66")) > 1),
        ("66 as operand size (EVEX map 4)",
         row.group[7] == "osz" and len(_stated(row, "vex_pp")) > 1),
        ("CPU mode", len({f.p["mode"] for f in row.facts}) > 1),
        ("condition codes", row.family is not None),
        ("opcode + register", any(f.p["srm"] for f in row.facts)),
        ("LOCK (X and X_LOCK)", len({c.endswith("_LOCK") for c in classes}) > 1),
        ("REP (X and REP_X)", len(rep) > 1),
        ("REP_ class only", rep == {True}),
        ("ND", len(_stated(row, "nd")) > 1),
        ("NF", len(_stated(row, "nf")) > 1),
        ("SCC (CCMP / CTEST)", row.cc_source == "scc"),
    ]


def report_folds(model: dz_rows.Model) -> list[str]:
    out = ["FOLDS", ""]
    per_row = collections.Counter(len(r.facts) for r in model.rows)
    out.append("patterns per row: " + ", ".join(
        "%d:%d" % kv for kv in sorted(per_row.items())))
    summary: collections.Counter[str] = collections.Counter()
    for row in model.rows:
        for label, used in _folds_used(row):
            summary[label] += used
    out.append("rows using each fold:")
    out += ["  %-34s %5d" % kv for kv in summary.items()]
    out.append("  (ND counts every row whose patterns state ND=0 and ND=1; where "
               "ND adds no")
    out.append("  operand it is the ZU bit: %d rows)" % sum(
        bool(dz_rows.fold_summary(r).get("zu")) for r in model.rows))
    out += ["", "decision tables: how many rows need a property to depend on "
            "which bits", "(a property not listed is constant in every row)"]
    usage: collections.Counter[tuple[str, tuple[str, ...]]] = collections.Counter()
    distinct: collections.defaultdict[str, set[str]] = collections.defaultdict(set)
    for row in model.rows:
        for name, (variables, cases) in row.tables.items():
            kind = dz_rows.prop_kind(name)
            if kind == "class":
                continue
            distinct[kind].add(json.dumps(table_json((variables, cases)),
                                          sort_keys=True))
            if variables:
                usage[(kind, variables)] += 1
    for (kind, variables), n in sorted(usage.items()):
        out.append("  %-12s by %-22s %5d rows" % (kind, ",".join(variables), n))
    out += ["", "distinct decision tables per property (the size of the code "
            "space a later stage must encode):"]
    out += ["  %-12s %5d" % (k, len(v)) for k, v in sorted(distinct.items())]
    return out


def report_refusals(model: dz_rows.Model) -> list[str]:
    out = ["REFUSED FOLDS (%d)" % len(model.refusals), ""]
    out.append("A fold is refused when two patterns of one group (same space, "
               "map, opcode,")
    out.append("mnemonic, /digit, fixed rm, pp) differ in a property and no "
               "bit that property")
    out.append("is allowed to depend on tells them apart.  They stay in "
               "separate rows.")
    by_kind = collections.Counter(r.kind() for r in model.refusals)
    out.append("")
    out.append("by property: " + ", ".join("%s %d" % kv for kv in sorted(by_kind.items())))
    out.append("")
    for r in model.refusals:
        g = r.group
        out.append("  %s/%d/%02X %s" % (g[0], g[1], g[2], r.text()))
    return out


def _hex_list(ops: Iterable[int]) -> str:
    return " ".join("%02X" % o for o in sorted(ops))


def report_shapes(model: dz_rows.Model) -> list[str]:
    out = ["LENGTH SHAPES", ""]
    out.append("shape = ModRM (M or -) : immediate class; '!' marks a special "
               "shape.  A map is")
    out.append("uniform when every populated cell has one and the same shape "
               "in that mode group")
    out.append("(16/32-bit, 64-bit).  Per map: the shapes with their cell "
               "counts, then the cells")
    out.append("that differ from the most common shape (omitted for the "
               "legacy maps 0 and 1,")
    out.append("which need full shape rows anyway; see shapes.tsv).")
    out.append("")
    for (space, mapno), groups in model.maps.items():
        for group, slot in groups.items():
            head = "%s map %d, mode %s: %d cells, " % (
                space, mapno, group, len(slot["cells"]))
            if slot["uniform"]:
                out.append(head + "UNIFORM " + slot["dominant"])
                continue
            out.append(head + "NOT uniform: " + ", ".join(
                "%s x%d" % kv for kv in slot["counts"].most_common()))
            if (space, mapno) in (("legacy", 0), ("legacy", 1)):
                continue
            by_text: collections.OrderedDict[str, list[int]] = collections.OrderedDict()
            for op, text in slot["exceptions"]:
                by_text.setdefault(text, []).append(op)
            out += ["    %s: %s" % (t, _hex_list(o)) for t, o in by_text.items()]
    out += ["", "exception cells: the rows of the cell disagree on the shape, "
            "or the shape is special"]
    cells: collections.OrderedDict[tuple[str, int, str], dict[int, list[int]]] = \
        collections.OrderedDict()
    for (space, mapno, op), modes in model.shapes.items():
        for mode, e in modes.items():
            if e["kind"] == "uniform":
                continue
            kind = e["kind"] if e["kind"] != "slow" else \
                "slow kind %d" % model.slow[e["detail"]]
            text = kind + ": " + (e["detail"] if e["kind"] == "slow"
                                  else e["shape"].text() + ", " + e["detail"])
            cells.setdefault((space, mapno, text), collections.OrderedDict()) \
                .setdefault(op, []).append(mode)
    for (space, mapno, text), ops in cells.items():
        modes = sorted({m for ms in ops.values() for m in ms})
        out.append("  %s map %d, opcode %s, mode %s: %s" % (
            space, mapno, _hex_list(ops), "/".join(map(str, modes)), text))
    out += ["", "slow kinds (numbered in order of first use):"]
    out += ["  %d: %s" % (n, d) for d, n in model.slow.items()]
    return out


def report_decisions(model: dz_rows.Model) -> list[str]:
    out = ["MODELLING DECISIONS", ""]
    out.append("1. Feature switches (tools/overlay/vendor.dzo):")
    for name, (readme, default) in model.features.flags.items():
        out.append("     f.%-6s default %d, changed by %s" % (name, default, readme))
    for field, (kind, arg) in sorted(model.features.switch.items()):
        out.append("     XED %-15s -> %s %s" % (field, kind, arg))
    for kind, value, flag in model.features.gates:
        out.append("     gate %s %s needs f.%s = 1" % (kind, value, flag))
    out += [
        "   XED has no switch for POPCNT, for the PREFETCHh / PREFETCHW rows or",
        "   for the Intel/AMD branch-size difference, and it does not mark",
        "   82 /r, D6, F6 /1 ... as undocumented beyond its UNDOCUMENTED",
        "   attribute: the rows that DZ_F_NO_ABM, DZ_F_NO_HINTS, DZ_F_AMD and",
        "   DZ_F_DOC_ONLY still need must come from the vendor / undoc overlays.",
        "2. A fold is legal when each differing property is a function of the",
        "   bits listed for it (dz_rows.SANCTION):"]
    for kind, allowed in dz_rows.SANCTION.items():
        out.append("     %-12s %s" % (kind, ", ".join(allowed)))
    out += [
        "   every other property must be equal inside a row.",
        "3. pp is part of a row's identity outside the legacy space, except",
        "   that in EVEX map 4 'none' and 66 fold (66 is the operand size).",
        "   In the legacy space 66 / F2 / F3 are ordinary filter bits, so rows",
        "   that differ only by a raw 66 fold when the operands allow it.",
        "4. ND is EVEX.b and NF is aaa bit 2 (aaa[1:0] = 0); the CCMP / CTEST",
        "   source condition is v4 << 3 | aaa.  u and v4 are the raw P1 bit 2",
        "   and P2 bit 3.",
        "5. Immediate class of relative branches: BRDISPz outside 64-bit mode",
        "   with BRDISP32 inside is class 9; a BRDISPz that is valid in 64-bit",
        "   mode (XBEGIN) is class 3.  Class 12 (id) is XED's UIMM32.",
        "6. Clustering inside a group is greedy first-fit in XED pattern",
        "   order; the result is checked, not assumed (fold legality).",
        "7. Rows are numbered by (space, map, lowest opcode, first pattern).",
        "8. Before comparing: implicit registers are keyed by their",
        "   size-independent name (EAX / RAX / OrAX -> AX), memory components",
        "   are attached to their memory operand, flags text is lower-cased",
        "   with single spaces.",
        "9. Not carried into rows (XED bookkeeping): IFORM, UNAME, COMMENT,",
        "   DISASM hints, REAL_OPCODE (always Y), VERSION.  The AVX512_ROUND /",
        "   SAE / ONE nonterminals are implied by the operand list (checked).",
        "10. A row may cover several opcodes (16 condition codes, 8",
        "   opcode+register values) with different cubes per opcode: XCHG",
        "   90+r matches opcode 90 only with a B extension bit.",
    ]
    return out


def report_tables(T: dz_sel.Tables) -> list[str]:
    """Stages 7 to 9: assertions, formats, sizes, measured alternatives."""
    out = ["DECODE-SIDE TABLES (stages 7 to 9)", ""]
    for label, ok, note in T.checks:
        out.append("  %-4s %s%s" % ("ok" if ok else "FAIL", label,
                                    " - " + note if note else ""))
    s = T.stats
    out += ["", "rows %d (+8 error rows), duplicated rows %d" % (
        s["rows"], s["copies"])]
    out.append("cells %d: %d need no probe, %d one probe, %d two probes; "
               "widest probe key %d bits" % (
                   s["cells"], s["cells_no_probe"],
                   s["cells"] - s["cells_no_probe"] - s["cells_two_probes"],
                   s["cells_two_probes"], s["max_key_bits"]))
    out.append("shapes %d first-probe + %d second-probe, recipes %d (%d "
               "before merging), sel %d bytes (%d before overlapping)" % (
                   s["top_shapes"], s["sub_shapes"], s["recipes"],
                   s["recipes_before_merge"], s["sel_bytes"],
                   s["sel_bytes_before_overlap"]))
    out.append("root: %d (space, map) rows, %d distinct 8-entry blocks, pool "
               "%d entries" % (len(T.db.maps()), s["root_blocks"], s["root_pool"]))
    out.append("row classes %d = %d distinct attribute words x %d validity "
               "classes as used; %d validity records" % (
                   s["classes"], s["attr_words"], s["validity_classes"],
                   s["validity_records"]))
    out.append("lt rows: " + "; ".join(
        "%d %s" % (i, n) for i, n in enumerate(T.length.lt_names)))
    out.append("maps with one shape byte: " + ", ".join(
        "%s/%d %02X" % (sm[0], sm[1], v)
        for sm, v in sorted(T.length.uniform.items(),
                            key=lambda kv: (dz_rows.SPACES.index(kv[0][0]), kv[0][1]))))
    out += ["", "table sizes (bytes):"]
    sizes, length, total = dz_tabs.sizes(T)
    for name, n in sizes:
        out.append("  %-8s %-6s x %5d  %6d  %s" % (
            name, T.arrays[name][0], len(T.arrays[name][1]), n,
            "(length tier)" if name in dz_tabs.LENGTH_TIER else ""))
    detail, text, find = (sum(T.sizes[n] for n in m) for m in (T.detail, T.format, T.lookup))
    out.append("  length tier %d, length + decode %d, operands + detail %d, formatter %d, "
               "dz_mnem_find %d" % (length, total - detail - text - find, detail, text, find))
    out.append("  formatter: " + ", ".join("%s %d" % kv for kv in T.format_stats.items()))
    out.append("  operands and detail: " + ", ".join(
        "%s %d" % kv for kv in T.detail_stats.items()))
    out += ["", "bit-packed against byte-aligned (entries, bits, bytes "
            "packed, bytes aligned); row, root, rix and shp are emitted at "
            "natural width for speed:"]
    for name, n, w, p, a, best in T.packing:
        out.append("  %-5s %5d x %2d bits: packed %5d, aligned %5d -> %s is "
                   "smaller" % (name, n, w, p, a, best))
    out.append("  the class word and both validity record numbers are inline in "
               "row; sm is a plain array.")
    out.append("  validity: %d classes x 2 record numbers + %d records x 8 "
               "bytes = %d; two inline records per class would be %d" % (
                   s["validity_classes"], s["validity_records"],
                   2 * s["validity_classes"] + T.sizes["rv"], T.validity_direct))
    sh = T.share
    rw = T.logical_widths["row"]
    out += ["", "rows in more than one multi-row cell: %d (rows.json ids %s)"
            % (len(sh["shared_rows"]), " ".join(map(str, sh["shared_rows"])))]
    out.append("  rows in two DIFFERENT multi-row row lists: %d.  Every cell "
               "that shares such a row has" % len(sh["rows_in_two_lists"]))
    out.append("  the identical row list, so one consecutive run serves all "
               "of them: cost 0 bytes.")
    out.append("  measured alternatives: a private run per cell = %d copies "
               "x %d bits = %d bytes plus a canonical-id" % (
                   sh["per_cell_copies"], rw, (sh["per_cell_copies"] * rw + 7) // 8))
    out.append("  map; an indirection (row-id list per multi-row cell) = %d "
               "list entries x 12 bits = %d bytes." % (
                   sh["list_entries"], (sh["list_entries"] * 12 + 7) // 8))
    return out


def write_report(path: Path, db: dz_xed.Database, model: dz_rows.Model,
                 checks: list[tuple[str, bool, str]], clock: Clock, cached: bool,
                 tables: dz_sel.Tables | None = None) -> None:
    ok = not model.errors and not (tables and tables.errors)
    nerr = len(model.errors) + (len(tables.errors) if tables else 0)
    parts = [
        ["dizam generator report, stages 1 to 9 (decode side)",
         "result: %s" % ("OK" if ok else "FAILED (%d errors)" % nerr)],
        report_counts(db, model),
        report_proofs(model, checks),
    ] + ([report_tables(tables)] if tables else []) + [
        report_dropped(db, model),
        report_cells(model),
        report_names(model),
        report_folds(model),
        report_shapes(model),
        report_decisions(model),
        report_refusals(model),
        ["WARNINGS (%d)" % len(model.warnings), ""] + ["  " + w for w in model.warnings],
        ["TIMING", ""] + ["  %-28s %7.2f s%s" % (
            k, v, " (cached)" if cached and k == "parse XED" else "")
            for k, v in clock.laps.items()] + ["  %-28s %7.2f s" % ("total", clock.total())],
    ]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n\n".join("\n".join(p) for p in parts) + "\n")


# driver

def proof_summary(db: dz_xed.Database, model: dz_rows.Model) -> list[tuple[str, bool, str]]:
    """[(label, ok, note)] for the report and the console."""
    def failed(stage: str) -> int:
        return sum(1 for e in model.errors if e.startswith("[%s]" % stage))

    rows_of = sum(1 for _, _, row, _ in model.ledger if row is not None)
    return [
        ("stage 2: no state matches two patterns of a cell",
         not failed("disjoint patterns"), "%d kept patterns" % len(model.facts)),
        ("stage 2: no state matches two rows of a cell",
         not failed("disjoint rows"), "%d rows" % len(model.rows)),
        ("stage 4: every pattern is reproduced from its row and its bits",
         not failed("fold legality"), ""),
        ("stage 3: ledger lines equal the pattern count",
         not failed("coverage") and len(model.ledger) == len(db.patterns),
         "%d = %d in rows + %d dropped" % (len(model.ledger), rows_of,
                                           len(model.ledger) - rows_of)),
        ("stage 5: every class has a name; condition-code ids consecutive; "
         "fewer than 4,096 ids", not failed("names"),
         "%d ids" % (len(model.ids) - 1)),
        ("stage 1: every pattern token was understood", not failed("parse"), ""),
    ]


def run(args: argparse.Namespace) -> int:
    clock = Clock()
    db, cached = dz_xed.load(args.xed, args.out)
    clock("parse XED")
    parse_errors = db.errors()
    db.meta["n_overlay"] = overlay_patterns(
        db, os.path.join(args.overlay, "rows.dzo"))
    overlay_flags(db, os.path.join(args.overlay, "flags.dzo"))
    names_path = os.path.join(args.overlay, "names.dzo")
    if args.update_names:
        added = update_names(db, names_path)
        print("%s: %d classes added" % (names_path, added))
        return 0
    model = dz_rows.build(db, os.path.join(args.overlay, "vendor.dzo"),
                          names_path, clock)
    model.fail("parse", parse_errors)
    checks = proof_summary(db, model)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    data = rows_data(db, model)
    lines = shape_rows(model)
    write_coverage(out / "coverage.tsv", model)
    write_shapes(out / "shapes.tsv", lines)
    clock("write stage 1-6 outputs")
    tables: dz_sel.Tables | None = None
    spliced: bool | None = None
    if not model.errors:
        try:
            tables = dz_sel.build(dz_sel.Db(data), shapes_dict(lines),
                                  lambda label: clock("stage 7/8: " + label))
        except (dz_sel.BuildError, dz_opd.OpdError, dz_fmt.FmtError) as e:
            model.fail("stage 7", [str(e)])
    if tables is not None:
        for row in tables.db.rows:
            row.j["form"] = row.form
        try:
            text = dz_tabs.emit(tables, data["meta"])
            with open(out / "dz_tables.h", "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            dz_tabs.dump(tables, out / "tables.json", data["meta"])
            if args.header and not tables.errors:
                spliced = dz_tabs.splice(args.header, text)
                # the DZ_MN_* constants must be the ids the row table holds
                spliced |= dz_ids.splice(args.header, data["ids"], data["isa"])[0]
        except (dz_tabs.EmitError, dz_ids.IdsError) as e:
            model.fail("stage 9", [str(e)])
        clock("stage 9: emit")
    write_rows(out / "rows.json", data)
    write_report(out / "report.txt", db, model, checks, clock, cached, tables)
    print_summary(db, model, checks, clock)
    failed = bool(model.errors)
    if tables is not None:
        failed |= print_tables(tables, args.header, spliced)
    print("%.1f s; %s" % (clock.total(),
                          "FAILED" if failed else "all proofs hold"))
    return 1 if failed else 0


def print_tables(T: dz_sel.Tables, header: str | None, spliced: bool | None) -> bool:
    """Console summary of stages 7 to 9.  -> True when an assertion failed."""
    bad = [c for c in T.checks if not c[1]]
    print("stage 7-9: %d rows, %d shapes, %d recipes; %d of %d assertions hold"
          % (T.stats["rows"], T.stats["top_shapes"] + T.stats["sub_shapes"],
             T.stats["recipes"], len(T.checks) - len(bad), len(T.checks)))
    for label, _, note in bad:
        print("  FAIL %s%s" % (label, " - " + note if note else ""))
    sizes, length, total = dz_tabs.sizes(T)
    print("  tables: " + ", ".join("%s %d" % kv for kv in sizes))
    detail, text, find = (sum(T.sizes[n] for n in m) for m in (T.detail, T.format, T.lookup))
    print("  length tier %d bytes, length + decode %d bytes, operands + detail %d bytes, "
          "formatter %d bytes, dz_mnem_find %d bytes"
          % (length, total - detail - text - find, detail, text, find))
    if header:
        print("  %s: %s" % (header, "NOT spliced (assertions failed)" if bad
                            else "tables spliced" if spliced else "up to date"))
    return bool(bad)


def print_summary(db: dz_xed.Database, model: dz_rows.Model,
                  checks: list[tuple[str, bool, str]], clock: Clock) -> None:
    print("xed %s: %d patterns (+ %d from rows.dzo), %d classes" % (
        db.meta["xed_tag"], len(db.patterns) - db.meta.get("n_overlay", 0),
        db.meta.get("n_overlay", 0), len(db.classes)))
    rows = collections.Counter(_space_of_row(r) for r in model.rows)
    print("rows %d (%s), dropped patterns %d, mnemonic ids %d" % (
        len(model.rows), ", ".join("%s %d" % (s, rows[s]) for s in (
            "legacy", "vex", "evex", "evex map 4", "xop")),
        len(model.dropped), len(model.ids) - 1))
    print("refused folds %d, cells %d, slow kinds %d" % (
        len(model.refusals), len(model.shapes), len(model.slow)))
    for label, ok, note in checks:
        print("  %-4s %s%s" % ("ok" if ok else "FAIL", label,
                               " - " + note if note else ""))
    for e in model.errors[:40]:
        print("ERROR " + e)
    if len(model.errors) > 40:
        print("... %d more errors, see report.txt" % (len(model.errors) - 40))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--xed", required=True, help="Intel XED source checkout")
    ap.add_argument("--out", default="build", help="output directory")
    ap.add_argument("--overlay", default=OVERLAY, help="overlay directory")
    ap.add_argument("--update-names", action="store_true",
                    help="append missing classes to names.dzo and exit")
    ap.add_argument("--header", help="splice the tables into this dizam.h")
    args = ap.parse_args(argv)
    try:
        return run(args)
    except (dz_rows.BuildError, dz_xed.XedError) as e:
        print("dz_gen: build error: %s" % e, file=sys.stderr)
        return 1
    except OSError as e:
        print("dz_gen: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
