#!/usr/bin/env python3
"""dizam table generator, front half (PLAN.md section 6, stages 1 to 6).

    python -I tools/dz_gen.py --xed <XED checkout> --out build/

reads Intel XED's datafiles (stage 1, dz_xed.py), builds the row model
(stages 2 to 6, dz_rows.py) and writes into the output directory:

    rows.json      the row table with every field (schema below)
    coverage.tsv   one line per XED pattern: its row, or "dropped" + reason
    shapes.tsv     one line per (cell, mode): length shape and its kind
    report.txt     counts, proofs, refused folds, shape exceptions, timing
    xed_patterns.json   the stage-1 cache

The exit status is 0 only when every proof and assertion holds.  Stages 7 to
9 (selector, C tables, splice into dizam.h) are not part of this tool yet.

``--update-names`` appends XED classes that are missing from
tools/overlay/names.dzo, with the default id and printed text, and exits;
review the added lines by hand.

rows.json
---------
{"meta": {...}, "ids": [mnemonic id names, index = id], "texts": [...],
 "rows": [row, ...]}
row: id, space, map, mnemonic (id name; for a condition-code row the name of
condition 0), cc (null, or family / source "opcode" | "scc" / the 16 id
names), match ([{opcodes, cubes}]: the row matches a state when the opcode
is listed and one cube accepts the state; a cube maps a variable to the
values it accepts and leaves unconstrained variables out; variables are
described in dz_rows.py), fold (summary of what was folded), shape (ModRM
presence, immediate class per CPU mode), slots (operand template: key and
the decision tables acc / vis / family / desc), props (decision tables of
the other properties) and patterns (the XED pattern ids).
A decision table is {"is": value} or {"by": [variables], "cases": [[cube,
value], ...]}: the value is that of the case whose cube accepts the state.
"""
import argparse
import collections
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dz_rows   # noqa: E402
import dz_xed    # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OVERLAY = os.path.join(HERE, "overlay")


class Clock:
    """Wall-clock time per stage."""

    def __init__(self):
        self.laps = collections.OrderedDict()
        self._last = self._start = time.perf_counter()

    def __call__(self, label):
        now = time.perf_counter()
        self.laps[label] = now - self._last
        self._last = now

    def total(self):
        return time.perf_counter() - self._start


# --------------------------------------------------------------------------
# names.dzo maintenance
# --------------------------------------------------------------------------

def default_text(idname):
    """Printed text when names.dzo does not say otherwise: the id in lower
    case without a XED disambiguation suffix (MOVSD_XMM -> movsd)."""
    return idname.lower().split("_")[0]


def update_names(db, path):
    """Append the classes names.dzo lacks.  -> number of lines added."""
    known = {}
    if os.path.exists(path):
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


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def _plain(value):
    """Tuples and frozensets -> lists, for JSON."""
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value


def cube_json(cube):
    return collections.OrderedDict((v, sorted(cube[v])) for v in sorted(cube))


def table_json(table):
    variables, cases = table
    if not variables:
        return {"is": _plain(cases[0][1])}
    return {"by": list(variables),
            "cases": [[cube_json(c), _plain(v)] for c, v in cases]}


def match_json(row):
    groups = collections.OrderedDict()
    for op, cubes in row.match.items():
        key = json.dumps([cube_json(c) for c in cubes])
        groups.setdefault(key, []).append(op)
    return [{"opcodes": ops, "cubes": json.loads(key)}
            for key, ops in groups.items()]


def shape_json(row):
    classes = collections.OrderedDict()
    for mode in dz_rows.MODES:
        got = sorted({dz_rows.imm_class(f, mode) for f in row.facts
                      if mode in dz_rows._modes_of(f.cube)})
        if got:
            classes[str(mode)] = got[0] if len(got) == 1 else got
    return {"modrm": row.value("modrm"), "imm_class": classes}


def row_json(row, model):
    out = collections.OrderedDict(id=row.id, space=row.space, map=row.map,
                                  mnemonic=row.mnemonic)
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


def write_rows(path, db, model):
    meta = collections.OrderedDict(
        xed_tag=db.meta["xed_tag"], patterns=len(db.patterns),
        classes=len(db.classes), rows=len(model.rows),
        features=model.features.defaults(),
        variables={s: {v: sorted(vals) for v, vals in
                       dz_rows.space_domain(s, model.features).items()}
                   for s in dz_rows.SPACES})
    texts = [""] + [model.names.text_of[n] for n in model.ids[1:]]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write('{"meta": %s,\n"ids": %s,\n"texts": %s,\n"rows": [\n'
                % (json.dumps(meta), json.dumps(model.ids), json.dumps(texts)))
        f.write(",\n".join(json.dumps(row_json(r, model)) for r in model.rows))
        f.write("\n]}\n")


def write_coverage(path, model):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("pattern\tclass\trow\treason\n")
        for pid, iclass, row, reason in model.ledger:
            f.write("%d\t%s\t%s\t%s\n" % (
                pid, iclass, "dropped" if row is None else row, reason))


def write_shapes(path, model):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("space\tmap\topcode\tmode\tkind\tmodrm\timm_class\tslow_kind"
                "\trows\tdetail\n")
        for (space, mapno, op), modes in model.shapes.items():
            for mode, e in modes.items():
                shape = e["shape"]
                slow = model.slow.get(e["detail"], "") if e["kind"] == "slow" else ""
                f.write("%s\t%d\t%02X\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n" % (
                    space, mapno, op, mode, e["kind"],
                    "" if shape is None else int(shape.modrm),
                    "" if shape is None else shape.imm, slow,
                    ",".join(map(str, e["rows"])), e["detail"]))


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def _space_of_row(row):
    return "evex map 4" if (row.space, row.map) == ("evex", 4) else row.space


def _space_of_pattern(p):
    return "evex map 4" if (p["space"], p["map"]) == ("evex", 4) else p["space"]


def report_counts(db, model):
    out = ["COUNTS", ""]
    s1 = db.meta["stage1"]
    out.append("XED tag %s: %d raw PATTERN lines, %d removed by UDELETE, %d by "
               "VERSION override" % (db.meta["xed_tag"], s1["raw_patterns"],
                                     s1["udelete_dropped"], s1["version_dropped"]))
    out.append("patterns %d, classes %d, kept %d, dropped %d, rows %d, "
               "mnemonic ids %d (plus INVALID = 0)"
               % (len(db.patterns), len(db.classes), len(model.facts),
                  len(model.dropped), len(model.rows), len(model.ids) - 1))
    pats, classes, rows = (collections.Counter(), collections.defaultdict(set),
                           collections.Counter())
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


def report_dropped(db, model):
    out = ["DROPPED PATTERNS (%d)" % len(model.dropped), ""]
    for pid, reason in model.dropped:
        p = db.patterns[pid]
        out.append("  %5d %-10s %s  [%s]" % (pid, p["iclass"], reason, p["pattern"]))
    return out


def report_proofs(model, checks):
    out = ["PROOFS AND ASSERTIONS", ""]
    for label, ok, note in checks:
        out.append("  %-4s %s%s" % ("ok" if ok else "FAIL", label,
                                    " - " + note if note else ""))
    if model.errors:
        out += ["", "  failures:"]
        out += ["  " + e for e in model.errors]
    return out


def report_cells(model):
    cells = model.cells()
    kinds = collections.Counter()
    sizes = collections.Counter()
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
    multi = collections.Counter()
    for cell, rows in cells.items():
        if len(rows) > 1:
            for row in rows:
                multi[row.id] += 1
    shared = sorted(i for i, n in multi.items() if n > 1)
    out.append("rows that sit in more than one multi-row cell: %d%s"
               % (len(shared), "" if not shared else " (" + ", ".join(
                   model.rows[i].label() for i in shared[:12]) + ")"))
    return out


def report_names(model):
    texts = [model.names.text_of[n] for n in model.ids[1:]]
    out = ["MNEMONICS", ""]
    out.append("ids: %d (1..%d; 0 is INVALID); distinct printed texts: %d; "
               "longest text %d characters"
               % (len(texts), len(texts), len(set(texts)), max(map(len, texts))))
    for family, codes in dz_rows.CC_FAMILIES.items():
        first = model.ids.index(family + codes[0])
        out.append("  %-7s ids %4d..%4d  %s" % (family + "cc", first, first + 15,
                                               " ".join(model.ids[first:first + 16])))
    shared = collections.defaultdict(list)
    for n in model.ids[1:]:
        shared[model.names.text_of[n]].append(n)
    out.append("ids that share a printed text: " + "; ".join(
        "%s = %s" % (t, " ".join(v)) for t, v in sorted(shared.items())
        if len(v) > 1))
    return out


def _stated(row, field):
    """The distinct values the row's patterns state for a pattern field."""
    return {f.p[field] for f in row.facts if f.p[field] is not None}


def _folds_used(row):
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


def report_folds(model):
    out = ["FOLDS", ""]
    per_row = collections.Counter(len(r.facts) for r in model.rows)
    out.append("patterns per row: " + ", ".join(
        "%d:%d" % kv for kv in sorted(per_row.items())))
    summary = collections.Counter()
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
    usage = collections.Counter()
    distinct = collections.defaultdict(set)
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


def report_refusals(model):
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


def _hex_list(ops):
    return " ".join("%02X" % o for o in sorted(ops))


def report_shapes(model):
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
            by_text = collections.OrderedDict()
            for op, text in slot["exceptions"]:
                by_text.setdefault(text, []).append(op)
            out += ["    %s: %s" % (t, _hex_list(o)) for t, o in by_text.items()]
    out += ["", "exception cells: the rows of the cell disagree on the shape, "
            "or the shape is special"]
    cells = collections.OrderedDict()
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


def report_decisions(model):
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


def write_report(path, db, model, checks, clock, cached):
    parts = [
        ["dizam generator report, stages 1 to 6",
         "result: %s" % ("OK" if not model.errors else
                         "FAILED (%d errors)" % len(model.errors))],
        report_counts(db, model),
        report_proofs(model, checks),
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


# --------------------------------------------------------------------------
# driver
# --------------------------------------------------------------------------

def proof_summary(db, model):
    """[(label, ok, note)] for the report and the console."""
    def failed(stage):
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


def run(args):
    clock = Clock()
    db, cached = dz_xed.load(args.xed, args.out)
    clock("parse XED")
    parse_errors = db.errors()
    names_path = os.path.join(args.overlay, "names.dzo")
    if args.update_names:
        added = update_names(db, names_path)
        print("%s: %d classes added" % (names_path, added))
        return 0
    model = dz_rows.build(db, os.path.join(args.overlay, "vendor.dzo"),
                          names_path, clock)
    model.fail("parse", parse_errors)
    checks = proof_summary(db, model)
    os.makedirs(args.out, exist_ok=True)
    write_rows(os.path.join(args.out, "rows.json"), db, model)
    write_coverage(os.path.join(args.out, "coverage.tsv"), model)
    write_shapes(os.path.join(args.out, "shapes.tsv"), model)
    clock("write outputs")
    write_report(os.path.join(args.out, "report.txt"), db, model, checks,
                 clock, cached)
    print_summary(db, model, checks, clock)
    return 1 if model.errors else 0


def print_summary(db, model, checks, clock):
    print("xed %s: %d patterns, %d classes" % (
        db.meta["xed_tag"], len(db.patterns), len(db.classes)))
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
    print("%.1f s; %s" % (clock.total(),
                          "FAILED" if model.errors else "all proofs hold"))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--xed", required=True, help="Intel XED source checkout")
    ap.add_argument("--out", default="build", help="output directory")
    ap.add_argument("--overlay", default=OVERLAY, help="overlay directory")
    ap.add_argument("--update-names", action="store_true",
                    help="append missing classes to names.dzo and exit")
    args = ap.parse_args(argv)
    try:
        return run(args)
    except (dz_rows.BuildError, dz_xed.XedError) as e:
        print("dz_gen: build error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
