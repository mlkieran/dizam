#!/usr/bin/env python3
"""Stage 1 of the dizam table generator: read Intel XED's datafiles.

The module turns a XED source checkout into a list of flat pattern records,
one per PATTERN line of the decoder instruction files, with every field the
row model (dz_rows.py) needs.  It reads XED's text files as data only: nothing
from the checkout is imported or executed.  Run any program that uses this
module with ``python -I`` so the interpreter cannot pick code up from there.

What is reproduced from XED's own build (read from its sources, not run):

* File selection.  The list of ``files.cfg`` layers is the one a default
  build uses: the fixed list in ``xed_mbuild.py:_configure_libxed_extensions``
  plus every layer of ``pysrc/xed_chips_to_layers.py:CHIPS_TO_LAYER``, with
  ``add_file()``'s priority rule (a higher priority clears the list).
* State macros (``mode64``, ``W1``, ``VL512`` ...) from the "state" files.
* ``UDELETE`` (drop patterns by UNAME) and the ``VERSION`` override (per
  nonterminal and instruction class only the highest version survives).

For the pinned tag v2026.11.29 this yields 11,243 patterns in 2,038 classes.

The normaliser is strict: every token of a pattern must be consumed by a rule
below, otherwise the record carries a ``normalise_errors`` entry and
``load()`` reports it.  The field list is described in ``FIELD_DOC``.

Public entry points: ``load(xed_root, cache_dir=None)`` and ``Database``.
"""
from __future__ import annotations

import ast
import collections
import hashlib
import json
import os
import re
import sys
from collections.abc import Collection, Iterator
from pathlib import Path
from typing import Any

Record = dict[str, Any]
Files = dict[str, list[str]]
Macros = list[tuple[re.Pattern[str], str]]

CACHE_NAME = "xed_patterns.json"
CACHE_SCHEMA = 3

FIELD_DOC = """\
id            0-based index, stable for one XED tag
iclass        XED instruction class, verbatim
space         legacy | vex | evex | xop
map           legacy: 0, 1 (0F), 2 (0F 38), 3 (0F 3A), 15 (3DNow!, synthetic);
              otherwise the mmmmm value
opcode        opcode byte; with srm the low three bits are 0
srm           low three opcode bits hold a register; srm_fixed / srm_not
              restrict their value
modrm         a ModRM byte is present
mod           mem | reg | any (mod ignored) | None; mod_exact = one memory mod
reg, rm       required ModRM.reg / ModRM.rm or None; reg_range = [lo, hi]
osz66, rep    XED OSZ (66 present) and REP (0 none, 2 F2, 3 F3); rep_not
vex_pp        encoded pp field 0 none, 1 66, 2 F3, 3 F2 (VEX / EVEX / XOP)
w             REX.W or VEX/EVEX/XOP.W; w_skip_osz = written as W0 / W1
vl            128 | 256 | 512 | None; vl_fix_round for FIX_ROUND_LEN*()
mode          any | 16 | 32 | 64 | not64;  easz any | 16 | 32 | 64 | not16
asz67         0 = no 67 prefix allowed (JMPABS)
lock          required | forbidden | n/a
rex2          optional | forbidden | required | absent | n/a
rex_bits      explicit REX / REXB / REXR / REXX / REXB4 / REXR4 / REXX4
evex_b, evex_aaa, evex_z, evex_u, nd, nf, scc, apx_nt   EVEX payload
vvvv_1111, evex_vprime_1, evexr4_one                    unused-field checks
imm           none imm8 simm8 imm8_is4 imm16 imm32 simmz immv imm16_imm8
              imm8_imm8 rel8 relz rel32 abs64 moffs farptr
osz_nts       operand-size nonterminals (DF64, FORCE64, IMMUNE66 ...)
feature       XED CPU-model switches, e.g. {"LZCNT": 1}
operands      parsed operand list (name, kind, rw, vis, width, xtype, ...)
plus the classification fields copied from XED (isa_set, category, ...).
"""

BASE_LAYERS = (
    "rdrand", "glm", "sha", "xsaveopt", "xsaves", "xsavec", "clflushopt",
    "rdrand", "rdseed", "fsgsbase", "smap", "xsaveopt", "sgx", "rdpid", "pt",
    "tremont", "movdir", "waitpkg", "cldemote", "avx", "xsaveopt", "fsgsbase",
    "rdrand", "ivbavx", "hswavx", "hswbmi", "hsw", "bdw", "smap", "rdseed")

OSZ_NTS = frozenset((
    "DF64", "FORCE64", "IMMUNE66", "IGNORE66", "REFINING66", "CR_WIDTH",
    "IMMUNE66_LOOP64", "IMMUNE_REXW"))
IMM_NTS = frozenset((
    "UIMM8", "UIMM8_1", "SIMM8", "SIMMz", "UIMM16", "UIMM32", "UIMMv",
    "SE_IMM8", "BRDISP8", "BRDISP32", "BRDISP64", "BRDISPz", "MEMDISPv"))
VSIB_NTS = {
    "VMODRM_XMM": "xmm", "VMODRM_YMM": "ymm", "UISA_VMODRM_XMM": "xmm",
    "UISA_VMODRM_YMM": "ymm", "UISA_VMODRM_ZMM": "zmm"}
MISC_NTS = frozenset((
    "BRANCH_HINT", "CET_NO_TRACK", "OVERRIDE_SEG0", "OVERRIDE_SEG1",
    "REMOVE_SEGMENT"))
APX_NTS = ("EVAPX", "EVAPX_SCC_DFV")
FEATURE_FIELDS = (
    "CET", "CLDEMOTE", "IBHF", "LZCNT", "TZCNT", "MPXMODE", "MODEP5",
    "MODE_SHORT_UD0", "P4", "PREFETCHIT", "PREFETCHRST", "WBNOINVD")
REX_FIELDS = ("REX", "REXB", "REXR", "REXX", "REXB4", "REXR4", "REXX4")
IMM_KIND = {  # sorted tuple of immediate NTs in the pattern -> kind
    (): "none",
    ("UIMM8",): "imm8", ("SIMM8",): "simm8", ("SE_IMM8",): "imm8_is4",
    ("UIMM16",): "imm16", ("UIMM32",): "imm32", ("SIMMz",): "simmz",
    ("UIMMv",): "immv", ("UIMM16", "UIMM8_1"): "imm16_imm8",
    ("UIMM8", "UIMM8_1"): "imm8_imm8",
    ("SE_IMM8", "UIMM8_1"): "imm8_is4_imm8",
    ("BRDISP8",): "rel8", ("BRDISPz",): "relz", ("BRDISP32",): "rel32",
    ("BRDISP64",): "abs64", ("MEMDISPv",): "moffs",
    ("BRDISPz", "UIMM16"): "farptr",
}
VISIBILITY = {"EXPLICIT": "EXPL", "SUPPRESSED": "SUPP", "IMPLICIT": "IMPL",
              "ECOND": "ECOND"}
REG_SOURCE = (  # register-lookup NT name -> the field that selects it
    (r"^(MASK1|MASKNOT0)$", "evex.aaa"),
    (r"_SB$", "opcode.low3"), (r"_SE$", "imm8.high4"),
    (r"_R3?$", "modrm.reg"), (r"^(SEG|SEG_MOV)$", "modrm.reg"),
    (r"_B3?(_NORSP|_ALIGN2)?$", "modrm.rm"), (r"^X87$", "modrm.rm"),
    (r"_N3?(_NORSP)?$", "vvvv"),
    (r"^(O[re][A-Z]{2}|Ar[A-Z]{2}|rIP)$", "fixed"),
)
COPIED_FIELDS = ("extension", "category", "cpl", "flags", "exceptions",
                 "uname", "disasm", "disasm_intel", "disasm_attsv", "comment")


class XedError(Exception):
    """The XED checkout could not be read the way this module expects."""


# file selection

def _read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().split("\n")


def _strip_comment(line: str) -> str:
    return re.sub(r"#.*$", "", line).strip()


def _clean_lines(path: str) -> Iterator[str]:
    """The non-empty lines of a file with comments removed."""
    for line in _read_lines(path):
        line = _strip_comment(line)
        if line:
            yield line


def chips_to_layers(xed_root: str) -> dict[str, list[str]]:
    """The CHIPS_TO_LAYER literal, read with ast (the file is not imported)."""
    path = str(Path(xed_root, "pysrc", "xed_chips_to_layers.py"))
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and getattr(node.targets[0], "id", "") == "CHIPS_TO_LAYER"):
            return ast.literal_eval(node.value)
    raise XedError("CHIPS_TO_LAYER not found in " + path)


def config_files(xed_root: str) -> list[str]:
    """The files.cfg layers of a default build, in XED's order."""
    datafiles = os.path.join(xed_root, "datafiles")
    out = [os.path.normpath(os.path.join(datafiles, "files.cfg")),
           os.path.normpath(os.path.join(datafiles, "files-xregs.cfg"))]
    layers = list(BASE_LAYERS)
    for chip_layers in chips_to_layers(xed_root).values():
        layers.extend(chip_layers)
    for layer in layers:
        path = os.path.join(datafiles, *layer.strip().split("/"))
        if not layer.endswith(".cfg"):
            path = os.path.join(path, "files.cfg")
        path = os.path.normpath(path)
        if path not in out:
            out.append(path)
    return out


class _FileLists:
    """XED's generator_inputs_t.add_file(): typed file lists with priorities."""

    def __init__(self) -> None:
        self.files: collections.defaultdict[str, list[str]] = collections.defaultdict(list)
        self.priority: collections.defaultdict[str, int] = collections.defaultdict(lambda: 1)
        self.removed: collections.defaultdict[str, list[str]] = collections.defaultdict(list)

    def add(self, kind: str, path: str, priority: int) -> None:
        if self.priority[kind] > priority:
            return
        if self.priority[kind] < priority:
            self.files[kind] = []
            self.priority[kind] = priority
        if path in self.files[kind]:
            raise XedError("duplicate cfg line %s:%s" % (kind, path))
        self.files[kind].append(path)

    def result(self) -> Files:
        return {kind: [p for p in paths if p not in self.removed[kind]]
                for kind, paths in self.files.items()}


_IGNORED_CFG_COMMANDS = frozenset((
    "define", "remove-source", "add-source", "replace-source", "add-tests",
    "no-enc2-instructions"))


def resolve_files(xed_root: str) -> Files:
    """Map each XED file type ("dec-instructions", "state" ...) to its files."""
    lists = _FileLists()
    for cfg in config_files(xed_root):
        if not os.path.exists(cfg):
            raise XedError("missing cfg file " + cfg)
        here = os.path.dirname(cfg)
        for line in _clean_lines(cfg):
            words = [w.strip() for w in line.split(":")]
            _apply_cfg_line(lists, here, words, cfg, line)
    return lists.result()


def _apply_cfg_line(lists: _FileLists, here: str, words: list[str], cfg: str,
                    line: str) -> None:
    def full(name: str) -> str:
        return os.path.normpath(os.path.join(here, name))

    cmd = words[0]
    if cmd == "clear":
        lists.files[words[1]] = []
    elif cmd in _IGNORED_CFG_COMMANDS:
        pass
    elif cmd == "remove":
        lists.removed[words[1]].append(full(words[2]))
    elif cmd == "add":
        lists.add(words[1], full(words[2]),
                  int(words[3]) if len(words) > 3 else 1)
    elif len(words) in (2, 3):
        lists.add(cmd, full(words[1]), int(words[2]) if len(words) > 2 else 1)
    else:
        raise XedError("bad cfg line %s: %s" % (cfg, line))


# instruction blocks

_SLASH = re.compile(r"([a-z])/([0-9]+)")


def _expand_slashes(text: str) -> str:
    """XED shorthand: ``r/3`` means ``rrr``."""
    return _SLASH.sub(lambda m: m.group(1) * int(m.group(2)), text)


def _join_continuations(lines: list[str]) -> list[str]:
    """Join backslash-continued lines the way XED does.

    XED joins the stripped, de-commented first part with the raw next line
    and then strips comments from the result again.
    """
    out = []
    pending: str | None = None
    for raw in lines:
        if pending is None:
            line = _strip_comment(raw)
        else:
            line = _strip_comment(pending + raw)
            pending = None
        if not line:
            continue
        if line.endswith("\\"):
            pending = line[:-1]
            continue
        out.append(line)
    if pending is not None:
        out.append(pending)
    return out


def load_state_macros(paths: list[str]) -> Macros:
    """[(compiled word pattern, replacement)] from the "state" files."""
    out = []
    for path in paths:
        for line in _clean_lines(path):
            m = re.match(r"(\S+)\s+(.*)", _expand_slashes(line))
            if not m:
                raise XedError("bad state line in %s: %s" % (path, line))
            out.append((re.compile(r"\b" + m.group(1) + r"\b"),
                        m.group(2).strip()))
    return out


class _BlockReader:
    """Collects the PATTERN lines of the instruction files."""

    def __init__(self, macros: Macros, xed_root: str) -> None:
        self.macros = macros
        self.root = xed_root
        self.records: list[Record] = []
        self.udelete: set[str] = set()
        self.problems: list[str] = []
        self.nonterminal = "Unknown"   # carries over files, as in XED
        self._block: collections.defaultdict[str, list[str]] | None = None
        self._block_no = 0
        self._file: str | None = None

    def read_file(self, path: str) -> None:
        self._file = os.path.relpath(path, self.root).replace("\\", "/")
        self._block = None
        self._block_no = 0
        for line in _join_continuations(_read_lines(path)):
            self._line(_expand_slashes(line))

    def _problem(self, text: str) -> None:
        self.problems.append("%s: %s" % (self._file, text))

    def _line(self, raw: str) -> None:
        if raw.startswith("UDELETE"):
            self.udelete.add(re.match(r"UDELETE\s*:\s*(\S+)", raw).group(1))
            return
        if raw.startswith("DELETE"):
            self._problem("DELETE line (not supported): " + raw)
            return
        line = raw
        for pattern, replacement in self.macros:
            line = pattern.sub(replacement, line)
        m = re.match(r"^([A-Za-z_0-9]+)\(\)::", line)
        if m:
            self.nonterminal = m.group(1)
        elif line == "{":
            self._open()
        elif line == "}":
            self._close()
        elif self._block is None:
            self._problem("line outside a block: " + line[:60])
        elif ":" not in line:
            self._problem("no colon: " + line[:60])
        else:
            self._field(line, raw)

    def _open(self) -> None:
        if self._block is not None:
            self._problem("nested {")
        self._block = collections.defaultdict(list)
        self._block_no += 1

    def _field(self, line: str, raw: str) -> None:
        key, value = (x.strip() for x in line.split(":", 1))
        block = self._block
        if key == "PATTERN":
            block["IFORM"].append("")
            block["_src"].append(raw.split(":", 1)[1].strip())
        if key == "IFORM":
            block["IFORM"][-1] = value
        else:
            block[key].append(value)

    def _close(self) -> None:
        block, self._block = self._block, None
        if block is None:
            self._problem("stray }")
            return
        patterns, operands = block["PATTERN"], block["OPERANDS"]
        if len(patterns) != len(operands):
            self._problem("PATTERN/OPERANDS count mismatch in %s"
                          % block.get("ICLASS"))
        for i, pattern in enumerate(patterns):
            rec: Record = {"file": self._file, "nt": self.nonterminal,
                   "block": self._block_no, "sub": i, "pattern": pattern,
                   "pattern_src": block["_src"][i],
                   "operands_src": operands[i] if i < len(operands) else "",
                   "iform": block["IFORM"][i] or None}
            for key, values in block.items():
                if key in ("PATTERN", "OPERANDS", "IFORM", "_src"):
                    continue
                if len(values) == 1:
                    rec[key.lower()] = values[0]
                elif i < len(values):
                    rec[key.lower()] = values[i]
                else:
                    self._problem("field %s has %d values" % (key, len(values)))
            self.records.append(rec)


def _drop_udeleted(records: list[Record], udelete: set[str]) -> list[Record]:
    return [r for r in records if r.get("uname") not in udelete]


def _drop_old_versions(records: list[Record]) -> list[Record]:
    """XED's remove_overridden_versions(): per (nonterminal, class) keep only
    the records with the highest VERSION (no VERSION line means 0)."""
    best: collections.OrderedDict[tuple[str, str], tuple[int, list[Record]]] = \
        collections.OrderedDict()
    for r in records:
        key = (r["nt"], r["iclass"])
        version = int(r.get("version", 0))
        if key not in best or version > best[key][0]:
            best[key] = (version, [r])
        elif version == best[key][0]:
            best[key][1].append(r)
    return [r for _, group in best.values() for r in group]


def read_blocks(xed_root: str, files: Files) -> tuple[list[Record], dict[str, Any]]:
    """-> (raw records after UDELETE and VERSION, statistics dict)."""
    reader = _BlockReader(load_state_macros(files["state"]), xed_root)
    for path in files["dec-instructions"]:
        reader.read_file(path)
    kept = _drop_udeleted(reader.records, reader.udelete)
    final = _drop_old_versions(kept)
    stats = {
        "raw_patterns": len(reader.records),
        "udelete_names": sorted(reader.udelete),
        "udelete_dropped": len(reader.records) - len(kept),
        "version_dropped": len(kept) - len(final),
        "problems": reader.problems,
        "dec_instruction_files": [
            os.path.relpath(p, xed_root).replace("\\", "/")
            for p in files["dec-instructions"]],
    }
    return final, stats


# support tables (widths, element types, operand visibility)

def load_widths(paths: list[str]) -> dict[str, dict[str, Any]]:
    """width code -> {"xtype": default element type, "bits": [16, 32, 64]}."""
    out = {}
    for path in paths:
        for line in _clean_lines(path):
            code, xtype, *vals = line.split()
            bits = [int(v[:-4]) if v.endswith("bits") else int(v) * 8
                    for v in vals]
            out[code] = {"xtype": xtype, "bits": bits * 3 if len(bits) == 1 else bits}
    return out


def load_xtypes(paths: list[str]) -> set[str]:
    return {line.split()[0] for path in paths for line in _clean_lines(path)}


def load_field_visibility(paths: list[str]) -> dict[str, str]:
    """operand field name -> default visibility, from the "fields" files."""
    out = {}
    for path in paths:
        for line in _clean_lines(path):
            p = line.split()
            if len(p) >= 5 and p[1] == "SCALAR":
                out[p[0]] = VISIBILITY.get(p[4], p[4])
    return out


def load_extra_widths(paths: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """(NT name -> width code, register name -> width code)."""
    by_nt, by_reg = {}, {}
    for path in paths:
        for line in _clean_lines(path):
            p = line.split()
            if len(p) == 3 and p[0] == "nt":
                by_nt[p[1]] = p[2]
            elif len(p) == 3 and p[0] == "reg":
                by_reg[p[1]] = p[2]
    return by_nt, by_reg


class Context:
    """The support tables one XED checkout provides."""

    def __init__(self, files: Files) -> None:
        self.widths = load_widths(files["widths"])
        self.xtypes = load_xtypes(files["element-types"])
        self.field_vis = load_field_visibility(files["fields"])
        self.nt_width, self.reg_width = load_extra_widths(files["extra-widths"])


# operands

def reg_source(nt: str) -> str:
    """Which encoding field a register-lookup nonterminal reads."""
    for rx, src in REG_SOURCE:
        if re.search(rx, nt):
            return src
    return "unknown"


_OPERAND_KIND = {"MEM0": "mem", "MEM1": "mem", "AGEN": "agen", "IMM0": "imm",
                 "IMM1": "imm", "IMM2": "imm", "RELBR": "relbr",
                 "ABSBR": "absbr", "PTR": "farptr", "BASE0": "memcomp",
                 "BASE1": "memcomp", "SEG0": "memcomp", "SEG1": "memcomp",
                 "INDEX": "memcomp", "SCALE": "memcomp"}
_VALUE_KINDS = frozenset(("mem", "agen", "imm", "relbr", "absbr", "farptr"))


def _operand_suffixes(op: Record, chunks: list[str], text: str, ctx: Context) -> None:
    """Parse the ``:vis:width:xtype:TXT=...`` chunks after the access."""
    for i, c in enumerate(chunks, 2):
        if c in VISIBILITY.values() and i in (2, 3):
            op["vis"] = c
        elif c.startswith("TXT=") or re.match(r"^MULTI(SOURCE|DEST|SOURCEDEST)\d+$", c):
            op["mods"].append(c)
        elif op["width"] is None and re.match(r"^[a-z][a-z0-9]*$", c):
            op["width"] = c
        elif op["width"] is not None and c in ctx.xtypes:
            op["xtype"] = c
        else:
            raise ValueError("operand chunk %r in %r" % (c, text))
    if op["width"] is not None and op["width"] not in ctx.widths:
        raise ValueError("unknown width code %r in %r" % (op["width"], text))


def _register_operand(op: Record, rhs: str | None, text: str, ctx: Context) -> None:
    if rhs is None:
        raise ValueError("REG without value " + text)
    if rhs.endswith("()"):
        nt = rhs[:-2]
        op.update(kind="reg", reg_nt=nt, reg_src=reg_source(nt))
        if op["reg_src"] == "unknown":
            raise ValueError("register NT with unknown source: " + nt)
        implied = ctx.nt_width.get(nt)
    elif rhs.startswith("XED_REG_"):
        op.update(kind="reg_fixed", reg=rhs[8:])
        implied = ctx.reg_width.get(rhs[8:])
    else:
        raise ValueError("REG rhs " + text)
    if op["width"] is None and implied is not None:
        op["width_implied"] = implied


def _memcomp_operand(op: Record, rhs: str | None) -> None:
    op["kind"] = "memcomp"
    if rhs is None:
        return
    if rhs.endswith("()"):
        op["reg_nt"] = rhs[:-2]
    elif rhs.startswith("XED_REG_"):
        op["reg"] = rhs[8:]
    else:
        op["value"] = rhs


def parse_operand(text: str, ctx: Context) -> Record:
    """One XED operand string -> a dict (see FIELD_DOC)."""
    chunks = text.split(":")
    op: Record = {"raw": text, "name": None, "kind": None,
          "rw": chunks[1] if len(chunks) > 1 else "r",
          "vis": None, "width": None, "xtype": None, "mods": []}
    _operand_suffixes(op, chunks[2:], text, ctx)
    m = re.match(r"^([A-Z0-9_]+)(!?=)(.*)$", chunks[0])
    if m and m.group(2) == "!=":
        raise ValueError("!= operand " + text)
    name, rhs = (m.group(1), m.group(3)) if m else (chunks[0], None)
    op["name"] = name
    if op["vis"] is None:
        if name not in ctx.field_vis:
            raise ValueError("unknown operand field " + name)
        op["vis"] = ctx.field_vis[name]
    if re.match(r"^REG\d$", name):
        _register_operand(op, rhs, text, ctx)
    elif _OPERAND_KIND.get(name) == "memcomp":
        _memcomp_operand(op, rhs)
    else:
        op["kind"] = _OPERAND_KIND.get(name, "field")
        if rhs is not None and (op["kind"] in _VALUE_KINDS or op["kind"] == "field"):
            op["value"] = rhs
    return op


# pattern normalisation

def _number(text: str) -> int:
    text = text.replace("_", "")
    if text.startswith("0b"):
        return int(text[2:], 2)
    if text.startswith("0x"):
        return int(text, 16)
    return int(text)


class _Tokens:
    """The tokens of one pattern, with a record of which were consumed."""

    def __init__(self, pattern: str) -> None:
        self.hexes: list[int] = []          # literal opcode bytes
        self.partial: int | None = None     # 0bxxxx_x opcode with a register in bits 2:0
        self.nts: list[str] = []            # NAME()
        self.eq: dict[str, int] = {}        # FIELD=value
        self.ne: dict[str, list[int]] = {}  # FIELD!=value
        self.cap: dict[str, str] = {}       # FIELD[bits]
        self.errors: list[str] = []
        self._used: set[tuple[str, str]] = set()
        for tok in pattern.split():
            self._classify(tok)

    def _classify(self, tok: str) -> None:
        m = re.match(r"^0x([0-9A-Fa-f]{2})$", tok)
        if m:
            self.hexes.append(int(m.group(1), 16))
            return
        m = re.match(r"^0b([01]{4})_([01])$", tok)
        if m:
            if self.partial is not None:
                self.errors.append("second partial opcode " + tok)
            self.partial = int(m.group(1) + m.group(2), 2) << 3
            return
        m = re.match(r"^([A-Za-z0-9_]+)\(\)$", tok)
        if m:
            self.nts.append(m.group(1))
            return
        m = re.match(r"^([A-Z0-9_]+)\[([^\]]+)\]$", tok)
        if m:
            if m.group(1) in self.cap:
                self.errors.append("duplicate capture " + tok)
            self.cap[m.group(1)] = m.group(2)
            return
        m = re.match(r"^([A-Z0-9_]+)(!?=)(\S+)$", tok)
        if m:
            self._constraint(tok, *m.groups())
            return
        self.errors.append("token " + tok)

    def _constraint(self, tok: str, field: str, op: str, text: str) -> None:
        try:
            value = _number(text)
        except ValueError:
            self.errors.append("non-numeric " + tok)
            return
        if op == "!=":
            self.ne.setdefault(field, []).append(value)
        elif self.eq.setdefault(field, value) != value:
            self.errors.append("conflicting %s=" % field)

    def take_eq(self, field: str) -> int | None:
        self._used.add(("eq", field))
        return self.eq.get(field)

    def take_ne(self, field: str) -> list[int] | None:
        self._used.add(("ne", field))
        return self.ne.get(field)

    def take_cap(self, field: str) -> str | None:
        self._used.add(("cap", field))
        return self.cap.get(field)

    def take_nts(self, names: Collection[str]) -> list[str]:
        """The pattern's nonterminals among ``names``, in pattern order."""
        self._used.update(("nt", n) for n in names)
        return [n for n in self.nts if n in names]

    def take_nts_prefixed(self, prefix: str) -> list[str]:
        found = [n for n in self.nts if n.startswith(prefix)]
        self._used.update(("nt", n) for n in found)
        return found

    def leftovers(self) -> list[str]:
        out = ["unhandled %s=%s" % (f, v) for f, v in self.eq.items()
               if ("eq", f) not in self._used]
        out += ["unhandled %s!=%s" % (f, v) for f, v in self.ne.items()
                if ("ne", f) not in self._used]
        out += ["unhandled capture %s[%s]" % (f, v)
                for f, v in self.cap.items() if ("cap", f) not in self._used]
        out += ["unhandled NT %s()" % n for n in self.nts
                if ("nt", n) not in self._used]
        return out


def _legacy_opcode(t: _Tokens) -> tuple[int, int | None, list[int]]:
    """-> (map, opcode, surplus bytes) for a pattern without VEXVALID."""
    h = list(t.hexes)
    if t.partial is not None:
        if h[:1] == [0x0F]:
            return 1, t.partial, h[1:]
        return 0, t.partial, h
    if h[:2] == [0x0F, 0x0F]:                 # 3DNow!: opcode is the suffix
        if len(h) != 3:
            t.errors.append("3dnow hex count %d" % len(h))
        return 15, h[-1], h[2:-1]
    for lead, mapno in (([0x0F, 0x38], 2), ([0x0F, 0x3A], 3), ([0x0F], 1), ([], 0)):
        if h[:len(lead)] == lead:
            body = h[len(lead):]
            return mapno, (body[0] if body else None), body[1:]
    raise AssertionError("unreachable")


def _norm_opcode(t: _Tokens, n: Record) -> None:
    vexvalid = t.take_eq("VEXVALID")
    space = {None: "legacy", 1: "vex", 2: "evex", 3: "xop"}.get(vexvalid)
    if space is None:
        t.errors.append("VEXVALID=%r" % vexvalid)
        space = "?"
    mapno = t.take_eq("MAP")
    if space == "legacy":
        if mapno is not None:
            t.errors.append("MAP= in legacy pattern")
        mapno, opcode, surplus = _legacy_opcode(t)
    else:
        if mapno is None:
            t.errors.append("no MAP in vex/evex/xop pattern")
        if t.partial is not None:
            opcode, surplus = t.partial, list(t.hexes)
        else:
            opcode, surplus = (t.hexes[0] if t.hexes else None), t.hexes[1:]
    if opcode is None:
        t.errors.append("no opcode byte")
    if surplus:
        t.errors.append("extra hex bytes after opcode %r" % surplus)
    n.update(space=space, map=mapno, amd3dnow=mapno == 15 and space == "legacy",
             opcode=opcode)


def _norm_srm(t: _Tokens, n: Record) -> None:
    n["srm"] = t.partial is not None
    fixed = None
    cap = t.take_cap("SRM")
    if cap is not None:
        if t.partial is None:
            t.errors.append("SRM without partial opcode")
        if cap != "rrr":
            try:
                fixed = _number(cap)
            except ValueError:
                t.errors.append("SRM capture " + cap)
    elif t.partial is not None:
        t.errors.append("partial opcode without SRM")
    eq = t.take_eq("SRM")
    if eq is not None:
        if fixed is not None and fixed != eq:
            t.errors.append("conflicting SRM")
        fixed = eq
    n["srm_fixed"] = fixed
    n["srm_not"] = t.take_ne("SRM")


def _norm_mod(t: _Tokens, has_cap: bool) -> tuple[str | None, int | None]:
    """-> (mod, mod_exact)."""
    cap = t.take_cap("MOD")
    mod = {None: None, "mm": "any", "0b11": "reg"}.get(cap, "?")
    if mod == "?":
        t.errors.append("MOD capture " + cap)
        mod = None
    exact = None
    eq = t.take_eq("MOD")
    if eq is not None:
        if cap is None:
            t.errors.append("MOD= without MOD[]")
        if eq == 3:
            if mod in ("any", "reg"):
                mod = "reg"
        else:
            if mod == "reg":
                t.errors.append("MOD[0b11] with MOD=%d" % eq)
            mod, exact = "mem", eq
    ne = t.take_ne("MOD")
    if ne is not None:
        if ne == [3] and mod != "reg":
            mod = "mem"
        else:
            t.errors.append("MOD!= %r with mod %r" % (ne, mod))
    return (mod if has_cap else None), exact


def _norm_reg(t: _Tokens) -> tuple[int | None, list[int] | None]:
    """-> (reg, reg_range)."""
    cap = t.take_cap("REG")
    reg = rng = None
    if cap is None or cap == "rrr":
        pass
    elif re.match(r"^0b[01]{3}$", cap):
        reg = _number(cap)
    elif re.match(r"^\d-\d$", cap):
        rng = [int(cap[0]), int(cap[2])]
    else:
        t.errors.append("REG capture " + cap)
    eq = t.take_eq("REG")
    return (eq if eq is not None else reg), rng


def _norm_rm(t: _Tokens) -> int | None:
    cap = t.take_cap("RM")
    rm = None
    if cap is None or cap == "nnn":
        pass
    elif re.match(r"^0b[01]{3}$", cap):
        rm = _number(cap)
    else:
        t.errors.append("RM capture " + cap)
    eq = t.take_eq("RM")
    if eq is not None:
        if rm is not None and rm != eq:
            t.errors.append("conflicting RM")
        rm = eq
    return rm


def _norm_modrm(t: _Tokens, n: Record) -> None:
    caps = [k in t.cap for k in ("MOD", "REG", "RM")]
    has_modrm = any(caps)
    n["modrm"] = has_modrm
    n["mod"], n["mod_exact"] = _norm_mod(t, has_modrm)
    n["reg"], n["reg_range"] = _norm_reg(t)
    n["rm"] = _norm_rm(t)
    n["modrm_nt"] = bool(t.take_nts(("MODRM",)))
    vsib = [VSIB_NTS[x] for x in t.take_nts(VSIB_NTS)]
    if len(vsib) > 1:
        t.errors.append("multiple VSIB NTs")
    n["vsib"] = vsib[0] if vsib else None
    n["need_sib"] = t.take_eq("NEED_SIB") == 1
    if n["modrm_nt"] and not has_modrm:
        t.errors.append("MODRM() without modrm captures")
    if has_modrm and not all(caps):
        t.errors.append("partial modrm captures")
    if has_modrm and n["srm"]:
        t.errors.append("SRM with modrm")


def _norm_prefixes(t: _Tokens, n: Record) -> None:
    osz, rep, rep_not = t.take_eq("OSZ"), t.take_eq("REP"), t.take_ne("REP")
    vex_prefix = t.take_eq("VEX_PREFIX")
    # XED numbers VEX_PREFIX 0 none, 1 66, 2 F2, 3 F3; the encoded pp field
    # is 0 none, 1 66, 2 F3, 3 F2.
    vex_pp = {None: None, 0: 0, 1: 1, 2: 3, 3: 2}.get(vex_prefix, "?")
    if vex_pp == "?":
        t.errors.append("VEX_PREFIX value")
    if n["space"] == "legacy":
        if vex_prefix is not None:
            t.errors.append("VEX_PREFIX in legacy")
        if (rep not in (None, 0, 2, 3) or rep_not not in (None, [3])
                or osz not in (None, 0, 1)):
            t.errors.append("REP/OSZ constraint value")
        if rep is not None and rep_not is not None:
            t.errors.append("REP= with REP!=")
    elif osz is not None or rep is not None or rep_not is not None:
        t.errors.append("OSZ/REP in vex-class pattern")
    lock = t.take_eq("LOCK")
    n.update(osz66=osz, rep=rep, rep_not=rep_not, vex_pp=vex_pp,
             lock={None: "n/a", 0: "forbidden", 1: "required"}.get(lock, "?"),
             asz67=t.take_eq("ASZ"))
    if n["lock"] == "?":
        t.errors.append("LOCK value")


def _norm_sizes(t: _Tokens, n: Record) -> None:
    n["w"] = t.take_eq("REXW")
    if n["w"] not in (None, 0, 1):
        t.errors.append("REXW value")
    n["w_skip_osz"] = t.take_eq("SKIP_OSZ") == 1
    vl = t.take_eq("VL")
    n["vl"] = {None: None, 0: 128, 1: 256, 2: 512}.get(vl, "?")
    if n["vl"] == "?":
        t.errors.append("VL=%r" % vl)
    fix = t.take_nts_prefixed("FIX_ROUND_LEN")
    if len(fix) > 1:
        t.errors.append("multiple FIX_ROUND_LEN")
    n["vl_fix_round"] = int(fix[0][13:]) if fix else None
    n["mode"] = _norm_choice(t, "MODE", {0: "16", 1: "32", 2: "64"}, [2], "not64")
    n["easz"] = _norm_choice(t, "EASZ", {1: "16", 2: "32", 3: "64"}, [1], "not16")
    n["osz_nts"] = t.take_nts(OSZ_NTS)


def _norm_choice(t: _Tokens, field: str, names: dict[int, str], ne_list: list[int],
                 ne_name: str) -> str:
    """A field written as FIELD=v, as FIELD!=v (one known form), or absent."""
    eq, ne = t.take_eq(field), t.take_ne(field)
    if eq is not None and ne is None and eq in names:
        return names[eq]
    if eq is None and ne == ne_list:
        return ne_name
    if eq is None and ne is None:
        return "any"
    t.errors.append("%s constraint" % field)
    return "?"


def _norm_evex(t: _Tokens, n: Record) -> None:
    n.update(evex_b=t.take_eq("BCRC"), evex_aaa=t.take_eq("MASK"),
             evex_z=t.take_eq("ZEROING"), evex_u=t.take_eq("UBIT"),
             nd=t.take_eq("ND"), nf=t.take_eq("NF"), scc=t.take_eq("SCC"))
    apx = t.take_nts(APX_NTS)
    if len(apx) > 1:
        t.errors.append("multiple APX NTs")
    n["apx_nt"] = apx[0] if apx else None
    if n["apx_nt"] == "EVAPX_SCC_DFV":
        # XED's SCCn macro expands to SCC=n NF=(n>>2)&1 MASK=n&7: NF and MASK
        # repeat payload bits that hold the low three SCC bits.
        scc = n["scc"]
        if scc is None or n["nf"] != (scc >> 2) & 1 or n["evex_aaa"] != scc & 7:
            t.errors.append("unexpected SCC/NF/MASK combination")
    elif n["scc"] is not None:
        t.errors.append("SCC outside EVAPX_SCC_DFV")
    elif n["apx_nt"] == "EVAPX":
        if n["nf"] is None or n["evex_aaa"] not in (None, n["nf"] << 2):
            t.errors.append("EVAPX row without NF, or MASK != NF<<2")
    elif n["nd"] is not None or n["nf"] is not None:
        t.errors.append("ND/NF outside an APX nonterminal")
    n["evexr4_one"] = bool(t.take_nts(("EVEXR4_ONE",)))
    n["rounding"] = bool(t.take_nts(("AVX512_ROUND",)))
    n["sae"] = bool(t.take_nts(("SAE",)))
    esize = t.take_nts_prefixed("ESIZE_")
    nelem = t.take_nts_prefixed("NELEM_")
    if len(esize) > 1 or len(nelem) > 1:
        t.errors.append("multiple ESIZE/NELEM")
    n["disp8_esize_bits"] = int(esize[0].split("_")[1]) if esize else None
    n["disp8_tuple"] = nelem[0][6:] if nelem else None


def _norm_vvvv(t: _Tokens, n: Record) -> None:
    d210, d3, d4 = (t.take_eq(f) for f in ("VEXDEST210", "VEXDEST3", "VEXDEST4"))
    if (d210 is None) != (d3 is None):
        t.errors.append("VEXDEST210/3 not paired")
    if d210 not in (None, 7) or d3 not in (None, 1) or d4 not in (None, 0):
        t.errors.append("VEXDEST value")
    n["vvvv_1111"] = d210 == 7 and d3 == 1
    n["evex_vprime_1"] = d4 == 0


def _norm_rex(t: _Tokens, n: Record) -> None:
    bits: collections.OrderedDict[str, int] = collections.OrderedDict()
    for f in REX_FIELDS:
        v = t.take_eq(f)
        if v is not None:
            bits[f] = v
    n["rex_bits"] = bits
    rex2, norex2 = t.take_eq("REX2"), t.take_eq("NOREX2")
    if norex2 is not None:
        if norex2 != 1 or rex2 != 0:
            t.errors.append("NOREX2 value / NOREX2 without REX2=0")
        n["rex2"] = "forbidden"
    elif rex2 in (0, 1):
        n["rex2"] = ("absent", "required")[rex2]
    elif rex2 is not None:
        t.errors.append("REX2 value")
        n["rex2"] = "?"
    elif (n["space"] == "legacy" and n["map"] in (0, 1)
          and n["mode"] in ("any", "64")):
        n["rex2"] = "optional"      # as XED's own read_xed_db.py derives it
    else:
        n["rex2"] = "n/a"


def _norm_immediate(t: _Tokens, n: Record) -> None:
    nts = t.take_nts(IMM_NTS)
    kind = IMM_KIND.get(tuple(sorted(nts)))
    if kind is None:
        t.errors.append("immediate combination %r" % (nts,))
        kind = "?"
    n.update(imm=kind, imm_nts=nts,
             implicit_one=bool(t.take_nts(("ONE",))))


def _norm_misc(t: _Tokens, n: Record) -> None:
    n["misc_nts"] = t.take_nts(MISC_NTS)
    n["enc_delete"] = t.take_eq("ENC_DELETE") == 1
    n["feature"] = collections.OrderedDict(
        (f, t.eq[f]) for f in FEATURE_FIELDS if t.take_eq(f) is not None)


def normalise(pattern: str) -> tuple[Record, list[str]]:
    """Pattern text (state macros expanded) -> (field dict, error list)."""
    t = _Tokens(pattern)
    n: Record = collections.OrderedDict()
    _norm_opcode(t, n)
    _norm_srm(t, n)
    _norm_modrm(t, n)
    _norm_prefixes(t, n)
    _norm_sizes(t, n)
    _norm_evex(t, n)
    _norm_vvvv(t, n)
    _norm_rex(t, n)
    _norm_immediate(t, n)
    _norm_misc(t, n)
    return n, t.errors + t.leftovers()


def _parse_operands(text: str, ctx: Context) -> tuple[list[Record], list[str]]:
    ops: list[Record] = []
    errors: list[str] = []
    for chunk in text.split():
        try:
            ops.append(parse_operand(chunk, ctx))
        except ValueError as e:
            errors.append(str(e))
    for i, op in enumerate(ops):
        op["idx"] = i
    return ops, errors


def make_record(index: int, raw: Record, ctx: Context) -> Record:
    """One raw block record -> the flat pattern record."""
    fields, errors = normalise(raw["pattern"])
    ops, op_errors = _parse_operands(raw["operands_src"], ctx)
    rec: Record = collections.OrderedDict(id=index, iclass=raw["iclass"],
                                  iform=raw["iform"])
    rec.update(fields)
    rec["operands"] = ops
    rec["isa_set"] = raw.get("isa_set") or raw.get("extension")
    for key in COPIED_FIELDS:
        rec[key] = raw.get(key)
    rec["attributes"] = sorted((raw.get("attributes") or "").upper().split())
    rec["real_opcode"] = raw.get("real_opcode", "Y")
    rec["version"] = int(raw["version"]) if "version" in raw else None
    for key in ("nt", "file", "block", "sub", "pattern", "pattern_src",
                "operands_src"):
        rec[key] = raw[key]
    rec["normalise_errors"] = errors + op_errors
    return rec


# database and cache

class Database:
    """The parsed patterns of one XED checkout."""

    def __init__(self, meta: dict[str, Any], widths: dict[str, dict[str, Any]],
                 patterns: list[Record]) -> None:
        self.meta = meta
        self.widths = widths
        self.patterns = patterns

    @property
    def classes(self) -> list[str]:
        return sorted({p["iclass"] for p in self.patterns})

    def errors(self) -> list[str]:
        """Every reason the parse is not clean (empty when it is)."""
        out = list(self.meta["stage1"]["problems"])
        for p in self.patterns:
            for e in p["normalise_errors"]:
                out.append("pattern %d %s: %s" % (p["id"], p["iclass"], e))
        return out

    def to_json(self) -> dict[str, Any]:
        return {"meta": self.meta, "widths": self.widths,
                "patterns": self.patterns}


def parse(xed_root: str) -> tuple[Database, Files]:
    """Parse a XED checkout (no cache)."""
    files = resolve_files(xed_root)
    raw, stats = read_blocks(xed_root, files)
    ctx = Context(files)
    patterns = [make_record(i, r, ctx) for i, r in enumerate(raw)]
    with open(Path(xed_root, "VERSION"), encoding="utf-8") as f:
        tag = f.read().strip()
    meta = collections.OrderedDict(
        source="Intel XED datafiles (github.com/intelxed/xed), Apache-2.0",
        xed_tag=tag, n_patterns=len(patterns),
        n_classes=len({p["iclass"] for p in patterns}), stage1=stats)
    return Database(meta, ctx.widths, patterns), files


def _fingerprint(xed_root: str, files: Files) -> str:
    """A key that changes when this module or any input file changes."""
    h = hashlib.sha256()
    h.update(b"schema %d\n" % CACHE_SCHEMA)
    with open(os.path.abspath(__file__), "rb") as f:
        h.update(f.read())
    inputs = sorted({p for paths in files.values() for p in paths})
    inputs += config_files(xed_root)
    for path in inputs:
        if os.path.exists(path):
            st = os.stat(path)
            rel = os.path.relpath(path, xed_root).replace("\\", "/")
            h.update(("%s %d %d\n" % (rel, st.st_size, st.st_mtime_ns)).encode())
    return h.hexdigest()


def load(xed_root: str, cache_dir: str | None = None) -> tuple[Database, bool]:
    """Parse ``xed_root``, using ``cache_dir/xed_patterns.json`` when valid.

    Returns (Database, from_cache).  The cache key covers this module's
    source and the name, size and mtime of every input file.
    """
    files = resolve_files(xed_root)
    key = _fingerprint(xed_root, files)
    cache = Path(cache_dir, CACHE_NAME) if cache_dir else None
    if cache and cache.exists():
        with open(cache, encoding="utf-8") as f:
            data = json.load(f, object_pairs_hook=collections.OrderedDict)
        if data.get("fingerprint") == key:
            return Database(data["meta"], data["widths"], data["patterns"]), True
    db, _ = parse(xed_root)
    if cache:
        cache.parent.mkdir(parents=True, exist_ok=True)
        blob = db.to_json()
        blob["fingerprint"] = key
        with open(cache, "w", encoding="utf-8", newline="\n") as f:
            json.dump(blob, f)
    return db, False


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3):
        print("usage: python -I dz_xed.py <xed checkout> [cache dir]")
        return 2
    try:
        db, cached = load(argv[1], argv[2] if len(argv) > 2 else None)
    except (XedError, OSError) as e:
        print("dz_xed: %s" % e, file=sys.stderr)
        return 1
    errors = db.errors()
    print("xed %s: %d patterns, %d classes, %d errors%s"
          % (db.meta["xed_tag"], len(db.patterns), len(db.classes),
             len(errors), " (cached)" if cached else ""))
    for e in errors[:20]:
        print("  " + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
