#!/usr/bin/env python3
"""Test vectors for dz_format and the name functions (tests/fmt_test.c).

    python -I tests/ops_vectors.py            (the encodings come from there)
    python -I tests/fmt_vectors.py [--rows build/rows.json] [--xed build/xed_patterns.json]
                                   [--from build/ops_vectors] [--out build/fmt_vectors]

Every encoding of ops_vectors.py, which covers each reachable (row, mode)
pair, gets the text the README promises, at a random address: once with
DZ_FMT_INTEL and once with a random set of options.  The encodings of its
group "rows" are also tried behind each of ``PREFIXES``.

Where the expected text comes from
----------------------------------
The operands are those of ``ops_vectors.Expect``: XED's pattern data and the
reference model.  Names come from rows.json (tools/overlay/names.dzo) and the
register list of ops_oracle.py.  The rules of the text are restated here from
README.md section 7 in plain Python; nothing of tools/dz_fmt.py or of the
emitted tables is used.  In particular:

- a memory operand needs a size keyword when the register operand next to it
  has another size (or there is none),
  or when the encodings of this run show the same mnemonic and registers with
  another memory size (``Sizes``);
- the operand size of PUSH imm, RET, near branches, ... is written when it
  differs from that of the same bytes without 66 and REX.W.

Files: text.bin (record format in tests/fmt_test.c), names.txt and regs.txt
("id text" per line).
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
sys.path.insert(0, str(HERE))
import ops_oracle    # noqa: E402
import ops_vectors   # noqa: E402
from ops_vectors import OP_FAR, OP_IMM, OP_MEM, OP_REG, OP_REL, Insn, bit  # noqa: E402

GROUPS = ("rows", "regs", "mem", "wide", "edge", "sdm")
F_UPPER, F_RELADDR, F_SIZES = 2, 4, 8
KEYWORD = {1: "byte", 2: "word", 4: "dword", 8: "qword", 10: "tword", 16: "oword",
           32: "yword", 64: "zword"}
OSZ_WORD = {1: "word", 2: "dword", 3: "qword"}
SEGS = ("es", "cs", "ss", "ds", "fs", "gs")
ROUND = ("{rn-sae}", "{rd-sae}", "{ru-sae}", "{rz-sae}")
# memory that is a segment:offset or descriptor-table pair, or two bounds
PAIRS = frozenset("LDS LES LSS LFS LGS LGDT LIDT SGDT SIDT BOUND".split())
# the operand size shows in no operand of these, except in the forms that
# ``Text.__call__`` excludes
OSZ_HIDDEN = re.compile(r"(PUSH|POP|CALL|JMP|CALL_FAR|JMP_FAR|XBEGIN|ENTER|LEAVE|RET|RET_FAR|"
                        r"LGDT|LIDT|SYSEXIT|SYSRET|SYSRET64|LOOPN?E?|JR?E?CXZ|"
                        r"JN?[OBZSPL]|JN?BE|JN?LE|FLDENV|FNSTENV|FRSTOR|FNSAVE|"
                        r"PCMPESTR[IM]64|PCMPISTRI64)$")
SHOWS_OSZ = ("PUSH", "POP", "CALL", "JMP", "CALL_FAR", "JMP_FAR")     # with memory
STRINGS = re.compile(r"(INS|OUTS|MOVS|CMPS|LODS|STOS|SCAS)[BWDQ]$")

Sizes = dict[Any, set[int]]


def reg_names() -> dict[int, str]:
    """Register id -> text: the names of ops_oracle.py, st0 for st(0)."""
    out: dict[int, str] = {}
    for name, rid in ops_oracle.REGS.items():
        m = re.fullmatch(r"st\((\d)\)", name)
        if m:
            name = "st" + m.group(1)
        if name in ("st", "rip", "eip") or name.startswith("db"):
            continue
        out[rid] = name
    seg, ip = ops_oracle.CLASS["SEG"] << 8, ops_oracle.CLASS["IP"] << 8
    out.update({seg | 6: "segr6", seg | 7: "segr7", ip: "rip", ip | 1: "eip", ip | 2: "ip"})
    return out


REG = reg_names()


def signature(mnem: str, x: Insn, ops: list[tuple[int, ...]]) -> Any:
    """What a reader sees of the operands except the memory size."""
    seen: list[Any] = []
    for kind, size, _, _, reg, _, _ in ops:
        if kind == OP_REG:
            cls = reg >> 8
            seen.append(("reg", 1 if cls == 2 else cls, size))
        else:
            seen.append(kind)
    if mnem in ("SHL", "SHR", "SAR", "ROL", "ROR", "RCL", "RCR") and ops and \
            ops[-1][0] == OP_REG and x.opcode in (0xD2, 0xD3):
        seen[-1] = "cl"
    return x.szs >> 6, tuple(seen)


def near_size(ops: list[tuple[int, ...]]) -> int:
    """Size of the register operand next to the memory operand: the one in
    front of it, or behind it when memory comes first.  0 without one."""
    at = [o[0] for o in ops].index(OP_MEM)
    near = ops[at - 1:at] if at else ops[1:2]
    return near[0][1] if near and near[0][0] == OP_REG else 0


class Text:
    """The text of one instruction."""

    def __init__(self, db: dict[str, Any], sizes: Sizes) -> None:
        self.ids, self.texts = db["ids"], db["texts"]
        self.sizes = sizes

    def __call__(self, p: ops_vectors.Pattern, x: Insn, ops: list[tuple[int, ...]], ok: int,
                 bare_osz: int, addr: int, fmt: int) -> str:
        mnem = self.ids[x.mnem]
        up = str.upper if fmt & F_UPPER else str
        osz = x.szs & 3
        shown = any(o[0] == OP_REG and 3 <= o[4] >> 8 <= 5 or
                    o[0] == OP_MEM and mnem in SHOWS_OSZ for o in ops)
        okw = osz if OSZ_HIDDEN.match(mnem) and osz != bare_osz and not shown else 0
        if osz == 3 and any(o[0] in (OP_MEM, OP_REL) for o in ops):
            okw = 0                            # REX.W means nothing to these
        with_op = okw if ops and (ops[0][0] in (OP_REL, OP_FAR) or
                                  mnem == "PUSH" and ops[0][0] == OP_IMM) else 0
        out = self._prefixes(p, x, mnem, ok, okw if not with_op else 0, ops, up)
        out += up(self.texts[x.mnem])
        if p["apx_nt"] == "EVAPX_SCC_DFV":
            v = ~(x.ext >> 19) & 15
            out += " {dfv=%s}" % ",".join(
                n for i, n in enumerate(("of", "sf", "zf", "cf")) if v >> 3 - i & 1)
        words = []
        for i, op in enumerate(ops):
            if op[0] == OP_REG:
                word = up(REG[op[4]])
            elif op[0] == OP_MEM:
                word = self._mem(p, x, mnem, ops, op, addr, fmt, up)
            else:
                word = (OSZ_WORD[with_op] + " " if with_op else "") + \
                    self._number(x, ops, op, addr, fmt)
            if not i and any(o.get("reg_src") == "evex.aaa" for o in p["operands"]) and \
                    x.ext >> 24 & 7:
                word += "{k%d}" % (x.ext >> 24 & 7) + "{z}" * (x.ext >> 31)
            words.append(word)
        if p["space"] == "evex" and bit(x.ext, 28) and not x.flags & 4 and \
                (p["rounding"] or p["sae"]):
            at = next((i for i, o in enumerate(ops) if o[0] == OP_IMM), len(ops))
            if mnem in ("VCVTUSI2SS", "VCVTUSI2SD"):
                at = 2                         # where NASM wants it for these two
            words.insert(at, ROUND[x.ext >> 29 & 3] if p["rounding"] else "{sae}")
        return out + (" " + ", ".join(words) if words else "")

    def _prefixes(self, p: ops_vectors.Pattern, x: Insn, mnem: str, ok: int, okw: int,
                  ops: list[tuple[int, ...]], up: Any) -> str:
        out = []
        f3, f2, lock = x.pfx & 8, x.pfx & 16, x.pfx & 4
        if STRINGS.match(mnem) or p["iclass"].startswith("REP_"):
            both = mnem.startswith(("CMPS", "SCAS")) and STRINGS.match(mnem)
            if f3 or f2:
                out.append("repne" if f2 else "repe" if both else "rep")
        elif (f3 or f2) and x.pfx & ok & 24:
            if "MPX_PREFIX_ABLE" in p["attributes"]:
                out.append("bnd")
            elif lock or mnem in ("XCHG", "MOV"):
                out.append("xacquire" if f2 else "xrelease")
        if lock:
            out.append("lock")
        hints = x.pfx & ok & 0x6000
        jcc = "BRANCH_HINT" in p["misc_nts"]
        if hints and not jcc:
            out.append("notrack")
        out = [up(w) for w in out]
        if hints and jcc:
            out.append("{pt}" if hints & 0x4000 else "{pn}")
        if x.pfx & ok & 2 and x.base > 31 and x.index > 31:
            out.append(up("a%d" % (8 << (x.szs >> 2 & 3))))
        if okw:
            out.append(up("o%d" % (8 << okw)))
        if x.pfx & ok & 0xE0 and not any(o[0] == OP_MEM for o in ops):
            out.append(up(SEGS[(x.pfx >> 5 & 7) - 1]))
        if p["nf"] == 1 and "APX_NF" in p["attributes"]:
            out.append("{nf}")
        if p["nd"] == 1 and "ZU" in p["iform"] and (mnem == "IMUL" or p["mod"] == "reg"):
            out.append("{zu}")
        return "".join(w + " " for w in out)

    def _mem(self, p: ops_vectors.Pattern, x: Insn, mnem: str, ops: list[tuple[int, ...]],
             op: tuple[int, ...], addr: int, fmt: int, up: Any) -> str:
        _, size, _, attr, base, index, disp = op
        bcst = attr & 0x20
        show = size != near_size(ops) or (x.form, "open") in self.sizes
        if bcst or mnem == "CMPSD_XMM" or mnem == "VCMPSS" and p["space"] == "vex":
            show = False                       # {1toN} says it; NASM rejects the size
        if fmt & F_SIZES:
            show = True
        word = ""
        if mnem in ("CALL_FAR", "JMP_FAR"):
            word = "far " + KEYWORD[size - 2] + " "
        elif show and mnem not in PAIRS and size in KEYWORD:
            word = KEYWORD[size] + " "
        asz = 8 << (x.szs >> 2 & 3)
        seg = attr >> 2 & 7
        inner = up(SEGS[seg - 1]) + ":" if seg else ""
        if x.base == 0xFE:
            inner += "rel %#x" % ((addr + x.len + x.disp) % (1 << asz))
        elif not base and not index:
            moffs = p["imm"] == "moffs"
            inner += "qword " * (moffs and asz == 64) + "%#x" % (disp % (1 << asz))
        else:
            inner += up(REG[base]) if base else ""
            if index:
                scale = 1 << (attr & 3)
                inner += ("+" if base else "") + up(REG[index]) + \
                    ("*%d" % scale if scale > 1 or not base else "")
            if disp:
                inner += "%s%#x" % ("-" if disp < 0 else "+", abs(disp))
        return word + "[" + inner + "]" + (self._bcst(p, x, size) if bcst else "")

    @staticmethod
    def _bcst(p: ops_vectors.Pattern, x: Insn, size: int) -> str:
        share = {"FULL": 1, "HALF": 2, "QUARTER": 4}[p["disp8_tuple"]]
        return "{1to%d}" % ((128 << (x.szs >> 4 & 3)) // 8 // share // size)

    @staticmethod
    def _number(x: Insn, ops: list[tuple[int, ...]], op: tuple[int, ...], addr: int,
                fmt: int) -> str:
        kind, size, _, _, _, _, value = op
        if kind == OP_FAR:
            return "%#x:%#x" % (value >> 32 & 0xFFFF, value & 0xFFFFFFFF)
        if kind == OP_REL:
            if fmt & F_RELADDR:
                return "$%s%#x" % ("-" if value < 0 else "+", abs(value))
            return "%#x" % ops_vectors.Expect.target(ops_vectors._EXPECT.pattern(x), x, addr)
        width = ops[0][1] if ops[0][0] in (OP_REG, OP_MEM) else 1 << (x.szs & 3)
        if value < 0 and size < width:
            return "-%#x" % -value
        return "%#x" % (value % (1 << 8 * size))


# workers

_TEXT: Text | None = None


def _init(rows: str, xed: str, sizes: Sizes) -> None:
    global _TEXT
    ops_vectors._init(rows, xed)
    with open(rows, encoding="utf-8") as f:
        _TEXT = Text(json.load(f), sizes)


PREFIXES = tuple(bytes.fromhex(t) for t in
                 "f0 f2 f3 f2f0 f3f0 2e 3e 64 67 66 673e f367 f264".split())


def _prefixed(items: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    """The encodings behind each of ``PREFIXES``, where the row stays."""
    out = []
    for word, code in items:
        x = ops_vectors._decode(code, word)
        for pre in PREFIXES:
            new = pre + code
            y = ops_vectors._decode(new + bytes(8), word)
            if y is not None and y.form == x.form and y.len == len(new) <= 15:
                out.append((word, new))
    return out


def _facts(word: int, code: bytes) -> tuple[Any, Insn, list[tuple[int, ...]]]:
    x = ops_vectors._decode(code, word)
    if x is None:
        raise ops_vectors.VectorError("%s mode %#x does not decode" % (code.hex(), word))
    p = ops_vectors._EXPECT.pattern(x)
    return p, x, ops_vectors._EXPECT.ops(p, x)


def _gather(items: list[tuple[int, bytes]]) -> list[tuple[Any, int, int, bool]]:
    """First pass: (mnemonic text and operands, memory size, form, whether the
    register next to it has that size) of every memory form without broadcast."""
    out = set()
    for word, code in items:
        _, x, ops = _facts(word, code)
        mem = [o for o in ops if o[0] == OP_MEM]
        if mem and mem[0][1] and not mem[0][3] & 0x20:
            name = _TEXT.ids[x.mnem]
            out.add(((_TEXT.texts[x.mnem],) + signature(name, x, ops), mem[0][1], x.form,
                     near_size(ops) == mem[0][1]))
    return list(out)


def _bare_osz(word: int, code: bytes, x: Insn) -> int:
    """Operand size of the same bytes without 66 and REX.W / REX2.W; without
    REX.W alone where 66 is part of the opcode."""
    for drop66 in (True, False):
        y = ops_vectors._decode(_bare(code, x, drop66) + bytes(8), word)
        if y is not None and (drop66 or y.szs & 3 != 3):
            return y.szs & 3
    return x.szs & 3


def _bare(code: bytes, x: Insn, drop66: bool) -> bytes:
    body = bytearray(code[:x.len])
    at = 0
    end = x.opc_off
    while at < end:
        b = body[at]
        if b == 0x66 and drop66:
            del body[at]
            end -= 1
            continue
        if x.szs >> 6 == 2 and x.pfx & 0x100 and b & 0xF0 == 0x40:
            body[at] &= 0xF7
        if x.pfx & 0x200 and b == 0xD5:
            body[at + 1] &= 0xF7
            break
        if x.enc >> 4:
            break
        at += 1
        if b == 0x0F:
            break
    return bytes(body)


def _write(task: tuple[int, list[tuple[int, bytes]]]) -> tuple[int, bytes, int, list[str]]:
    part, items = task
    rng = random.Random("fmt %d" % part)
    out, bad, longest = [], [], 0
    for word, code in items:
        try:
            p, x, ops = _facts(word, code)
            ok = ops_vectors._EXPECT._prefixes(p, x)
            bare = _bare_osz(word, code, x)
            for fmt in (0, rng.randrange(1, 8) << 1):
                addr = rng.choice(ops_vectors.ADDRS)
                text = _TEXT(p, x, ops, ok, bare, addr, fmt).encode("ascii")
                longest = max(longest, len(text))
                out.append(struct.pack("<IBBHQ", word, len(code), len(text), fmt, addr) +
                           code + text)
        except Exception as e:                 # a crash is a failure, not a hang
            bad.append("%s mode %#x: %s: %s" % (code.hex(), word, type(e).__name__, e))
    return part, b"".join(out), longest, bad


def build(args: argparse.Namespace) -> int:
    t0 = time.perf_counter()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    items: list[tuple[int, bytes]] = []
    for group in GROUPS:
        items += ops_oracle._records(Path(getattr(args, "from"), group + ".bin"))
    items = sorted(set(items))
    chunks = [items[i:i + 500] for i in range(0, len(items), 500)]
    plain = list(ops_oracle._records(Path(getattr(args, "from"), "rows.bin")))
    sizes: Sizes = collections.defaultdict(set)
    seen = []
    with multiprocessing.Pool(args.jobs, _init, (args.rows, args.xed, {})) as pool:
        for part in pool.imap_unordered(_gather, chunks):
            seen += part
        extra = pool.map(_prefixed, [plain[i:i + 500] for i in range(0, len(plain), 500)])
    items = sorted(set(items).union(*extra))
    chunks = [items[i:i + 500] for i in range(0, len(items), 500)]
    for key, size, _, _ in seen:
        sizes[key].add(size)
    is_open = {(form, "open"): {1} for key, _, form, same in seen if same and len(sizes[key]) > 1}
    parts, bad, longest = {}, [], 0
    with multiprocessing.Pool(args.jobs, _init, (args.rows, args.xed, is_open)) as pool:
        for n, blob, most, b in pool.imap_unordered(_write, enumerate(chunks)):
            parts[n] = blob
            bad += b
            longest = max(longest, most)
    with open(out_dir / "text.bin", "wb") as f:
        for n in sorted(parts):
            f.write(parts[n])
    write_names(out_dir, args.rows)
    print("fmt_vectors: %d encodings, %d texts, longest %d characters, %d rows with an open "
          "memory size, %.0f s" % (len(items), 2 * len(items), longest, len(is_open),
                                   time.perf_counter() - t0))
    for line in bad[:40]:
        print("PROBLEM " + line)
    if bad:
        print("fmt_vectors: FAILED, %d problems" % len(bad))
    return 1 if bad else 0


def write_names(out_dir: Path, rows: str) -> None:
    with open(rows, encoding="utf-8") as f:
        db = json.load(f)
    texts = ["(bad)"] + db["texts"][1:]
    with open(out_dir / "names.txt", "w", encoding="ascii", newline="\n") as f:
        f.writelines("%d %s\n" % (i, t) for i, t in enumerate(texts))
    with open(out_dir / "regs.txt", "w", encoding="ascii", newline="\n") as f:
        f.writelines("%d %s\n" % (rid, REG[rid]) for rid in sorted(REG))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--xed", default=str(ROOT / "build" / "xed_patterns.json"))
    ap.add_argument("--from", default=str(ROOT / "build" / "ops_vectors"))
    ap.add_argument("--out", default=str(ROOT / "build" / "fmt_vectors"))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    args = ap.parse_args(argv)
    try:
        return build(args)
    except (OSError, ops_vectors.VectorError) as e:
        print("fmt_vectors: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
