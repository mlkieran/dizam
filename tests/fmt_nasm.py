#!/usr/bin/env python3
"""dz_format's text through NASM and back, and its spelling against listings.

    python -I tests/ops_vectors.py
    cc -O2 tests/fmt_test.c -o build/fmt_test
    python -I tests/fmt_nasm.py [--exe build/fmt_test] [--count N] [--out build/fmt_nasm.txt]

Round trip: a sample of the encodings of build/ops_vectors is printed by
``fmt_test -dump``, the text assembled by NASM at the same address, and the
bytes decoded again.  The two instructions must print the same text and have
the same operands.  Everything else is put into one class of ``CAUSES``; a
case no rule explains fails the run.

NASM turns ``[rel N]`` with a plain number into an absolute address when it
writes a flat binary, because it has no section to relate the number to.  The
test therefore writes the number as ``$$ + distance``, the same address.

Spelling: the first word of the same text against GNU objdump and
llvm-objdump (tests/ops_oracle.py has the calls); see ``SPELLING``.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(os.path.abspath(__file__)).parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import ops_oracle  # noqa: E402

SLOT, BATCH, ORG = 32, 1000, 0x1000
BITS = (16, 32, 64)


class NasmError(Exception):
    """A tool this check runs failed."""


class Line(NamedTuple):
    """One line of ``fmt_test -dump``."""

    len: int
    mnem: int
    form: int
    pfx: int
    ops: tuple[tuple[int, ...], ...]
    text: str


def dump(exe: str, items: list[tuple[int, int, bytes]]) -> list[Line | None]:
    """[(mode, address, bytes)] -> what the library says, None if invalid."""
    text = "".join("%x %x 0 %s\n" % (m, a, c.hex()) for m, a, c in items)
    run = subprocess.run([str(Path(exe).resolve()), "-dump"], input=text, capture_output=True,
                         text=True)
    lines = run.stdout.splitlines()
    if run.returncode or len(lines) != len(items):
        raise NasmError("%s -dump failed" % exe)
    out: list[Line | None] = []
    for line in lines:
        head, _, shown = line.partition("\t")
        f = head.split()
        if len(f) < 4:
            out.append(None)
            continue
        ops = tuple(tuple(int(v, 16 if i in (3, 4, 5) else 10)
                          for i, v in enumerate(o.split(":"))) for o in f[4:])
        out.append(Line(int(f[0]), int(f[1]), int(f[2]), int(f[3], 16), ops, shown))
    return out


def sample(vectors: Path, count: int) -> list[tuple[int, bytes]]:
    """Every encoding of rows, edge and sdm, the rest at random."""
    rng = random.Random(11)
    chosen: set[tuple[int, bytes]] = set()
    for group in ("rows", "edge", "sdm"):
        chosen.update(r for r in ops_oracle._records(vectors / (group + ".bin")) if r[0] < 3)
    for group in ("wide", "regs", "mem"):
        got = [r for r in ops_oracle._records(vectors / (group + ".bin")) if r[0] < 3]
        chosen.update(rng.sample(got, min(len(got), count // 4)))
    return sorted(chosen)


# NASM

def source(text: str) -> str:
    """The text as this test hands it to NASM (see above)."""
    def rel(m: re.Match[str]) -> str:
        at = int(m.group(1), 16) - ORG
        return "rel $$%+d" % (at - (1 << 64) if at >> 63 else at)
    return re.sub(r"rel (0x[0-9a-f]+)", rel, text)


def assemble(mode: int, texts: list[str], tmp: Path, tag: str) -> list[tuple[bytes, str]]:
    """-> per text (bytes, "") or (b"", NASM's message)."""
    messages: dict[int, str] = {}
    src, out = tmp / (tag + ".asm"), tmp / (tag + ".bin")
    for _ in range(12):
        lines = ["bits %d" % BITS[mode], "default abs", "org %d" % ORG]
        for i, t in enumerate(texts):
            # the end of the slot is known without a second pass over sizes
            lines.append("s%d: %s" % (i, "nop" if i in messages else source(t)))
            lines.append("times %d-($-s%d) db 0x90" % (SLOT, i))
        src.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
        run = subprocess.run(["nasm", "-f", "bin", "-w-all", "-o", str(out), str(src)],
                             capture_output=True, text=True)
        found = re.findall(r":(\d+): (?:error|panic|fatal): (.*)", run.stderr)
        new = {(int(n) - 4) // 2: msg for n, msg in found if int(n) >= 4}
        if not run.returncode:
            data = out.read_bytes()
            if len(data) != SLOT * len(texts):
                raise NasmError("nasm wrote %d bytes for %d slots" % (len(data), len(texts)))
            return [(b"", messages[i]) if i in messages else (data[SLOT * i:SLOT * i + 15], "")
                    for i in range(len(texts))]
        if not set(new) - set(messages):
            raise NasmError("nasm: %s" % run.stderr.strip()[:300])
        messages = {**new, **messages}
    raise NasmError("nasm still reports errors after 12 runs")


class Case(NamedTuple):
    mode: int
    code: bytes
    ours: Line
    back: Line | None
    nasm: bytes
    message: str
    mnem: str
    row: dict[str, Any]


def operands(line: Line) -> list[Any]:
    """The operands without what the choice of encoding may change: the size
    of an immediate and the distance of a branch (its target is in the text)."""
    return [o if o[0] in (1, 2) else o[0] for o in line.ops]


def rip_free(ops: list[Any], length: int) -> list[Any]:
    """RIP-relative values count from the start: take the length out."""
    return [o[:6] if isinstance(o, tuple) and o[4] == ops_oracle.CLASS["IP"] << 8 else o
            for o in ops]


def differs(c: Case) -> str:
    """"" when NASM's instruction is the same, else what differs."""
    if c.back is None:
        return "rejected" if c.message else "invalid"
    if c.ours.text != c.back.text:
        return "text"
    a, b = (rip_free(operands(x), x.len) for x in (c.ours, c.back))
    return "" if a == b else "operands"


Rule = Callable[[Case, str], bool]


def _rejects(message: str, names: str = "") -> Rule:
    """NASM refuses the text with this message, for these mnemonics."""
    wanted = frozenset(names.split())

    def rule(c: Case, what: str) -> bool:
        return what == "rejected" and message in c.message and \
            (not wanted or c.mnem in wanted)
    return rule


def _becomes(pairs: str) -> Rule:
    """NASM writes another instruction: OURS=its mnemonic,..."""
    wanted = dict(p.split("=") for p in pairs.split())

    def rule(c: Case, what: str) -> bool:
        return what == "text" and c.mnem in wanted and \
            c.back.text.split()[0] in wanted[c.mnem].split(",")
    return rule


def _index_only(c: Case, what: str) -> bool:
    """[rcx*2] -> [rcx+rcx], [rcx*1+8] -> [rcx+8]."""
    if what != "text":
        return False
    a = re.sub(r"\b(\w+)\*2(?=[+\-\]])", r"\1+\1", c.ours.text)
    a = re.sub(r"\b(\w+)\*1(?=[+\-\]])", r"\1", a)
    return a == c.back.text and re.search(r"[\[:]\w+\*[12][+\-\]]", c.ours.text) is not None


def _no_rex_w(c: Case, what: str) -> bool:
    """The 32-bit form has the same effect and saves REX.W."""
    return what == "text" and c.mnem in ("SLDT", "LSL", "MOV", "CRC32") and \
        c.ours.text.split()[1].startswith("r") and c.back.text.split()[1].startswith("e")


def _disp8(c: Case, what: str) -> bool:
    """Same text but for the displacement, which came back scaled by another N."""
    fp16 = "H" in c.mnem or "BF16" in c.mnem or c.mnem in ("VSM4RNDS4", "VMOVW")
    cut = re.compile(r"[+-]0x[0-9a-f]+(?=\])")
    return fp16 and what == "text" and c.row["space"] == "evex" and bool(cut.search(c.ours.text)) and \
        cut.sub("", c.ours.text) == cut.sub("", c.back.text)


FP16 = """VCVTPH2UDQ VCVTDQ2PH VCVTPH2HF8 VCVTPH2HF8S VCVTPH2BF8 VCVTPH2BF8S VCVTUDQ2PH VCVTPD2PH
    VCVTUQQ2PH VCVTQQ2PH VCVTUSI2SH VCVTPH2UQQ VCVTTPH2QQ VCVTPH2QQ VCVTPH2PD VRSQRTPH VRSQRTSH
    VGETMANTSH VGETEXPSH VCVT2PS2PHX VMULPH VCVTSH2SD VCVTSS2SH"""

CAUSES: list[tuple[str, str, Rule]] = [
    ("unknown to NASM", "NASM 3.01 has no such instruction (AVX10.3, ACE and AMX drafts, "
     "4FMAPS, SEAM, some AMD ones); PMULHRW is pmulhrwa there",
     lambda c, what: what == "rejected" and "instruction expected" in c.message
     and "`notrack" not in c.message),
    ("notrack", "NASM 3.01 does not know the prefix", _rejects("found `notrack")),
    ("mode table", "NASM allows the instruction in fewer CPU modes than XED",
     _rejects("instruction not supported in", "SKINIT RDPKRU WRPKRU AADD AAND AOR AXOR")),
    ("word branch in 64-bit mode", "NASM has no 16-bit offset there; Intel: XBEGIN rel16 and "
     "far m16:16 are valid", _rejects("not supported in 64-bit", "XBEGIN CALL_FAR JMP_FAR")),
    ("FP16 tables", "NASM's entries for these AVX512-FP16 / AVX10.2 forms have wrong operand "
     "types, sizes, decorators or broadcast counts",
     lambda c, what: what == "rejected" and c.mnem in FP16.split()),
    ("scalar to integer rounding", "NASM refuses {er} / {sae} on conversions from a scalar to a "
     "general register; SDM has them", _rejects(
         "not possible for 128-bit vectors", "VCVTSS2SI VCVTSS2USI VCVTSD2SI VCVTSD2USI "
         "VCVTTSS2SI VCVTTSS2USI VCVTTSD2SI VCVTTSD2USI")),
    ("no such form in NASM", "the instruction is known, the form is not: BSWAP r16, memory "
     "forms of VSM3*, V4FMADDSS with xmm, VMOVW with r32, MOVBE r, r (APX), UWRMSR with an "
     "immediate first, TILEMOVROW", _rejects(
         "invalid combination", "BSWAP VSM3MSG1 VSM3MSG2 VSM3RNDS2 V4FMADDSS V4FNMADDSS VMOVW "
         "MOVBE UWRMSR TILEMOVROW")),
    ("broadcast table", "NASM has no broadcast for the ymm form", _rejects(
        "broadcast not permitted", "VPOPCNTD VPOPCNTQ")),
    ("16-bit default address", "NASM tries the 16-bit address size for an address that names "
     "only a vector register or none that fits; ENQCMD in 16- and 32-bit mode", _rejects(
         "invalid 16-bit effective address")),
    ("16-bit default address", "", lambda c, what: what == "text" and c.mnem in (
        "ENQCMD", "ENQCMDS") and c.mode < 2 and c.back.text == "nop"),
    ("index without base", "[r*2+d] becomes [r+r+d] and [r*1+d] becomes [r+d]: the same "
     "address in a shorter form; NASM's nosplit would keep it", _index_only),
    ("shorter form", "NASM picks another instruction with the same effect", _becomes(
        "MOVSX=cbw,cwde,cdqe MOVSXD=cdqe XCHG=nop")),
    ("shorter form", "", _no_rex_w),
    ("XCHG order", "the operands are swapped; the instruction is symmetric", lambda c, what:
     what == "text" and c.mnem == "XCHG" and sorted(c.ours.text[5:].split(", ")) == sorted(
         c.back.text[5:].split(", "))),
    ("BSWAP r16", "undefined per SDM; NASM writes XCHG of the two halves",
     _becomes("BSWAP=xchg")),
    ("disp8 scale", "NASM scales the disp8 of FP16 / BF16 scalar and broadcast forms (and "
     "VSM4RNDS4) by another N than XED; the disassemblers that know the form agree with dizam",
     _disp8),
    ("WRSSD in 16-bit mode", "NASM adds 66, which makes it ADCX", _becomes("WRSSD=adcx")),
    ("broadcast count", "NASM reads {1to4} of a ymm-sized source as {1to2}: the xmm "
     "destination fits both", lambda c, what: what == "text" and c.mnem in FP16.split() and
     re.sub(r"\{1to\d+\}", "", c.ours.text) == re.sub(r"\{1to\d+\}", "", c.back.text)),
    ("PTWRITE in 16-bit mode", "NASM adds 66, which is invalid",
     lambda c, what: what == "invalid" and c.mnem == "PTWRITE" and c.mode == 0),
    ("VCVTUSI2SS", "with r64 and rounding NASM writes map 5, VCVTUSI2SH",
     _becomes("VCVTUSI2SS=vcvtusi2sh")),
    ("UWRMSR order", "NASM swaps the operands of the EVEX form only", lambda c, what:
     what == "text" and c.mnem == "UWRMSR" and c.row["space"] == "evex"),
    ("VRCPPH", "NASM writes EVEX.V' = 0 for xmm16 and above, which is invalid",
     lambda c, what: what == "invalid" and c.mnem == "VRCPPH"),
]


def round_trip(args: argparse.Namespace, items: list[tuple[int, bytes]], db: dict[str, Any],
               report: list[str]) -> int:
    rows = {r["form"]: r for r in db["rows"]}
    batches = []
    for mode in range(3):
        group = [c for m, c in items if m == mode]
        batches += [(mode, group[i:i + BATCH]) for i in range(0, len(group), BATCH)]
    cases: list[Case] = []
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(args.jobs) as pool:
        def one(job: tuple[int, tuple[int, list[bytes]]]) -> list[Case]:
            n, (mode, codes) = job
            at = [ORG + SLOT * i for i in range(len(codes))]
            ours = dump(args.exe, [(mode, a, c) for a, c in zip(at, codes)])
            got = assemble(mode, [o.text for o in ours], Path(tmp), "b%d" % n)
            back = dump(args.exe, [(mode, a, g[0] or b"\x0f") for a, g in zip(at, got)])
            return [Case(mode, c, o, b if g[0] else None, g[0], g[1], db["ids"][o.mnem],
                         rows[o.form]) for c, o, g, b in zip(codes, ours, got, back)]
        for part in pool.map(one, enumerate(batches)):
            cases += part
    return itemise(cases, report)


def itemise(cases: list[Case], report: list[str]) -> int:
    counts: collections.Counter[str] = collections.Counter()
    maps: collections.Counter[str] = collections.Counter()
    names: collections.defaultdict[str, collections.Counter[str]] = \
        collections.defaultdict(collections.Counter)
    shown: collections.defaultdict[str, list[str]] = collections.defaultdict(list)
    for c in cases:
        what = differs(c)
        if not what:
            counts["same"] += 1
            maps["%s/%d" % (c.row["space"], c.row["map"])] += 1
            continue
        cause = next((n for n, _, rule in CAUSES if rule(c, what)), "UNEXPLAINED " + what)
        counts[cause] += 1
        names[cause][c.mnem] += 1
        shown[cause].append("%d %s  %s  ->  %s" % (
            BITS[c.mode], c.code.hex(), c.ours.text,
            c.message or "%s  %s" % (c.nasm[:c.back.len if c.back else 15].hex(),
                                     c.back.text if c.back else "")))
    report.append("round trip: %d texts: %s" % (len(cases), ", ".join(
        "%s %d" % kv for kv in counts.most_common())))
    report.append("same, by map: " + ", ".join("%s %d" % kv for kv in sorted(maps.items())))
    notes = {n: t for n, t, _ in reversed(CAUSES)}
    for cause in sorted(names):
        report.append("  %s (%d): %s" % (cause, counts[cause], notes.get(cause, "")))
        report.append("    " + " ".join("%s x%d" % kv for kv in names[cause].most_common(80)))
        step = max(1, len(shown[cause]) // 12)
        report += ["      " + e for e in shown[cause][::step]]
    return sum(n for c, n in counts.items() if c.startswith("UNEXPLAINED"))


# spelling

CC = dict(zip("o no b nb z nz be nbe s ns p np l nl le nle".split(),
              "o no b ae e ne be a s ns p np l ge le g".split()))


def _condition(mine: str, word: str, c: Case) -> bool:
    """jnbe / ja, setz / sete ..., with GNU's and LLVM's zu for {zu}."""
    m = re.fullmatch(r"(j|set|cmov|cfcmov|ccmp|ctest|cmp)(\w+?)(xadd)?", mine)
    if not m or m.group(2) not in CC:
        return False
    # with ND = 1 the tools write zu for a byte in memory too, dizam does not
    zu = "zu" if m.group(1) == "set" and c.row["space"] == "evex" and "zu" in word else ""
    return word == m.group(1) + zu + CC[m.group(2)] + (m.group(3) or "")


def _predicate(mine: str, word: str, c: Case) -> bool:
    m = re.fullmatch(r"(v?p?cmp)(ps|pd|ss|sd|ph|sh|bf16|u?[bwdq])", mine)
    return bool(m) and re.fullmatch(
        "%s(bf)?[a-z]*(_[a-z]+)?(%s|16)" % (m.group(1), m.group(2)), word) is not None


def _suffix(mine: str, word: str, c: Case) -> bool:
    """The operand size as a suffix, or none where ours has one."""
    strings = re.fullmatch(r"(ins|outs|movs|cmps|lods|stos|scas)[bwdq]", mine)
    if strings:
        return word == strings.group(1)
    if re.fullmatch(r"(push|pop)[af][wdq]?|iret[wdq]", mine):
        return re.sub(r"[wdql]$", "", word) == re.sub(r"[wdq]$", "", mine)
    return word[:-1] == mine and word[-1] in "wdq" and c.mnem in (
        "LEAVE LGDT SGDT LIDT SIDT SYSEXIT SYSRET SYSRET64 RET_FAR XBEGIN PUSH POP CALL FNSTENV FLDENV "
        "FNSAVE FRSTOR PCMPESTRI64 PCMPESTRM64 PCMPISTRI64 VPCMPESTRI64 VPCMPESTRM64 "
        "VPCMPISTRI64").split()


def _pairs(names: str) -> Callable[[str, str, Case], bool]:
    wanted = frozenset(names.split())
    return lambda mine, word, c: "%s=%s" % (mine, word) in wanted


SPELLING: list[tuple[str, str, Callable[[str, str, Case], bool]]] = [
    ("condition code", "the other name of the same condition (nbe / a, z / e, nl / ge); the "
     "tools write {zu} as a zu infix", _condition),
    ("predicate mnemonic", "the comparison predicate as part of the name; dizam keeps the "
     "immediate", _predicate),
    ("size suffix", "the operand size as a suffix, or left out where it is the default; dizam "
     "writes NASM's names (pushfw, iretd, movsb) or o16 / o64", _suffix),
    ("{zu}", "IMUL: a zu suffix for {zu}", _pairs("imul=imulzu")),
    ("AT&T or old alias", "movabs, xcrypt-ecb, xstore-rng, fnsetpm, fcompi, lcall, wait, "
     "xlatb, pushal", _pairs("""mov=movabs xcryptecb=xcrypt-ecb xcryptcbc=xcrypt-cbc
     xcryptcfb=xcrypt-cfb xcryptctr=xcrypt-ctr xcryptofb=xcrypt-ofb xstore=xstore-rng
     xstore=xstorerng fsetpm=fnsetpm fcomip=fcompi fucomip=fucompi call=lcall jmp=ljmp fwait=wait
     xlat=xlatb""")),
    ("GNU {bad}", "GNU has no name for the BF16 form of this opcode (XED: AVX10.3)",
     lambda mine, word, c: "{bad}" in word and "bf16" in mine),
    ("other instruction", "MPX or CLDEMOTE against a hint NOP, a hint NOP against PREFETCHIT0/1 "
     "without RIP and IBHF, prefetch against XED's PREFETCHW for 0F 0D /3", _pairs(
         """nop=bndldx nop=bndstx nop=bndmov nop=cldemote prefetchit0=nop prefetchit1=nop
         ibhf=nop prefetchw=prefetch""")),
    ("GNU, stray prefix", "GNU lists REX before FWAIT apart, prints 66 90 as xchg ax, ax, and "
     "lets 66 win over a mandatory F2 for ADDSUBPS",
     _pairs("fwait=rex.w nop=xchg addsubps=addsubpd")),
    ("LLVM, W outside 64-bit mode", "LLVM ignores or misreads EVEX.W / VEX.W and the operand "
     "size of 98 / 99 in 16- and 32-bit mode", lambda mine, word, c: c.mode < 2 and (
         c.row["space"] in ("evex", "vex") and
         re.sub(r"\d+x\d|[dq]$|\d\d$", "", mine) == re.sub(r"\d+x\d|[dq]$|\d\d$", "", word)
         or (mine, word) in (("cbw", "cwde"), ("cwd", "cdq")))),
    ("LLVM, 66 or F3 lost", "LLVM drops the mandatory prefix: 66 in 16-bit mode, 66 or F3 "
     "before REX.W 0F AE /6, F3 before 0F 01 FA", lambda mine, word, c:
     c.row["space"] == "legacy" and c.row["map"] in (1, 2, 3) and (
         c.mode == 0 and bool(c.ours.pfx & 1) or (mine, word) in (
             ("mcommit", "monitorx"), ("clwb", "xsaveopt64"), ("clrssbsy", "xsaveopt64")))),
]


def spelling(args: argparse.Namespace, items: list[tuple[int, bytes]], db: dict[str, Any],
             report: list[str]) -> int:
    rows = {r["form"]: r for r in db["rows"]}
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for tool, lines in (("objdump", ops_oracle.gnu_lines),
                            ("llvm-objdump", ops_oracle.llvm_lines)):
            counts: collections.Counter[str] = collections.Counter()
            pairs: collections.defaultdict[str, collections.Counter[str]] = \
                collections.defaultdict(collections.Counter)
            for mode in range(3):
                codes = [c for m, c in items if m == mode]
                path = Path(tmp) / ("%s%d.bin" % (tool, mode))
                path.write_bytes(b"".join(c + bytes([0x90]) * (ops_oracle.SLOT - len(c))
                                          for c in codes))
                listing = lines(path, BITS[mode])
                ours = dump(args.exe, [(mode, ORG, c) for c in codes])
                for slot, (code, o) in enumerate(zip(codes, ours)):
                    text = listing.get(slot, "")
                    if not text or re.search(r"\(bad\)|<unknown>|\.byte", text):
                        counts["rejected by the tool"] += 1
                        continue
                    word = ops_oracle.parse_line(text)[0]
                    mine = db["texts"][o.mnem]
                    if word == mine:
                        counts["same"] += 1
                        continue
                    c = Case(mode, code, o, None, b"", text, db["ids"][o.mnem], rows[o.form])
                    cause = next((n for n, _, rule in SPELLING if rule(mine, word, c)),
                                 "UNEXPLAINED")
                    counts[cause] += 1
                    pairs[cause]["%s=%s" % (mine, word)] += 1
            report += ["", "spelling, %s: %s" % (tool, ", ".join(
                "%s %d" % kv for kv in counts.most_common()))]
            notes = {n: t for n, t, _ in SPELLING}
            for cause in sorted(pairs):
                report.append("  %s (%d): %s" % (cause, counts[cause], notes.get(cause, "")))
                report.append("    " + " ".join("%s x%d" % kv
                                                for kv in pairs[cause].most_common(150)))
            bad += counts["UNEXPLAINED"]
    return bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--exe", default=str(ROOT / "build" / "fmt_test"))
    ap.add_argument("--rows", default=str(ROOT / "build" / "rows.json"))
    ap.add_argument("--vectors", default=str(ROOT / "build" / "ops_vectors"))
    ap.add_argument("--count", type=int, default=60000)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--out", default=str(ROOT / "build" / "fmt_nasm.txt"))
    args = ap.parse_args(argv)
    try:
        with open(args.rows, encoding="utf-8") as f:
            db = json.load(f)
        items = sample(Path(args.vectors), args.count)
        report = ["fmt_nasm: %d encodings from %s, XED %s" % (
            len(items), args.vectors, db["meta"]["xed_tag"])]
        for tool in (["nasm", "-v"], ["objdump", "--version"], ["llvm-objdump", "--version"]):
            shown = subprocess.run(tool, capture_output=True, text=True).stdout.splitlines()
            report.append("%s: %s" % (tool[0], next(
                line.strip() for line in shown if re.search(r"\d\.\d", line))))
        bad = round_trip(args, items, db, report) + spelling(args, items, db, report)
        Path(args.out).write_text("\n".join(report) + "\n", encoding="utf-8", newline="\n")
    except (NasmError, ops_oracle.OracleError, OSError) as e:
        print("fmt_nasm: %s" % e, file=sys.stderr)
        return 1
    print("\n".join(line for line in report if not line.startswith("    ")))
    print("fmt_nasm: %d unexplained; details in %s" % (bad, os.path.relpath(args.out)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
