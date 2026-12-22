#!/usr/bin/env python3
"""Does dz_smoke.c notice a broken dizam.h?

    python -I tests/smoke_mutate.py [--tables N] [--seed S] [--cc clang]
                                    [--out build/smoke_mutate.txt]

Each mutation is one small error in a copy of dizam.h in a temporary
directory under build/.  dz_smoke.c is compiled against the copy and must
fail; the report names the groups that failed.  The repository's dizam.h is
only read.

MUTATIONS are errors in the hand-written code.  Besides them, ``--tables N``
changes one bit of one entry in N places per generated table.  Some of those
bits decide nothing (padding, a value no instruction reaches, a wrong error
code for an invalid opcode is noticed by the checksums only), so survivors
are listed for a reader to judge and do not fail the run.

Exit 0 when every mutation of the code is caught.
"""
from __future__ import annotations

import argparse
import os
import random
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

ROOT = Path(os.path.abspath(__file__)).parent.parent


class MutateError(Exception):
    """The check itself cannot run."""


class Mutation(NamedTuple):
    name: str
    old: str                 # must occur exactly once in dizam.h
    new: str


MUTATIONS = [
    Mutation("dz_len: truncation test off by one", "return dz__likely(n <= avail) ?",
             "return dz__likely(n <= avail + 1) ?"),
    Mutation("parser: truncation test removed", "\tif (n > avail)\n\t\tgoto trunc;\n", ""),
    Mutation("parser: 15-byte limit is 16", "\tif (n > DZ_MAX_LEN)\n", "\tif (n > DZ_MAX_LEN + 1)\n"),
    Mutation("window: last bytes copied from one too far", "DZ__LD32(p + n - 4)",
             "DZ__LD32(p + n - 3)"),
    Mutation("dz_decode: in-place path from 8 bytes", "if (dz__unlikely(avail < DZ__WIN))\n\t\treturn dz__decode_slow",
             "if (dz__unlikely(avail < 8))\n\t\treturn dz__decode_slow"),
    Mutation("dz_len: slow path for no input reads a byte", "\t\tif (!avail)\n\t\t\treturn DZ_E_TRUNC;\n", ""),
    Mutation("REX survives a later prefix", "\t\t\trex = 0;\n\t\t}\n\t\ti++;", "\t\t}\n\t\ti++;"),
    Mutation("XOP from map 9 on", "(b & 0x1f) >= 8", "(b & 0x1f) >= 9"),
    Mutation("REX2 ignores DZ_F_NO_APX", "if (mode & DZ_F_NO_APX)\n", "if (mode & 0)\n"),
    Mutation("UD0 ignores DZ_F_AMD", "(dz_u32)(sk == DZ__SK_UD0) & (mode >> 8)",
             "(dz_u32)(sk == DZ__SK_UD0) & (mode >> 9)"),
    Mutation("DZ_F_LAX is ignored", "(ok | (mode & DZ_F_LAX))", "(ok | (mode & 0))"),
    Mutation("NO_HINTS does not imply NO_CET", "(mode | (mode & DZ_F_NO_HINTS) >> 1)", "(mode)"),
    Mutation("EVEX R4 not inverted", "(v ^ 0x087cf000)", "(v ^ 0x087ce000)"),
    Mutation("disp8 * N shift for 4-byte displacements too", "(0u - (dz_u32)(dsz == 1))",
             "(0u - (dz_u32)(dsz != 0))"),
    Mutation("SS default only for BP", "(0x30u >> (base & 31))", "(0x20u >> (base & 31))"),
    Mutation("16-bit base table: BP+SI is BX+SI", "0x35765533u", "0x35765333u"),
    Mutation("a 16:16 far pointer is not split", "(dz_u32)(ic == DZ_IC_FAR) & (dz_u32)(il == 4));\n\tv ^=",
             "(dz_u32)(ic == DZ_IC_FAR) & (dz_u32)(il == 3));\n\tv ^="),
    Mutation("structure: scale not written", "((x >> 22) & 3 & (0u - sib))", "(0)"),
    Mutation("error path leaves disp unwritten", "\tinsn->disp = 0;\n\tinsn->imm = 0;\n", "\tinsn->imm = 0;\n"),
    Mutation("dz_target: no cut to 16 bits", "(sz == 1 ? 0xffffu : 0xffffffffu)", "(0xffffffffu)"),
    Mutation("dz_target: XBEGIN cut like a jump", "\t\t\tsz = 2 + m64;\n", "\t\t\tsz = insn->szs & 3;\n"),
    Mutation("dz_ops: writes one operand too many", "lim = n < max_ops ? n : max_ops;",
             "lim = n < max_ops + 1 ? n : max_ops + 1;"),
    Mutation("operand access: merging mask does not read", "\t\t\tacc = DZ_ACC_R | DZ_ACC_CW;",
             "\t\t\tacc = DZ_ACC_CW;"),
    Mutation("AH..BH with a REX prefix", "(DZ_PFX_REX | DZ_PFX_REX2 | DZ_PFX_EVEX)))",
             "(DZ_PFX_REX2 | DZ_PFX_EVEX)))"),
    Mutation("is4 register: bit 7 kept outside 64-bit mode", "== DZ_64 ? 15u : 7u", "== DZ_64 ? 15u : 15u"),
    Mutation("flags: a shift count of 0 changes them", "f = cnt ? f + (dz_u32)(cnt == 1) : 0;",
             "f = f + (dz_u32)(cnt == 1);"),
    Mutation("flags: {nf} is ignored", "if ((v & DZ__FV_NF) && DZ_X_NF(insn))", "if (0)"),
    Mutation("rep does not count rCX", "\t\trd[0] |= 2;\n\t\twr[0] |= 2;\n", "\t\trd[0] |= 2;\n"),
    Mutation("text: {z} left out", "p += 4 + 3 * (e >> 31);", "p += 4;"),
    Mutation("text: hex digits a-f off by one", "0x0101010101010101u) * 39", "0x0101010101010101u) * 38"),
    Mutation("text: terminator past cap", "(dz_u32)cap - 1;", "(dz_u32)cap;"),
    Mutation("text: direct path from a smaller buffer", "if (dz__unlikely(cap < DZ__FMT_BUF))",
             "if (dz__unlikely(cap < 32))"),
    Mutation("text: lower case with DZ_FMT_UPPER", "dz_u32 i, n, s, src, y, okw = 0, beside = 0, wide = 0, rc = 0;\n\tdz_u64 up = (0u - (dz_u64)((fmt >> 1) & 1))",
             "dz_u32 i, n, s, src, y, okw = 0, beside = 0, wide = 0, rc = 0;\n\tdz_u64 up = (0u - (dz_u64)((fmt >> 5) & 1))"),
    Mutation("dz_mnem_find: length not compared", "\tif (DZ__T_NAME_LEN(id) != len)\n\t\treturn DZ_MN_INVALID;\n", ""),
]


def table_mutations(text: str, count: int, rng: random.Random) -> list[tuple[str, str]]:
    """[(name, mutated header)]: one bit of `count` entries of every table."""
    body = text[text.index("dz__tab DZ__TAB_UNUSED = {"):text.index("/* length tier: plain")]
    base = text.index(body)
    out = []
    for m in re.finditer(r"\t/\* (\w+): [^\n]*\*/\n\t\{\n(.*?)\n\t\}", body, re.S):
        entries = list(re.finditer(r"0x[0-9a-f]+", m.group(2)))
        for e in rng.sample(entries, min(count, len(entries))):
            value = int(e.group(), 16)
            new = value ^ 1 << rng.randrange(max(value.bit_length(), 1))
            at = base + m.start(2) + e.start()
            out.append(("%s[%#x]: %#x -> %#x" % (m.group(1), entries.index(e), value, new),
                        text[:at] + "%#x" % new + text[at + len(e.group()):]))
    if len({n.split("[")[0] for n, _ in out}) < 20:
        raise MutateError("the tables of dizam.h were not recognised")
    return out


def try_one(cc: str, header: str, tmp: Path, n: int) -> str:
    """-> the groups that fail, "" when the smoketest passes."""
    work = tmp / str(n)
    work.mkdir()
    (work / "dizam.h").write_text(header, encoding="utf-8", newline="\n")
    (work / "dz_smoke.c").write_bytes((ROOT / "dz_smoke.c").read_bytes())
    exe = work / "s.exe"
    run = subprocess.run([cc, "-O1", "-w", "-DDZ_CFG_NAME_LOOKUP", "-DDZ_SMOKE_GUARD", "-o",
                          str(exe), str(work / "dz_smoke.c")], capture_output=True, text=True)
    if run.returncode:
        return "does not compile"
    try:
        run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return "hangs"
    groups = re.findall(r"^\[FAIL\] (\S+)", run.stdout, re.M)
    if run.returncode not in (0, 1):
        done = re.findall(r"^\[\w+\] (\S+)", run.stdout, re.M)
        groups.append("crash after %s" % (done[-1] if done else "start"))
    if bool(groups) != bool(run.returncode):
        raise MutateError("exit code %d with failures %s" % (run.returncode, groups))
    return " ".join(groups)


def run_all(args: argparse.Namespace) -> int:
    text = (ROOT / "dizam.h").read_text(encoding="utf-8")
    jobs = []
    for m in MUTATIONS:
        if text.count(m.old) != 1:
            raise MutateError("%s: the text to change occurs %d times" % (
                m.name, text.count(m.old)))
        jobs.append((m.name, text.replace(m.old, m.new)))
    tables = table_mutations(text, args.tables, random.Random(args.seed)) if args.tables else []
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp, \
            ThreadPoolExecutor(args.jobs) as pool:
        if try_one(args.cc, text, Path(tmp), 0):
            raise MutateError("the smoketest fails on the unchanged dizam.h")
        got = list(pool.map(lambda j: try_one(args.cc, j[1][1], Path(tmp), j[0] + 1),
                            enumerate(jobs + tables)))
    code, data = got[:len(jobs)], got[len(jobs):]
    out = ["%-52s %s" % (n, g or "SURVIVED") for (n, _), g in zip(jobs, code)]
    out.append("")
    out += ["%-52s %s" % (n, g or "survived") for (n, _), g in zip(tables, data)]
    out.append("")
    out.append("smoke_mutate: code %d of %d caught, table bits %d of %d caught (seed %d, %s)" % (
        sum(map(bool, code)), len(code), sum(map(bool, data)), len(data), args.seed, args.cc))
    Path(args.out).write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(line for line in out[:len(jobs)]))
    print("\n".join(line for line in out[len(jobs):] if "survived" in line))
    print(out[-1])
    return 0 if all(code) else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tables", type=int, default=6, help="changed entries per table")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cc", default="clang")
    ap.add_argument("--jobs", type=int, default=(os.cpu_count() or 2) // 2)
    ap.add_argument("--out", default=str(ROOT / "build" / "smoke_mutate.txt"))
    args = ap.parse_args(argv)
    try:
        return run_all(args)
    except (MutateError, OSError) as e:
        print("smoke_mutate: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
