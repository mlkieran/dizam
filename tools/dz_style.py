#!/usr/bin/env python3
"""dz_style.py - the mechanical part of the C style (AGENTS.md, Conventions).

usage: python tools/dz_style.py [--clang-format PATH] [FILE ...]
       python tools/dz_style.py --self-test

FILE defaults to dizam.h, dz_smoke.c and tests/*.c.  Each file must be left unchanged by
clang-format with the repository's .clang-format (run as --dry-run --Werror),
and may hold no `//` comment and no line wider than 100 columns (tabs at 8).

dizam.h is checked whole: the generator writes its two regions in the same
layout, and the table initialiser it emits sits between
/* clang-format off */ and /* clang-format on */, so the column checks still
apply to it.  The vector data of dz_smoke.c, between DZ_VECTORS_BEGIN and
DZ_VECTORS_END, is one vector per line and may be wider than the limit.

Prints `file:line: rule: text` per finding; exit 0 clean, 1 findings, 2 when
clang-format cannot be run.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / ".clang-format"
LIMIT = 100
RE_CF = re.compile(r"^(.*?):(\d+):(\d+): (?:error|warning): (.*)$")


class StyleError(Exception):
    """The check itself cannot run."""


def line_comments(text: str) -> list[int]:
    """Line numbers of `//` comments, ignoring `//` in strings, character
    literals and block comments."""
    out = []
    i, n, ln = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            ln += 1
            i += 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            ln += text.count("\n", i, j)
            i = j
        elif text.startswith("//", i):
            out.append(ln)
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        else:
            i += 1
    return out


def text_rules(name: str, text: str) -> list[tuple[str, int, str, str]]:
    """Findings of the checks clang-format does not make."""
    out = []
    for ln in line_comments(text):
        out.append((name, ln, "comment", "`//` comment (use /* */)"))
    vectors = False
    for ln, line in enumerate(text.replace("\r\n", "\n").split("\n"), 1):
        if line.startswith(("/* DZ_VECTORS_BEGIN", "/* DZ_VECTORS_END")):
            vectors = "BEGIN" in line
        if vectors:
            continue
        w = len(line.expandtabs(8))
        if w > LIMIT:
            out.append((name, ln, "width", "%d columns, the limit is %d" % (w, LIMIT)))
    return out


def clang_format(exe: str, path: Path) -> list[tuple[str, int, str, str]]:
    """Findings of clang-format --dry-run --Werror on one file."""
    cmd = [exe, "--style=file:" + str(CONFIG), "--dry-run", "--Werror", str(path)]
    try:
        run = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        raise StyleError("cannot run %s: %s" % (exe, e)) from e
    out = []
    seen = set()
    for line in run.stderr.splitlines():
        m = RE_CF.match(line)
        if m and m.group(2) not in seen:
            seen.add(m.group(2))
            out.append((str(path), int(m.group(2)), "clang-format", m.group(4)))
    if run.returncode and not out:
        raise StyleError("%s failed on %s: %s" % (exe, path, run.stderr.strip() or
                                                   "exit %d" % run.returncode))
    return out


def check(exe: str, paths: list[Path]) -> list[tuple[str, int, str, str]]:
    out = []
    for p in paths:
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise StyleError("cannot read %s: %s" % (p, e)) from e
        out += clang_format(exe, p)
        out += text_rules(str(p), text)
    return sorted(out, key=lambda f: (f[0], f[1], f[2]))


def find_clang_format(given: str | None) -> str:
    exe = given or shutil.which("clang-format")
    if not exe:
        raise StyleError("clang-format not found; put it on PATH or pass --clang-format PATH")
    return exe


GOOD = """/*
 * A comment with // and http://x inside.
 */
static const char *s = "a // b", c = '/';

static int f(int x)
{
	int y = x * 2;

	if (y > 3)
		return y;
	return 0;
}
"""

SELF = [
    ("clean", GOOD),
    ("clang-format", GOOD.replace("if (y > 3)", "if(y>3)")),
    ("clang-format", GOOD.replace("\tint y", "    int y")),
    ("comment", GOOD.replace("\treturn 0;", "\treturn 0; // none")),
    ("width", GOOD.replace("/*\n", "/* " + "x" * 98 + "\n", 1)),
    ("clean", GOOD + "/* DZ_VECTORS_BEGIN */\n/* " + "x" * 98 + " */\n/* DZ_VECTORS_END */\n"),
    ("width", GOOD + "/* DZ_VECTORS_BEGIN */\n/* DZ_VECTORS_END */\n/* " + "x" * 98 + " */\n"),
]


def self_test(exe: str) -> int:
    ok = True
    with tempfile.TemporaryDirectory() as tmp:
        for k, (rule, code) in enumerate(SELF):
            p = Path(tmp) / ("case%d.c" % k)
            p.write_text(code, encoding="utf-8", newline="\n")
            got = sorted({r for _, _, r, _ in check(exe, [p])})
            want = [] if rule == "clean" else [rule]
            good = got == want
            ok &= good
            print("%s %-12s got %s" % ("pass" if good else "FAIL", rule,
                                       ", ".join(got) or "nothing"))
    print("self-test: %s" % ("pass" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    args = argv[1:]
    given = None
    if len(args) >= 2 and args[0] == "--clang-format":
        given = args[1]
        args = args[2:]
    try:
        exe = find_clang_format(given)
        if args == ["--self-test"]:
            return self_test(exe)
        if any(a.startswith("-") for a in args):
            sys.stderr.write(__doc__)
            return 2
        paths = [Path(a) for a in args] or \
            [ROOT / "dizam.h", ROOT / "dz_smoke.c"] + sorted((ROOT / "tests").glob("*.c"))
        out = check(exe, paths)
    except StyleError as e:
        sys.stderr.write("dz_style: %s\n" % e)
        return 2
    for name, ln, rule, msg in out:
        print("%s:%d: %s: %s" % (name, ln, rule, msg))
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
