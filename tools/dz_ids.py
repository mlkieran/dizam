#!/usr/bin/env python3
"""Splice register, mnemonic, category and instruction-set ids into dizam.h.

usage: python tools/dz_ids.py build/rows.json dizam.h

The mnemonic ids are the generator's: the ``ids`` list of rows.json (index =
id, from tools/overlay/names.dzo, condition-code families as 16 consecutive
ids).  They are the ids the row table holds and dz_decode returns.
tools/dz_gen.py calls ``splice`` itself when it is given ``--header``; this
command does the same from an existing rows.json.  The naming rules are the
ones in README.md section 8.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dz_ctext  # noqa: E402

RC = ["NONE", "GPR8", "GPR8H", "GPR16", "GPR32", "GPR64", "SEG", "XMM", "YMM",
      "ZMM", "MM", "K", "ST", "TMM", "CR", "DR", "BND", "IP", "BSR"]
# DZ_CAT_* in id order; dz_opd.category says which row has which
CATS = ["OTHER", "CALL", "RET", "JMP", "JCC", "JMP_IND", "INT", "SYSTEM", "NOP"]
LOW8 = ["AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL"]
LOW16 = ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI"]


class IdsError(Exception):
    """The mnemonic ids cannot be turned into C names."""


def regs() -> list[tuple[str, int]]:
    """(name without DZ_R_, register id) of every register, in id order."""
    out = []

    def add(cls: str, names: list[tuple[int, str]]) -> None:
        for i, n in names:
            out.append((n, RC.index(cls) << 8 | i))

    add("GPR8", list(enumerate(LOW8)) + [(i, "R%dB" % i) for i in range(8, 32)])
    add("GPR8H", [(4, "AH"), (5, "CH"), (6, "DH"), (7, "BH")])
    add("GPR16", list(enumerate(LOW16)) + [(i, "R%dW" % i) for i in range(8, 32)])
    add("GPR32", [(i, "E" + n) for i, n in enumerate(LOW16)] +
        [(i, "R%dD" % i) for i in range(8, 32)])
    add("GPR64", [(i, "R" + n) for i, n in enumerate(LOW16)] +
        [(i, "R%d" % i) for i in range(8, 32)])
    add("SEG", list(enumerate(["ES", "CS", "SS", "DS", "FS", "GS"])))
    for cls, n in (("XMM", 32), ("YMM", 32), ("ZMM", 32), ("MM", 8), ("K", 8),
                   ("ST", 8), ("TMM", 8), ("CR", 16), ("DR", 16), ("BND", 4)):
        add(cls, [(i, "%s%d" % (cls, i)) for i in range(n)])
    add("IP", [(0, "RIP"), (1, "EIP"), (2, "IP")])
    add("BSR", [(0, "BSR0")])
    return out


ALIASES = {  # alias -> XED name
    "JE": "JZ", "JNE": "JNZ", "JC": "JB", "JNC": "JNB", "JAE": "JNB", "JNAE": "JB",
    "JA": "JNBE", "JNA": "JBE", "JGE": "JNL", "JNGE": "JL", "JG": "JNLE", "JNG": "JLE",
    "JPE": "JP", "JPO": "JNP",
    "CMOVE": "CMOVZ", "CMOVNE": "CMOVNZ", "CMOVC": "CMOVB", "CMOVAE": "CMOVNB",
    "CMOVA": "CMOVNBE", "CMOVGE": "CMOVNL", "CMOVG": "CMOVNLE",
    "SETE": "SETZ", "SETNE": "SETNZ", "SETC": "SETB", "SETAE": "SETNB",
    "SETA": "SETNBE", "SETGE": "SETNL", "SETG": "SETNLE",
}


def isa_names(isa: list[str]) -> list[str]:
    """XED instruction-set names as C name parts (upper case), checked."""
    out = [n.upper() for n in isa]
    if not out or out[0] != "NONE":
        raise IdsError("instruction-set id 0 must be NONE")
    if len(set(out)) != len(out):
        raise IdsError("two instruction sets share a name")
    for n in out:
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9_]*", n):
            raise IdsError("unexpected instruction set: %r" % n)
    return out


def lines_for(ids: list[str], isa: list[str]) -> tuple[list[str], int]:
    """The text lines of the DZ_IDS region and the register count.
    ``ids``: mnemonic id names, index = id, ids[0] = INVALID.
    ``isa``: instruction-set names, index = id, isa[0] = NONE."""
    if not ids or ids[0] != "INVALID":
        raise IdsError("mnemonic id 0 must be INVALID")
    if len(ids) > 4095:
        raise IdsError("mnemonic count does not fit in 12 bits")
    if len(set(ids)) != len(ids):
        raise IdsError("duplicate mnemonic id names")
    for n in ids:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", n):
            raise IdsError("unexpected mnemonic: %r" % n)
    rs = regs()
    have = set(ids)
    lines = ["/* registers: id = class << 8 | number */"]
    lines += dz_ctext.defines([("DZ_R_" + n, "0x%04x" % v, "") for n, v in rs])
    lines += ["", "/* register operands: same spelling without _R_ */"]
    lines += dz_ctext.defines([("DZ_" + n, "dz_reg(DZ_R_%s)" % n, "") for n, _ in rs])
    lines += ["", "/* mnemonics: the ids of the row table (tools/overlay/names.dzo); "
              "%d names */" % (len(ids) - 1)]
    lines += dz_ctext.defines([("DZ_MN_" + n, "0x%03x" % i, "") for i, n in enumerate(ids)])
    lines += ["", "/* aliases */"]
    lines += dz_ctext.defines([("DZ_MN_" + a, "DZ_MN_" + t, "")
                               for a, t in sorted(ALIASES.items())
                               if t in have and a not in have])
    lines += ["", "/* dz_info.cat */"]
    lines += dz_ctext.defines([("DZ_CAT_" + n, "0x%x" % i, "") for i, n in enumerate(CATS)])
    names = isa_names(isa)
    lines += ["", "/* dz_info.isa: XED's instruction-set names; %d names */" % (len(names) - 1)]
    lines += dz_ctext.defines([("DZ_ISA_" + n, "0x%03x" % i, "") for i, n in enumerate(names)])
    return lines, len(rs)


BEGIN = "/* DZ_IDS_BEGIN: generated by tools/dz_ids.py, do not edit */"
END = "/* DZ_IDS_END */"


def splice(hdr: str | Path, ids: list[str], isa: list[str]) -> tuple[bool, int]:
    """Replace the DZ_IDS region of ``hdr``.  -> (changed, registers)."""
    lines, nreg = lines_for(ids, isa)
    with open(hdr, encoding="utf8", newline="") as f:
        txt = f.read()
    if txt.count(BEGIN) != 1 or txt.count(END) != 1:
        raise IdsError("%s must hold each DZ_IDS marker exactly once" % hdr)
    nl = "\r\n" if "\r\n" in txt else "\n"
    i, j = txt.index(BEGIN) + len(BEGIN), txt.index(END)
    new = txt[:i] + nl + nl.join(lines) + nl + txt[j:]
    if new != txt:
        with open(hdr, "w", encoding="utf8", newline="") as f:
            f.write(new)
    return new != txt, nreg


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    try:
        with open(sys.argv[1], encoding="utf8") as f:
            data = json.load(f)
        ids = data["ids"]
        changed, nreg = splice(sys.argv[2], ids, data["isa"])
    except (IdsError, OSError, ValueError, KeyError) as e:
        sys.stderr.write("dz_ids: %s\n" % e)
        return 1
    print("registers %d, mnemonics %d, %s" % (
        nreg, len(ids) - 1, "spliced" if changed else "up to date"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
