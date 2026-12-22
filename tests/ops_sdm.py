#!/usr/bin/env python3
"""Operand access and flags of common instructions, written by hand from the
Intel SDM (instruction pages of Vol. 2, EFLAGS cross-reference of Vol. 1
Appendix A) and compared with what ops_vectors.py expects of the library.

    python -I tests/ops_sdm.py          (stand-alone: print the comparison)

FACTS, one line per instruction in 64-bit mode:

  bytes | text | access per operand | general registers read | written |
  flags tested | modified | set | cleared | undefined | misc

Registers by their name without size prefix; flags by letter (o s z a p c d);
"-" is none, "?" is not compared.  A register in an address counts as read.
A write that may not happen (cmovcc, a shift by a count that can be 0) is
"cw".  XED's reading is kept where it is only more cautious than the SDM:
LEAVE counts rSP as read.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import ops_vectors as ov  # noqa: E402

FACTS = """
4801d8       | add rax, rbx            | rw r     | ax bx    | ax       | - | oszapc | - | - | - | -
480103       | add [rbx], rax          | rw r     | ax bx    | -        | - | oszapc | - | - | - | rd wr
4811d8       | adc rax, rbx            | rw r     | ax bx    | ax       | c | oszapc | - | - | - | -
4829d8       | sub rax, rbx            | rw r     | ax bx    | ax       | - | oszapc | - | - | - | -
4819d8       | sbb rax, rbx            | rw r     | ax bx    | ax       | c | oszapc | - | - | - | -
4839d8       | cmp rax, rbx            | r r      | ax bx    | -        | - | oszapc | - | - | - | -
4821d8       | and rax, rbx            | rw r     | ax bx    | ax       | - | szp    | - | oc | a | -
4809d8       | or rax, rbx             | rw r     | ax bx    | ax       | - | szp    | - | oc | a | -
31c0         | xor eax, eax            | rw r     | ax       | ax       | - | szp    | - | oc | a | -
85c0         | test eax, eax           | r r      | ax       | -        | - | szp    | - | oc | a | -
f6d8         | neg al                  | rw       | ax       | ax       | - | oszapc | - | - | - | -
f7d1         | not ecx                 | rw       | cx       | cx       | - | -      | - | - | - | -
ffc1         | inc ecx                 | rw       | cx       | cx       | - | oszap  | - | - | - | -
ff09         | dec dword [rcx]         | rw       | cx       | -        | - | oszap  | - | - | - | rd wr
4889d8       | mov rax, rbx            | w r      | bx       | ax       | - | -      | - | - | - | -
488b4408f8   | mov rax, [rax+rcx-8]    | w r      | ax cx    | ax       | - | -      | - | - | - | rd
48890424     | mov [rsp], rax          | w r      | ax sp    | -        | - | -      | - | - | - | wr
b801000000   | mov eax, 1              | w r      | -        | ax       | - | -      | - | - | - | -
0fb6c8       | movzx ecx, al           | w r      | ax       | cx       | - | -      | - | - | - | -
480fbe0a     | movsx rcx, byte [rdx]   | w r      | dx       | cx       | - | -      | - | - | - | rd
4863c8       | movsxd rcx, eax         | w r      | ax       | cx       | - | -      | - | - | - | -
488d440b08   | lea rax, [rbx+rcx+8]    | w -      | bx cx    | ax       | - | -      | - | - | - | -
4887d8       | xchg rax, rbx           | rw rw    | ax bx    | ax bx    | - | -      | - | - | - | -
0fc8         | bswap eax               | rw       | ax       | ax       | - | -      | - | - | - | -
480fc1d8     | xadd rax, rbx           | rw rw    | ax bx    | ax bx    | - | oszapc | - | - | - | -
480fb10b     | cmpxchg [rbx], rcx      | ? r      | ax bx cx | ax       | - | oszapc | - | - | - | rd wr
480fc70b     | cmpxchg8b/16b [rbx]     | ?        | ax bx cx dx | ax dx | - | z     | - | - | - | rd wr
c1e005       | shl eax, 5              | rw r     | ax       | ax       | - | szpc   | - | - | oa | -
d1e0         | shl eax, 1              | rw r     | ax       | ax       | - | oszpc  | - | - | a | -
48c1f801     | sar rax, 1              | rw r     | ax       | ax       | - | oszpc  | - | - | a | -
c1e000       | shl eax, 0              | rw r     | ax       | ax       | - | -      | - | - | - | -
d3e8         | shr eax, cl             | rw r     | ax cx    | ax       | - | szpc   | - | - | oa | -
c1c003       | rol eax, 3              | rw r     | ax       | ax       | - | c      | - | - | o | -
d1c0         | rol eax, 1              | rw r     | ax       | ax       | - | oc     | - | - | - | -
d1d0         | rcl eax, 1              | rw r     | ax       | ax       | c | oc     | - | - | - | -
0fa4d804     | shld eax, ebx, 4        | rcw r r   | ax bx    | ax       | - | szpc   | - | - | oa | -
f7e1         | mul ecx                 | r        | ax cx    | ax dx    | - | oc     | - | - | szap | -
0fafc1       | imul eax, ecx           | rw r     | ax cx    | ax       | - | oc     | - | - | szap | -
6bc105       | imul eax, ecx, 5        | w r r    | cx       | ax       | - | oc     | - | - | szap | -
f7f1         | div ecx                 | r        | ax cx dx | ax dx    | - | -      | - | - | oszapc | -
48f7f9       | idiv rcx                | r        | ax cx dx | ax dx    | - | -      | - | - | oszapc | -
99           | cdq                     |          | ax       | dx       | - | -      | - | - | - | -
4898         | cdqe                    |          | ax       | ax       | - | -      | - | - | - | -
0fa3c8       | bt eax, ecx             | r r      | ax cx    | -        | - | c      | - | - | osap | -
0fabc8       | bts eax, ecx            | rw r     | ax cx    | ax       | - | c      | - | - | osap | -
0fbcc1       | bsf eax, ecx            | ? r      | ?        | ax       | - | z      | - | - | osapc | -
f30fb8c1     | popcnt eax, ecx         | w r      | cx       | ax       | - | z      | - | osapc | - | -
f30fbcc1     | tzcnt eax, ecx          | w r      | cx       | ax       | - | zc     | - | - | osap | -
f30fbdc1     | lzcnt eax, ecx          | w r      | cx       | ax       | - | zc     | - | - | osap | -
0f44c1       | cmovz eax, ecx          | cw r     | cx       | ax       | z | -      | - | - | - | -
0f4fc1       | cmovg eax, ecx          | cw r     | cx       | ax       | zso | -    | - | - | - | -
0f94c0       | setz al                 | w        | -        | ax       | z | -      | - | - | - | -
7400         | jz                      | r        | -        | -        | z | -      | - | - | - | -
7600         | jbe                     | r        | -        | -        | cz | -     | - | - | - | -
7c00         | jl                      | r        | -        | -        | so | -     | - | - | - | -
e2fe         | loop                    | r        | cx       | cx       | - | -      | - | - | - | -
e3fe         | jrcxz                   | r        | cx       | -        | - | -      | - | - | - | -
53           | push rbx                | r        | bx sp    | sp       | - | -      | - | - | - | wr push
5b           | pop rbx                 | w        | sp       | bx sp    | - | -      | - | - | - | rd pop
ff33         | push qword [rbx]        | r        | bx sp    | sp       | - | -      | - | - | - | rd wr push
e800000000   | call                    | r        | sp       | sp       | - | -      | - | - | - | wr push
ffd0         | call rax                | r        | ax sp    | sp       | - | -      | - | - | - | wr push
ffe0         | jmp rax                 | r        | ax       | -        | - | -      | - | - | - | -
c3           | ret                     |          | sp       | sp       | - | -      | - | - | - | rd pop
c21000       | ret 16                  | r        | sp       | sp       | - | -      | - | - | - | rd pop
c9           | leave                   |          | sp bp    | sp bp    | - | -      | - | - | - | rd
0fa2         | cpuid                   |          | ax cx    | ax bx cx dx | - | -   | - | - | - | serial
0f31         | rdtsc                   |          | -        | ax dx    | - | -      | - | - | - | -
0f05         | syscall                 |          | ?        | cx 11    | ? | ?      | ? | ? | ? | ?
0f30         | wrmsr                   |          | ax cx dx | -        | - | -      | - | - | - | priv serial
f4           | hlt                     |          | -        | -        | - | -      | - | - | - | priv
f8           | clc                     |          | -        | -        | - | -      | - | c | - | -
f9           | stc                     |          | -        | -        | - | -      | c | - | - | -
f5           | cmc                     |          | -        | -        | c | c      | - | - | - | -
fc           | cld                     |          | -        | -        | - | -      | - | d | - | -
fd           | std                     |          | -        | -        | - | -      | d | - | - | -
9f           | lahf                    |          | -        | ax       | szapc | -  | - | - | - | -
9e           | sahf                    |          | ax       | -        | - | szapc  | - | - | - | -
a4           | movsb                   |          | si di    | si di    | d | -      | - | - | - | rd wr
f3a4         | rep movsb               |          | cx si di | cx si di | d | -      | - | - | - | rd wr
a6           | cmpsb                   |          | si di    | si di    | d | oszapc | - | - | - | rd
ae           | scasb                   |          | ax di    | di       | d | oszapc | - | - | - | rd
aa           | stosb                   |          | ax di    | di       | d | -      | - | - | - | wr
ac           | lodsb                   |          | si       | ax si    | d | -      | - | - | - | rd
d7           | xlatb                   |          | ax bx    | ax       | - | -      | - | - | - | rd
660f2fc1     | comisd xmm0, xmm1       | r r      | -        | -        | - | zpc    | - | osa | - | -
0f2ec1       | ucomiss xmm0, xmm1      | r r      | -        | -        | - | zpc    | - | osa | - | -
660f3817c1   | ptest xmm0, xmm1        | r r      | -        | -        | - | zc     | - | osap | - | -
f20f2ac1     | cvtsi2sd xmm0, ecx      | ? r      | cx       | -        | - | -      | - | - | - | -
c4e270f2c2   | andn eax, ecx, edx      | w r r    | cx dx    | ax       | - | sz     | - | oc | ap | -
c4e270f7c2   | bextr eax, edx, ecx     | w r r    | cx dx    | ax       | - | z      | - | oc | sap | -
c4e278f3da   | blsi eax, edx           | w r      | dx       | ax       | - | szc    | - | o | ap | -
c4e27917c1   | vptest xmm0, xmm1       | r r      | -        | -        | - | zc     | - | osap | - | -
c4e278f3ca   | blsr eax, edx           | w r      | dx       | ax       | - | szc    | - | o | ap | -
c4e273f6c2   | mulx eax, ecx, edx      | w w r    | dx       | ax cx    | - | -      | - | - | - | -
c4e271f7c2   | shlx eax, edx, ecx      | w r r    | cx dx    | ax       | - | -      | - | - | - | -
0fc7f0       | rdrand eax              | w        | -        | ax       | - | c      | - | oszap | - | -
27:1         | daa                     |          | ax       | ax       | ac | szapc | - | - | o | -
d40a:1       | aam                     | r        | ax       | ax       | - | szp    | - | - | oac | -
""".strip().splitlines()

LETTERS = {"o": "of", "s": "sf", "z": "zf", "a": "af", "p": "pf", "c": "cf", "d": "df"}
MISC = {"rd": ov.MEM_RD, "wr": ov.MEM_WR, "push": ov.PUSH, "pop": ov.POP, "priv": ov.PRIV,
        "serial": ov.SERIAL}


def _regs(text: str) -> int:
    return sum(1 << (int(r) if r.isdigit() else ov.ORDER.index(r.upper()))
               for r in text.split() if r != "-")


def _flags(text: str) -> int:
    return sum(ov.FLAG_BIT[LETTERS[c]] for c in text if c != "-")


def _wrong(name: str, want: str, value: int, got: int) -> list[str]:
    if "?" in want or value == got:
        return []
    return ["%s %#x, SDM %#x" % (name, got, value)]


def compare(fields: list[str], ops: list[tuple[int, ...]], info: bytes) -> list[str]:
    """The differences between one FACTS line and an expectation."""
    out = []
    access = fields[2].split()
    if len(access) != len(ops):
        return ["%d operands, SDM %d" % (len(ops), len(access))]
    for i, (a, op) in enumerate(zip(access, ops)):
        out += _wrong("access of operand %d" % i, a, 0 if a == "-" else ov.ACCESS.get(a, -1),
                      op[2])
    v = struct.unpack("<9IH2B4B2H", info)
    out += _wrong("gpr_rd", fields[3], "?" in fields[3] or _regs(fields[3]), v[0])
    out += _wrong("gpr_wr", fields[4], "?" in fields[4] or _regs(fields[4]), v[1])
    for name, text, got in zip(("tested", "modified", "set", "cleared", "undefined"),
                               fields[5:10], v[4:9]):
        out += _wrong("flags " + name, text, "?" in text or _flags(text), got)
    misc = fields[10]
    out += _wrong("misc", misc, "?" in misc or sum(
        MISC[m] for m in misc.split() if m != "-"), v[15])
    return out


def check() -> tuple[bytes, list[tuple[str, list[str]]]]:
    """-> (vector records, [(text, differences)])."""
    if ov._EXPECT is None:
        ov._init(str(ROOT / "build" / "rows.json"), str(ROOT / "build" / "xed_patterns.json"))
    blob, results = [], []
    for line in FACTS:
        fields = [f.strip() for f in line.split("|")]
        code, _, mode = fields[0].partition(":")
        data, word = bytes.fromhex(code), int(mode or 2)
        x = ov._decode(data, word)
        if x is None:
            results.append((line, ["not decoded"]))
            continue
        rec, bad = ov.record(data, word, x, 0x401000)
        blob.append(rec)
        p = ov._EXPECT.pattern(x)
        ops = ov._EXPECT.ops(p, x)
        results.append((fields[0] + " " + fields[1], bad + compare(fields, ops, rec[-48:])))
    return b"".join(blob), results


def records() -> tuple[bytes, int, list[str]]:
    """For ops_vectors.py: (records, count, complaints)."""
    blob, results = check()
    return blob, len(results), ["sdm %s: %s" % (t, "; ".join(d)) for t, d in results if d]


def main() -> int:
    try:
        _, results = check()
    except (OSError, json.JSONDecodeError, ov.VectorError) as e:
        print("ops_sdm: %s" % e, file=sys.stderr)
        return 1
    for text, diff in results:
        print("%-5s %s%s" % ("DIFF" if diff else "ok", text, ": " + "; ".join(diff) if diff else ""))
    bad = sum(bool(d) for _, d in results)
    print("ops_sdm: %d instructions, %d differ" % (len(results), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
