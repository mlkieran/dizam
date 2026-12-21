#!/usr/bin/env python3
"""Independent check of build/rows.json against NASM.

    python tests/gen_check.py [rows.json]        (default: build/rows.json)

Each test is one real instruction.  NASM assembles it; a small splitter
written here (it shares no code with tools/dz_rows.py) cuts the bytes into
prefixes, encoding space, map, opcode, ModRM and payload bits; the resulting
machine state is looked up in rows.json.  A test passes when exactly one row
matches and that row's printed mnemonic is the one NASM was given.  The run
also fails when some (encoding space, map) of rows.json has no passing test.

The row format this relies on is the documented one (tools/dz_gen.py): a row
matches when its space and map are the instruction's, the opcode is in one
of its ``match`` entries and one cube of that entry accepts every variable
of the state.  For a condition-code row the mnemonic is picked by the low
opcode nibble or, for CCMP / CTEST, by the source condition code in the
EVEX payload.

Needs NASM 3.01 or newer on PATH (APX syntax).  Exit status 0 only when
every test passes and at least 200 tests ran.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MIN_TESTS = 200


class NasmError(Exception):
    """NASM failed without naming a source line."""

# NASM spelling -> the spelling XED's class name gives (README section 8).
ALIAS = {"e": "z", "ne": "nz", "a": "nbe", "ae": "nb", "c": "b", "nc": "nb",
         "na": "be", "nae": "b", "g": "nle", "ge": "nl", "ng": "le",
         "nge": "l", "pe": "p", "po": "np"}
CC_STEMS = ("cfcmov", "cmov", "ccmp", "ctest", "set", "j")
PREFIX_WORDS = ("lock", "rep", "repe", "repz", "repne", "repnz", "o16", "o32",
                "o64", "a16", "a32", "bnd", "notrack")

# (bits, NASM source) or (bits, NASM source, expected printed mnemonic)
TESTS = [
    # one-byte map: ALU, immediates, opcode+register
    (64, "add byte [rax], cl"), (64, "add ecx, edx"), (64, "add cl, [rax]"),
    (64, "add ecx, [rax]"), (64, "add al, 5"), (64, "add eax, 0x12345678"),
    (64, "or r8, r9"), (64, "adc bx, cx"), (64, "sbb rax, 0x1234567"),
    (64, "and eax, [rel $+8]"), (64, "sub ecx, 0x12345678"), (64, "xor al, al"),
    (64, "cmp rcx, 5"), (64, "test eax, ecx"), (64, "test al, 1"),
    (64, "mov eax, 0x12345678"), (64, "mov rcx, 0x123456789abcdef0"),
    (64, "mov cl, 5"), (64, "mov r9b, 5"), (64, "mov [rax], ecx"),
    (64, "mov ecx, [rax+rbx*4+8]"), (64, "mov word [rax], 0x1234"),
    (64, "mov qword [rax], 0x1234"), (64, "mov eax, [qword 0x1122334455667788]"),
    (64, "mov ax, ds"), (64, "mov es, ax"), (64, "lea rax, [rbx+rcx]"),
    (64, "push rbx"), (64, "push r12"), (64, "pop rcx"), (64, "push 5"),
    (64, "push 0x12345"), (64, "xchg eax, ecx"), (64, "xchg r8, rax"),
    (64, "xchg ecx, [rax]"), (64, "nop"), (64, "pause"),
    (64, "movsxd rax, ecx"), (64, "imul eax, ecx, 5"),
    (64, "imul eax, ecx, 0x12345"), (64, "enter 16, 1"), (64, "leave"),
    (64, "ret"), (64, "ret 8"), (64, "retf"), (64, "int3"), (64, "int 0x80"),
    (64, "iretq"), (64, "hlt"), (64, "cmc"), (64, "clc"), (64, "std"),
    (64, "cbw"), (64, "cwde"), (64, "cdqe"), (64, "cwd"), (64, "cdq"),
    (64, "cqo"), (64, "pushfq"), (64, "popfq"), (64, "sahf"), (64, "xlatb", "xlat"),
    (64, "in al, 0x10"), (64, "out dx, eax"), (64, "fwait"),
    # group opcodes
    (64, "add byte [rax], 5"), (64, "add dword [rax], 0x12345678"),
    (64, "add dword [rax], 5"), (64, "or ecx, 0x100"), (64, "cmp byte [rax], 1"),
    (64, "rol ecx, 3"), (64, "ror byte [rax], 1"), (64, "rcl ecx, cl"),
    (64, "shl eax, 1"), (64, "shr rax, cl"), (64, "sar dword [rax], 7"),
    (64, "test byte [rax], 5"), (64, "test dword [rax], 0x1000"),
    (64, "not byte [rax]"), (64, "neg dword [rax]"), (64, "mul ecx"),
    (64, "imul rcx"), (64, "div cl"), (64, "idiv ecx"),
    (64, "inc dword [rax]"), (64, "dec cl"), (64, "call rax"),
    (64, "jmp [rax]"), (64, "push qword [rax]"), (64, "pop qword [rax]"),
    (64, "sldt eax"), (64, "ltr ax"), (64, "verr word [rax]"),
    (64, "sgdt [rax]"), (64, "lidt [rax]"), (64, "invlpg [rax]"),
    (64, "smsw eax"), (64, "swapgs"), (64, "rdtscp"), (64, "xgetbv"),
    (64, "vmcall"), (64, "monitor"), (64, "mwait"), (64, "clac"),
    (64, "bt eax, 3"), (64, "bts dword [rax], 3"), (64, "btc ecx, 1"),
    (64, "cmpxchg8b [rax]"), (64, "cmpxchg16b [rax]"), (64, "rdrand eax"),
    (64, "rdseed rcx"), (64, "rdpid rax"), (64, "fxsave [rax]"),
    (64, "ldmxcsr [rax]"), (64, "lfence"), (64, "mfence"), (64, "sfence"),
    (64, "clflush [rax]"), (64, "clflushopt [rax]"), (64, "xsave [rax]"),
    (64, "prefetchnta [rax]"), (64, "prefetcht0 [rax]"),
    (64, "nop dword [rax]"), (64, "rdfsbase rax"),
    # condition codes
    (64, "jo short $"), (64, "jnle short $"), (64, "je short $"),
    (64, "jb short $"), (64, "jo near $+0x1000"), (64, "jg near $+0x1000"),
    (64, "jne near $+0x1000"), (64, "seto al"), (64, "setne byte [rax]"),
    (64, "setge cl"), (64, "cmovo eax, ecx"), (64, "cmova rax, [rbx]"),
    (64, "cmovle cx, dx"), (64, "cmovs eax, ecx"),
    # 66 / REX.W operand-size variants
    (64, "add cx, dx"), (64, "add rcx, rdx"), (64, "mov ax, 0x1234"),
    (64, "push ax"), (64, "movzx eax, cl"), (64, "movzx ax, byte [rax]"),
    (64, "movsx rax, word [rbx]"), (64, "popcnt ax, cx"),
    (64, "popcnt rax, rcx"), (64, "bswap eax"), (64, "bswap r10"),
    (64, "shld ax, cx, 3"), (64, "movbe eax, [rax]"), (64, "crc32 eax, cl"),
    (64, "crc32 rax, rcx"), (64, "xadd [rax], ecx"),
    # LOCK and REP
    (64, "lock add dword [rax], 5"), (64, "lock xchg [rax], ecx"),
    (64, "lock cmpxchg [rax], ecx"), (64, "lock inc byte [rax]"),
    (64, "lock bts dword [rax], 3"), (64, "lock xadd [rax], cl"),
    (64, "lock neg qword [rax]"), (64, "movsb"), (64, "rep movsb"),
    (64, "rep movsq"), (64, "rep stosd"), (64, "repe cmpsb"),
    (64, "repne scasb"), (64, "repne scasw"), (64, "lodsq"),
    (64, "rep insb"), (64, "rep outsw"), (64, "cmpsq"),
    # two-byte and three-byte maps, SSE
    (64, "syscall"), (64, "cpuid"), (64, "rdtsc"), (64, "ud2"),
    (64, "wbinvd"), (64, "wbnoinvd"), (64, "lzcnt eax, ecx"),
    (64, "tzcnt eax, ecx"), (64, "bsr eax, ecx"), (64, "bsf rax, [rbx]"),
    (64, "endbr64"), (64, "rdsspq rax"), (64, "cldemote [rax]"),
    (64, "addps xmm1, xmm2"), (64, "addpd xmm1, xmm2"),
    (64, "addss xmm1, xmm2"), (64, "addsd xmm1, [rax]"),
    (64, "movups xmm1, [rax]"), (64, "movaps [rax], xmm9"),
    (64, "movsd xmm1, xmm2"), (64, "movss [rax], xmm1"),
    (64, "movd xmm1, eax"), (64, "movq xmm1, rax"), (64, "movq mm1, [rax]"),
    (64, "movq xmm1, xmm2"), (64, "paddb mm1, mm2"), (64, "paddb xmm1, xmm2"),
    (64, "psrlw xmm1, 3"), (64, "psllq mm1, 3"), (64, "pshufd xmm1, xmm2, 0x1b"),
    (64, "cmpps xmm1, xmm2, 3"), (64, "cmpsd xmm1, xmm2, 3"),
    (64, "pextrw eax, xmm1, 3"), (64, "pextrw [rax], xmm1, 3"),
    (64, "pinsrw xmm1, eax, 3"), (64, "cvtsi2sd xmm1, rax"),
    (64, "cvttss2si eax, xmm1"), (64, "movmskps eax, xmm1"),
    (64, "maskmovdqu xmm1, xmm2"), (64, "pshufb xmm1, xmm2"),
    (64, "pshufb mm1, mm2"), (64, "palignr xmm1, xmm2, 3"),
    (64, "pmovzxbw xmm1, [rax]"), (64, "ptest xmm1, xmm2"),
    (64, "roundsd xmm1, xmm2, 3"), (64, "pclmulqdq xmm1, xmm2, 0"),
    (64, "aesenc xmm1, xmm2"), (64, "sha256rnds2 xmm1, xmm2"),
    (64, "adcx eax, ecx"), (64, "adox rax, rcx"), (64, "movdir64b rax, [rbx]"),
    (64, "extrq xmm1, 4, 8"), (64, "insertq xmm1, xmm2, 4, 8"),
    (64, "movntsd [rax], xmm1"),
    # 3DNow! and x87
    (64, "pfadd mm1, mm2"), (64, "pfrcp mm1, [rax]"), (64, "pavgusb mm1, mm2"),
    (64, "pi2fd mm1, mm2"), (64, "femms"), (64, "prefetchw [rax]"),
    (64, "fadd st0, st1"), (64, "fadd dword [rax]"), (64, "fadd qword [rax]"),
    (64, "fadd st3, st0"), (64, "faddp st1, st0"), (64, "fld1"),
    (64, "fldz"), (64, "fld tword [rax]"), (64, "fild word [rax]"),
    (64, "fistp qword [rax]"), (64, "fxch st1"), (64, "fstp st1"),
    (64, "fcomip st0, st1"), (64, "fucompp"), (64, "fnstsw ax"),
    (64, "fninit"), (64, "fldenv [rax]"), (64, "fnstenv [rax]"),
    (64, "fnsave [rax]"), (64, "frstor [rax]"), (64, "fldcw [rax]"),
    (64, "fsin"), (64, "fcmovb st0, st1"), (64, "fbld [rax]"),
    # VEX
    (64, "vaddps xmm1, xmm2, xmm3"), (64, "vaddps ymm1, ymm2, [rax]"),
    (64, "vaddpd ymm9, ymm10, ymm11"), (64, "vaddsd xmm1, xmm2, xmm3"),
    (64, "vmovss xmm1, [rax]"), (64, "vmovss xmm1, xmm2, xmm3"),
    (64, "vpor xmm1, xmm2, xmm3"), (64, "vpor ymm1, ymm2, ymm3"),
    (64, "vpsllw xmm1, xmm2, 3"), (64, "vpshufd ymm1, ymm2, 3"),
    (64, "vblendvps xmm1, xmm2, xmm3, xmm4"),
    (64, "vfmadd231ps ymm1, ymm2, ymm3"), (64, "vfmadd132sd xmm1, xmm2, [rax]"),
    (64, "vpgatherdd ymm1, [rax+ymm2*4], ymm3"),
    (64, "vgatherqpd xmm1, [rax+xmm2*8], xmm3"), (64, "vzeroupper"),
    (64, "vzeroall"), (64, "vbroadcastss ymm1, [rax]"),
    (64, "vbroadcastss xmm1, xmm2"), (64, "vextractf128 xmm1, ymm2, 1"),
    (64, "vcvtsi2sd xmm1, xmm2, rax"), (64, "vmovd xmm1, eax"),
    (64, "vmovq xmm1, rax"), (64, "vpextrw eax, xmm1, 3"),
    (64, "vcmpps ymm1, ymm2, ymm3, 3"), (64, "vaesenc ymm1, ymm2, ymm3"),
    (64, "vpclmulqdq xmm1, xmm2, xmm3, 0"), (64, "vfmaddps xmm1, xmm2, xmm3, xmm4"),
    (64, "kmovw k1, k2"), (64, "kmovw k1, eax"), (64, "kmovq k1, [rax]"),
    (64, "kaddb k1, k2, k3"), (64, "kshiftlw k1, k2, 3"),
    (64, "andn eax, ecx, edx"), (64, "andn rax, rcx, rdx"),
    (64, "bextr eax, ecx, edx"), (64, "blsr eax, ecx"), (64, "blsi rax, rcx"),
    (64, "mulx eax, ecx, edx"), (64, "pdep rax, rcx, rdx"),
    (64, "sarx eax, ecx, edx"), (64, "rorx eax, ecx, 5"),
    (64, "tileloadd tmm1, [rax+rbx*1]"), (64, "tilezero tmm3"),
    (64, "tdpbssd tmm1, tmm2, tmm3"), (64, "vpdpbusd xmm1, xmm2, xmm3"),
    (64, "cmpbexadd [rax], ecx, edx"), (64, "tdpbf8ps tmm1, tmm2, tmm3"),
    (64, "tdphf8ps tmm1, tmm2, tmm3"), (64, "urdmsr rax, 0x12345"),
    (64, "rdmsr rax, 0x12345"), (64, "wrmsrns 0x12345, rax"),
    # XOP
    (64, "vpcmov xmm1, xmm2, xmm3, xmm4"), (64, "vprotb xmm1, xmm2, 3"),
    (64, "vprotb xmm1, xmm2, xmm3"), (64, "vphaddbw xmm1, xmm2"),
    (64, "blcfill eax, ecx"), (64, "blsfill rax, rcx"),
    (64, "bextr eax, ecx, 0x12345"), (64, "llwpcb eax"),
    # EVEX: vector lengths, masking, broadcast, rounding
    (64, "vaddps zmm1, zmm2, zmm3"), (64, "vaddps xmm17, xmm2, xmm3"),
    (64, "vaddps ymm17, ymm2, ymm3"), (64, "vaddps zmm1{k1}{z}, zmm2, [rax]{1to16}"),
    (64, "vaddps ymm1{k2}, ymm2, [rax]{1to8}"),
    (64, "vaddps zmm1, zmm2, zmm3, {rn-sae}"), (64, "vaddpd zmm1{k1}, zmm2, zmm3, {rz-sae}"),
    (64, "vaddsd xmm1{k1}, xmm2, xmm3, {ru-sae}"), (64, "vcmpps k1, zmm1, zmm2, {sae}, 3"),
    (64, "vcmppd k1{k2}, ymm1, [rax]{1to4}, 3"), (64, "vmovdqa64 zmm1, [rax]"),
    (64, "vmovdqu8 xmm1{k1}{z}, xmm2"), (64, "vmovups [rax]{k1}, zmm1"),
    (64, "vpaddd zmm1, zmm2, zmm3"), (64, "vpaddq ymm1{k1}, ymm2, [rax]{1to4}"),
    (64, "vpternlogd zmm1, zmm2, zmm3, 0x55"), (64, "vpsllw zmm1, zmm2, 3"),
    (64, "vpsrad xmm1{k1}, [rax]{1to4}, 3"), (64, "vpgatherdd zmm1{k1}, [rax+zmm2*4]"),
    (64, "vscatterdps [rax+ymm2*4]{k1}, ymm1"), (64, "vcompressps [rax]{k1}, zmm1"),
    (64, "vcvtsi2sd xmm1, xmm2, rax"), (64, "{evex} vcvtsi2sd xmm1, xmm2, eax"),
    (64, "vcvtsd2si eax, xmm17"), (64, "vcomiss xmm1, xmm2, {sae}"),
    (64, "vextractf32x4 xmm1, zmm2, 1"), (64, "vinserti64x4 zmm1, zmm2, ymm3, 1"),
    (64, "vbroadcastss zmm1, xmm2"), (64, "vpbroadcastd zmm1, eax"),
    (64, "vpmovqd ymm1, zmm2"), (64, "vpmovb2m k1, zmm1"), (64, "vptestmd k1, zmm1, zmm2"),
    (64, "vfmadd231ps zmm1, zmm2, zmm3"), (64, "vfmadd231sd xmm1{k1}, xmm2, xmm3, {rd-sae}"),
    (64, "vpopcntb zmm1, zmm2"), (64, "vpopcntb xmm1, xmm2"),
    (64, "vgf2p8mulb zmm1, zmm2, zmm3"), (64, "vp2intersectd k2, zmm1, zmm2"),
    (64, "vaddph zmm1, zmm2, zmm3"), (64, "vaddsh xmm1, xmm2, [rax]"),
    (64, "vcvtph2w ymm1, [rax]{1to16}"), (64, "vfmadd231ph zmm1, zmm2, zmm3"),
    (64, "vfcmaddcph zmm1, zmm2, zmm3"), (64, "vmovw xmm1, word [rax]"),
    (64, "vmovsh xmm1, xmm2, xmm3"), (64, "{evex} vpextrw eax, xmm1, 3"),
    (64, "{evex} vmovd xmm1, eax"), (64, "vpord xmm1, xmm2, xmm3"),
    # APX: REX2, promoted EVEX, map 4
    (64, "add r16, rax"), (64, "mov r31d, [r17+r18*2]"), (64, "push r20"),
    (64, "pushp rax"), (64, "popp rbx"), (64, "imul r16d, r17d"),
    (64, "movzx r16d, r17b"), (64, "jmpabs 0x1122334455667788"),
    (64, "add rax, rbx, rcx"), (64, "add eax, [rbx], ecx"),
    (64, "{nf} add rax, rbx"), (64, "{evex} add rax, rbx"),
    (64, "{nf} sub rax, rbx, rcx"), (64, "{evex} add ax, bx"),
    (64, "{evex} add al, bl"), (64, "sub rax, rbx, 5"),
    (64, "inc rax, rbx"), (64, "{nf} neg rcx"), (64, "not rax, rbx"),
    (64, "shl rax, rbx, 3"), (64, "{nf} imul rax, rbx, 5"),
    (64, "ccmpb {dfv=cf} rax, rbx"), (64, "ccmps {dfv=} rax, rbx"),
    (64, "ccmpt {dfv=of} eax, [rbx]"), (64, "ccmpnle {dfv=zf} rax, 5"),
    (64, "ctestnz {dfv=zf} rax, rbx"), (64, "ctestf {dfv=} al, 1"),
    (64, "push2 rax, rbx"), (64, "pop2 rax, rbx"), (64, "push2p r16, r17"),
    (64, "pop2p rax, rbx"), (64, "{zu} setz al", "setz"),
    (64, "{evex} setb cl"), (64, "{zu} imul ax, bx, 5", "imul"),
    (64, "cfcmovb rax, rbx"), (64, "cfcmovne [rax], rbx"),
    (64, "cmovb rax, rbx, rcx"), (64, "{evex} kmovw k1, k2"),
    (64, "{evex} kmovd k1, [r16]"), (64, "{evex} andn eax, ebx, ecx"),
    (64, "{nf} blsr eax, ecx"), (64, "{evex} sarx eax, ecx, edx"),
    (64, "{evex} movbe eax, [rax]"), (64, "{evex} lzcnt eax, ecx"),
    (64, "{evex} crc32 eax, cl"), (64, "{evex} adcx eax, ecx"),
    (64, "{evex} shld eax, ecx, 3"), (64, "{evex} tileloadd tmm1, [rax+rbx*1]"),
    (64, "{evex} urdmsr rax, 0x12345"), (64, "urdmsr r16, 0x12345"),
    (64, "rdmsr r17, 0x12345"), (64, "senduipi rax"),
    # 32-bit mode
    (32, "add ecx, edx"), (32, "add cx, dx"), (32, "inc ecx"), (32, "dec esi"),
    (32, "pusha", "pushad"), (32, "pushaw", "pusha"), (32, "popad"),
    (32, "call 0x1234:0x56789abc"), (32, "jmp 0x1234:0x56789abc"),
    (32, "les eax, [ecx]"), (32, "lds eax, [ecx]"), (32, "bound eax, [ecx]"),
    (32, "bound ax, [ecx]"), (32, "aaa"), (32, "aam"), (32, "daa"),
    (32, "arpl [eax], cx"), (32, "into"), (32, "push es"), (32, "pop ds"),
    (32, "salc"), (32, "jecxz $"), (32, "jcxz $"), (32, "loop $"),
    (32, "mov eax, [0x12345678]"), (32, "mov ax, [bx+si]"),
    (32, "jo near $+0x1000"), (32, "call $+0x1000"), (32, "iret", "iretd"),
    (32, "iretw", "iret"), (32, "pushfd"), (32, "pushfw", "pushf"),
    (32, "cwde"), (32, "cbw"), (32, "fldenv [eax]"), (32, "o16 fnsave [eax]", "fnsave"),
    (32, "vaddps xmm1, xmm2, xmm3"), (32, "vaddps zmm1, zmm2, zmm3"),
    (32, "andn eax, ecx, edx"), (32, "kmovw k1, k2"), (32, "sysenter"),
    (32, "rep movsd"), (32, "lock add dword [eax], 5"), (32, "xbegin $+0x100"),
    # 16-bit mode
    (16, "add cx, dx"), (16, "add ecx, edx"), (16, "cwde"), (16, "cbw"),
    (16, "jcxz $"), (16, "jecxz $"), (16, "mov ax, [0x1234]"),
    (16, "mov eax, [0x1234]"), (16, "mov ax, [bx+si+4]"), (16, "mov ax, [eax]"),
    (16, "push ax"), (16, "push eax"), (16, "pusha"), (16, "pushad"),
    (16, "call 0x1234:0x5678"), (16, "jmp short $"), (16, "jz near $+0x100"),
    (16, "ret"), (16, "retf 4"), (16, "iret"), (16, "inc bx"), (16, "les ax, [bx]"),
    (16, "bound ax, [bx]"), (16, "lea ax, [bx+di]"), (16, "rep stosw"),
    (16, "fnstenv [bx]"), (16, "frstor [bx]"), (16, "enter 8, 0"),
    (16, "addps xmm1, xmm2"), (16, "vaddps xmm1, xmm2, xmm3"),
    (16, "imul ax, cx, 5"), (16, "xchg ax, bx"),
]


def expected_text(source: str) -> str:
    """The printed mnemonic a row must have for a NASM source line."""
    words = [w for w in re.sub(r"\{[^}]*\}", " ", source).split()
             if w not in PREFIX_WORDS]
    name = words[0]
    for stem in CC_STEMS:
        if name.startswith(stem) and name[len(stem):] in ALIAS:
            return stem + ALIAS[name[len(stem):]]
    return name


def assemble(bits: int, sources: list[str], workdir: str) -> dict[int, bytes | str]:
    """-> {index: bytes or error text} for the sources of one mode."""
    asm = Path(workdir, "t%d.asm" % bits)
    lst = Path(workdir, "t%d.lst" % bits)
    out: dict[int, bytes | str] = {}
    live = dict(enumerate(sources))
    while live:
        order = sorted(live)
        with open(asm, "w", encoding="ascii", newline="\n") as f:
            f.write("bits %d\n" % bits)
            f.writelines(live[i] + "\n" for i in order)
        run = subprocess.run(["nasm", "-w-all", "-f", "bin", "-l", lst, "-o",
                              Path(workdir, "t.bin"), asm],
                             capture_output=True, text=True)
        bad: dict[int, str] = {}
        for m in re.finditer(r":(\d+): error: (.*)", run.stderr):
            bad.setdefault(order[int(m.group(1)) - 2], m.group(2))
        if run.returncode != 0 and not bad:
            raise NasmError("nasm failed: " + run.stderr.strip())
        if not bad:
            code = read_listing(lst)
            out.update((order[n - 2], code.get(n, b"")) for n in range(2, len(order) + 2))
            break
        for i, text in bad.items():
            out[i] = "nasm: " + text
            del live[i]
    return out


def read_listing(path: Path) -> dict[int, bytes]:
    """NASM listing -> {source line number: bytes}."""
    code: dict[int, bytes] = {}
    with open(path, encoding="ascii", errors="replace") as f:
        for line in f:
            m = re.match(r"^\s*(\d+) [0-9A-F]{8} ([0-9A-F]+)-?(?:\s|$)", line)
            if m:
                code[int(m.group(1))] = code.get(int(m.group(1)), b"") + \
                    bytes.fromhex(m.group(2))
    return code


# the splitter: bytes -> (space, map, opcode, state)

SEGMENT_PREFIXES = (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65)


def split(code: bytes, bits: int) -> tuple[str, int, int, dict[str, int]]:
    """Cut one instruction into the fields a row lookup needs."""
    mode = {16: 0, 32: 1, 64: 2}[bits]
    st = dict(p66=0, rep=0, lock=0, a67=0, w=0, rex2=0, b3=0, b4=0, pp=0,
              ll=0, b=0, aaa=0, z=0, u=0, v4=0)
    i = 0
    while True:
        c = code[i]
        if c == 0x66:
            st["p66"] = 1
        elif c == 0x67:
            st["a67"] = 1
        elif c == 0xF0:
            st["lock"] = 1
        elif c in (0xF2, 0xF3):
            st["rep"] = c & 3              # F2 -> 2, F3 -> 3; the last wins
        elif c not in SEGMENT_PREFIXES:
            break
        i += 1
    space, mapno = "legacy", 0
    nxt = code[i + 1] if i + 1 < len(code) else 0
    wide = mode == 2 or (nxt & 0xC0) == 0xC0   # else LES / LDS / BOUND
    if mode == 2 and 0x40 <= c <= 0x4F:
        st["w"], st["b3"] = (c >> 3) & 1, c & 1
        i += 1
    elif mode == 2 and c == 0xD5:
        st.update(rex2=1, w=(nxt >> 3) & 1, b3=nxt & 1, b4=(nxt >> 4) & 1)
        mapno = nxt >> 7
        i += 2
    elif c == 0xC5 and wide:
        space, mapno = "vex", 1
        st.update(ll=(nxt >> 2) & 1, pp=nxt & 3)
        i += 2
    elif (c == 0xC4 and wide) or (c == 0x8F and (nxt & 0x1F) >= 8):
        space, mapno = ("vex" if c == 0xC4 else "xop"), nxt & 0x1F
        p1 = code[i + 2]
        st.update(w=p1 >> 7, ll=(p1 >> 2) & 1, pp=p1 & 3)
        i += 3
    elif c == 0x62 and wide:
        space, mapno = "evex", nxt & 7
        p1, p2 = code[i + 2], code[i + 3]
        st.update(w=p1 >> 7, u=(p1 >> 2) & 1, pp=p1 & 3, z=p2 >> 7,
                  ll=(p2 >> 5) & 3, b=(p2 >> 4) & 1, v4=(p2 >> 3) & 1,
                  aaa=p2 & 7)
        i += 4
    if space == "legacy" and code[i] == 0x0F and not (st["rex2"] and mapno):
        mapno = 1
        i += 1
        if code[i] in (0x38, 0x3A):
            mapno = 2 if code[i] == 0x38 else 3
            i += 1
        elif code[i] == 0x0F:                  # 3DNow!: opcode is the last byte
            mapno = 15
            code = code[:i] + code[-1:] + code[i + 1:-1]
    opcode = code[i]
    modrm = code[i + 1] if i + 1 < len(code) else 0
    st.update(mod=modrm >> 6, reg=(modrm >> 3) & 7, rm=modrm & 7,
              ma=mode * 2 + st.pop("a67"))
    return space, mapno, opcode, st


# lookup

def cube_accepts(cube: dict[str, list[int]], state: dict[str, int]) -> bool:
    return all(state[var] in values for var, values in cube.items())


def matching_rows(db: dict[str, Any], space: str, mapno: int, opcode: int,
                  state: dict[str, int]) -> list[dict[str, Any]]:
    full = dict(db["meta"]["features"])
    full.update(state)
    return [row for row in db["index"].get((space, mapno, opcode), ())
            if any(cube_accepts(c, full) for m in row["match"]
                   if opcode in m["opcodes"] for c in m["cubes"])]


def row_text(db: dict[str, Any], row: dict[str, Any], opcode: int,
             state: dict[str, int]) -> str:
    name = row["mnemonic"]
    if row["cc"]:
        code = opcode & 15 if row["cc"]["source"] == "opcode" else \
            state["v4"] << 3 | state["aaa"]
        name = row["cc"]["ids"][code]
    return db["texts"][db["ids"].index(name)]


def load_rows(path: str | Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as f:
        db = json.load(f)
    index: dict[tuple[str, int, int], list[dict[str, Any]]] = {}
    for row in db["rows"]:
        for m in row["match"]:
            for op in m["opcodes"]:
                bucket = index.setdefault((row["space"], row["map"], op), [])
                if row not in bucket:
                    bucket.append(row)
    db["index"] = index
    return db


def check(db: dict[str, Any], bits: int, want: str, code: bytes | str,
          covered: set[tuple[str, int]]) -> str | None:
    """-> None when the test passes, else the failure text.

    A passing test adds its (space, map) to ``covered``.
    """
    if isinstance(code, str):
        return code
    if not code:
        return "nasm produced no bytes"
    space, mapno, opcode, state = split(code, bits)
    rows = matching_rows(db, space, mapno, opcode, state)
    where = "%s map %d opcode %02X [%s]" % (space, mapno, opcode, code.hex())
    if len(rows) != 1:
        return "%d rows match (%s) at %s" % (
            len(rows), ", ".join("%d %s" % (r["id"], r["mnemonic"]) for r in rows),
            where)
    got = row_text(db, rows[0], opcode, state)
    if got != want:
        return "row %d prints %s, want %s, at %s" % (rows[0]["id"], got, want, where)
    covered.add((space, mapno))
    return None


def main(argv: list[str]) -> int:
    here = Path(os.path.abspath(__file__)).parent
    path = argv[1] if len(argv) > 1 else str(here.parent / "build" / "rows.json")
    try:
        return run(path)
    except NasmError as e:
        print(e, file=sys.stderr)
        return 1
    except OSError as e:
        print("gen_check: %s" % e, file=sys.stderr)
        return 1


def run(path: str) -> int:
    """Assemble every test and look it up in the rows at ``path``."""
    db = load_rows(path)
    failures: list[str] = []
    covered: set[tuple[str, int]] = set()
    with tempfile.TemporaryDirectory() as work:
        for bits in (16, 32, 64):
            tests = [t for t in TESTS if t[0] == bits]
            codes = assemble(bits, [t[1] for t in tests], work)
            for i, t in enumerate(tests):
                want = t[2] if len(t) > 2 else expected_text(t[1])
                why = check(db, bits, want, codes[i], covered)
                if why:
                    failures.append("  [%d] %s: %s" % (bits, t[1], why))
    total = len(TESTS)
    print("gen_check: %d of %d instructions resolve to exactly one row with "
          "NASM's mnemonic (%d rows in %s)"
          % (total - len(failures), total, len(db["rows"]), os.path.relpath(path)))
    for line in failures:
        print(line)
    maps = {(space, mapno) for space, mapno, _ in db["index"]}
    missing = sorted(maps - covered)
    print("gen_check: %d of %d (space, map) pairs have a passing test%s"
          % (len(maps) - len(missing), len(maps),
             "; none for " + ", ".join("%s/%d" % m for m in missing)
             if missing else ""))
    if total < MIN_TESTS:
        print("gen_check: only %d tests, need %d" % (total, MIN_TESTS))
        return 1
    return 1 if failures or missing else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
