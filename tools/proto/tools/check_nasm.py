# Spot check: assemble known instructions with NASM, split the bytes into prefix / map / opcode / ModRM /
# payload fields with a small independent parser, and look the encoding up in patterns.json.
# The lookup must return exactly the expected XED iclass.
# Usage: python -I check_nasm.py <patterns.json> <workdir>
import sys, os, json, subprocess, collections

TESTS = [
    # (bits, nasm source, expected iclass)
    (64, 'add byte [rax], cl', 'ADD'),            # 00 /r mem
    (64, 'add ecx, edx', 'ADD'),                  # 01 /r reg
    (64, 'add cl, [rax]', 'ADD'),                 # 02
    (64, 'add ecx, [rax]', 'ADD'),                # 03
    (64, 'add al, 5', 'ADD'),                     # 04 ib
    (64, 'add eax, 0x12345678', 'ADD'),           # 05 iz
    (64, 'add byte [rax], 5', 'ADD'),             # 80 /0 ib
    (64, 'add dword [rax], 0x12345678', 'ADD'),   # 81 /0 iz
    (64, 'add dword [rax], 5', 'ADD'),            # 83 /0 ib
    (64, 'lock add dword [rax], 5', 'ADD_LOCK'),  # LOCK variant
    (64, 'sub ecx, 0x12345678', 'SUB'),           # 81 /5
    (64, 'cmp rcx, 5', 'CMP'),                    # REX.W 83 /7
    (64, 'mov eax, 0x12345678', 'MOV'),           # B8+r
    (64, 'mov rcx, 0x123456789abcdef0', 'MOV'),   # REX.W B8+r imm64
    (64, 'mov cl, 5', 'MOV'),                     # B0+r
    (64, 'jo short $', 'JO'),                     # 70
    (64, 'jnle short $', 'JNLE'),                 # 7F
    (64, 'jo near $+0x1000', 'JO'),                      # 0F 80
    (64, 'jnle near $+0x1000', 'JNLE'),                  # 0F 8F
    (64, 'test byte [rax], 5', 'TEST'),           # F6 /0
    (64, 'not byte [rax]', 'NOT'),                # F6 /2
    (64, 'neg dword [rax]', 'NEG'),               # F7 /3
    (64, 'mul ecx', 'MUL'),                       # F7 /4
    (64, 'idiv ecx', 'IDIV'),                     # F7 /7
    (64, 'inc dword [rax]', 'INC'),               # FF /0
    (64, 'call rax', 'CALL_NEAR'),                # FF /2
    (64, 'jmp [rax]', 'JMP'),                     # FF /4
    (64, 'push qword [rax]', 'PUSH'),             # FF /6
    (64, 'push rbx', 'PUSH'),                     # 50+r
    (64, 'nop', 'NOP'),                           # 90
    (64, 'xchg eax, ecx', 'XCHG'),                # 90+r
    (64, 'pause', 'PAUSE'),                       # F3 90
    (64, 'ret', 'RET_NEAR'),
    (64, 'enter 16, 1', 'ENTER'),                 # two immediates
    (64, 'mov eax, [qword 0x1122334455667788]', 'MOV'),  # A1 moffs
    (64, 'movsb', 'MOVSB'),
    (64, 'rep movsb', 'REP_MOVSB'),
    (64, 'cdqe', 'CDQE'),
    (64, 'cwde', 'CWDE'),
    (64, 'cbw', 'CBW'),
    (64, 'syscall', 'SYSCALL'),
    (64, 'cpuid', 'CPUID'),
    (64, 'xgetbv', 'XGETBV'),                     # 0F 01 D0
    (64, 'vmcall', 'VMCALL'),                     # 0F 01 C1
    (64, 'lzcnt eax, ecx', 'LZCNT'),
    (64, 'bsr eax, ecx', 'BSR'),
    (64, 'popcnt eax, ecx', 'POPCNT'),
    (64, 'crc32 eax, cl', 'CRC32'),               # F2 0F 38 F0
    (64, 'movbe eax, [rax]', 'MOVBE'),            # 0F 38 F0, no F2
    (64, 'addps xmm1, xmm2', 'ADDPS'),
    (64, 'addpd xmm1, xmm2', 'ADDPD'),
    (64, 'addss xmm1, xmm2', 'ADDSS'),
    (64, 'addsd xmm1, [rax]', 'ADDSD'),
    (64, 'pshufb xmm1, xmm2', 'PSHUFB'),          # 66 0F 38 00
    (64, 'pshufb mm1, mm2', 'PSHUFB'),            # NP 0F 38 00
    (64, 'palignr xmm1, xmm2, 3', 'PALIGNR'),     # 66 0F 3A 0F ib
    (64, 'vaddps xmm1, xmm2, xmm3', 'VADDPS'),    # VEX.128
    (64, 'vaddps ymm1, ymm2, [rax]', 'VADDPS'),   # VEX.256 mem
    (64, 'vaddps zmm1, zmm2, zmm3', 'VADDPS'),    # EVEX.512
    (64, 'vaddps xmm17, xmm2, xmm3', 'VADDPS'),   # EVEX.128
    (64, 'vaddps zmm1{k1}{z}, zmm2, [rax]{1to16}', 'VADDPS'),  # EVEX broadcast, masked
    (64, 'vaddps zmm1, zmm2, zmm3, {rn-sae}', 'VADDPS'),      # EVEX embedded rounding
    (64, 'vaddsd xmm1, xmm2, xmm3', 'VADDSD'),
    (64, 'vblendvps xmm1, xmm2, xmm3, xmm4', 'VBLENDVPS'),    # is4
    (64, 'vfmadd231ps ymm1, ymm2, ymm3', 'VFMADD231PS'),
    (64, 'vpgatherdd ymm1, [rax+ymm2*4], ymm3', 'VPGATHERDD'),  # VSIB (VEX)
    (64, 'vpgatherdd zmm1{k1}, [rax+zmm2*4]', 'VPGATHERDD'),    # VSIB (EVEX)
    (64, 'vzeroupper', 'VZEROUPPER'),
    (64, 'vzeroall', 'VZEROALL'),
    (64, 'kmovw k1, k2', 'KMOVW'),
    (64, 'kmovw k1, eax', 'KMOVW'),
    (64, 'kmovq k1, [rax]', 'KMOVQ'),
    (64, 'kaddb k1, k2, k3', 'KADDB'),
    (64, 'andn eax, ecx, edx', 'ANDN'),           # VEX GPR
    (64, 'bextr eax, ecx, edx', 'BEXTR'),
    (64, 'blsr eax, ecx', 'BLSR'),                # VEX group 17 /1
    (64, 'vpcmov xmm1, xmm2, xmm3, xmm4', 'VPCMOV'),   # XOP map 8
    (64, 'blcfill eax, ecx', 'BLCFILL'),               # XOP map 9 (TBM)
    (64, 'pfadd mm1, mm2', 'PFADD'),              # 3DNow!  0F 0F /r 9E
    (64, 'pfrcp mm1, [rax]', 'PFRCP'),            # 3DNow!  0F 0F /r 96
    (64, 'femms', 'FEMMS'),
    (64, 'fadd st0, st1', 'FADD'),                # D8 C1
    (64, 'fadd dword [rax]', 'FADD'),             # D8 /0
    (64, 'fld1', 'FLD1'),                         # D9 E8
    (64, 'movdir64b rax, [rbx]', 'MOVDIR64B'),
    (64, 'endbr64', 'ENDBR64'),
    (64, 'rdpid rax', 'RDPID'),
    (64, 'tileloadd tmm1, [rax+rbx*1]', 'TILELOADD'),
    (64, 'vaddph zmm1, zmm2, zmm3', 'VADDPH'),    # EVEX map 5
    (64, 'vfmadd231ph zmm1, zmm2, zmm3', 'VFMADD231PH'),  # EVEX map 6
    (64, 'add r16, rax', 'ADD'),                  # REX2 legacy ADD
    (64, 'add rax, rbx, rcx', 'ADD'),             # APX map 4, ND=1
    (64, '{nf} add rax, rbx', 'ADD'),             # APX map 4, NF=1
    (64, '{evex} add rax, rbx', 'ADD'),           # APX map 4, ND=0 NF=0
    (64, 'ccmpb {dfv=cf} rax, rbx', 'CCMPB'),     # APX CCMP
    (64, 'ctestnz {dfv=zf} rax, rbx', 'CTESTNZ'),
    (64, 'push2 rax, rbx', 'PUSH2'),
    (64, 'pop2p rax, rbx', 'POP2P'),
    (64, 'setzuz al', 'SETZ'),                    # APX SETcc.zu
    (64, 'imulzu ax, bx, 5', 'IMUL'),
    (64, 'jmpabs 0x1122334455667788', 'JMPABS'),
    (64, 'pushp rax', 'PUSHP'),
    (32, 'add ecx, edx', 'ADD'),
    (32, 'inc ecx', 'INC'),                       # 40+r, not64
    (32, 'pusha', 'PUSHAD'),
    (32, 'call 0x1234:0x56789abc', 'CALL_FAR'),   # 9A far pointer
    (32, 'les eax, [ecx]', 'LES'),                # C4 with mod != 3 in 32-bit mode
    (32, 'bound eax, [ecx]', 'BOUND'),            # 62 with mod != 3 in 32-bit mode
    (32, 'aaa', 'AAA'),
    (32, 'vaddps xmm1, xmm2, xmm3', 'VADDPS'),
    (16, 'add cx, dx', 'ADD'),
    (16, 'cwde', 'CWDE'),                         # 66 98 in 16-bit mode
    (16, 'jcxz $', 'JCXZ'),
    (16, 'mov ax, [0x1234]', 'MOV'),              # A1 moffs16
]


def assemble(bits, src, workdir, i):
    a = os.path.join(workdir, 't%d.asm' % i)
    o = os.path.join(workdir, 't%d.bin' % i)
    open(a, 'w').write('bits %d\n%s\n' % (bits, src))
    r = subprocess.run(['nasm', '-f', 'bin', '-o', o, a], capture_output=True, text=True)
    if r.returncode != 0:
        return None, r.stderr.strip().split('\n')[0]
    return open(o, 'rb').read(), None


# CPU feature switches XED uses to pick between records that share one encoding (1 = feature present)
FEATURES = {'MPXMODE': 0}


def split(b, bits):
    """Independent field splitter.  Returns dict of fields; the bytes after the opcode are in 'rest'."""
    f = dict(p66=0, p67=0, lock=0, rep=0, seg=None, rex=0, rex2=None, w=0, space='legacy', map=0)
    i = 0
    while True:
        c = b[i]
        if c == 0x66: f['p66'] = 1
        elif c == 0x67: f['p67'] = 1
        elif c == 0xF0: f['lock'] = 1
        elif c in (0xF2, 0xF3): f['rep'] = c & 3      # F2 -> 2, F3 -> 3
        elif c in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65): f['seg'] = c
        else: break
        i += 1
    c = b[i]
    nxt = b[i + 1] if i + 1 < len(b) else 0
    vexok = bits == 64 or (nxt & 0xC0) == 0xC0
    if bits == 64 and 0x40 <= c <= 0x4F:
        f['rex'] = c; f['w'] = (c >> 3) & 1; i += 1; c = b[i]
    if bits == 64 and c == 0xD5:
        p = b[i + 1]; f['rex2'] = p; f['w'] = (p >> 3) & 1; f['map'] = p >> 7; i += 2
        f['opcode'] = b[i]; f['rest'] = b[i + 1:]
        return f
    if c == 0xC5 and vexok:
        p = b[i + 1]
        f.update(space='vex', map=1, w=0, vvvv=(p >> 3) & 15, L=(p >> 2) & 1, pp=p & 3)
        f['opcode'] = b[i + 2]; f['rest'] = b[i + 3:]
        return f
    if (c == 0xC4 and vexok) or (c == 0x8F and (nxt & 0x1F) >= 8):
        p0, p1 = b[i + 1], b[i + 2]
        f.update(space='vex' if c == 0xC4 else 'xop', map=p0 & 0x1F, w=p1 >> 7, vvvv=(p1 >> 3) & 15,
                 L=(p1 >> 2) & 1, pp=p1 & 3)
        f['opcode'] = b[i + 3]; f['rest'] = b[i + 4:]
        return f
    if c == 0x62 and vexok:
        p0, p1, p2 = b[i + 1], b[i + 2], b[i + 3]
        f.update(space='evex', map=p0 & 7, w=p1 >> 7, vvvv=(p1 >> 3) & 15, u=(p1 >> 2) & 1, pp=p1 & 3,
                 z=p2 >> 7, L=(p2 >> 5) & 3, b=(p2 >> 4) & 1, vprime_bit=(p2 >> 3) & 1, aaa=p2 & 7, p2=p2)
        f['opcode'] = b[i + 4]; f['rest'] = b[i + 5:]
        return f
    if c == 0x0F:
        c2 = b[i + 1]
        if c2 == 0x38: f['map'] = 2; f['opcode'] = b[i + 2]; f['rest'] = b[i + 3:]
        elif c2 == 0x3A: f['map'] = 3; f['opcode'] = b[i + 2]; f['rest'] = b[i + 3:]
        elif c2 == 0x0F: f['map'] = 15; f['opcode'] = b[-1]; f['rest'] = b[i + 2:-1]
        else: f['map'] = 1; f['opcode'] = c2; f['rest'] = b[i + 2:]
        return f
    f['opcode'] = c; f['rest'] = b[i + 1:]
    return f


def lookup(P, f, bits):
    res = []
    for p in P:
        if p['space'] != f['space'] or p['map'] != f['map']:
            continue
        if p['srm']:
            if p['opcode'] != (f['opcode'] & 0xF8): continue
            low = f['opcode'] & 7
            if p['srm_fixed'] is not None and p['srm_fixed'] != low: continue
            if p['srm_not'] is not None and low in p['srm_not']: continue
        elif p['opcode'] != f['opcode']:
            continue
        m = p['mode']
        if not (m == 'any' or m == str(bits) or (m == 'not64' and bits != 64)): continue
        if p['modrm']:
            if not f['rest']: continue
            mr = f['rest'][0]
            mod, reg, rm = mr >> 6, (mr >> 3) & 7, mr & 7
            if p['mod'] == 'mem' and mod == 3: continue
            if p['mod'] == 'reg' and mod != 3: continue
            if p['mod_exact'] is not None and p['mod_exact'] != mod: continue
            if p['reg'] is not None and p['reg'] != reg: continue
            if p['reg_range'] is not None and not (p['reg_range'][0] <= reg <= p['reg_range'][1]): continue
            if p['rm'] is not None and p['rm'] != rm: continue
        else:
            mod = None
        if p['w'] is not None and p['w'] != f['w']: continue
        if any(FEATURES.get(k, 1) != v for k, v in p['feature'].items()): continue
        easz = {16: (16, 32), 32: (32, 16), 64: (64, 32)}[bits][f['p67']]
        if p['easz'] == 'not16' and easz == 16: continue
        if p['easz'] in ('16', '32', '64') and int(p['easz']) != easz: continue
        rexb = (f['rex'] & 1) if f['rex2'] is None else (f['rex2'] & 1)
        rexb4 = 0 if f['rex2'] is None else (f['rex2'] >> 4) & 1
        if p['space'] == 'legacy':
            if p['rex_bits'].get('REXB', rexb) != rexb: continue
            if p['rex_bits'].get('REXB4', rexb4) != rexb4: continue
        if p['space'] == 'legacy':
            if p['osz66'] is not None and p['osz66'] != f['p66']: continue
            if p['rep'] is not None and p['rep'] != f['rep']: continue
            if p['rep_not'] is not None and f['rep'] in p['rep_not']: continue
            if p['rex2'] == 'forbidden' and f['rex2'] is not None: continue
            if p['rex2'] == 'absent' and f['rex2'] is not None: continue
            if p['rex2'] == 'required' and f['rex2'] is None: continue
            if p['rex2'] == 'n/a' and f['rex2'] is not None: continue
            if p['asz67'] is not None and p['asz67'] != f['p67']: continue
        else:
            if p['vex_pp'] is not None and p['vex_pp'] != f['pp']: continue
            if p['vl'] is not None and p['vl_fix_round'] is None and p['vl'] != (128, 256, 512)[f['L']]: continue
            if p['vvvv_1111'] and f['vvvv'] != 15 and p['apx_nt'] != 'EVAPX_SCC_DFV': continue
        if p['lock'] == 'required' and not f['lock']: continue
        if p['lock'] == 'forbidden' and f['lock']: continue
        if p['space'] == 'evex':
            if p['apx_nt'] == 'EVAPX_SCC_DFV':
                if p['scc'] is not None and p['scc'] != (f['p2'] & 15): continue
                if p['nd'] is not None and p['nd'] != f['b']: continue
            elif p['apx_nt'] == 'EVAPX':
                if p['nd'] is not None and p['nd'] != f['b']: continue
                if p['nf'] is not None and p['nf'] != (f['aaa'] >> 2): continue
            else:
                if p['evex_b'] is not None and p['evex_b'] != f['b']: continue
                if p['evex_aaa'] is not None and p['evex_aaa'] != f['aaa']: continue
                if p['evex_z'] is not None and p['evex_z'] != f['z']: continue
                if p['nd'] is not None or p['nf'] is not None: continue
        res.append(p)
    return res


def main():
    d = json.load(open(sys.argv[1], encoding='utf-8'))
    P = d['patterns']
    workdir = sys.argv[2]
    os.makedirs(workdir, exist_ok=True)
    ok = bad = skipped = 0
    for i, (bits, src, want) in enumerate(TESTS):
        b, err = assemble(bits, src, workdir, i)
        if b is None:
            skipped += 1
            print('NASM-REJECT  %-2d %-44s %s' % (bits, src, err[-70:]))
            continue
        f = split(b, bits)
        res = lookup(P, f, bits)
        got = sorted({p['iclass'] for p in res})
        good = got == [want]
        ok += good
        bad += not good
        r0 = res[0] if res else None
        info = '' if r0 is None else '%s map%s %s mod=%s reg=%s pp=%s w=%s vl=%s imm=%s n=%d' % (
            r0['space'], r0['map'], r0['opcode_hex'], r0['mod'], r0['reg'], r0['pp'], r0['w'], r0['vl'], r0['imm'], len(res))
        print('%s %-2d %-44s %-22s -> %s | %s' % ('OK  ' if good else 'FAIL', bits, src, b.hex(), ','.join(got) or '(none)', info))
    print('checked %d  ok %d  fail %d  nasm-rejected %d' % (ok + bad, ok, bad, skipped))


if __name__ == '__main__':
    main()
