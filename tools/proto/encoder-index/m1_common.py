# Shared model: full-detail key (keys.py) -> signature word S and predicate word P; concrete operands;
# python mirror of the run-time C arithmetic.
import pickle, collections
G, MEM, IMM, REL, FAR, VEC, MM, K, SEG, ST, CR, DR, BND, TMM = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14
# dizam.h register classes (reg id = class << 8 | number)
RC_GPR8, RC_GPR8H, RC_GPR16, RC_GPR32, RC_GPR64, RC_SEG, RC_XMM, RC_YMM, RC_ZMM = 1, 2, 3, 4, 5, 6, 7, 8, 9
RC_MM, RC_K, RC_ST, RC_TMM, RC_CR, RC_DR, RC_BND = 10, 11, 12, 13, 14, 15, 16
OP_NONE, OP_REG, OP_MEM, OP_IMM, OP_REL, OP_FAR = 0, 1, 2, 3, 4, 5
OA_BCST = 0x20
MEMSZ = [0, 1, 2, 4, 6, 8, 10, 16, 32, 64]          # keys.py size code -> bytes; codes 10,11,12 = broadcast 2,4,8
M32 = 0xffffffff
CLSNAME = {0: '-', 1: 'r8', 3: 'r16', 4: 'r32', 5: 'r64', 6: 'sreg', 7: 'xmm', 8: 'ymm', 9: 'zmm', 10: 'mm', 11: 'k',
           12: 'st', 13: 'tmm', 14: 'cr', 15: 'dr', 16: 'bnd', 17: 'imm', 18: 'rel', 19: 'far'}


def msz_hash(size):
    """4-bit perfect hash of the ten legal memory sizes, no table: 0,1,2,4,6,8,10 stay; 16,32,64 -> 7,14,12."""
    x = size >> 4
    return (size + (x << 3) - x) & 15


assert len({msz_hash(s) for s in MEMSZ}) == 10
for s in MEMSZ: CLSNAME[32 | msz_hash(s)] = 'm%d' % (s * 8) if s else 'm'
for s in (2, 4, 8): CLSNAME[48 | msz_hash(s)] = 'm%dbcst' % (s * 8)


def atom_code(a):
    """keys.py atom -> (6-bit class code, 4-bit predicate nibble)"""
    mj, mi = a >> 4, a & 15
    if mj == 0: return 0, 0
    if mj == G: return (RC_GPR8, RC_GPR16, RC_GPR32, RC_GPR64)[mi >> 2], (1 << (mi & 3)) & 7
    if mj == MEM:
        if mi >= 10: return 48 | msz_hash((2, 4, 8)[mi - 10]), 0
        return 32 | msz_hash(MEMSZ[mi]), 0
    if mj == IMM:
        n, w = mi & 3, mi >> 2
        return 17, (1 if n == 0 else 0) | (2 if n <= 1 else 0) | (w << 2)
    if mj == REL: return 18, 2 if mi == 0 else 0
    if mj == FAR: return 19, 0
    if mj == VEC: return RC_XMM + mi, 0
    if mj == SEG: return RC_SEG, mi
    if mj == ST: return RC_ST, 1 if mi == 0 else 0
    return {MM: RC_MM, K: RC_K, CR: RC_CR, DR: RC_DR, BND: RC_BND, TMM: RC_TMM}[mj], 0


def key_sp(key):
    """full key (5 atoms, flags) -> (S, P).  S: 4 x 6-bit class, mode at 24, vsib class at 26.
    P: 4 x 4-bit predicate nibble, E (EVEX requested) at 16, X (a register 16..31) at 17, A (absolute memory) at 18."""
    S = P = 0
    for i in range(4):
        c, p = atom_code(key[i])
        S |= c << (6 * i); P |= p << (4 * i)
    f = key[5]
    S |= (f & 3) << 24 | ((f >> 5) & 3) << 26
    P |= ((f >> 2) & 1) << 16 | ((f >> 3) & 1) << 17 | ((f >> 4) & 1) << 18
    return S, P


def op0_width(key):
    mj, mi = key[0] >> 4, key[0] & 15
    if mj == G: return (8, 16, 32, 64)[mi >> 2]
    if mj == MEM and mi < 10: return {1: 8, 2: 16, 4: 32, 8: 64}.get(MEMSZ[mi], 32)
    return 32


def realisable(key):
    """can concrete operands produce this abstract key?"""
    f = key[5]; mode = f & 3; X = (f >> 3) & 1; A = (f >> 4) & 1; VS = (f >> 5) & 3
    ats = [(a >> 4, a & 15) for a in key[:5]]
    mems = [a for a in ats if a[0] == MEM]
    if (A or VS) and not mems: return False
    if A and VS: return False
    w = op0_width(key)
    for mj, mi in ats:
        if mj == IMM:
            n, wd = mi & 3, mi >> 2
            if n == 2 and w == 8: return False          # every 8-bit pattern fits a signed byte
            if wd and w != 64: return False
    if X:
        if mode != 2: return False
        if not any((mj == G and (mi & 3) == 3) or mj == VEC for mj, mi in ats) and not (mems and not A): return False
    return True


def concretise(key, hi):
    """-> list of operand lists; an operand is dict(kind,size,attr,reg,index,val).  hi: use highest registers."""
    f = key[5]; mode = f & 3; E = (f >> 2) & 1; X = (f >> 3) & 1; A = (f >> 4) & 1; VS = (f >> 5) & 3
    w = op0_width(key)
    top = 15 if mode == 2 else 7
    carrier = None
    if X:
        for i, a in enumerate(key[:5]):
            mj, mi = a >> 4, a & 15
            if (mj == G and (mi & 3) == 3) or mj == VEC or (mj == MEM and not A):
                carrier = i; break
    outs = [[]]
    for i, a in enumerate(key[:5]):
        mj, mi = a >> 4, a & 15
        t = (31 if hi else 16) if carrier == i else (top if hi else None)
        def R(rc, lo, hi_):
            n = lo if t is None else min(t, hi_) if carrier != i else t
            return [dict(kind=OP_REG, size=0, attr=0, reg=rc << 8 | n, index=0, val=0)]
        if mj == 0: v = [dict(kind=0, size=0, attr=0, reg=0, index=0, val=0)]
        elif mj == G:
            rc = (RC_GPR8, RC_GPR16, RC_GPR32, RC_GPR64)[mi >> 2]; sub = mi & 3
            if sub < 3: v = [dict(kind=OP_REG, size=0, attr=0, reg=rc << 8 | sub, index=0, val=0)]
            elif rc == RC_GPR8 and mode != 2 and not hi: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_GPR8H << 8 | 4, index=0, val=0)]
            elif rc == RC_GPR8 and mode != 2: v = R(rc, 3, 3)
            else: v = R(rc, 3, 31)
        elif mj == MEM:
            size = (2, 4, 8)[mi - 10] if mi >= 10 else MEMSZ[mi]
            attr = OA_BCST if mi >= 10 else 0
            brc = RC_GPR64 if mode == 2 else RC_GPR32 if mode == 1 else RC_GPR16
            base = 0 if A else brc << 8 | ((t if t is not None else 0) if mode else (7 if hi else 3))
            if carrier == i and VS: base = brc << 8 | 0
            idx = 0
            if VS: idx = (RC_XMM + VS - 1) << 8 | ((31 if hi else 16) if carrier == i else (top if hi else 0))
            v = [dict(kind=OP_MEM, size=size, attr=attr, reg=base, index=idx, val=0x10)]
        elif mj == IMM:
            n, wd = mi & 3, mi >> 2
            if n == 0: vals = [1]
            elif n == 1: vals = [127] if (w == 64 and wd == 0) else [-128] if w == 64 else ([-128, 127] if not hi else [127, (1 << w) - 1])
            elif wd == 0: vals = [128] if w == 64 else [-129, 128]
            elif wd == 1: vals = [-129]
            elif wd == 2: vals = [0x80000000]
            else: vals = [0x100000000]
            v = [dict(kind=OP_IMM, size=0, attr=0, reg=0, index=0, val=x) for x in vals]
        elif mj == REL: v = [dict(kind=OP_REL, size=0, attr=0, reg=0, index=0, val=0, rel8=1 if mi == 0 else 0)]
        elif mj == FAR: v = [dict(kind=OP_FAR, size=0, attr=0, reg=0, index=0, val=0)]
        elif mj == VEC: v = R(RC_XMM + mi, 0, 31)
        elif mj == SEG: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_SEG << 8 | mi, index=0, val=0)]
        elif mj == ST: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_ST << 8 | (0 if mi == 0 else (7 if hi else 1)), index=0, val=0)]
        elif mj == K: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_K << 8 | (7 if hi else 1), index=0, val=0)]
        elif mj == MM: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_MM << 8 | (7 if hi else 0), index=0, val=0)]
        elif mj == CR: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_CR << 8 | (8 if hi and mode == 2 else 0), index=0, val=0)]
        elif mj == DR: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_DR << 8 | (7 if hi else 0), index=0, val=0)]
        elif mj == BND: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_BND << 8 | (3 if hi else 0), index=0, val=0)]
        elif mj == TMM: v = [dict(kind=OP_REG, size=0, attr=0, reg=RC_TMM << 8 | (7 if hi else 0), index=0, val=0)]
        else: raise Exception(mj)
        outs = [o + [x] for o in outs for x in v]
    return outs, mode, E


# ------------------------------------------------------------------ python mirror of the C in dz_encidx.h
def c_opkey(op, w):
    """one operand -> (6-bit class code, 4-bit predicate nibble, any register number >= 16)"""
    k = op['kind']; rc = op['reg'] >> 8; num = op['reg'] & 31
    isreg = k == OP_REG; ismem = k == OP_MEM
    size = op['size']
    creg = rc - (rc == RC_GPR8H)
    cmem = 32 | ((op['attr'] & OA_BCST) >> 1) | msz_hash(size)
    coth = (k + 14) if k >= 3 else 0
    code = creg if isreg else cmem if ismem else coth
    t = (1 << num) & 7
    isg = (0x3e >> rc) & 1 if rc < 32 else 0
    preg = (t if isg else 0) | ((num & 7) if rc == RC_SEG else 0) | ((t & 1) if rc == RC_ST else 0)
    v = op['val'] & ((1 << 64) - 1)
    lo = v & M32; hi = v >> 32
    is64 = w == 64
    sb = 1 << ((w - 1) & 31)
    x = (((lo & (((sb << 1) - 1) & M32)) ^ sb) - sb) & M32
    if not is64: lo, hi = x, (0 - (x >> 31)) & M32
    s32 = ((hi + (lo >> 31)) & M32) == 0
    fit8 = s32 and ((lo + 128) & M32) < 256
    one = lo == 1 and hi == 0
    w0 = is64 and (v >> 32) != 0
    w1 = is64 and not s32
    pimm = int(one) | int(fit8) << 1 | int(w0) << 2 | int(w1) << 3
    prel = op.get('rel8', 0) << 1
    p = preg if isreg else pimm if k == OP_IMM else prel if k == OP_REL else 0
    x16 = (num >> 4) if isreg else 0
    if ismem:
        x16 = ((op['reg'] & 31) >> 4) | ((op['index'] & 31) >> 4)
    return code, p, x16


def c_key(ops, mode, E):
    """operand list -> (S, P), the arithmetic of dz__enc_key()"""
    c0 = c_opkey(ops[0], 32)[0]
    # operand-0 width: r8/m8 -> 8, r16/m16 -> 16, r64/m64 -> 64, everything else 32
    w = 8 if c0 in (RC_GPR8, 32 | 1) else 16 if c0 in (RC_GPR16, 32 | 2) else 64 if c0 in (RC_GPR64, 32 | 8) else 32
    S = mode << 24; P = E << 16
    for i in range(4):
        c, p, x = c_opkey(ops[i], w)
        S |= c << (6 * i); P |= p << (4 * i) | x << 17
        if ops[i]['kind'] == OP_MEM:
            irc = ops[i]['index'] >> 8
            if RC_XMM <= irc <= RC_ZMM: S |= (irc - RC_XMM + 1) << 26
            if ops[i]['reg'] == 0 and ops[i]['index'] == 0: P |= 1 << 18
    return S, P
