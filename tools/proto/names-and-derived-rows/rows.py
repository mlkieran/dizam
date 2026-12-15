# Row model: fold XED patterns into PLAN section 6 "rows" (mod, VL, W-as-size, condition code,
# opcode+reg, LOCK/REP, ND/NF/ZU folded).  This is my approximation of the generator's stage 4.
import sys, os, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ds
from namelist import fold_iclass, cc_family

P = ds.load()
REP_BASES = {fold_iclass(p['iclass']) for p in P if re.match(r'^(REP|REPE|REPNE)_', p['iclass'])}

def regclass(nt):
    if nt is None: return '?'
    for pre, c in (('XMM', 'VEC'), ('YMM', 'VEC'), ('ZMM', 'VEC'), ('MASK', 'K'), ('GPR8', 'G8'), ('GPR', 'G'),
                   ('VGPR', 'G'), ('MMX', 'MM'), ('SEG', 'SEG'), ('X87', 'ST'), ('CR', 'CR'), ('DR', 'DR'),
                   ('BND', 'BND'), ('TMM', 'TMM'), ('A_GPR', 'G'), ('Or', 'G'), ('Ar', 'G')):
        if nt.startswith(pre): return c
    return nt

def is_ndd_dest(p, o):
    return p['space'] == 'evex' and p['map'] == 4 and o['kind'] == 'reg' and o['reg_src'] == 'vvvv' and o['idx'] == 0

def optok(p, o, coarse=True):
    k = o['kind']
    if k == 'mem' or k == 'agen': return 'RM'
    if k == 'reg':
        s = o['reg_src']
        if s == 'modrm.rm': return 'RM'
        if s == 'modrm.reg': return 'R:' + regclass(o['reg_nt'])
        if s == 'vvvv': return 'V:' + regclass(o['reg_nt'])
        if s == 'evex.aaa': return 'K'
        if s == 'imm8.high4': return 'IS4'
        if s == 'opcode.low3': return 'O:' + regclass(o['reg_nt'])
        return 'F:' + regclass(o['reg_nt'])
    if k == 'reg_fixed': return 'F:' + str(o.get('reg') or o.get('value') or o.get('reg_nt'))
    if k == 'imm': return 'I'
    if k in ('relbr', 'absbr', 'farptr'): return k
    if k == 'memcomp': return 'MC:' + o['name'] + ':' + str(o.get('reg') or o.get('value') or o.get('reg_nt'))
    return None            # field (BCAST)

def opsig(p, drop_mask=False, drop_ndd=True):
    out = []
    for o in p['operands']:
        if drop_ndd and is_ndd_dest(p, o) and p['nd'] == 1 and p['operands'][0]['reg_nt'].endswith('_N'):
            continue
        t = optok(p, o)
        if t is None or (drop_mask and t == 'K'): continue
        out.append(t)
    return tuple(out)

def mnem(p):
    """-> (id name with condition folded, opcode with condition folded)"""
    n = fold_iclass(p['iclass'])
    f = cc_family(n)
    op = p['opcode']
    if f:
        if f[0] in ('CCMP', 'CTEST'):
            return f[0] + 'cc', op
        return f[0] + 'cc', op & ~15
    return n, op

def ppkey(p):
    if p['space'] == 'evex' and p['map'] == 4 and p['pp'] in ('NP', '66'):
        return 'NP|66'            # in map 4 a 66 is the operand-size prefix (or a mandatory one: mnemonic differs then)
    if p['space'] != 'legacy':
        return p['pp']
    if fold_iclass(p['iclass']) in REP_BASES:
        return 'rep'
    return p['pp']

def rowkey(p, drop_mask=False):
    n, op = mnem(p)
    return (p['space'], p['map'], op, n, ppkey(p), p['reg'], tuple(p['reg_range'] or ()),
            p['rm'] if p['mod'] == 'reg' else None, bool(p['srm']), p['srm_fixed'], 'imm8' if p['imm'] == 'simm8' else p['imm'],
            opsig(p, drop_mask))

def fold(pats):
    rows = collections.OrderedDict()
    for p in pats:
        rows.setdefault(rowkey(p), []).append(p)
    return rows

ROWS = fold(P)

if __name__ == '__main__':
    c = collections.Counter(); cp = collections.Counter()
    for k, v in ROWS.items():
        g = (k[0], 'map4' if (k[0] == 'evex' and k[1] == 4) else '')
        c[g] += 1; cp[g] += len(v)
    print('patterns', len(P), 'rows (model)', len(ROWS))
    for g in sorted(c):
        print('  %-14s rows %5d  patterns %5d' % (' '.join(g), c[g], cp[g]))
    ccrows = sum(1 for k in ROWS if k[3].endswith('cc'))
    print('condition-folded rows', ccrows)
    # how many distinct mnemonic ids appear
    print('distinct id names in rows', len({fold_iclass(p['iclass']) for p in P}))
