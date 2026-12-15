# model.py - physical filter state, pattern cubes, filter-word bits, per-cell truth tables.
# Imported by truth.py / build.py.  Rows come from ../names-and-derived-rows/rows.py (3,053 rows).
import sys, os, collections, itertools
import numpy as np
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(H, '..', 'names-and-derived-rows'))
import rows as RM

P = RM.P
ROWS = list(RM.ROWS.items())
pid2row = {}
for i, (k, pats) in enumerate(ROWS):
    for p in pats:
        pid2row[p['id']] = i

FEATS = ['CET', 'CLDEMOTE', 'IBHF', 'LZCNT', 'TZCNT', 'MPXMODE', 'MODEP5', 'MODE_SHORT_UD0',
         'P4', 'PREFETCHIT', 'PREFETCHRST', 'WBNOINVD']
ERR, FREE = -1, -2

# ------------------------------------------------------------------ physical variables
# 'ma' = mode * 2 + a67   (mode 0/1/2 = 16/32/64-bit, a67 = 67 prefix present)
# 'rep' index 0 none, 1 F2, 2 F3 (the last of F2/F3 wins, so both at once is not a state)
DOM_COMMON = [('ma', 6), ('mod', 4), ('reg', 8), ('rm', 8), ('w', 2)]
DOM = {
    'legacy': DOM_COMMON + [('p66', 2), ('rep', 3), ('rex2', 2), ('b3', 2), ('b4', 2), ('lock', 2)] + [('f_' + f, 2) for f in FEATS],
    'vex':    DOM_COMMON + [('pp', 4), ('ll', 2)],
    'xop':    DOM_COMMON + [('pp', 4), ('ll', 2)],
    'evex':   DOM_COMMON + [('pp', 4), ('ll', 4), ('b', 2), ('aaa', 8), ('z', 2), ('u', 2)],
}
def easz_of(ma):
    mode, a = ma >> 1, ma & 1
    return [(16, 32), (32, 16), (64, 32)][mode][a]

def cube(p):
    """pattern -> {var: frozenset(allowed values)}; a missing var is unconstrained"""
    sp = p['space']
    c = {}
    ez = {'16': (16,), '32': (32,), '64': (64,), 'not16': (32, 64), 'any': (16, 32, 64)}[p['easz']]
    ma = set()
    for mode in p['modes']:
        m = {16: 0, 32: 1, 64: 2}[mode]
        for a in (0, 1):
            if p['asz67'] is not None and a != p['asz67']: continue
            if easz_of(m * 2 + a) in ez: ma.add(m * 2 + a)
    c['ma'] = ma
    if p['mod_exact'] is not None: c['mod'] = {p['mod_exact']}
    elif p['mod'] == 'mem': c['mod'] = {0, 1, 2}
    elif p['mod'] == 'reg': c['mod'] = {3}
    if p['reg'] is not None: c['reg'] = {p['reg']}
    elif p['reg_range']: c['reg'] = set(range(p['reg_range'][0], p['reg_range'][1] + 1))
    if p['rm'] is not None: c['rm'] = {p['rm']}
    if p['w'] is not None: c['w'] = {p['w']}
    if sp == 'legacy':
        if p['osz66'] is not None: c['p66'] = {p['osz66']}
        if p['rep'] is not None: c['rep'] = {{0: 0, 2: 1, 3: 2}[p['rep']]}
        if p['rep_not']:
            assert p['rep'] is None
            c['rep'] = {0, 1, 2} - {{0: 0, 2: 1, 3: 2}[r] for r in p['rep_not']}
        if p['rex2'] == 'required': c['rex2'] = {1}
        elif p['rex2'] in ('absent', 'forbidden'): c['rex2'] = {0}
        rb = p['rex_bits']
        if 'REXB' in rb: c['b3'] = {rb['REXB']}
        if 'REXB4' in rb: c['b4'] = {rb['REXB4']}
        if p['lock'] == 'required': c['lock'] = {1}
        elif p['lock'] == 'forbidden': c['lock'] = {0}
        for f, v in p['feature'].items(): c['f_' + f] = {v}
    else:
        assert not p['feature'] and p['lock'] == 'n/a'
        if p['vex_pp'] is not None: c['pp'] = {p['vex_pp']}
        if p['vl'] is not None: c['ll'] = {{128: 0, 256: 1, 512: 2}[p['vl']]}
        if sp == 'evex':
            bb = set()
            if p['evex_b'] is not None: bb.add(p['evex_b'])
            if p['nd'] is not None: bb.add(p['nd'])
            assert len(bb) <= 1
            if bb: c['b'] = bb
            if p['apx_nt'] == 'EVAPX':
                c['aaa'] = {p['nf'] << 2}
                assert p['evex_aaa'] in (None, p['nf'] << 2)
            elif p['apx_nt'] is None:
                if p['evex_aaa'] == 0: c['aaa'] = {0}
                if any(o.get('reg_nt') == 'MASKNOT0' for o in p['operands']):
                    assert p['evex_aaa'] is None
                    c['aaa'] = set(range(1, 8))
            if p['evex_z'] == 0: c['z'] = {0}
            if p['evex_u'] == 1: c['u'] = {1}
    dom = dict(DOM[sp])
    return {v: frozenset(s) for v, s in c.items() if len(s) < dom[v]}

# ------------------------------------------------------------------ filter-word bits (functions of the physical state)
def bits_of(sp, s):
    """s: dict var -> numpy int array (all vars of the space).  -> dict bitname -> 0/1 array"""
    mode, a67 = s['ma'] >> 1, s['ma'] & 1
    ez16 = ((mode == 0) & (a67 == 0)) | ((mode == 1) & (a67 == 1))
    ez64 = (mode == 2) & (a67 == 0)
    o = {'RM0': s['rm'] & 1, 'RM1': (s['rm'] >> 1) & 1, 'RM2': (s['rm'] >> 2) & 1,
         'REG0': s['reg'] & 1, 'REG1': (s['reg'] >> 1) & 1, 'REG2': (s['reg'] >> 2) & 1,
         'MOD3': (s['mod'] == 3) * 1, 'W': s['w'], 'M64': (mode == 2) * 1, 'M16': (mode == 0) * 1,
         'A67': a67, 'EA16': ez16 * 1, 'EA64': ez64 * 1}
    if sp == 'legacy':
        rep = s['rep']
        pp = np.where(rep == 2, 2, np.where(rep == 1, 3, s['p66']))     # F3 -> 2, F2 -> 3, else 66
        o66 = s['p66']
        osz = np.where(mode == 2, np.where(s['w'] == 1, 2, 1 - o66), np.where(mode == 1, 1 - o66, o66))  # 0/1/2 = 16/32/64
        o.update({'P66': o66, 'PP0': pp & 1, 'PP1': pp >> 1, 'OSZ0': osz & 1, 'OSZ1': osz >> 1,
                  'REX2': s['rex2'], 'ANYB': s['b3'] | s['b4'], 'LOCK': s['lock']})
        for f in FEATS: o['F_' + f] = s['f_' + f]
    else:
        o.update({'PP0': s['pp'] & 1, 'PP1': s['pp'] >> 1, 'L0': s['ll'] & 1, 'L1': s['ll'] >> 1})
        if sp == 'evex':
            o.update({'B': s['b'], 'Z': s['z'], 'NF': s['aaa'] >> 2, 'AAANZ': (s['aaa'] != 0) * 1,
                      'A01NZ': ((s['aaa'] & 3) != 0) * 1, 'X4': 1 - s['u']})
    return o

def reachable(sp, s):
    n = len(s['ma'])
    ok = np.ones(n, dtype=bool)
    if sp == 'legacy':
        m64 = (s['ma'] >> 1) == 2
        for v in ('w', 'rex2', 'b3', 'b4'):
            ok &= m64 | (s[v] == 0)
        ok &= (s['b4'] == 0) | (s['rex2'] == 1)
    return ok

# ------------------------------------------------------------------ cells
cells = collections.defaultdict(list)         # (space,map,op) -> [(row, pattern)]
for p in P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else \
              [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    for o in ops:
        cells[(p['space'], p['map'], o)].append((pid2row[p['id']], p))
SPORD = ['legacy', 'vex', 'evex', 'xop']
CELLS = sorted(cells, key=lambda k: (SPORD.index(k[0]), k[1], k[2]))

def classify(c):
    lst = cells[c]
    rs = sorted(set(r for r, _ in lst))
    if len(rs) == 1: return 'one'
    byreg = collections.defaultdict(set)
    for r, p in lst:
        if p['reg'] is None: return 'multi'
        byreg[p['reg']].add(r)
    return 'digit' if all(len(v) == 1 for v in byreg.values()) else 'multi'

def enum_cell(c, extra_vars=()):
    """Enumerate the product of every variable some pattern of the cell constrains (plus extra_vars).
    -> (vars, state dict of arrays over ALL vars of the space, other vars = 0)"""
    sp = c[0]
    cubes = [(r, cube(p), p) for r, p in cells[c]]
    used = set(extra_vars)
    for _, cb, _ in cubes: used.update(cb)
    if 'b4' in used or 'b3' in used: used.update(('rex2', 'ma', 'b3', 'b4'))
    if sp == 'legacy':
        # PP0/PP1 are functions of (p66, rep) and OSZ0/OSZ1 of (mode, w, p66): a derived bit may only be used as a
        # key when every variable behind it has been enumerated, so these four always are.
        used.update(('ma', 'w', 'p66', 'rep'))
    vs = [(v, n) for v, n in DOM[sp] if v in used]
    N = 1
    for _, n in vs: N *= n
    idx = np.arange(N, dtype=np.int64)
    s = {v: np.zeros(N, dtype=np.int64) for v, _ in DOM[sp]}
    for v, n in vs:
        s[v] = idx % n
        idx = idx // n
    return vs, s, cubes

def truth(c):
    """-> dict(vars, s, out, ok, ties): out[i] = row id or ERR (most specific pattern wins); ok = reachable"""
    sp = c[0]
    vs, s, cubes = enum_cell(c)
    N = len(s['ma'])
    ok = reachable(sp, s)
    masks = []
    for r, cb, p in cubes:
        m = ok.copy()
        for v, allowed in cb.items():
            m &= np.isin(s[v], list(allowed))
        masks.append(m)
    vol = [int(m.sum()) for m in masks]
    out = np.full(N, ERR, dtype=np.int64)
    best = np.full(N, 1 << 60, dtype=np.int64)
    tie = np.zeros(N, dtype=bool)
    for (r, cb, p), m, v in sorted(zip(cubes, masks, vol), key=lambda t: (t[2], t[0][0])):
        # ascending volume: first writer is the most specific
        new = m & (out == ERR)
        clash = m & (out != ERR) & (out != r) & (best == v)
        tie |= clash
        out[new] = r
        best[new] = v
    ovl = np.zeros(N, dtype=np.int64)
    rowsets = collections.defaultdict(lambda: np.zeros(N, dtype=bool))
    for (r, cb, p), m in zip(cubes, masks): rowsets[r] |= m
    for r, m in rowsets.items(): ovl += m
    return dict(vars=vs, s=s, out=out, ok=ok, tie=tie, overlap=ovl > 1, cubes=cubes, masks=masks, rowsets=rowsets)
