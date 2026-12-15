# verify.py - independent check of the built selector against a brute-force matcher over the dataset patterns.
#   python -I verify.py > verify.out      (reads built.pkl; writes cases.bin and fwcases.bin for the C harness)
# The matcher below is written from the pattern fields and does not use model.py's cubes or truth tables.
import sys, os, json, pickle, collections, struct, time
import numpy as np
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, os.path.join(H, '..', 'names-and-derived-rows'))
import rows as RM
t0 = time.time()
B = pickle.load(open(os.path.join(H, 'built.pkl'), 'rb'))
P = RM.P
row_of = {}
for i, (k, pats) in enumerate(RM.ROWS.items()):
    for p in pats: row_of[p['id']] = i
NEW = B['new']
FEATS = ['CET', 'CLDEMOTE', 'IBHF', 'LZCNT', 'TZCNT', 'MPXMODE', 'MODEP5', 'MODE_SHORT_UD0', 'P4', 'PREFETCHIT', 'PREFETCHRST', 'WBNOINVD']
rng = np.random.default_rng(12345)
CAP = 20000

cells = collections.defaultdict(list)
for p in P:
    if p['srm']:
        if p['srm_fixed'] is not None: ops = [p['opcode'] + p['srm_fixed']]
        else: ops = [p['opcode'] + i for i in range(8) if i not in (p['srm_not'] or [])]
    else: ops = [p['opcode']]
    for o in ops: cells[(p['space'], p['map'], o)].append(p)

def domains(sp):
    d = [('mode', 3), ('a67', 2), ('mod', 4), ('reg', 8), ('rm', 8), ('w', 2)]
    if sp == 'legacy':
        d += [('p66', 2), ('rep', 3), ('rex2', 2), ('b3', 2), ('b4', 2), ('lock', 2)] + [('ft%d' % i, 2) for i in range(12)]
    else:
        d += [('pp', 4), ('ll', 4 if sp == 'evex' else 2), ('b', 2), ('aaa', 8), ('z', 2), ('u', 2)]
    return d
def constrained(sp, pl):
    c = set()
    for p in pl:
        if p['mode'] != 'any' or p['easz'] != 'any': c.update(('mode', 'a67'))
        if p['asz67'] is not None: c.add('a67')
        if p['mod'] in ('mem', 'reg') or p['mod_exact'] is not None: c.add('mod')
        if p['reg'] is not None or p['reg_range']: c.add('reg')
        if p['rm'] is not None: c.add('rm')
        if p['w'] is not None: c.add('w')
        if sp == 'legacy':
            if p['osz66'] is not None: c.add('p66')
            if p['rep'] is not None or p['rep_not']: c.add('rep')
            if p['rex2'] in ('required', 'absent', 'forbidden'): c.add('rex2')
            if 'REXB' in p['rex_bits']: c.add('b3')
            if 'REXB4' in p['rex_bits']: c.add('b4')
            if p['lock'] != 'n/a': c.add('lock')
            for f in p['feature']: c.add('ft%d' % FEATS.index(f))
        else:
            if p['vex_pp'] is not None: c.add('pp')
            if p['vl'] is not None: c.add('ll')
            if sp == 'evex':
                if p['evex_b'] is not None or p['nd'] is not None: c.add('b')
                if p['evex_aaa'] is not None or p['apx_nt'] or any(o.get('reg_nt') == 'MASKNOT0' for o in p['operands']): c.add('aaa')
                if p['evex_z'] is not None: c.add('z')
                if p['evex_u'] is not None: c.add('u')
    # legacy key bits pp and operand-size code are functions of (66, rep) and (mode, W, 66): enumerate those fully
    if sp == 'legacy': c.update(('mode', 'a67', 'w', 'p66', 'rep'))
    if 'b4' in c: c.add('rex2')
    return c
def states(sp, pl):
    con = constrained(sp, pl)
    dom = domains(sp)
    N = 1
    for v, n in dom:
        if v in con: N *= n
    idx = np.arange(N, dtype=np.int64); st = {}
    for v, n in dom:
        if v in con:
            st[v] = idx % n; idx = idx // n
        else:
            st[v] = rng.integers(0, n, size=N)           # irrelevant to every pattern of the cell: random
    if sp == 'legacy':
        st['rep'] = np.array([0, 2, 3])[st['rep']]
        m64 = st['mode'] == 2
        keep = np.ones(N, dtype=bool)
        for v in ('w', 'rex2', 'b3', 'b4'):
            if v in con: keep &= m64 | (st[v] == 0)
            else: st[v] = np.where(m64, st[v], 0)
        if 'b4' in con: keep &= (st['b4'] == 0) | (st['rex2'] == 1)
        else: st['b4'] = st['b4'] & st['rex2']
        st = {v: a[keep] for v, a in st.items()}
    return st, con

def match(p, st):
    sp = p['space']; n = len(st['mode'])
    ok = np.ones(n, dtype=bool)
    mode = st['mode']
    if p['mode'] == '16': ok &= mode == 0
    elif p['mode'] == '32': ok &= mode == 1
    elif p['mode'] == '64': ok &= mode == 2
    elif p['mode'] == 'not64': ok &= mode != 2
    easz = np.where(mode == 0, np.where(st['a67'] == 1, 32, 16), np.where(mode == 1, np.where(st['a67'] == 1, 16, 32), np.where(st['a67'] == 1, 32, 64)))
    if p['easz'] == 'not16': ok &= easz != 16
    elif p['easz'] != 'any': ok &= easz == int(p['easz'])
    if p['asz67'] is not None: ok &= st['a67'] == p['asz67']
    if p['mod_exact'] is not None: ok &= st['mod'] == p['mod_exact']
    elif p['mod'] == 'mem': ok &= st['mod'] != 3
    elif p['mod'] == 'reg': ok &= st['mod'] == 3
    if p['reg'] is not None: ok &= st['reg'] == p['reg']
    if p['reg_range']: ok &= (st['reg'] >= p['reg_range'][0]) & (st['reg'] <= p['reg_range'][1])
    if p['rm'] is not None: ok &= st['rm'] == p['rm']
    if p['w'] is not None: ok &= st['w'] == p['w']
    if sp == 'legacy':
        if p['osz66'] is not None: ok &= st['p66'] == p['osz66']
        if p['rep'] is not None: ok &= st['rep'] == p['rep']
        for r in (p['rep_not'] or []): ok &= st['rep'] != r
        if p['rex2'] == 'required': ok &= st['rex2'] == 1
        if p['rex2'] in ('absent', 'forbidden'): ok &= st['rex2'] == 0
        if 'REXB' in p['rex_bits']: ok &= st['b3'] == p['rex_bits']['REXB']
        if 'REXB4' in p['rex_bits']: ok &= st['b4'] == p['rex_bits']['REXB4']
        if p['lock'] == 'required': ok &= st['lock'] == 1
        if p['lock'] == 'forbidden': ok &= st['lock'] == 0
        for f, v in p['feature'].items(): ok &= st['ft%d' % FEATS.index(f)] == v
    else:
        if p['vex_pp'] is not None: ok &= st['pp'] == p['vex_pp']
        if p['vl'] is not None: ok &= st['ll'] == {128: 0, 256: 1, 512: 2}[p['vl']]
        if sp == 'evex':
            if p['evex_b'] is not None: ok &= st['b'] == p['evex_b']
            if p['nd'] is not None: ok &= st['b'] == p['nd']
            if p['apx_nt'] == 'EVAPX': ok &= st['aaa'] == (p['nf'] << 2)
            elif p['apx_nt'] is None:
                if p['evex_aaa'] == 0: ok &= st['aaa'] == 0
                if any(o.get('reg_nt') == 'MASKNOT0' for o in p['operands']): ok &= st['aaa'] != 0
            if p['evex_z'] == 0: ok &= st['z'] == 0
            if p['evex_u'] == 1: ok &= st['u'] == 1
    return ok

def inputs(sp, st):
    """physical state -> the arguments of dz__fw (x, e, pf, mode, ft, vec)"""
    n = len(st['mode'])
    x = (rng.integers(0, 256, size=n) | (st['mod'] << 14 | st['reg'] << 11 | st['rm'] << 8)).astype(np.int64)
    if sp == 'legacy':
        junk = rng.integers(0, 1 << 32, size=n) & 0x00405000          # R3/X3/R4/vvvv noise that must not matter
        e = junk | st['w'] << 23 | st['b3'] << 13 | st['b4'] << 11
        pf = st['p66'] | (st['rep'] == 2) << 1 | (st['rep'] == 3) << 2 | st['a67'] << 3 | st['rex2'] << 4
        ft = np.zeros(n, dtype=np.int64)
        for i in range(12): ft |= st['ft%d' % i] << i
        vec = np.zeros(n, dtype=np.int64)
    else:
        junk = rng.integers(0, 1 << 32, size=n) & 0x0878FF00          # vvvv, V4, R/X/B, map bits
        e = junk | st['pp'] << 16 | (1 - st['u']) << 18 | st['w'] << 23 | st['aaa'] << 24 | st['b'] << 28 | st['ll'] << 29 | st['z'] << 31
        pf = st['a67'] << 3 | rng.integers(0, 2, size=n) << 4
        ft = rng.integers(0, 4096, size=n)
        vec = np.ones(n, dtype=np.int64)
    return x, e.astype(np.int64), pf.astype(np.int64), st['mode'].astype(np.int64), ft.astype(np.int64), vec

def fw_py(x, e, pf, mode, ft, vec):
    """the documented filter-word layout, computed field by field"""
    modrm = x >> 8
    fw = (modrm & 7) | ((modrm >> 3) & 7) << 3 | ((modrm >> 6) == 3) << 6
    a67 = (pf >> 3) & 1
    easz = np.where(mode == 0, np.where(a67 == 1, 32, 16), np.where(mode == 1, np.where(a67 == 1, 16, 32), np.where(a67 == 1, 32, 64)))
    fw |= (mode == 2) << 7 | (mode == 0) << 8 | (easz == 16) << 9 | (easz == 64) << 10 | a67 << 11
    w = (e >> 23) & 1
    aaa = (e >> 24) & 7
    vx = ((e >> 16) & 3) << 16 | ((e >> 18) & 1) << 18 | w << 23 | (aaa >> 2) << 26 | ((e >> 28) & 1) << 28 | ((e >> 29) & 3) << 29 | ((e >> 31) & 1) << 31 \
         | (aaa != 0) << 12 | ((aaa & 3) != 0) << 13
    p66 = pf & 1; f2 = (pf >> 1) & 1; f3 = (pf >> 2) & 1
    pp = np.where(f3 == 1, 2, np.where(f2 == 1, 3, p66))
    osz = np.where(mode == 2, np.where(w == 1, 2, np.where(p66 == 1, 0, 1)), np.where(mode == 1, np.where(p66 == 1, 0, 1), np.where(p66 == 1, 1, 0)))
    lg = pp << 16 | w << 23 | p66 << 12 | osz << 13 | ((pf >> 4) & 1) << 15 | (((e >> 13) & 1) | ((e >> 11) & 1)) << 18
    for i, pos in enumerate([19, 20, 21, 22, 24, 25, 26, 27, 28, 29, 30, 31]): lg |= ((ft >> i) & 1) << pos
    return np.where(vec != 0, fw | vx, fw | lg).astype(np.int64)

SHP = np.array([r | o << 5 for r, o, _, _ in B['shp']], dtype=np.int64)
RMASK = np.array([m for m, _, _ in B['rcp']], dtype=np.uint64); RMUL = np.array([m for _, m, _ in B['rcp']], dtype=np.uint64)
RSH = np.array([s for _, _, s in B['rcp']], dtype=np.uint64); TAB = np.array(B['tab'], dtype=np.int64); NTOP = B['ntop']
def sel_py(nd, fw):
    """mirror of dz__sel"""
    fwu = fw.astype(np.uint64)
    s = SHP[nd >> 11]; r = s & 31
    t = TAB[(s >> 5) + (((fwu & RMASK[r]) * RMUL[r] & np.uint64(0xffffffff)) >> RSH[r]).astype(np.int64)]
    m = t >> 7
    s = SHP[np.where(m == 1, NTOP + (t & 0x7f), 0)]; r = s & 31
    u = TAB[(s >> 5) + (((fwu & RMASK[r]) * RMUL[r] & np.uint64(0xffffffff)) >> RSH[r]).astype(np.int64)]
    t = np.where(m == 1, u, t)
    return np.where(t != 0x7f, (nd & 0x7ff) + t, 0), m

SPORD = ['legacy', 'vex', 'evex', 'xop']
tot = collections.Counter(); bad = collections.Counter(); examples = []
out_cases = open(os.path.join(H, 'cases.bin'), 'wb'); out_fw = open(os.path.join(H, 'fwcases.bin'), 'wb')
ncase_c = 0; nfw_c = 0
for c in sorted(cells, key=lambda k: (SPORD.index(k[0]), k[1], k[2])):
    sp = c[0]; pl = cells[c]; kind = B['cls'][c]
    st, con = states(sp, pl)
    n = len(st['mode'])
    exp = np.full(n, -1, dtype=np.int64); nm = np.zeros(n, dtype=np.int64)
    for p in pl:
        m = match(p, st)
        r = NEW[row_of[p['id']]]
        clash = m & (exp != -1) & (exp != r)
        nm += clash
        exp[m] = r
    tot['states'] += n; bad['two rows match one state'] += int(nm.sum())
    x, e, pf, mode, ft, vec = inputs(sp, st)
    fw = fw_py(x, e, pf, mode, ft, vec)
    nd = np.full(n, B['root'][c], dtype=np.int64)
    got, second = sel_py(nd, fw)
    tot['cells'] += 1; tot['cells ' + kind] += 1; tot['states ' + kind] += n
    hit = exp != -1
    # (1) a row matches: the probe must return it
    tot['A row matches'] += int(hit.sum()); w = hit & (got != exp); bad['A wrong row'] += int(w.sum())
    if w.any() and len(examples) < 10: examples.append((c, 'A', int(fw[w][0]), int(got[w][0]), int(exp[w][0])))
    # key validity: does any state with the same relevant-field key match a row?
    kmask = B['cell'][c][0] if c in B['cell'] else 0
    key = fw & kmask
    uk, inv = np.unique(key, return_inverse=True)
    krow = np.full(len(uk), -1, dtype=np.int64)
    np.maximum.at(krow, inv[hit], exp[hit])
    kmin = np.full(len(uk), 1 << 40, dtype=np.int64); np.minimum.at(kmin, inv[hit], exp[hit])
    bad['key does not determine the row'] += int(((krow != -1) & (krow != kmin)).sum())
    kr = krow[inv]
    dead = ~hit & (kr == -1)
    tot['B no row, key invalid -> error'] += int(dead.sum()); w = dead & (got != 0); bad['B not error'] += int(w.sum())
    if w.any() and len(examples) < 10: examples.append((c, 'B', int(fw[w][0]), int(got[w][0]), 0))
    soft = ~hit & (kr != -1)
    tot['C no row, key valid -> key row (left to the row checks)'] += int(soft.sum()); w = soft & (got != kr); bad['C not the key row'] += int(w.sum())
    tot['keys'] += len(uk); tot['keys valid'] += int((krow != -1).sum())
    tot['states using the second probe'] += int(second.sum())
    if kind == 'one': tot['C in single-row cells'] += int(soft.sum())
    # export for the C harness (all states up to CAP, else a random sample)
    if n > CAP: pick = rng.choice(n, size=CAP, replace=False)
    else: pick = np.arange(n)
    want = np.where(hit, exp, np.where(kr != -1, kr, 0))
    rec = np.stack([fw[pick], nd[pick], want[pick]], axis=1).astype('<u4')
    out_cases.write(rec.tobytes()); ncase_c += len(pick)
    pick2 = pick[:2000]
    rec = np.stack([x[pick2], e[pick2], pf[pick2], mode[pick2], ft[pick2], vec[pick2], fw[pick2]], axis=1).astype('<u4')
    out_fw.write(rec.tobytes()); nfw_c += len(pick2)
out_cases.close(); out_fw.close()
print('verify: %.1fs' % (time.time() - t0))
for k in sorted(tot): print('  %-58s %d' % (k, tot[k]))
print('mismatches:')
for k in sorted(bad): print('  %-58s %d' % (k, bad[k]))
for ex in examples: print('  example', ex)
print('exported for C: %d probe cases (cases.bin), %d filter-word cases (fwcases.bin)' % (ncase_c, nfw_c))
