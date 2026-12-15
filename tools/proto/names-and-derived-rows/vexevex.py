# PART B2: EVEX rows that mirror VEX rows.  PART B3: vector-length variants.
# python -I vexevex.py
import sys, os, json, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows as R
from rows import P, ROWS
C = collections.Counter
WIDTHS = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'data', 'patterns.json')))['widths']

def fold(space, pred=lambda p: True):
    d = collections.OrderedDict()
    for p in P:
        if p['space'] == space and pred(p):
            d.setdefault(R.rowkey(p, drop_mask=True)[1:], []).append(p)
    return d
vex = fold('vex')
evex = fold('evex', lambda p: p['map'] != 4)
print('B2. VEX rows %d (%d patterns); EVEX rows outside map 4: %d (%d patterns)  [mask operand ignored in the key]' % (
    len(vex), sum(map(len, vex.values())), len(evex), sum(map(len, evex.values()))))
vex_mn = collections.defaultdict(list)
for k in vex: vex_mn[k[2]].append(k)
cls = C(); pc = C(); sub = C(); wrel = C(); vlrel = C(); twins = []
for k, pats in evex.items():
    if k in vex:
        c = 'twin: same map, opcode, pp, /digit, imm, operands (mask aside)'
        twins.append(k)
    elif k[2] in vex_mn:
        ks = vex_mn[k[2]]
        if any(v[0] == k[0] and v[1] == k[1] and v[3] == k[3] for v in ks): c = 'same mnemonic+map+opcode+pp in VEX, operands or digit/imm differ'
        elif any(v[1] == k[1] for v in ks): c = 'same mnemonic and opcode byte, map or pp differs'
        else: c = 'same mnemonic in VEX, different opcode'
    else:
        c = 'EVEX only (no VEX mnemonic)'
    cls[c] += 1; pc[c] += len(pats)
for c in sorted(cls): print('   %-70s rows %4d patterns %5d' % (c, cls[c], pc[c]))

def wset(pats): return tuple(sorted({str(p['w']) for p in pats}))
def vlset(pats): return tuple(sorted({p['vl'] or p['vl_fix_round'] or 0 for p in pats}))
fit = 0
feat = C()
for k in twins:
    e, v = evex[k], vex[k]
    we, wv = wset(e), wset(v)
    wrel[('evex W ' + '/'.join(we), 'vex W ' + '/'.join(wv))] += 1
    le, lv = vlset(e), vlset(v)
    vlrel[(le, lv)] += 1
    has_mask = any(p['has_mask_operand'] for p in e)
    bc = any(p['has_broadcast'] for p in e); rc = any(p['rounding'] or p['sae'] for p in e)
    apx = any(p['apx_nt'] for p in e)
    feat[('mask' if has_mask else '-', 'bcst' if bc else '-', 'rc/sae' if rc else '-', 'apx-nf' if apx else '-')] += 1
print('   twins: W policy pairs:')
for k, n in wrel.most_common(): print('       %-22s %-18s %d' % (k[0], k[1], n))
print('   twins: vector-length sets (evex, vex):')
for k, n in vlrel.most_common(12): print('       %-22s %-18s %d' % (k[0], k[1], n))
print('   twins: EVEX-only features on the EVEX side:')
for k, n in feat.most_common(): print('       %-30s %d' % (' '.join(k), n))
samew = sum(n for k, n in wrel.items() if k[0][7:] == k[1][6:])
print('   twins with the same W constraint on both sides: %d of %d' % (samew, len(twins)))
# what a shared row would need that enc[] has no room for
need2w = len(twins) - samew
print('   twins needing a second W policy: %d; twins whose VL set differs: %d' % (need2w, sum(n for k, n in vlrel.items() if k[0] != k[1])))
isa = C()
for k in twins:
    isa[(tuple(sorted({p['isa_set'] for p in vex[k]})), tuple(sorted({re.sub(r'_(128N?|256|512|SCALAR)$', '', p['isa_set']) for p in evex[k]})))] += 1
print('   distinct (vex isa, evex isa family) pairs among twins: %d' % len(isa))
print('   upper bound if every twin shared its row: %d rows x 12 = %d bytes' % (len(twins), 12 * len(twins)))

# ---------------------------------------------------------------------------- B3
print('\nB3. vector-length variants (rows of the model keep VL out of the key)')
def vsize(o, p):
    """bits of a vector register operand, or memory width in bits, else None"""
    if o['kind'] == 'reg' and o.get('reg_nt'):
        for pre, b in (('XMM', 128), ('YMM', 256), ('ZMM', 512)):
            if o['reg_nt'].startswith(pre): return ('reg', b)
        return ('reg', o['reg_nt'].split('_')[0])
    if o['kind'] in ('mem', 'agen'):
        w = o['width'] or o.get('width_implied')
        b = WIDTHS.get(w, {}).get('bits', [None, None, None])
        return ('mem', b[2] if b[0] == b[2] else 'osz:' + str(w))
    return (o['kind'], None)

stat = C(); shapes = C(); irregular = []; isa_var = C(); merged_rows = 0; merged_pats = 0; saved = 0
allrows = [(k, v) for k, v in ROWS.items() if k[0] in ('vex', 'evex', 'xop') and not (k[0] == 'evex' and k[1] == 4)]
for k, pats in allrows:
    vls = sorted({p['vl'] for p in pats if p['vl']})
    if len(vls) < 2:
        stat['rows with one VL or none'] += 1
        continue
    merged_rows += 1; merged_pats += len(pats); saved += len(vls) - 1
    isas = {p['vl']: tuple(sorted({q['isa_set'] for q in pats if q['vl'] == p['vl']})) for p in pats if p['vl']}
    if len(set(isas.values())) > 1:
        fam = {re.sub(r'_(128N?|256|512)$', '', x) for v in isas.values() for x in v}
        isa_var['isa_set varies with VL: ' + ('only by a _128/_256/_512 suffix' if len(fam) == 1 else 'in more than the suffix')] += 1
    else:
        isa_var['isa_set same at every VL'] += 1
    bad = False
    for mod in ('reg', 'mem'):
        per = {}
        for p in pats:
            if p['mod'] != mod or not p['vl']: continue
            ops = [vsize(o, p) for o in p['operands'] if o['kind'] in ('reg', 'mem', 'agen') and o.get('reg_src') != 'evex.aaa']
            per.setdefault(p['vl'], set()).add(tuple(ops))
        if not per: continue
        if any(len(s) > 1 for s in per.values()):
            # several operand layouts at one VL (e.g. rounding row) - compare their size tuples only
            if any(len({tuple(x) for x in s}) > 1 for s in per.values()):
                per = {vl: {sorted(s, key=str)[0]} for vl, s in per.items()}
        tl = {vl: next(iter(s)) for vl, s in per.items()}
        if len({len(t) for t in tl.values()}) > 1:
            bad = True; continue
        n = len(next(iter(tl.values())))
        for i in range(n):
            col = {vl: t[i] for vl, t in tl.items()}
            kinds = {c[0] for c in col.values()}
            sizes = {vl: c[1] for vl, c in col.items()}
            if all(isinstance(s, int) for s in sizes.values()):
                ratios = {vl: s / vl for vl, s in sizes.items()}
                if len(set(sizes.values())) == 1: sh = 'fixed %d' % next(iter(sizes.values()))
                elif len(set(ratios.values())) == 1: sh = 'VL x %g' % next(iter(ratios.values()))
                elif all(s == max(128, int(vl * min(ratios.values()))) for vl, s in sizes.items()) and 'reg' in kinds:
                    sh = 'max(xmm, VL x %g)' % min(ratios.values())
                else:
                    sh = 'irregular ' + str(sorted(sizes.items()))
                    irregular.append((k[3], '%02X' % k[2], mod, sh))
            else:
                sh = 'non-vector (same at every VL)' if len(set(sizes.values())) == 1 else 'irregular non-vector ' + str(sorted(sizes.items(), key=str))
                if sh.startswith('irr'): irregular.append((k[3], '%02X' % k[2], mod, sh))
            shapes[('/'.join(sorted(kinds)), sh)] += 1
    if bad: stat['rows whose operand count differs between VLs'] += 1
print('   rows with 2+ vector lengths: %d, covering %d patterns; rows saved by the VL fold: %d (x12 = %d bytes)' % (
    merged_rows, merged_pats, saved, 12 * saved))
for k, n in stat.items(): print('   %s: %d' % (k, n))
for k, n in isa_var.items(): print('   %s: %d' % (k, n))
print('   operand-slot size shapes across VL (what the template vocabulary must express):')
for k, n in sorted(shapes.items(), key=lambda x: -x[1]):
    if not k[1].startswith('irr'): print('       %-8s %-34s %d' % (k[0], k[1], n))
irr = C((x[3]) for x in irregular)
print('   irregular slots: %d in %d rows' % (len(irregular), len({x[:2] for x in irregular})))
for k, n in irr.most_common(12): print('       %-60s %d  e.g. %s' % (k, n, [x[:3] for x in irregular if x[3] == k][:3]))
# VL siblings left unmerged by the model = same key except a VL-dependent operand token?  (rowkey has none)
