# PART B1: can EVEX map-4 (APX) rows be derived from / shared with legacy rows?
# python -I apx.py
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows as R
from rows import P, ROWS, mnem, opsig, fold_iclass
C = collections.Counter

m4rows = {k: v for k, v in ROWS.items() if k[0] == 'evex' and k[1] == 4}
legrows = {k: v for k, v in ROWS.items() if k[0] == 'legacy'}
leg_by_mn = collections.defaultdict(list)
for k in legrows: leg_by_mn[k[3]].append(k)
# key fields: 0 space 1 map 2 op 3 mn 4 pp 5 reg 6 regrange 7 rm 8 srm 9 srmfix 10 imm 11 opsig

def ppcompat(lk, k4, pats4):
    lpp = lk[4]
    e = {p['pp'] for p in pats4}
    if lpp in ('any', 'NP', 'no66', 'noF2F3', 'notF3', 'rep'):
        return e <= {'NP', '66'}
    if lpp == '66': return e == {'66'}
    if lpp in ('F2', 'F2 no66'): return e == {'F2'}
    if lpp in ('F3', 'F3 no66'): return e == {'F3'}
    return False

cls = {}
partner = {}
for k4, pats in m4rows.items():
    cands = leg_by_mn.get(k4[3], [])
    def same(lk, opc=True, maps=(0,)):
        return (lk[1] in maps and (not opc or lk[2] == k4[2]) and lk[5] == k4[5] and lk[7] == k4[7]
                and lk[10] == k4[10] and lk[11] == k4[11])
    a = [lk for lk in cands if same(lk)]
    b = [lk for lk in cands if same(lk, maps=(1, 2, 3))]
    c = [lk for lk in cands if same(lk, opc=False, maps=(0, 1, 2, 3))]
    undoc = a and any('UNDOCUMENTED' in p['attributes'] for p in legrows[a[0]]) and not any('UNDOCUMENTED' in p['attributes'] for p in pats)
    if a and ppcompat(a[0], k4, pats) and undoc: cls[k4] = 'A2 same opcode, legacy map 0, but legacy row is tagged UNDOCUMENTED and map-4 is not'; partner[k4] = a[0]
    elif a and ppcompat(a[0], k4, pats): cls[k4] = 'A same opcode, legacy map 0'; partner[k4] = a[0]
    elif b and ppcompat(b[0], k4, pats): cls[k4] = 'B same opcode byte, legacy map 1/2'; partner[k4] = b[0]
    elif a or b: cls[k4] = 'C2 same opcode but mandatory prefix differs'; partner[k4] = (a or b)[0]
    elif c: cls[k4] = 'C opcode byte changed'; partner[k4] = c[0]
    elif cands: cls[k4] = 'D legacy mnemonic exists, no matching form'
    else: cls[k4] = 'E no legacy mnemonic (new instruction)'

print('map-4 rows (model): %d from %d patterns' % (len(m4rows), sum(map(len, m4rows.values()))))
rc, pc = C(), C()
for k, c in cls.items():
    rc[c] += 1; pc[c] += len(m4rows[k])
for c in sorted(rc):
    print('  %-48s rows %4d  patterns %5d' % (c, rc[c], pc[c]))
for want in ('A2', 'B', 'C', 'C2', 'D', 'E'):
    print('--', want)
    seen = collections.OrderedDict()
    for k, c in cls.items():
        if c.split()[0] == want:
            lk = partner.get(k)
            s = '%s %02X /%s imm=%s pp=%s' % (k[3], k[2], k[5], k[10], sorted({p['pp'] for p in m4rows[k]}))
            if lk: s += '   <- legacy map %d %02X pp=%s' % (lk[1], lk[2], lk[4])
            seen[s] = len(m4rows[k])
    for s, n in seen.items(): print('    %-70s (%d patterns)' % (s, n))

# ---- strict pattern-level check of the derivation rule for classes A and B
def osig_strict(p, drop_ndd):
    out = []
    ndd = False
    for o in p['operands']:
        if drop_ndd and R.is_ndd_dest(p, o) and p['nd'] == 1 and o['reg_nt'].endswith('_N'):
            ndd = True
            continue
        out.append([o['kind'], o.get('reg_nt') or o.get('reg') or o.get('value'), o['rw'], o['vis']])
    return out, ndd

def norm_w(p, o):
    return o['width'] or o.get('width_implied')

res = C(); examples = collections.defaultdict(list)
ndsem = C()
derivable_pat = 0
for k4, pats in m4rows.items():
    c = cls[k4].split()[0]
    if c not in ('A', 'B'):
        continue
    lpats = legrows[partner[k4]]
    for p in pats:
        sig, ndd = osig_strict(p, True)
        ok = False
        why = 'no legacy pattern with this mod'
        for lp in lpats:
            if lp['mod'] != p['mod'] and not (lp['mod'] is None and p['mod'] is None):
                continue
            lsig, _ = osig_strict(lp, False)
            if len(lsig) != len(sig):
                why = 'operand count'; continue
            diffs = []
            for i, (x, y) in enumerate(zip(sig, lsig)):
                if x[0] != y[0]: diffs.append('kind')
                if x[1] != y[1]: diffs.append('regnt %s/%s' % (x[1], y[1]))
                if x[3] != y[3]: diffs.append('vis')
                if x[2] != y[2]:
                    if ndd and i == 0 and y[2] in ('rw', 'rcw', 'crw', 'w', 'cw') and x[2] == 'r':
                        pass       # NDD rule: old destination becomes a pure source
                    else:
                        diffs.append('rw %s/%s' % (x[2], y[2]))
            if not diffs:
                ok = True; break
            why = ';'.join(sorted(set(diffs)))
        kind = 'NDD' if ndd else ('ZU/nd-no-operand' if p['nd'] == 1 else 'plain')
        ndsem[(kind, p['nf'])] += 1
        if ok:
            derivable_pat += 1; res[('ok', kind, p['nf'])] += 1
        else:
            res[('FAIL', kind, p['nf'], why)] += 1
            if len(examples[why]) < 4: examples[why].append('%s %s mod=%s nd=%s nf=%s' % (p['iclass'], p['opcode_hex'], p['mod'], p['nd'], p['nf']))
lab = sum(1 for k4 in m4rows if cls[k4].split()[0] in ('A', 'B') and {p['imm'] for p in m4rows[k4]} != {p['imm'] for p in legrows[partner[k4]]})
print('rows where only the XED immediate label differs (imm8 vs simm8, same byte count):', lab, sorted({(k4[3], '%02X' % k4[2]) for k4 in m4rows if cls[k4].split()[0] in ('A', 'B') and {p['imm'] for p in m4rows[k4]} != {p['imm'] for p in legrows[partner[k4]]}}))
print('\nstrict operand rule on class A+B patterns (legacy operands, same mod; NDD = prepend vvvv dest, old dest read-only):')
for k, v in sorted(res.items(), key=str): print('   ', k, v)
for w, e in examples.items(): print('    FAIL example [%s]: %s' % (w, e))
print('patterns derivable by the fixed rule: %d of %d map-4 patterns' % (derivable_pat, sum(map(len, m4rows.values()))))

# ---- uniformity of the ND/NF capability inside a shared row
print('\n(nd,nf) combination sets per class-A/B row:')
caps = C()
nonuni = 0
for k4, pats in m4rows.items():
    if cls[k4].split()[0] not in ('A', 'B'): continue
    per = collections.defaultdict(set)
    for p in pats: per[(p['mod'], p['pp'])].add((p['nd'], p['nf']))
    sets = {frozenset(s) for s in per.values()}
    if len(sets) > 1: nonuni += 1
    caps[tuple(sorted(set().union(*per.values())))] += 1
for k, v in caps.most_common(): print('   ', k, v)
print('    rows whose combination set differs between mod/pp variants:', nonuni)

# ---- attribute-level differences between a map-4 row and its legacy partner
print('\nattribute differences, class A+B rows vs legacy partner:')
isa_map = collections.defaultdict(set); diff = C()
def flagnorm(f): return f
for k4, pats in m4rows.items():
    if cls[k4].split()[0] not in ('A', 'B'): continue
    lp = legrows[partner[k4]]
    for p in pats:
        isa_map[(lp[0]['isa_set'])].add(p['isa_set'].replace('_N3', ''))
    for f in ('category', 'cpl', 'extension'):
        if {p[f] for p in pats} != {p[f] for p in lp}:
            diff[f] += 1
            if f != 'extension': print('    %s differs: %s %02X map4 %s legacy %s' % (f, k4[3], k4[2], sorted({p[f] for p in pats}), sorted({p[f] for p in lp})))
    f4 = {str(p['flags']).lower() for p in pats if p['nf'] == 0}; fl = {str(p['flags']).lower() for p in lp}
    if f4 != fl: diff['flags (NF=0 patterns)'] += 1
    fnf = {p['flags'] for p in pats if p['nf'] == 1}
    if fnf - {None}: diff['NF=1 pattern still lists flags'] += 1
    a4 = set().union(*[set(p['attributes']) for p in pats]); al = set().union(*[set(p['attributes']) for p in lp])
    for x in a4 ^ al: diff['attribute ' + x + (' (map4 only)' if x in a4 else ' (legacy only)')] += 1
for k, v in sorted(diff.items()): print('   ', k, v)
print('    legacy isa_set -> map-4 isa_set (without _N3):')
for k, v in sorted(isa_map.items()): print('       %-12s -> %s' % (k, sorted(v)))

# ---- legacy rows that would carry the "promotable" capability; attr-record growth estimate
def attrkey(pats, extra=()):
    return (frozenset(p['isa_set'] for p in pats), frozenset(p['category'] for p in pats), frozenset(str(p['flags']).lower() for p in pats),
            frozenset(a for p in pats for a in p['attributes']), frozenset(p['cpl'] for p in pats),
            frozenset(p['lock'] for p in pats), frozenset(p['rex2'] for p in pats), frozenset(p['mode'] for p in pats)) + tuple(extra)
shared = {partner[k]: k for k in m4rows if cls[k].split()[0] in ('A', 'B')}
a_leg = {attrkey(v) for k, v in legrows.items()}
a_leg2 = set()
for k, v in legrows.items():
    if k in shared:
        k4 = shared[k]
        capset = tuple(sorted({(p['nd'], p['nf']) for p in m4rows[k4]}))
        a_leg2.add(attrkey(v, ('apx', capset, frozenset(p['isa_set'].replace('_N3', '') for p in m4rows[k4]))))
    else:
        a_leg2.add(attrkey(v))
a_m4_shared = {attrkey(m4rows[k]) for k in m4rows if cls[k].split()[0] in ('A', 'B')}
a_m4_rest = {attrkey(m4rows[k]) for k in m4rows if cls[k].split()[0] not in ('A', 'B')}
print('\nattr-record model (isa, category, flags, attributes, cpl, lock, rex2, mode):')
print('    legacy rows: %d distinct records; with APX capability folded in: %d (+%d)' % (len(a_leg), len(a_leg2), len(a_leg2) - len(a_leg)))
print('    map-4 class A+B rows use %d distinct records, of which %d are not used by any other map-4 row' % (
    len(a_m4_shared), len(a_m4_shared - a_m4_rest)))
nA = sum(1 for k in m4rows if cls[k].split()[0] == 'A'); nB = sum(1 for k in m4rows if cls[k].split()[0] == 'B')
print('\nrows shareable: A %d + B %d = %d  -> %d bytes of dsc/aux/enc at 12 B/row' % (nA, nB, nA + nB, 12 * (nA + nB)))
print('attr delta: -%d records freed, +%d added = %+d bytes at 8 B' % (
    len(a_m4_shared - a_m4_rest), len(a_leg2) - len(a_leg), 8 * ((len(a_leg2) - len(a_leg)) - len(a_m4_shared - a_m4_rest))))
print('rows that stay stored in map 4: %d (%d bytes)' % (len(m4rows) - nA - nB, 12 * (len(m4rows) - nA - nB)))
