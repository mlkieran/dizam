# Strict per-pattern comparison of EVEX/VEX twin rows.  python -I vexevex_strict.py
import sys, os, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rows as R
import vexevex as V
C = collections.Counter
def sig(p):
    out = []
    for o in p['operands']:
        if o['kind'] == 'reg' and o.get('reg_src') == 'evex.aaa': continue
        if o['kind'] == 'field': continue
        nt = o.get('reg_nt') or o.get('reg') or ''
        nt = re.sub(r'_([RNB])3(_|$)', r'_\1\2', nt)
        w = o['width'] or o.get('width_implied')
        out.append((o['kind'], nt, o['rw'], w, o['vis']))
    return tuple(out)
ok = C(); why = C(); rows_ok = 0; rows_ok_w = 0
for k in V.twins:
    e, v = V.evex[k], V.vex[k]
    allok = True
    for vp in v:
        cands = [ep for ep in e if ep['mod'] == vp['mod'] and (ep['vl'] == vp['vl'] or vp['vl'] is None or ep['vl'] is None) and not ep['evex_b']]
        if not cands:
            why['no EVEX pattern at this mod/VL'] += 1; allok = False; continue
        s = sig(vp)
        if any(sig(ep) == s for ep in cands):
            ok['pattern equal'] += 1
        else:
            allok = False
            d = set()
            for ep in cands:
                es = sig(ep)
                if len(es) != len(s): d.add('operand count'); continue
                for a, b in zip(es, s):
                    for i, f in enumerate(('kind', 'register class', 'access', 'width code', 'visibility')):
                        if a[i] != b[i]: d.add(f + (' %s/%s' % (a[i], b[i]) if f in ('width code', 'access') else ''))
            for x in d: why[x] += 1
    if allok:
        rows_ok += 1
        if V.wset(e) == V.wset(v): rows_ok_w += 1
print('twin rows: %d; every VEX pattern has an operand-identical EVEX pattern (mask and broadcast aside): %d rows' % (len(V.twins), rows_ok))
print('  ... and the W constraint is the same on both sides: %d rows (%d bytes at 12 B/row)' % (rows_ok_w, 12 * rows_ok_w))
print('pattern-level:', dict(ok))
for k, n in why.most_common(15): print('   differs: %-40s %d' % (k, n))
