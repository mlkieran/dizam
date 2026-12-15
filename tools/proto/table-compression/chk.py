import sys, os, collections
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(H, '..', 'names-and-derived-rows')); sys.path.insert(0, H)
import rows as RM, tc_model as TM
ROWS = list(RM.ROWS.items())
def expl(p): return [o for o in p['operands'] if o['vis'] == 'EXPL']
odd = collections.Counter()
for k, pats in ROWS:
    if len(set(len(expl(p)) for p in pats)) > 1:
        nds = set((p['nd'], len(expl(p))) for p in pats)
        odd[(k[0], k[1], all(p['nd'] is not None for p in pats))] += 1
        if not all(p['nd'] is not None for p in pats): print(k[3], k[0], k[1], hex(k[2]), sorted(set((p['nd'], p['nf'], len(expl(p))) for p in pats), key=str))
print(odd)
# ambiguity samples
pid2row = {p['id']: i for i, (k, ps) in enumerate(ROWS) for p in ps}
cells = collections.defaultdict(list)
for p in RM.P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    for o in ops: cells[(p['space'], p['map'], o)].append((pid2row[p['id']], p))
T = TM.Tree()
for c in sorted(cells):
    a0 = T.ambig
    T.build([(r, TM.cube_of(p)) for r, p in cells[c]])
    if T.ambig > a0:
        print('ambig cell', c[0], c[1], '%02X' % c[2], T.ambig_samples[-1] and [ROWS[r][0][3] for r in T.ambig_samples[-1]])
