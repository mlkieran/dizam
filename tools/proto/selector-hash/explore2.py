# explore2.py - shapes and row-sharing structure.  python -I explore2.py
import sys, os, pickle, collections
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
import model as M
D = pickle.load(open(os.path.join(H, 'truth.pkl'), 'rb')); res, cls = D['res'], D['cls']
def canon(t):
    m = {}; out = []
    for v in t.tolist():
        if v < 0: out.append(v)
        else: out.append(m.setdefault(v, len(m)))
    return tuple(out), list(m)
shapes = collections.Counter(); 
for c, e in res.items():
    S, t = e['field']; ct, order = canon(t)
    shapes[(c[0] == 'legacy', tuple(S), ct)] += 1
print('distinct canonical shapes', len(shapes), 'sum 2^k', sum(len(k[2]) for k in shapes), 'cells covered by top 10:', sum(n for _, n in shapes.most_common(10)))
for k, n in shapes.most_common(25): print('  ', n, k[1], k[2] if len(k[2]) <= 16 else len(k[2]))
print('shapes by size', sorted(collections.Counter(len(k[2]) for k in shapes).items()))
# keys statistics for tag question
tot = collections.Counter()
for c, e in res.items():
    t = e['field'][1]
    tot['2^k'] += len(t); tot['reachable'] += int((t != M.FREE).sum()); tot['valid'] += int((t >= 0).sum()); tot['err'] += int((t == M.ERR).sum())
    tot['outcomes'] += len(set(t.tolist()) - {M.FREE}); tot['rows'] += len(set(x for x in t.tolist() if x >= 0))
    tot['cells_with_err'] += int((t == M.ERR).any())
print(dict(tot))
# row sharing
rowcells = collections.defaultdict(set)
for c in M.CELLS:
    for r in set(r for r, _ in M.cells[c]): rowcells[r].add(c)
sets = collections.defaultdict(list)
for c in M.CELLS:
    if cls[c] != 'one': sets[frozenset(r for r, _ in M.cells[c])].append(c)
print('non-single cells', sum(len(v) for v in sets.values()), 'distinct row sets', len(sets))
# rows in more than one distinct set, or also used by a single-row cell
inset = collections.defaultdict(set)
for s in sets:
    for r in s: inset[r].add(s)
multi = {r: v for r, v in inset.items() if len(v) > 1}
print('rows that belong to >1 distinct multi/digit row set:', len(multi))
for r, v in list(multi.items())[:30]:
    print('   ', M.ROWS[r][0][3], r, [['%s/%d/%02X' % c for c in sets[s]][:4] for s in v])
alone = [r for r in inset if any(cls[c] == 'one' for c in rowcells[r])]
print('rows of multi/digit cells that are also the single row of another cell:', len(alone), [(M.ROWS[r][0][3], ['%s/%d/%02X' % c for c in sorted(rowcells[r])][:5]) for r in alone[:12]])
# digit cells
dg = [c for c in M.CELLS if cls[c] == 'digit']
holes = 0; full = 0
for c in dg:
    regs = collections.defaultdict(set)
    for r, p in M.cells[c]: regs[p['reg']].add(r)
    nr = len(set(r for r, _ in M.cells[c]))
    if len(regs) == 8 and nr == 8: full += 1
    else: holes += 8 - nr
print('/digit cells', len(dg), 'with 8 distinct rows', full, 'dummy rows needed for row = base + reg in the others', holes)
# AMD mixing
AMD = {'3DNOW', '3DNOW_PREFETCH', 'SSE4A', 'SVM', 'FMA4', 'XOP', 'TBM', 'LWP'}
ext = collections.Counter(p['extension'] for p in M.P)
print('extensions that look AMD-only present:', sorted(x for x in ext if x in AMD or 'AMD' in x or 'SVM' in x or '3DNOW' in x))
mix = []
for s, cl in sets.items():
    a = set(any((p['extension'] in AMD or 'AMD' in p['extension'] or '3DNOW' in p['extension']) for p in M.ROWS[r][1]) for r in s)
    if len(a) > 1: mix.append(cl)
print('multi/digit row sets mixing AMD-segment rows with others:', len(mix), ['%s/%d/%02X' % c[0] for c in mix])
