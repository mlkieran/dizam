# baseline.py - re-run the trie baseline (tc_model.Tree over rows.py rows, as m2.py does) and
# show its inseparable leaves and the share of /digit cells.   python -I baseline.py > baseline.out
import sys, os, collections
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, H); sys.path.insert(0, os.path.join(H, '..', 'table-compression'))
import model as M
import tc_model as TM
cls = {c: M.classify(c) for c in M.CELLS}
T = TM.Tree(); rootv = {}
amb_cells = []
for c in sorted(M.cells):
    a0 = T.ambig
    rootv[c] = T.build([(r, TM.cube_of(p)) for r, p in M.cells[c]])
    if T.ambig > a0: amb_cells.append((c, T.ambig - a0))
print('trie: nodes %d entries %d (x2 = %d bytes) ambiguous leaves %d' % (len(T.node_list), sum(n[1] for n in T.node_list), 2 * sum(n[1] for n in T.node_list), T.ambig))
print('node kinds', collections.Counter(n[0] for n in T.node_list).most_common())
dh = collections.Counter(T.depth(v) for v in rootv.values())
print('cell depth histogram', sorted(dh.items()))
# nodes reachable from /digit cells only
def reach(t, acc):
    if t[0] == 'N' and t[1] not in acc:
        acc.add(t[1])
        for k in T.node_list[t[1]][2]: reach(k, acc)
rd, rm_ = set(), set()
for c, v in rootv.items(): reach(v, rd if cls[c] == 'digit' else rm_)
print('/digit cells: %d, their nodes %d (not shared with multi cells: %d), entries only they use: %d'
      % (sum(1 for c in cls if cls[c] == 'digit'), len(rd), len(rd - rm_), sum(T.node_list[i][1] for i in rd - rm_)))
print('entries reachable from the 730 multi cells: %d' % sum(T.node_list[i][1] for i in rm_))
print('cells with ambiguous leaves:', [('%s/%d/%02X' % c, n) for c, n in amb_cells])
def rname(r):
    k = M.ROWS[r][0]; return '%s[%d]' % (k[3], r)
for s in T.ambig_samples:
    print('  ambiguous rows:', ' '.join(rname(r) for r in s))
    for r in s:
        k, pats = M.ROWS[r]
        print('      %-22s ppkey=%s reg=%s  patterns: %s' % (rname(r), k[4], k[5], ' || '.join(sorted(set(
            'mode=%s osz66=%s rep=%s w=%s mod=%s modx=%s lock=%s' % (p['mode'], p['osz66'], p['rep'], p['w'], p['mod'], p['mod_exact'], p['lock']) for p in pats)))[:300]))
# root pool as m2.py: blocks of 8, greedy overlap
srel = {}; cnt = collections.Counter()
for i, (k, _) in enumerate(M.ROWS):
    srel[i] = cnt[k[0]] + 8; cnt[k[0]] += 1
def val(t):
    if t[0] == 'E': return 0
    if t[0] == 'L': return srel[t[1]]
    return 0x8000 | t[1]
SM = sorted(set(k[:2] for k in M.cells), key=lambda k: (M.SPORD.index(k[0]), k[1]))
grid = [[val(rootv.get((s, mp, o), ('E',))) for o in range(256)] for (s, mp) in SM]
sys.path.insert(0, H)
from rootpool import pool_size
pl, nb = pool_size(grid)
print('root: %d rows x 32 blocks, %d distinct blocks, overlapped pool %d entries -> index %d x 12 bit = %d B, pool x16 bit = %d B'
      % (len(SM), nb, pl, len(SM) * 32, (len(SM) * 32 * 12 + 7) // 8 + 3, pl * 2))
