# truth.py - per-cell truth tables, overlaps, inseparable rows, relevant-bit sets.
#   python -I truth.py > truth.out      (writes truth.pkl)
import sys, os, collections, pickle, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import model as M
t0 = time.time()
cls = {c: M.classify(c) for c in M.CELLS}
print('cells', len(M.CELLS), collections.Counter(cls.values()), 'rows', len(M.ROWS))

def rname(r):
    k = M.ROWS[r][0]
    return '%s[%d]' % (k[3], r)

# Fields (whole filter fields; a field is in the key entirely or not at all).  Removal is tried in this order.
FIELDS = [('LOCK', ['LOCK']), ('X4', ['X4']), ('A67', ['A67']), ('EA', ['EA16', 'EA64']), ('P66', ['P66']), ('OSZ', ['OSZ0', 'OSZ1']),
          ('M16', ['M16']), ('M64', ['M64']), ('A01NZ', ['A01NZ']), ('AAANZ', ['AAANZ']), ('NF', ['NF']), ('Z', ['Z']), ('B', ['B']),
          ('ANYB', ['ANYB']), ('REX2', ['REX2'])] + [('F_' + f, ['F_' + f]) for f in M.FEATS] + \
         [('LL', ['L0', 'L1']), ('W', ['W']), ('RM', ['RM0', 'RM1', 'RM2']), ('REG', ['REG0', 'REG1', 'REG2']), ('MOD3', ['MOD3']), ('PP', ['PP0', 'PP1'])]
FORDERS = [FIELDS, [f for f in FIELDS if f[0] in ('PP', 'M16', 'M64', 'W')] + [f for f in FIELDS if f[0] not in ('PP', 'M16', 'M64', 'W')]]
BITORDER = ['RM0', 'RM1', 'RM2', 'REG0', 'REG1', 'REG2', 'MOD3', 'W', 'PP0', 'PP1', 'P66', 'OSZ0', 'OSZ1', 'M64', 'M16', 'A67', 'EA16', 'EA64',
            'L0', 'L1', 'B', 'Z', 'NF', 'AAANZ', 'A01NZ', 'X4', 'REX2', 'ANYB', 'LOCK'] + ['F_' + f for f in M.FEATS]
def welldef(cols, out, live):
    """is out a function of the selected bit columns over live states (FREE = wildcard)?  -> key array or None"""
    key = np.zeros(len(out), dtype=np.int64)
    for i, col in enumerate(cols): key |= col.astype(np.int64) << i
    k = key[live]; o = out[live]
    lo = np.full(1 << len(cols), 1 << 40, dtype=np.int64); hi = np.full(1 << len(cols), -(1 << 40), dtype=np.int64)
    np.minimum.at(lo, k, o); np.maximum.at(hi, k, o)
    seen = hi > -(1 << 40)
    return bool(np.all(lo[seen] == hi[seen]))
def reduce_fields(bits, out, live, okmask):
    """smallest set of whole fields (greedy, two orders) that determines the row on every matching state"""
    var = set(b for b in bits if len(np.unique(bits[b][okmask])) > 1)
    best = None
    for order in FORDERS:
        keep = [f for f in order if any(b in var for b in f[1])]
        for f in order:
            if f in keep:
                trial = [x for x in keep if x is not f]
                if welldef([bits[b] for x in trial for b in x[1] if b in var], out, live): keep = trial
        if best is None or len(keep) < len(best): best = keep
    S = [b for b in BITORDER if b in var and any(b in f[1] for f in best)]
    return [f[0] for f in best], S
def reduce_bits(bits, out, live):
    names = [b for b in BITORDER if b in bits and len(np.unique(bits[b][live])) > 1]
    keep = list(names)
    for b in reversed(BITORDER):
        if b in keep:
            trial = [x for x in keep if x != b]
            if welldef([bits[x] for x in trial], out, live): keep = trial
    return keep
def table_field(bits, S, out, ok, live):
    key = np.zeros(len(out), dtype=np.int64)
    for i, b in enumerate(S): key |= bits[b].astype(np.int64) << i
    t = np.full(1 << len(S), M.FREE, dtype=np.int64)
    t[key[ok]] = M.ERR
    t[key[live]] = out[live]
    return t
def table(bits, S, out, live):
    key = np.zeros(len(out), dtype=np.int64)
    for i, b in enumerate(S): key |= bits[b].astype(np.int64) << i
    t = np.full(1 << len(S), M.FREE, dtype=np.int64)
    t[key[live]] = out[live]
    return t

res = {}
ties = []; ovl_cells = 0; ovl_states = 0
for c in M.CELLS:
    if cls[c] != 'multi': continue
    T = M.truth(c)
    sp = c[0]
    bits = M.bits_of(sp, T['s'])
    out, ok = T['out'], T['ok']
    if T['overlap'][ok].any():
        ovl_cells += 1; ovl_states += int(T['overlap'][ok].sum())
    if T['tie'].any():
        # which rows tie
        pairs = collections.Counter()
        idx = np.nonzero(T['tie'])[0]
        for r1, m1 in T['rowsets'].items():
            for r2, m2 in T['rowsets'].items():
                if r1 < r2:
                    n = int((m1 & m2 & T['tie']).sum())
                    if n: pairs[(r1, r2)] = n
        ties.append((c, pairs))
    ent = {}
    bits = {b: v for b, v in bits.items()}
    live = ok & (out != M.ERR)
    # EXACT: error exactly when no pattern matches, over every constraint XED states
    S = reduce_bits(bits, out, ok)
    ent['exact'] = (S, table(bits, S, out, ok))
    # RELAXED: states where no pattern matches are don't-care; single bits
    S2 = reduce_bits(bits, out, live)
    ent['relaxed'] = (S2, table(bits, S2, out, live))
    # FIELD: the fields needed to tell the rows apart; a key no row can have -> error; unreachable key -> free
    F, S3 = reduce_fields(bits, out, live, ok)
    ent['field'] = (S3, table_field(bits, S3, out, ok, live)); ent['fields'] = F
    ent['nstates'] = int(ok.sum()); ent['vars'] = [v for v, _ in T['vars']]
    ent['rows'] = sorted(set(out[ok].tolist()) - {M.ERR})
    ent['allrows'] = sorted(set(r for r, _ in M.cells[c]))
    res[c] = ent
print('time %.1fs' % (time.time() - t0))
print('multi cells', len(res), 'reachable states enumerated', sum(e['nstates'] for e in res.values()))
print('cells where two different rows match the same state:', ovl_cells, 'states', ovl_states)
print('cells with an unresolvable tie (equal specificity):', len(ties))
for c, pairs in ties:
    print('   %s map %d %02X:' % c, ', '.join('%s~%s (%d states)' % (rname(a), rname(b), n) for (a, b), n in pairs.items()))
dead = [(c, sorted(set(e['allrows']) - set(e['rows']))) for c, e in res.items() if set(e['allrows']) - set(e['rows'])]
print('rows that never win in their cell (shadowed everywhere):', sum(len(d) for _, d in dead))
for c, d in dead: print('   %s map %d %02X:' % c, ' '.join(rname(r) for r in d))
for pol in ('exact', 'relaxed', 'field'):
    h = collections.Counter(len(e[pol][0]) for e in res.values())
    print(pol, 'cells by number of relevant bits:', sorted(h.items()), 'sum 2^k =', sum(1 << len(e[pol][0]) for e in res.values()))
    use = collections.Counter(b for e in res.values() for b in e[pol][0])
    print(pol, 'bit usage (cells):', use.most_common())
    for sp in M.SPORD:
        u = set(b for c, e in res.items() if c[0] == sp for b in e[pol][0])
        print('   ', sp, len(u), sorted(u))
    print(pol, 'distinct bit sets:', len(set((c[0] == 'legacy', tuple(sorted(e[pol][0]))) for c, e in res.items())))
    print(pol, 'sum of distinct outcomes (rows + error if present):', sum(len(set(e[pol][1].tolist()) - {M.FREE}) for e in res.values()))
print('field sets:', collections.Counter(tuple(e['fields']) for e in res.values()).most_common())
w = sorted(res.items(), key=lambda kv: -len(kv[1]['field'][0]))[:14]
for c, e in w:
    print('   %s map %d %02X' % c, 'rows', len(e['rows']), 'exact bits', len(e['exact'][0]), '| relaxed', len(e['relaxed'][0]), '| field', len(e['field'][0]), e['fields'])
pickle.dump({'res': res, 'cls': cls}, open(os.path.join(M.H, 'truth.pkl'), 'wb'))
