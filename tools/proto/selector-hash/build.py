# build.py - build the loop-free selector: filter-word layout, recipes, shape tables, row numbering, root.
#   python -I build.py > build.out        (reads truth.pkl; writes built.pkl, dz_sel_tabs.h)
# Everything printed is computed here.  Field semantics (see truth.py): the key of a cell is the set of whole
# filter fields needed to tell its rows apart; a key no row can have gives the error entry.
import sys, os, pickle, collections, itertools, time, math
import numpy as np
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
import model as M
from rootpool import pool_size
D = pickle.load(open(os.path.join(H, 'truth.pkl'), 'rb')); RES, CLS = D['res'], D['cls']
rng = np.random.default_rng(0xD12A)
T0 = time.time()
ERR, FREE = M.ERR, M.FREE

# ------------------------------------------------------------------ filter word layout
POS_C = {'RM0': 0, 'RM1': 1, 'RM2': 2, 'REG0': 3, 'REG1': 4, 'REG2': 5, 'MOD3': 6, 'M64': 7, 'M16': 8,
         'EA16': 9, 'EA64': 10, 'A67': 11, 'PP0': 16, 'PP1': 17, 'W': 23}
POS_V = dict(POS_C, AAANZ=12, A01NZ=13, X4=18, NF=26, B=28, L0=29, L1=30, Z=31)
POS_L = dict(POS_C, P66=12, OSZ0=13, OSZ1=14, REX2=15, ANYB=18)
for i, f in enumerate(M.FEATS): POS_L['F_' + f] = [19, 20, 21, 22, 24, 25, 26, 27, 28, 29, 30, 31][i]
def POS(space): return POS_L if space == 'legacy' else POS_V
# whole fields, as bit-position groups, per layout (used to choose the first-level key of a split)
FGROUPS = [['RM0', 'RM1', 'RM2'], ['REG0', 'REG1', 'REG2'], ['PP0', 'PP1'], ['OSZ0', 'OSZ1'], ['EA16', 'EA64'], ['L0', 'L1']]

def mask_bits(mask): return [i for i in range(32) if (mask >> i) & 1]
def deposit(mask):
    """compact index 0..2^k-1 (bit i = i-th lowest mask bit) -> key value at fw positions"""
    pb = mask_bits(mask); n = 1 << len(pb)
    idx = np.arange(n, dtype=np.uint64); out = np.zeros(n, dtype=np.uint64)
    for i, p in enumerate(pb): out |= ((idx >> np.uint64(i)) & np.uint64(1)) << np.uint64(p)
    return out
def hashv(keys, mul, sh):
    return ((keys * np.uint64(mul)) & np.uint64(0xffffffff)) >> np.uint64(sh)

# ------------------------------------------------------------------ gather magics (injective, range 2^k)
gather_cache = {}; gather_time = [0.0]; gather_tries = [0]
def runs_of(mask):
    pb = mask_bits(mask); runs = []
    for p in pb:
        if runs and runs[-1][0] + runs[-1][1] == p: runs[-1][1] += 1
        else: runs.append([p, 1])
    return runs
def gather(mask):
    """-> (mul, sh, n): h = ((fw & mask) * mul) >> sh is injective on all submasks, h < n"""
    if mask in gather_cache: return gather_cache[mask]
    t = time.time()
    k = bin(mask).count('1')
    if k == 0:
        gather_cache[mask] = (0, 0, 1); return gather_cache[mask]
    keys = deposit(mask); res = None
    runs = runs_of(mask)
    if len(runs) == 1:                       # contiguous field: a plain shift
        res = (1, runs[0][0], 1 << k)
        # (fw & mask) * 1 >> pos
    else:
        for extra in (0, 1, 2):
            kk = k + extra; sh = 32 - kk; n = 1 << kk
            # structured: every run moved to its own place in the top window
            perms = list(itertools.permutations(range(len(runs)))) if len(runs) <= 6 else \
                    [tuple(rng.permutation(len(runs)).tolist()) for _ in range(720)]
            for pm in perms:
                gather_tries[0] += 1
                tgt = sh; mul = 0; ok = True
                for ri in pm:
                    p, ln = runs[ri]
                    if tgt < p: ok = False; break
                    mul |= 1 << (tgt - p); tgt += ln
                if not ok: continue
                h = hashv(keys, mul, sh)
                if len(np.unique(h)) == len(keys) and int(h.max()) < n:
                    res = (mul, sh, n); break
            if res: break
            mg = rng.integers(1, 1 << 32, size=20000, dtype=np.uint64)
            for m_ in mg.tolist():
                gather_tries[0] += 1
                h = hashv(keys, m_, sh)
                if len(np.unique(h)) == len(keys):
                    res = (m_, sh, n); break
            if res: break
    assert res, hex(mask)
    gather_time[0] += time.time() - t
    gather_cache[mask] = res
    return res

# ------------------------------------------------------------------ compression magics (same-outcome keys may collide)
comp_time = [0.0]; comp_tries = [0]
def compress(mask, tab, tries, implicit_err=False):
    """tab: int array over compact keys (ordinal >= 0, ERR, FREE).  Search (mul, sh, n) with the shortest table.
    implicit_err: slots >= n mean ERR (h < n ? tab[h] : ERR).  -> (mul, sh, n) or None"""
    t = time.time()
    k = bin(mask).count('1')
    live = tab != FREE
    keys = deposit(mask)[live]; outs = tab[live]
    nout = len(set(outs.tolist()))
    best = None
    lo = max(0, (nout - 1).bit_length() - (1 if implicit_err else 0))
    for j in range(lo, k + 1):
        if best is not None and best[2] <= (1 << (j - 1) if j else 0) + 1: break
        sh = 32 - j if j else 31
        mg = rng.integers(1, 1 << 32, size=tries, dtype=np.uint64)
        if j == 0: mg = mg[:1]
        K = len(keys); S = 1 << j
        step = max(1, (1 << 22) // max(K, S))
        for s in range(0, len(mg), step):
            m_ = mg[s:s + step]
            comp_tries[0] += len(m_)
            idx = (((keys[None, :] * m_[:, None]) & np.uint64(0xffffffff)) >> np.uint64(sh)).astype(np.int64)
            if j == 0: idx[:] = 0
            Tb = np.full((len(m_), S), -100, dtype=np.int64)
            o = np.broadcast_to(outs[None, :], idx.shape)
            np.put_along_axis(Tb, idx, o, axis=1)
            good = (np.take_along_axis(Tb, idx, axis=1) == o).all(axis=1)
            if not good.any(): continue
            need = (Tb >= 0) if implicit_err else (Tb != -100)
            last = np.where(need.any(axis=1), S - np.argmax(need[:, ::-1], axis=1), 0)
            if implicit_err:
                # an ERR key below n must sit on a slot that stays ERR: fine, it is stored. nothing more to check
                pass
            last = np.where(good, np.maximum(last, 1), 1 << 30)
            i = int(np.argmin(last))
            if best is None or last[i] < best[2]:
                best = (int(m_[i]), sh, int(last[i]))
    comp_time[0] += time.time() - t
    return best

# ------------------------------------------------------------------ cell tables in fw positions
def canon_cell(c):
    """-> (mask, canonical table over compact keys (ordinal/ERR/FREE), rows in ordinal order)"""
    P_ = POS(c[0])
    if CLS[c] == 'multi':
        S, t = RES[c]['field']
    else:                                   # /digit: key = reg; a reg with no row is an error
        S = ['REG0', 'REG1', 'REG2']; t = np.full(8, ERR, dtype=np.int64)
        for r, p in M.cells[c]: t[p['reg']] = r
    order = sorted(range(len(S)), key=lambda i: P_[S[i]])
    mask = sum(1 << P_[b] for b in S)
    n = 1 << len(S)
    src = np.zeros(n, dtype=np.int64)
    for newi, oldi in enumerate(order):
        src |= ((np.arange(n) >> newi) & 1) << oldi
    t2 = t[src]
    m = {}; out = np.empty(n, dtype=np.int64)
    for i, v in enumerate(t2.tolist()):
        out[i] = v if v < 0 else m.setdefault(v, len(m))
    return mask, out, list(m)

CELL = {}
shape_cells = collections.defaultdict(list)
for c in M.CELLS:
    if CLS[c] == 'one': continue
    mask, tab, rows = canon_cell(c)
    CELL[c] = (mask, tab, rows)
    shape_cells[(mask, tab.tobytes())].append(c)
SHAPES = [(k[0], np.frombuffer(k[1], dtype=np.int64).copy()) for k in shape_cells]
print('cells: one %d, digit %d, multi %d' % tuple(sum(1 for c in M.CELLS if CLS[c] == x) for x in ('one', 'digit', 'multi')))
print('distinct canonical shapes (mask, ordinal table), digit cells included:', len(SHAPES),
      '; distinct masks', len(set(s[0] for s in SHAPES)), '; sum of 2^k', sum(len(s[1]) for s in SHAPES))

# ------------------------------------------------------------------ nodes
class Node:
    __slots__ = ('mask', 'mul', 'sh', 'n', 'slots', 'kind', 'id', 'off', 'rid')
def realise(mask, tab, how, tries=2000):
    """tab over compact keys; values: ordinal>=0, ERR, FREE, or (1000 + subnode index).  -> Node"""
    nd = Node(); nd.mask = mask; nd.kind = how
    g = gather(mask)
    cand = (g[0], g[1], g[2])
    if how == 'comp' and len(tab) > 2:
        c2 = compress(mask, tab, tries)
        if c2 and c2[2] + 9 < g[2]: cand = c2
        else: nd.kind = 'direct'
    nd.mul, nd.sh, nd.n = cand
    h = hashv(deposit(mask), nd.mul, nd.sh).astype(np.int64)
    slots = [None] * nd.n
    for i, v in enumerate(tab.tolist()):
        if v == FREE: continue
        assert slots[h[i]] in (None, v), 'collision'
        slots[h[i]] = v
    nd.slots = slots
    return nd

def restrict_fields(mask):
    """groups of mask bits that form whole fields"""
    pb = mask_bits(mask); groups = []; used = set()
    for lay in (POS_L, POS_V):
        for g in FGROUPS:
            ps = tuple(sorted(lay[b] for b in g if b in lay))
            if ps and all(p in pb for p in ps) and not (set(ps) & used):
                groups.append(ps); used.update(ps)
    for p in pb:
        if p not in used: groups.append((p,))
    return groups

def subtable(mask, tab, m1):
    """split compact-key table by first-level mask m1 -> (first keys count, residual mask, 2-d array [k1][k2])"""
    pb = mask_bits(mask); i1 = [i for i, p in enumerate(pb) if (m1 >> p) & 1]; i2 = [i for i, p in enumerate(pb) if not (m1 >> p) & 1]
    n1, n2 = 1 << len(i1), 1 << len(i2)
    a = np.empty((n1, n2), dtype=np.int64)
    k1 = np.arange(n1)[:, None]; k2 = np.arange(n2)[None, :]
    idx = np.zeros((n1, n2), dtype=np.int64)
    for j, i in enumerate(i1): idx |= ((k1 >> j) & 1) << i
    for j, i in enumerate(i2): idx |= ((k2 >> j) & 1) << i
    return tab[idx], sum(1 << pb[i] for i in i2)

def reduce_sub(mask2, row):
    """drop whole fields the residual table does not depend on (FREE = wildcard)"""
    groups = restrict_fields(mask2)
    cur_mask, cur = mask2, row
    for g in sorted(groups, key=lambda g: -g[0]):
        gm = sum(1 << p for p in g)
        a, rest = subtable(cur_mask, cur, gm)          # a[kg][krest]
        ok = True; merged = np.full(a.shape[1], FREE, dtype=np.int64)
        for r_ in a:
            clash = (merged != FREE) & (r_ != FREE) & (merged != r_)
            if clash.any(): ok = False; break
            merged = np.where(merged == FREE, r_, merged)
        if ok: cur_mask, cur = rest, merged
    return cur_mask, cur

def plan_split(mask, tab, max1=8):
    """best two-probe plan: (cost, m1, first table with links, [sub (mask, tab)])"""
    groups = restrict_fields(mask)
    best = None
    for r in range(1, len(groups)):
        for combo in itertools.combinations(groups, r):
            m1 = sum(1 << p for g in combo for p in g)
            k1 = bin(m1).count('1')
            if k1 > max1: continue
            a, m2 = subtable(mask, tab, m1)
            first = np.full(a.shape[0], FREE, dtype=np.int64); subs = {}; sublist = []
            cost = a.shape[0]
            for i, row in enumerate(a):
                v = row[row != FREE]
                if len(v) == 0: continue
                if (v == v[0]).all(): first[i] = v[0]; continue
                sm, st = reduce_sub(m2, row)
                key = (sm, st.tobytes())
                if key not in subs:
                    subs[key] = len(sublist); sublist.append((sm, st)); cost += len(st) + SHP_COST
                first[i] = 1000 + subs[key]
            if best is None or cost < best[0]: best = (cost, m1, first, sublist)
    return best

SHP_COST = 2
def widen(mask, tab, m2):
    """re-key a compact table from mask to a superset mask m2 (the extra bits are ignored)"""
    pb = mask_bits(mask); pb2 = mask_bits(m2)
    idx2 = np.arange(1 << len(pb2)); src = np.zeros(len(idx2), dtype=np.int64)
    for i, p in enumerate(pb):
        src |= ((idx2 >> pb2.index(p)) & 1) << i
    return [tab[j] for j in src.tolist()]

def build_variant(mode, merge=False):
    """mode: 'direct' | 'comp' (one probe) | 'split' (<= 2 probes); merge: fold rarely used recipes into wider ones"""
    t0 = time.time()
    # ---- plan: abstract nodes = [mask, list over compact keys]; values: ordinal, ERR, FREE, ('L', node)
    subs = {}; tops = []; nsplit = 0
    for mask, tab in SHAPES:
        plan = None
        if mode == 'split' and len(tab) >= 32:
            plan = plan_split(mask, tab)
            if plan and plan[0] + 4 >= len(tab): plan = None
        if plan:
            nsplit += 1
            cost, m1, first, sublist = plan
            refs = []
            for sm, st in sublist:
                key = (sm, st.tobytes())
                if key not in subs: subs[key] = [sm, st.tolist(), 'sub']
                refs.append(subs[key])
            tops.append([m1, [(('L', refs[v - 1000]) if v >= 1000 else v) for v in first.tolist()], 'split'])
        else:
            tops.append([mask, tab.tolist(), 'top'])
    nodes = list(subs.values()) + tops
    # ---- recipe merging: a table keyed on a superset of its fields just repeats entries
    nmerge = 0
    if merge:
        while True:
            by = collections.defaultdict(list)
            for nd in nodes: by[nd[0]].append(nd)
            best = None
            for m in by:
                if m == 0: continue
                k = bin(m).count('1')
                for m2 in by:
                    if m2 != m and (m & m2) == m:
                        k2 = bin(m2).count('1')
                        delta = sum((1 << k2) - (1 << k) for _ in by[m]) - 9
                        if best is None or delta < best[0]: best = (delta, m, m2)
            # a recipe costs 9 bytes; below 33 recipes the shape word fits 16 bits (5-bit recipe, 11-bit offset)
            if best is None or (best[0] >= 0 and len(by) <= 31): break
            _, m, m2 = best
            for nd in by[m]:
                nd[1] = widen(m, nd[1], m2); nd[0] = m2
            nmerge += 1
    # ---- realise
    def real(nd, comp):
        r = Node(); r.mask = nd[0]; r.kind = nd[2]
        g = gather(nd[0]); cand = g
        if comp and len(nd[1]) > 2:
            arr = np.array(nd[1], dtype=np.int64)
            c2 = compress(nd[0], arr, 2000)
            if c2 and c2[2] + 9 < g[2]: cand = c2; r.kind = 'comp'
        r.mul, r.sh, r.n = cand
        h = hashv(deposit(nd[0]), r.mul, r.sh).astype(np.int64)
        slots = [None] * r.n
        for i, v in enumerate(nd[1]):
            if v == FREE: continue
            assert slots[h[i]] is None or slots[h[i]] == v, 'collision'
            slots[h[i]] = v
        r.slots = slots
        return r
    uniq = {}; rmap = {}
    def get(nd):
        if id(nd) in rmap: return rmap[id(nd)]
        r = real(nd, mode == 'comp')
        r.slots = [(('L', get(x[1])) if isinstance(x, tuple) else x) for x in r.slots]
        key = (r.mask, r.mul, r.sh, tuple((('L', id(x[1])) if isinstance(x, tuple) else x) for x in r.slots))
        r = uniq.setdefault(key, r)
        rmap[id(nd)] = r
        return r
    single = Node(); single.mask = 0; single.mul = 0; single.sh = 0; single.n = 1; single.slots = [0]; single.kind = 'single'
    top_r = [get(nd) for nd in tops]
    sub_r = []
    for nd in subs.values():
        r = get(nd)
        if r not in sub_r: sub_r.append(r)
    top_order = [single]
    for r in top_r:
        if r not in top_order: top_order.append(r)
    ntop = len(top_order)
    # a second-level node that is also somebody's first-level node gets a second id; ids: tops 0.., then links
    order = top_order + sub_r
    for i, r in enumerate(top_order): r.id = i
    sub_id = {id(r): i for i, r in enumerate(sub_r)}
    assert len(sub_r) <= 127
    rcp = {}
    for r in order: r.rid = rcp.setdefault((r.mask, r.mul, r.sh), len(rcp))
    def enc(r):
        out = []
        for v in r.slots:
            if v is None: out.append(None)
            elif isinstance(v, tuple): out.append(0x80 | sub_id[id(v[1])])
            elif v == ERR: out.append(0x7f)
            else:
                assert 0 <= v < 0x7f; out.append(v)
        return out
    tabs = [enc(r) for r in order]
    pool = [0]; order[0].off = 0
    done = {id(order[0])}
    for i in sorted(range(1, len(order)), key=lambda i: -len(tabs[i])):
        if id(order[i]) in done: continue
        done.add(id(order[i]))
        tb = tabs[i]; L = len(tb); placed = None
        for off in range(0, len(pool) + 1):
            ok = True
            for j in range(L):
                if off + j >= len(pool): break
                a_, b_ = pool[off + j], tb[j]
                if a_ is not None and b_ is not None and a_ != b_: ok = False; break
            if ok: placed = off; break
        while len(pool) < placed + L: pool.append(None)
        for j in range(L):
            if tb[j] is not None: pool[placed + j] = tb[j]
        order[i].off = placed
    pool = [0x7f if x is None else x for x in pool]          # an unreachable slot reads as "no row"
    nshape = len(order); nr = len(rcp)
    rb = max(1, (nr - 1).bit_length()); ob = max(1, (len(pool) - 1).bit_length())
    shp_bytes = nshape * (2 if rb + ob <= 16 else 4)
    return dict(mode=mode + ('+merge' if merge else ''), order=order, ntop=ntop, tops=dict(zip([(m, t.tobytes()) for m, t in SHAPES], top_r)),
                rcp=rcp, pool=pool, nshape=nshape, nsub=len(sub_r), nsplit=nsplit, rb=rb, ob=ob, nmerge=nmerge,
                bytes_tab=len(pool), bytes_shp=shp_bytes, bytes_shp_packed=(nshape * (rb + ob) + 7) // 8 + 3, bytes_rcp=nr * 9,
                time=time.time() - t0, raw=sum(len(t) for t in tabs))

def describe(v):
    print('variant %-11s: shapes %d (second-level %d, split tops %d), recipes %d, table bytes before overlap %d, pool %d B, '
          'shp %d x u%d = %d B (bit-packed %d+%d bits: %d B), rcp %d x 9 = %d B  => %d B  [%.1fs]'
          % (v['mode'], v['nshape'], v['nsub'], v['nsplit'], len(v['rcp']), v['raw'], v['bytes_tab'], v['nshape'],
             8 * v['bytes_shp'] // v['nshape'], v['bytes_shp'], v['rb'], v['ob'], v['bytes_shp_packed'], len(v['rcp']), v['bytes_rcp'],
             v['bytes_tab'] + v['bytes_shp'] + v['bytes_rcp'], v['time']))

VAR = {}
for mode, mg in (('direct', False), ('comp', False), ('split', False), ('split', True)):
    v = build_variant(mode, mg)
    VAR[v['mode']] = v
    describe(v)
print('gather magics: %d masks, %d candidates tried, %.2fs ; compression search: %d candidates, %.2fs'
      % (len(gather_cache), gather_tries[0], gather_time[0], comp_tries[0], comp_time[0]))

# ------------------------------------------------------------------ row numbering: every non-single cell's rows consecutive
def number_rows():
    new = {}; cnt = collections.Counter()
    for c in M.CELLS:
        rows = [next(iter(set(r for r, _ in M.cells[c])))] if CLS[c] == 'one' else CELL[c][2]
        sp = c[0]
        if rows[0] in new:
            assert all(new[r] == new[rows[0]] + i for i, r in enumerate(rows)), c
            continue
        assert not any(r in new for r in rows), c
        for r in rows:
            new[r] = 8 + cnt[sp]; cnt[sp] += 1
    return new, cnt
NEW, NCNT = number_rows()
assert len(NEW) == len(M.ROWS)
print('rows renumbered per space (space-relative ids start at 8):', dict(NCNT), 'max id', max(NEW.values()))

SM = sorted(set(k[:2] for k in M.cells), key=lambda k: (M.SPORD.index(k[0]), k[1]))
def root_values(v, reg8_kind):
    """root entry = shape << 11 | first row.  reg8_kind: full /digit groups use the identity shape id"""
    vals = {}
    for c in M.CELLS:
        if CLS[c] == 'one':
            r = next(iter(set(r for r, _ in M.cells[c])))
            vals[c] = NEW[r]
        else:
            mask, tab, rows = CELL[c]
            sh = v['tops'][(mask, tab.tobytes())]
            vals[c] = (sh.id << 11) | NEW[rows[0]]
    return vals
def root_cost(vals, width):
    grid = [[vals.get((s, mp, o), 0) for o in range(256)] for (s, mp) in SM]
    pl, nb = pool_size(grid)
    ib = max(1, (pl - 1).bit_length())
    return pl, nb, (len(SM) * 32 * ib + 7) // 8 + 3, (pl * width + 7) // 8 + 3

for mode in ('direct', 'comp', 'split', 'split+merge'):
    v = VAR[mode]
    vals = root_values(v, False)
    sb = max(1, (v['ntop'] - 1).bit_length()); w = 11 + sb
    pl, nb, ibytes, pbytes = root_cost(vals, w)
    v['root'] = vals; v['root_w'] = w
    v['bytes_root_idx'] = ibytes; v['bytes_root_pool'] = pbytes; v['bytes_root_pool24'] = pl * 3
    print('root (%s): %d distinct 8-blocks, pool %d entries x %d bits = %d B (as 3-byte entries %d B), block index %d B'
          % (mode, nb, pl, w, pbytes, pl * 3, ibytes))
    tot = ibytes + pbytes + v['bytes_tab'] + v['bytes_shp'] + v['bytes_rcp']
    v['total'] = tot
    print('   TOTAL %s: root idx %d + root pool %d + shp %d + rcp %d + tab %d = %d B'
          % (mode, ibytes, pbytes, v['bytes_shp'], v['bytes_rcp'], v['bytes_tab'], tot))

# alternative root: 16-bit entries + a per-cell record (shape, first row) for non-single cells
v = VAR['split+merge']
recs = {}
vals16 = {}
for c in M.CELLS:
    if CLS[c] == 'one': vals16[c] = v['root'][c]
    else: vals16[c] = 0x8000 | recs.setdefault(v['root'][c], len(recs))
pl, nb, ibytes, pbytes = root_cost(vals16, 16)
print('root alternative (split): 16-bit pool %d entries = %d B + index %d B + %d cell records x %d bits = %d B  -> %d B (one more load)'
      % (pl, pbytes, ibytes, len(recs), v['root_w'], (len(recs) * v['root_w'] + 7) // 8 + 3, pbytes + ibytes + (len(recs) * v['root_w'] + 7) // 8 + 3))

# ------------------------------------------------------------------ V3: rows not renumbered, per-cell row slices in one pool
def v3():
    lists = {}
    for c in M.CELLS:
        if CLS[c] != 'one': lists.setdefault(tuple(CELL[c][2]), None)
    pool = []
    for l in sorted(lists, key=lambda l: -len(l)):
        l = list(l); best = None
        for off in range(len(pool) + 1):
            ov = min(len(l), len(pool) - off)
            if pool[off:off + ov] == l[:ov]: best = off; break
        pool += l[len(pool) - best:] if best + len(l) > len(pool) else []
        lists[tuple(l)] = best
    return len(lists), len(pool)
nl, plen = v3()
ob3 = max(1, (plen - 1).bit_length())
print('V3 (no renumbering): %d distinct row lists, row pool %d entries x 12 bits = %d B; root entry needs %d (slice) + %d (shape) bits'
      % (nl, plen, (plen * 12 + 7) // 8 + 3, ob3, max(1, (VAR['split+merge']['ntop'] - 1).bit_length())))
VAR['v3'] = dict(nlists=nl, plen=plen, bytes_rowpool=(plen * 12 + 7) // 8 + 3)

# ------------------------------------------------------------------ V1 / V2: per-cell tables that store rows
def v12():
    t0 = time.time()
    distinct = {}
    for c in M.CELLS:
        if CLS[c] != 'multi': continue
        mask, tab, rows = CELL[c]
        distinct.setdefault((mask, tab.tobytes(), tuple(rows)), []).append(c)
    v1_entries = sum(len(np.frombuffer(k[1], dtype=np.int64)) for k in distinct)
    v1_masks = set(k[0] for k in distinct)
    # V2: one compression magic per canonical shape (shared by all its cells); slots >= n are the error row
    memo = {}; v2_entries = 0; v2n = collections.Counter(); v2_plain = 0
    for (mask, tb, rows), cl in distinct.items():
        if (mask, tb) not in memo:
            tab = np.frombuffer(tb, dtype=np.int64)
            tries = 4000 if len(tab) <= 64 else (1500 if len(tab) <= 512 else 300)
            a = compress(mask, tab, tries, implicit_err=True)
            b = compress(mask, tab, tries, implicit_err=False)
            g = gather(mask)
            if a is None or a[2] > g[2]: a = g
            if b is None or b[2] > g[2]: b = g
            memo[(mask, tb)] = (a, b)
        a, b = memo[(mask, tb)]
        v2_entries += a[2]; v2_plain += b[2]; v2n[a[2]] += 1
    rc_a = len(set((k[0],) + v[0] for k, v in memo.items())); rc_b = len(set((k[0],) + v[1] for k, v in memo.items()))
    return dict(ncell=len(distinct), v1_entries=v1_entries, v1_masks=len(v1_masks), v2_entries=v2_entries, v2_plain=v2_plain,
                v2_rcp=rc_a, v2_rcp_plain=rc_b, hist=sorted(v2n.items()), time=time.time() - t0)
X = v12(); VAR['v12'] = X
print('V1 direct per-cell row tables: %d distinct cell tables, %d entries (+%d header words) -> 12-bit %d B / 16-bit %d B, recipes %d x 9 = %d B'
      % (X['ncell'], X['v1_entries'], X['ncell'], ((X['v1_entries'] + X['ncell']) * 12 + 7) // 8, (X['v1_entries'] + X['ncell']) * 2, X['v1_masks'], X['v1_masks'] * 9))
print('V2 multiply-shift per-cell row tables, error tail implicit (h >= n): %d entries (+%d headers) -> 12-bit %d B / 16-bit %d B, recipes %d x 10 = %d B  [%.1fs]'
      % (X['v2_entries'], X['ncell'], ((X['v2_entries'] + X['ncell']) * 12 + 7) // 8, (X['v2_entries'] + X['ncell']) * 2, X['v2_rcp'], X['v2_rcp'] * 10, X['time']))
print('V2 same, error entries stored (no bound check): %d entries -> 12-bit %d B / 16-bit %d B, recipes %d x 9 = %d B'
      % (X['v2_plain'], ((X['v2_plain'] + X['ncell']) * 12 + 7) // 8, (X['v2_plain'] + X['ncell']) * 2, X['v2_rcp_plain'], X['v2_rcp_plain'] * 9))
print('V2 table length histogram (cells):', X['hist'])

# ------------------------------------------------------------------ report on the chosen variant
v = VAR['split+merge']
print('\nCHOSEN = split+merge.  recipes:')
inv = {i: k for k, i in v['rcp'].items()}
def names(mask):
    out = []
    for p in mask_bits(mask):
        l = [b for b, q in POS_L.items() if q == p]; r = [b for b, q in POS_V.items() if q == p]
        out.append(l[0] if l and l == r else '/'.join(sorted(set(l + r))))
    return ' '.join(out)
use = collections.Counter()
for (mask, tb), cl in shape_cells.items():
    nd = v['tops'][(mask, tb)]; use[nd.rid] += len(cl)
    for s in nd.slots:
        if isinstance(s, tuple): use[s[1].rid] += 0
for i in range(len(inv)):
    m, mul, sh = inv[i]
    print('   rcp %2d mask %08X mul %08X sh %2d  cells %3d  %s' % (i, m, mul, sh, use[i], names(m)))
sz = collections.Counter(); szc = collections.Counter()
for (mask, tb), cl in shape_cells.items():
    nd = v['tops'][(mask, tb)]
    n = nd.n + sum(s[1].n for s in set(x for x in nd.slots if isinstance(x, tuple)))
    sz[n] += 1; szc[n] += len(cl)
print('probe-table bytes per shape (first level + its second-level tables): shapes', sorted(sz.items()))
print('same, counted per cell:', sorted(szc.items()))
worst = sorted(shape_cells.items(), key=lambda kv: -len(np.frombuffer(kv[0][1], dtype=np.int64)))[:12]
for (mask, tb), cl in worst:
    nd = v['tops'][(mask, tb)]
    subs = set(id(x[1]) for x in nd.slots if isinstance(x, tuple)); subn = {id(x[1]): x[1] for x in nd.slots if isinstance(x, tuple)}
    print('   %-14s rows %2d  key bits %2d (%d keys)  first table %3d B (%s)  second-level tables %2d, %3d B  [%s]'
          % ('%s/%d/%02X' % cl[0], len(CELL[cl[0]][2]), bin(mask).count('1'), len(np.frombuffer(tb, dtype=np.int64)), nd.n, names(nd.mask),
             len(subs), sum(subn[s].n for s in subs), nd.kind))
two = sum(len(cl) for (mask, tb), cl in shape_cells.items() if v['tops'][(mask, tb)].kind == 'split')
print('cells that need the second probe:', two, 'of', len(CELL))
ident = [nd for nd in v['order'] if nd.mask == 0x38 and nd.slots == list(range(8))]
print('identity /digit shape present:', bool(ident), '; /digit cells', sum(1 for c in CELL if CLS[c] == 'digit'),
      'of which full identity', sum(1 for c in CELL if CLS[c] == 'digit' and CELL[c][1].tolist() == list(range(8))))

pickle.dump(dict(VAR={k: (dict((a, b) for a, b in x.items() if a not in ('order', 'tops')) if isinstance(x, dict) else x) for k, x in VAR.items()},
                 cell={c: (CELL[c][0], CELL[c][1], CELL[c][2]) for c in CELL}, new=NEW, cls=CLS,
                 root=v['root'], root_w=v['root_w'],
                 shp=[(nd.rid, nd.off, nd.mask, nd.n) for nd in v['order']], ntop=v['ntop'],
                 rcp=[inv[i] for i in range(len(inv))], tab=v['pool'],
                 pos_l=POS_L, pos_v=POS_V),
            open(os.path.join(H, 'built.pkl'), 'wb'))
# C tables
with open(os.path.join(H, 'dz_sel_tabs.h'), 'w') as f:
    f.write('/* generated by build.py - selector probe tables (variant "split") */\n')
    f.write('#define DZ__NSHP %d\n#define DZ__NRCP %d\n#define DZ__NTAB %d\n' % (v['nshape'], len(inv), len(v['pool'])))
    wide = v['rb'] + v['ob'] > 16
    f.write('#define DZ__RCP_BITS %d\n#define DZ__NTOP %d\n' % (v['rb'], v['ntop']))
    f.write('static const %s dz__shp[%d] = {%s};\n' % ('dz_u32' if wide else 'dz_u16', v['nshape'],
            ','.join(str(nd.rid | nd.off << v['rb']) for nd in v['order'])))
    f.write('static const dz_u32 dz__rcp[%d] = {%s};\n' % (2 * len(inv), ','.join('0x%08Xu,0x%08Xu' % (inv[i][0], inv[i][1]) for i in range(len(inv)))))
    f.write('static const dz_u8 dz__rsh[%d] = {%s};\n' % (len(inv), ','.join(str(inv[i][2]) for i in range(len(inv)))))
    f.write('static const dz_u8 dz__tab[%d] = {%s};\n' % (len(v['pool']), ','.join(str(x) for x in v['pool'])))
print('total build time %.1fs' % (time.time() - T0))
