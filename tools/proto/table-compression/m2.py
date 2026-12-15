# m2.py - table-size measurements on the rows.py row model.
# Run: python -I m2.py      (reads ../data/patterns.json via rows.py / ds.py; stdlib only)
import sys, os, collections, math, itertools
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(H, '..', 'names-and-derived-rows'))
sys.path.insert(0, H)
import rows as RM                      # 11,243 patterns -> ROWS
from namelist import fold_iclass, cc_family
import tc_model as TM                  # cube_of / Tree (selector model) only
import json

P = RM.P
W = json.load(open(os.path.join(H, '..', 'data', 'patterns.json')))['widths']
ROWS = list(RM.ROWS.items())
N = len(ROWS)
pid2row = {}
for i, (k, pats) in enumerate(ROWS):
    for p in pats:
        pid2row[p['id']] = i
def hdr(s): print('\n==== ' + s + ' ====')
def bits(n): return max(1, math.ceil(math.log2(n))) if n > 1 else 1
def packed(n, w): return (n * w + 7) // 8 + 3          # +3 slack for one unaligned 32-bit load
print('patterns', len(P), 'rows', N)

# ---------------------------------------------------------------- rows.py sanity
hdr('rows.py checks')
def vk(p): return (p['mode'], p['osz66'], p['w'], p['vl'] or p['vl_fix_round'], p['mod'], p['evex_b'], p['nd'], p['nf'], p['rep'], p['lock'], tuple(sorted(p['feature'].items())), p['easz'], p['rex2'])
def expl(p, ndfold=False):
    e = [o for o in p['operands'] if o['vis'] == 'EXPL']
    if ndfold and p['nd'] == 1 and p['space'] == 'evex' and p['map'] == 4 and e and e[0]['kind'] == 'reg' and e[0]['reg_src'] == 'vvvv':
        e = e[1:]          # ND=1: the extra NDD destination is implied by the ND capability bit
    return e
def wcode(o): return o.get('width') or o.get('width_implied')
bad_cnt = []; bad_conf = []
for i, (k, pats) in enumerate(ROWS):
    if len(set(len(expl(p, True)) for p in pats)) > 1:
        bad_cnt.append(i)
    m = {}
    for p in pats:
        t = tuple((o['kind'], wcode(o), o['rw']) for o in expl(p))
        if m.setdefault(vk(p), t) != t:
            bad_conf.append(i); break
print('rows whose patterns differ in explicit-operand count (after dropping the ND=1 NDD destination):', len(bad_cnt),
      [ (ROWS[i][0][3], ROWS[i][0][0], ROWS[i][0][1], '%02X' % ROWS[i][0][2]) for i in bad_cnt[:12]])
print('rows where two patterns with identical (mode,66,W,VL,mod,b,ND,NF,rep,lock,feature,easz,rex2) give different operand lists:',
      len(bad_conf), [(ROWS[i][0][3], ROWS[i][0][0], ROWS[i][0][1], '%02X' % ROWS[i][0][2]) for i in bad_conf[:12]])
mn_split = collections.defaultdict(list)
for k, _ in ROWS: mn_split[(k[0], k[1], k[2], k[3])].append(k)
why = collections.Counter(); extra = collections.Counter()
NAMES = ['space','map','op','mnem','ppkey','reg','reg_range','rm','srm','srm_fixed','imm','opsig']
for g, ks in mn_split.items():
    if len(ks) < 2: continue
    d = tuple(NAMES[j] for j in range(len(NAMES)) if len(set(k[j] for k in ks)) > 1)
    why[d] += 1; extra[d] += len(ks) - 1
print('(space,map,opcode,mnemonic) keys split into >1 row: %d groups, %d extra rows; by differing key parts:' % (sum(why.values()), sum(extra.values())), [(a, why[a], extra[a]) for a, _ in why.most_common()])
osz = [(g, [k[4] for k in ks]) for g, ks in mn_split.items() if len(ks) > 1 and g[0] == 'legacy' and len(set(k[4] for k in ks) & {'66', 'no66', 'NP', 'any'}) > 1 and all(len(set(k[j] for k in ks)) == 1 for j in range(5, 12))]
print('legacy groups split ONLY by a 66/no66/any pp key (66 acting as operand size, a fold PLAN 6 implies): %d groups, %d extra rows; e.g. %s'
      % (len(osz), sum(len(v) - 1 for _, v in osz), ' '.join('%s/%d/%02X' % (g[3], g[1], g[2]) for g, _ in osz[:14])))

# ---------------------------------------------------------------- cells
cells = collections.defaultdict(list)         # (space,map,op) -> [(row, pattern)]
for p in P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else \
              [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    for o in ops:
        cells[(p['space'], p['map'], o)].append((pid2row[p['id']], p))
SM = sorted(set(k[:2] for k in cells), key=lambda k: (['legacy', 'vex', 'evex', 'xop'].index(k[0]), k[1]))
NR = len(SM)

# ---------------------------------------------------------------- (2) cell classes
hdr('(2) rows per cell')
FIELDS = ['pp', 'mod', 'reg', 'rm', 'w', 'vl', 'mode', 'evex_b', 'nd', 'nf', 'evex_aaa', 'evex_z', 'rex2', 'feature', 'easz', 'lock']
def fv(p, f):
    v = p[f]
    return tuple(sorted(v.items())) if isinstance(v, dict) else (tuple(v) if isinstance(v, list) else v)
cls = collections.Counter(); dist = collections.Counter(); need = collections.Counter(); worst = []
cell_rows = {}
for c, lst in cells.items():
    rs = sorted(set(r for r, _ in lst)); cell_rows[c] = rs
    dist[len(rs)] += 1
    if len(rs) == 1:
        cls['one row'] += 1; continue
    byreg = collections.defaultdict(set); ok = True
    for r, p in lst:
        if p['reg'] is None: ok = False; break
        byreg[p['reg']].add(r)
    if ok and all(len(v) == 1 for v in byreg.values()):
        cls['/digit only (reg selects)'] += 1; continue
    cls['more filters'] += 1
    # which fields vary between rows (first value set per row)
    per = collections.defaultdict(lambda: collections.defaultdict(set))
    for r, p in lst:
        for f in FIELDS:
            per[f][r].add(fv(p, f))
    vary = tuple(f for f in FIELDS if len(set(frozenset(s) for s in per[f].values())) > 1)
    for f in vary: need[f] += 1
    worst.append((len(rs), c, vary))
for k, v in cls.items(): print('  %-28s %d' % (k, v))
print('  total populated cells', len(cells))
print('distinct rows per cell histogram', sorted(dist.items()))
print('"more filters" cells: field varies between rows of the cell (count of cells):', need.most_common())
worst.sort(key=lambda t: (-t[0], t[1]))
print('worst 20 cells:')
for n, c, vary in worst[:20]:
    mn = sorted(set(ROWS[r][0][3] for r in cell_rows[c]))
    print('   %-6s map %-2d %02X  rows %2d  vary %s  e.g. %s' % (c[0], c[1], c[2], n, ','.join(vary), ' '.join(mn[:6])))

# ---------------------------------------------------------------- selector model on these rows
T = TM.Tree(); rootv = {}
for c in sorted(cells):
    rootv[c] = T.build([(r, TM.cube_of(p)) for r, p in cells[c]])
nsel = sum(n[1] for n in T.node_list)
print('selector model (tc_model.Tree over rows.py rows): nodes %d entries %d ambiguous %d'
      % (len(T.node_list), nsel, T.ambig))
dh = collections.Counter(T.depth(v) for v in rootv.values())
print('cell selector depth histogram', sorted(dh.items()))

# ---------------------------------------------------------------- (1) root
hdr('(1) root[]')
# root value: leaf -> row id (space-relative + 8), node -> 0x8000 | node id; empty -> 0
fb = {}; cnt = collections.Counter()
for i, (k, _) in enumerate(ROWS):
    pass
srel = {}
for i, (k, _) in enumerate(ROWS):
    srel[i] = cnt[k[0]] + 8; cnt[k[0]] += 1
def val(t):
    if t[0] == 'E': return 0
    if t[0] == 'L': return srel[t[1]]
    return 0x8000 | t[1]
grid = [[val(rootv.get((s, mp, o), ('E',))) for o in range(256)] for (s, mp) in SM]
pop = [sum(1 for v in g if v) for g in grid]; npop = sum(pop)
print('root rows needed', NR, ' '.join('%s%d:%d' % (s[0], m, n) for (s, m), n in zip(SM, pop)))
print('populated cells', npop, 'of', NR * 256, '; distinct root values', len(set(v for g in grid for v in g)),
      'max leaf id', max(srel.values()), 'nodes', len(T.node_list))
print('baseline u16 x 256 x %d rows = %d bytes' % (NR, NR * 512))
def place(blocks):
    """greedy overlap placement of distinct blocks into one pool -> pool length"""
    pool = []
    for b in sorted(blocks, key=lambda b: -sum(1 for x in b if x)):
        b = list(b); L = len(b); best = None
        for off in range(0, len(pool) + 1):
            ov = min(L, len(pool) - off)
            if pool[off:off + ov] == b[:ov]:
                best = off; break
        if best is None: best = len(pool)
        ext = best + L - len(pool)
        if ext > 0: pool += b[L - ext:]
    return len(pool)
res_root = {}
for B in (4, 8, 16, 32):
    blocks = {}
    for g in grid:
        for i in range(0, 256, B):
            blocks.setdefault(tuple(g[i:i + B]), len(blocks))
    nb = len(blocks); nidx = NR * 256 // B
    iw = 1 if nb <= 256 else 2
    a = nidx * iw + nb * B * 2
    pl = place(blocks.keys())
    ow = 1 if pl <= 256 else 2
    b2 = nidx * 2 + pl * 2                         # offset index (u16) into overlapped pool
    res_root[B] = (nb, a, pl, b2)
    print('block %2d: %3d distinct of %d; idx u%d %d + data %d = %d B | overlapped pool %d entries, u16 offsets: %d B'
          % (B, nb, nidx, iw * 8, nidx * iw, nb * B * 2, a, pl, b2))
    print('          index: blk = rb%d[row*%d + (op>>%d)]; v = rd%d[(blk<<%d) + (op&%d)]  (or rd[off + (op&%d)] for the pool)'
          % (B, 256 // B, int(math.log2(B)), B, int(math.log2(B)), B - 1, B - 1))
# comb / row displacement, first fit, densest first
def comb(order):
    used = {}; disp = {}
    for r in order:
        cs = [o for o in range(256) if grid[r][o]]
        d = 0
        while any((d + o) in used for o in cs): d += 1
        disp[r] = d
        for o in cs: used[d + o] = r
    S = max(max(used) + 1, max(disp.values()) + 256)
    return S, disp
S1, _ = comb(sorted(range(NR), key=lambda r: -pop[r]))
S2, _ = comb(range(NR))
S = min(S1, S2)
print('comb: %d slots (densest-first %d, in order %d); fill %.1f%%' % (S, S1, S2, 100.0 * npop / S))
print('   u16 value + u8 check + u16 disp/row: %d B ; value and 5-bit check packed in u32? no: 16+5 bits -> u16+u8 is the byte form'
      % (S * 3 + NR * 2))
vb = bits(len(T.node_list)) + 1
vb2 = max(bits(max(srel.values()) + 1), bits(len(T.node_list))) + 1
print('   bit-packed comb entry (%d value bits + %d check bits = %d): %d B + disp %d'
      % (vb2, bits(NR), vb2 + bits(NR), packed(S, vb2 + bits(NR)), NR * 2))
print('   index: i = cd[row] + op; v = cv[i]; v = (cc[i] == row) ? v : 0')
# empty-cell trick: check not needed if empty cells of row r land on slots owned by no row (value 0)? measure
# comb where every row's EMPTY cells must also land on 0 slots (no check array):
def comb_nocheck():
    used = {}; disp = {}
    for r in sorted(range(NR), key=lambda r: -pop[r]):
        d = 0
        while True:
            ok = True
            for o in range(256):
                s = d + o
                if grid[r][o]:
                    if s in used and used[s] != grid[r][o]: ok = False; break
                else:
                    if s in used and used[s] != 0: ok = False; break
            if ok: break
            d += 1
        disp[r] = d
        for o in range(256): used.setdefault(d + o, grid[r][o])
    return max(used) + 1
S3 = comb_nocheck()
print('comb without check (empty cells must hit 0, equal values may share): %d slots x 2 = %d B + disp %d' % (S3, S3 * 2, NR * 2))
EMIT_ROOT = dict(res_root=res_root, S=S, S3=S3, vb2=vb2)

# ---------------------------------------------------------------- (5) shapes
hdr('(5) lt shape')
IC = {'none': 0, 'imm8': 1, 'simm8': 1, 'imm8_is4': 1, 'imm16': 2, 'simmz': 3, 'immv': 4, 'imm16_imm8': 5,
      'farptr': 6, 'moffs': 7, 'rel8': 8, 'relz': 9, 'imm8_imm8': 10, 'abs64': 11, 'imm32': 12, 'rel32': 12}
def shape(p):
    if p['amd3dnow']: return 'M+3dnow'
    return ('M' if p['modrm'] else '-') + str(IC[p['imm']])
def grp(m): return '64' if m == 64 else '16/32'
smap = collections.defaultdict(lambda: collections.defaultdict(set))   # (space,map) -> op -> {(modegrp, shape, mnem)}
for (s, mp, o), lst in cells.items():
    for r, p in lst:
        for m in p['modes']:
            smap[(s, mp)][o].add((grp(m), shape(p), ROWS[r][0][3], p['reg']))
for sm in SM:
    allsh = collections.Counter()
    for o, st in smap[sm].items():
        allsh[frozenset(x[1] for x in st)] += 1
    maj = collections.Counter(x[1] for o, st in smap[sm].items() for x in st).most_common(1)[0][0]
    exc = []
    for o in sorted(smap[sm]):
        shs = set(x[1] for x in smap[sm][o])
        if shs != {maj}:
            exc.append('%02X[%s: %s]' % (o, '/'.join(sorted(shs)), ' '.join(sorted(set(x[2] for x in smap[sm][o])))[:60]))
    if sm[0] == 'legacy' and sm[1] in (0, 1):
        print('%s map %d: %d cells, %d distinct shapes, majority %s, %d cells differ from it (not expected uniform)'
              % (sm[0], sm[1], len(smap[sm]), len(set(x[1] for st in smap[sm].values() for x in st)), maj, len(exc)))
        continue
    print('%s map %d: %d cells, majority shape %s, %s; exceptions: %s'
          % (sm[0], sm[1], len(smap[sm]), maj, 'UNIFORM' if not exc else '%d exception cells' % len(exc), ' '.join(exc)))
# intra-cell disagreement (same mode group)
print('cells where rows disagree on shape within one mode group:')
nd = 0
for sm in SM:
    for o in sorted(smap[sm]):
        by = collections.defaultdict(set)
        for g, sh, mn, rg in smap[sm][o]:
            by[g].add((sh, mn, rg))
        for g, st in sorted(by.items()):
            if len(set(x[0] for x in st)) > 1:
                nd += 1
                d = collections.defaultdict(set)
                for sh, mn, rg in st: d[sh].add(mn + ('/%d' % rg if rg is not None else ''))
                print('   %s map %d %02X mode %s: %s' % (sm[0], sm[1], o, g, '; '.join('%s=%s' % (k, ','.join(sorted(v))[:70]) for k, v in sorted(d.items()))))
print('  count', nd)
# map 0 / map 1: 16/32 vs 64
for mp in (0, 1):
    diff_pop = []; diff_sh = []
    for o in range(256):
        st = smap[('legacy', mp)].get(o, set())
        a = set(x[1] for x in st if x[0] == '16/32'); b = set(x[1] for x in st if x[0] == '64')
        if bool(a) != bool(b): diff_pop.append('%02X%s' % (o, '' if a else '(64 only)'))
        elif a != b: diff_sh.append('%02X[%s|%s]' % (o, '/'.join(sorted(a)), '/'.join(sorted(b))))
    print('legacy map %d: cells with a form in only one of 16/32 vs 64: %d %s' % (mp, len(diff_pop), ' '.join(diff_pop)))
    print('legacy map %d: cells populated in both with different shape sets: %d %s' % (mp, len(diff_sh), ' '.join(diff_sh)))

# ---------------------------------------------------------------- (3) dsc
hdr('(3) dsc')
ids = {}
for k, _ in ROWS:
    ids.setdefault(k[3], len(ids))
print('distinct mnemonic ids in rows (cc families count 1):', len(ids), '; +15 per family', len(ids) + 15 * sum(1 for x in ids if x.endswith('cc')))
OSZ = {}
D8 = {}
def evkind(p, mn):
    if p['space'] != 'evex': return 0
    if p['apx_nt'] == 'EVAPX_SCC_DFV': return 4
    if p['apx_nt'] == 'EVAPX': return 5 if mn.startswith(('PUSH2', 'POP2')) else (3 if p['map'] == 4 else 2)
    return 1
dsc_rows = []; dsc_fields = collections.defaultdict(set)
for i, (k, pats) in enumerate(ROWS):
    p0 = pats[0]; mn = k[3]
    osz = frozenset(tuple(p['osz_nts']) for p in pats)
    d8 = frozenset((p['disp8_tuple'], p['disp8_esize_bits']) for p in pats if p['mod'] == 'mem' and p['disp8_tuple'])
    f = dict(cc=int(mn.endswith('cc')), osz=osz, evk=frozenset(evkind(p, mn) for p in pats), d8=d8,
             rel=int(p0['imm'] in ('rel8', 'relz', 'rel32')), vsib=int(any(p['vsib'] for p in pats)),
             modign=int(any(p['mod'] == 'any' for p in pats)),
             rmign=int(bool(p0['modrm'] and p0['rm'] is None and not any(o['kind'] in ('mem', 'agen') or o.get('reg_src') == 'modrm.rm' for o in p0['operands']))),
             is4=int(p0['imm'] == 'imm8_is4'))
    for kk, v in f.items(): dsc_fields[kk].add(v)
    dsc_rows.append((ids[mn], tuple(f[x] for x in ('cc', 'osz', 'evk', 'd8', 'rel', 'vsib', 'modign', 'rmign', 'is4'))))
for kk, v in dsc_fields.items():
    print('  field %-7s distinct %3d  -> %d bits (plan: cc 1, osz 3, evk 3, d8 5, others 1)' % (kk, len(v), bits(len(v))))
nd_all = len(set(dsc_rows)); nd_nom = len(set(d for _, d in dsc_rows))
print('distinct dsc words with mnemonic %d of %d rows; without mnemonic %d' % (nd_all, N, nd_nom))
dbits = sum(bits(len(v)) for v in dsc_fields.values())
print('attribute part needs %d bits as separate fields, %d bits as a pool index' % (dbits, bits(nd_nom)))

# ---------------------------------------------------------------- (4) aux
hdr('(4) aux')
def rclass(nt):
    if not nt: return None
    return TM.reg_class(nt)
def slot(p, o):
    src = o.get('reg_src') if o['kind'] == 'reg' else o['kind']
    if o['kind'] == 'reg_fixed': src = 'F:' + str(o.get('reg'))
    if o['kind'] in ('mem', 'agen') or src == 'modrm.rm': src = 'rm'
    return (src, o['rw'])
def tpl_of(pats, loose):
    L = len(expl(pats[0], True))
    out = []
    for i in range(L):
        ss = set(); ws = set(); cl = set()
        for p in pats:
            e = expl(p, True)
            if i >= len(e): continue
            o = e[i]; ss.add(slot(p, o)); ws.add(wcode(o)); cl.add(rclass(o.get('reg_nt')) if o['kind'] == 'reg' else o['kind'])
        s = sorted(ss, key=str)[0]
        if loose:
            # one slot word: source, rw, one width code (a VL/W/OSZ-relative code is assumed to exist)
            out.append((s[0], s[1], sorted(ws, key=str)[0]))
        else:
            out.append((s[0], s[1], tuple(sorted(ws, key=str)), tuple(sorted(cl, key=str))))
    return tuple(out)
def superstring(seqs):
    seqs = sorted(set(s for s in seqs if s), key=lambda s: -len(s))
    kept = []
    for s in seqs:
        if not any(any(k[i:i + len(s)] == s for i in range(len(k) - len(s) + 1)) for k in kept):
            kept.append(list(s))
    while True:
        best = (0, None, None)
        suf = collections.defaultdict(list)
        for i, s in enumerate(kept):
            for L in range(1, len(s)):
                suf[tuple(s[-L:])].append(i)
        for j, s in enumerate(kept):
            for L in range(len(s) - 1, best[0], -1):
                hit = [i for i in suf.get(tuple(s[:L]), ()) if i != j]
                if hit: best = (L, hit[0], j); break
        if best[0] == 0: break
        L, i, j = best
        kept[i] = kept[i] + kept[j][L:]; del kept[j]
    return sum(len(s) for s in kept)
EX = {}
for loose in (False, True):
    tag = 'loose (one width code per slot)' if loose else 'exact (width-code set + reg class per slot)'
    tp = [tpl_of(pats, loose) for _, pats in ROWS]
    TT = set(tp)
    slots = set(s for t in TT for s in t)
    raw = sum(len(t) for t in TT)
    hdrraw = sum(len(t) + 1 for t in TT)
    mg = superstring(TT)
    mgh = superstring([(('#', len(t)),) + t for t in TT])
    print('%s: templates %d, slots total %d (avg %.2f, max %d), distinct slot words %d (%d bits), empty template rows %d'
          % (tag, len(TT), raw, raw / len(TT), max(len(t) for t in TT), len(slots), bits(len(slots)), sum(1 for t in tp if not t)))
    print('   pool: no merge %d slots (%d with count header); overlap-merged %d (%d with header)  -> u16 bytes %d / %d'
          % (raw, hdrraw, mg, mgh, mg * 2, mgh * 2))
    EX[loose] = dict(tp=tp, nT=len(TT), mg=mg, mgh=mgh, nslots=len(slots))
# attributes
def attr_min(pats):
    return (frozenset(p['isa_set'] for p in pats), pats[0]['category'], frozenset(p['cpl'] for p in pats),
            frozenset(p['flags'] for p in pats) if not pats[0]['iclass'].startswith(('J', 'SET', 'CMOV')) or not RM.mnem(pats[0])[0].endswith('cc') else 'CC',
            frozenset((p['pp'], p['lock'], p['rep']) for p in pats),
            frozenset(m for p in pats for m in p['modes']),
            frozenset(p['rex2'] for p in pats),
            (any(p['has_mask_operand'] for p in pats), any(p['has_zeroing'] for p in pats), any(p['has_broadcast'] for p in pats),
             any(p['rounding'] for p in pats), any(p['sae'] for p in pats), frozenset((p['nd'], p['nf']) for p in pats),
             frozenset(p['vl'] or p['vl_fix_round'] for p in pats), frozenset(p['w'] for p in pats)))
def attr_full(pats):
    return attr_min(pats) + (frozenset(a for p in pats for a in p['attributes']), frozenset(p['exceptions'] for p in pats),
                             frozenset(p['extension'] for p in pats),
                             frozenset(tuple(sorted((o['kind'], str(o.get('reg') or o.get('reg_nt')), o['rw'])
                                                    for o in p['operands'] if o['vis'] != 'EXPL')) for p in pats))
A1 = [attr_min(p) for _, p in ROWS]; A2 = [attr_full(p) for _, p in ROWS]
fl = set(frozenset(p['flags'] for p in pats) for _, pats in ROWS)
print('attr records: minimal %d, full %d ; distinct flag-record values %d' % (len(set(A1)), len(set(A2)), len(fl)))
print('   minimal = isa_set, category, cpl, flags, (pp, lock, rep) acceptance set, modes, rex2, EVEX caps (mask, zeroing, bcast, RC, SAE, ND/NF set, VL set, W set)')
print('   full    = minimal + XED attributes list + exception class + extension + implicit-operand list')
AUX = {}
for loose in (False, True):
    for an, A in (('min', A1), ('full', A2)):
        pairs = set(zip(EX[loose]['tp'], A))
        AUX[(loose, an)] = len(pairs)
        print('(template %s, attr %s) distinct pairs %d' % ('loose' if loose else 'exact', an, len(pairs)))

# ---------------------------------------------------------------- summary numbers
hdr('numbers for the layout')
NN = N + 8
print('N rows %d (+8 error rows = %d)' % (N, NN))
for loose in (False, True):
    for an in ('min', 'full'):
        np_ = AUX[(loose, an)]
        pb = bits(np_)
        print('aux (tpl %s, attr %s): 4/row %d ; u16 pair idx %d + pair u32 %d = %d ; %d-bit idx %d + pairs %d = %d ; pair packed (%d+%d bits) %d'
              % ('loose' if loose else 'exact', an, 4 * NN, 2 * NN, np_ * 4, 2 * NN + np_ * 4, pb, packed(NN, pb), np_ * 4,
                 packed(NN, pb) + np_ * 4, bits(EX[loose]['mg']), bits(len(set(A1 if an == 'min' else A2))),
                 packed(np_, bits(EX[loose]['mg']) + bits(len(set(A1 if an == 'min' else A2))))))
print('dsc: u32/row %d ; mnemonic u16 + u8 class? classes %d -> %d bits ; packed (11+%d bits)/row %d + pool %d x 4'
      % (4 * NN, nd_nom, bits(nd_nom), bits(nd_nom), packed(NN, bits(len(ids) + 15 * 6) + bits(nd_nom)), nd_nom))
print('sel entries %d (u16) ; root rows %d' % (nsel, NR))

# ---------------------------------------------------------------- extra counts for the layout
hdr('layout inputs')
osz_only = [(g, ks) for g, ks in mn_split.items() if len(ks) > 1 and g[0] == 'legacy' and g[1] == 0
            and all(len(set(k[j] for k in ks)) == 1 for j in range(5, 12))]
print('legacy map-0 rows split only by pp (66 as operand size): %d groups, %d extra rows: %s'
      % (len(osz_only), sum(len(k) - 1 for _, k in osz_only), ' '.join('%s/%02X' % (g[3], g[2]) for g, _ in osz_only)))
d8i = set((p['disp8_tuple'], p['disp8_esize_bits']) for p in P if p['disp8_tuple'])
print('distinct single (disp8 tuple, esize) values %d ; distinct tuple names %d ; per-row sets %d'
      % (len(d8i), len(set(t for t, _ in d8i)), len(dsc_fields['d8'])))
print('distinct osz_nts tuples (single pattern) %d ; per-row sets %d' % (len(set(tuple(p['osz_nts']) for p in P)), len(dsc_fields['osz'])))
impl_sets = set(frozenset(tuple(sorted((o['kind'], str(o.get('reg') or o.get('reg_nt') or o.get('value')), o['rw']) for o in p['operands'] if o['vis'] != 'EXPL' and o['kind'] != 'field')) for p in pats) for _, pats in ROWS)
print('distinct implicit-operand sets (non-EXPL operands, per row) %d' % len(impl_sets))
dcls = [d for _, d in dsc_rows]
for loose in (True, False):
    for an, A in (('min', A1), ('full', A2)):
        c = set(zip(dcls, EX[loose]['tp'], A))
        print('distinct (dsc class, template %s, attr %s) = %d -> %d bits' % ('loose' if loose else 'exact', an, len(c), bits(len(c))))
full = set(zip([m for m, _ in dsc_rows], dcls, EX[True]['tp'], A1))
print('distinct whole rows (mnemonic, dsc class, loose tpl, min attr) %d of %d' % (len(full), N))
# lt aliasing: can a non-uniform map share an existing row?
def sh_of(sm, g):
    return {o: set(x[1] for x in st if x[0] == g) for o, st in smap[sm].items() if any(x[0] == g for x in st)}
L0a, L0b, L1 = sh_of(('legacy', 0), '16/32'), sh_of(('legacy', 0), '64'), sh_of(('legacy', 1), '64')
for sm in (('vex', 1), ('evex', 1), ('evex', 4)):
    me = sh_of(sm, '64')
    for nm, ref in (('map0-64', L0b), ('map1', L1)):
        bad = [o for o, s in me.items() if o in ref and s != ref[o]]
        miss = [o for o in me if o not in ref]
        print('lt alias %s map %d onto %s: %d populated cells, %d disagree %s, %d where the reference row has no form %s'
              % (sm[0], sm[1], nm, len(me), len(bad), ' '.join('%02X' % o for o in bad), len(miss), ' '.join('%02X' % o for o in miss)))
v1, e1 = sh_of(('vex', 1), '64'), sh_of(('evex', 1), '64')
print('vex map1 vs evex map1 shared row: disagreements', [o for o in v1 if o in e1 and v1[o] != e1[o]])
shapes0 = set(s for st in list(L0a.values()) + list(L0b.values()) + list(L1.values()) for s in st)
print('distinct shapes in legacy map 0/1 rows %d: %s' % (len(shapes0), sorted(shapes0)))
