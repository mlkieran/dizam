# tc_measure.py - measure every decode-side table variant on the folded model.
# Run: python -I tc_measure.py model.pickle ../data/patterns.json [emit.json]
import pickle, json, sys, collections, random, math

m = pickle.load(open(sys.argv[1], 'rb'))
P = json.load(open(sys.argv[2]))['patterns']
rows, root, nodes = m['rows'], m['root'], m['nodes']
N = len(rows)
EMIT = {}
def hdr(s):
    print('\n==== ' + s + ' ====')

SM = sorted(set(k[:2] for k in root), key=lambda k: (['legacy', 'vex', 'evex', 'xop'].index(k[0]), k[1]))
NR = len(SM)
grid = [[root.get((s, mp, o), ('E',)) for o in range(256)] for (s, mp) in SM]

# ------------------------------------------------------------------ (1) root
hdr('(1) root[]')
base_root = NR * 256 * 2
print('root rows', NR, SM)
pop = [sum(1 for t in g if t != ('E',)) for g in grid]
print('populated cells per row', pop, 'total', sum(pop), 'of', NR * 256)
print('baseline: %d rows x 256 x 2 = %d bytes (plan: 21 rows = 10,752)' % (NR, base_root))
for B in (4, 8, 16, 32, 64):
    blocks = {}
    for g in grid:
        for i in range(0, 256, B):
            blocks.setdefault(tuple(g[i:i + B]), len(blocks))
    nb = len(blocks)
    isz = 1 if nb <= 256 else 2
    tot = NR * (256 // B) * isz + nb * B * 2
    print('block %2d: %4d distinct blocks of %d, index u%d -> %5d + %5d = %5d bytes' %
          (B, nb, NR * 256 // B, isz * 8, NR * (256 // B) * isz, nb * B * 2, tot))
# rank bitmap, presence form
npop = sum(pop)
print('rank/presence: 16-cell chunks u32 (bitmap16|base16): %d + %d*2 = %d bytes' %
      (NR * 64, npop, NR * 64 + npop * 2))
# rank bitmap, run-start form (a bit where the value differs from the previous cell)
runs = []
for g in grid:
    r = 1
    for i in range(1, 256):
        if g[i] != g[i - 1]:
            r += 1
    runs.append(r)
print('runs per row', runs, 'total', sum(runs), 'max', max(runs))
rk_u32 = NR * 16 * 4 + sum(runs) * 2
rk_u24 = NR * 16 * 3 + 1 + sum(runs) * 2
print('rank/run-start: u32 chunks: %d + %d*2 = %d bytes' % (NR * 64, sum(runs), rk_u32))
print('rank/run-start: 24-bit chunks (bitmap16|rowrel base8) + u16 row base: %d + %d + %d*2 = %d bytes'
      % (NR * 48 + 1, NR * 2, sum(runs), rk_u24 + NR * 2))
# run-start with global dedup of root entries is pointless (index is positional)
# 8-cell chunks
runs8 = sum(runs)
print('rank/run-start: 8-cell chunks u16 (bitmap8|rowrel base8) + u16 row base: %d bytes'
      % (NR * 32 * 2 + NR * 2 + runs8 * 2))
# 32-cell chunk: u32 bitmap + separate u8 prefix
print('rank/run-start: 32-cell chunks u32 bitmap + u8 prefix + u16 row base (2 loads): %d bytes'
      % (NR * 8 * 4 + NR * 8 + NR * 2 + runs8 * 2))
# comb / row displacement
order = sorted(range(NR), key=lambda r: -pop[r])
used = {}
disp = {}
for r in order:
    cellsr = [o for o in range(256) if grid[r][o] != ('E',)]
    d = 0
    while any((d + o) in used for o in cellsr):
        d += 1
    disp[r] = d
    for o in cellsr:
        used[d + o] = r
S = max(used) + 1 if used else 0
S = max(S, max(disp.values()) + 256)
print('comb first-fit: %d slots (fill %.1f%%); u16 value + u8 owner + u16 disp/row = %d bytes; '
      'with a 32-byte presence bitmap per row instead of owner bytes = %d bytes'
      % (S, 100.0 * npop / S, S * 3 + NR * 2, S * 2 + NR * 32 + NR * 2))
# perfect hash: single multiply-shift over (row << 8 | op)
keys = [(r << 8) | o for r in range(NR) for o in range(256) if grid[r][o] != ('E',)]
random.seed(1)
for bits in (11, 12, 13, 14, 16):
    found = 0
    tries = 3000
    for _ in range(tries):
        a = random.getrandbits(32) | 1
        seen = set()
        ok = True
        for k in keys:
            h = ((k * a) & 0xffffffff) >> (32 - bits)
            if h in seen:
                ok = False
                break
            seen.add(h)
        found += ok
    print('perfect hash, one multiply, 2^%d slots: %d of %d random odd multipliers collision-free; '
          'table would be %d bytes (u16 value + u16 key check)' % (bits, found, tries, (1 << bits) * 4))
EMIT['SM'] = SM

# ------------------------------------------------------------------ row records
hdr('(2)(3) aux / dsc')
T = collections.Counter(r['tpl'] for r in rows)
A = collections.Counter(r['attr'] for r in rows)
AA = collections.Counter(r['attr_all'] for r in rows)
D = collections.Counter(r['dsc'] for r in rows)
TA = collections.Counter((r['tpl'], r['attr']) for r in rows)
TAA = collections.Counter((r['tpl'], r['attr_all']) for r in rows)
DT = collections.Counter((r['dsc'], r['tpl']) for r in rows)
DTA = collections.Counter((r['dsc'], r['tpl'], r['attr']) for r in rows)
DTAA = collections.Counter((r['dsc'], r['tpl'], r['attr_all']) for r in rows)
MN = collections.Counter(r['mnem'] for r in rows)
FL = collections.Counter(r['flags'] for r in rows)
IM = collections.Counter(r['impl'] for r in rows)
print('rows N =', N)
print('distinct mnemonics', len(MN), '(+15 per cc family for ids:', len(MN) + 15 * sum(1 for x in MN if x.endswith('cc')), ')')
print('distinct descriptors (dsc minus mnemonic)', len(D))
print('distinct templates', len(T))
print('distinct attr records: minimal', len(A), ' with every XED attribute + exception class', len(AA))
print('distinct flag records', len(FL), ' distinct implicit sets', len(IM))
print('distinct (tpl, attr) pairs: minimal attr', len(TA), ' full attr', len(TAA))
print('distinct (dsc, tpl)', len(DT))
print('distinct (dsc, tpl, attr) classes: minimal', len(DTA), ' full attr', len(DTAA))
print('distinct (mnem, dsc)', len(set((r['mnem'], r['dsc']) for r in rows)),
      ' distinct full rows (mnem,dsc,tpl,attr)', len(set((r['mnem'], r['dsc'], r['tpl'], r['attr']) for r in rows)))
# descriptor field cardinalities
names = ['ccfold', 'osz policy', 'evex kind', 'disp8 tuple', 'imm', 'vsib', 'mod ignored', 'rm ignored',
         'is4', 'has modrm']
for i, n in enumerate(names):
    print('   dsc field %-12s distinct %d' % (n, len(set(d[i] for d in D))))
an = ['isa', 'category', 'cpl', 'modes', 'flags', 'pfx acceptance', 'misc nts', 'rex2', 'easz', 'evex caps',
      'implicit', 'kept attributes']
for i, n in enumerate(an):
    print('   attr field %-15s distinct %d' % (n, len(set(a[i] for a in A))))
def bits(n):
    return max(1, math.ceil(math.log2(n)))
bm, bd, bt, ba, bp, bc = bits(len(MN) + 15 * 6), bits(len(D)), bits(len(T)), bits(len(A)), bits(len(TA)), bits(len(DTA))
print('bits: mnem %d, dsc idx %d, tpl idx %d, attr idx %d, pair idx %d, class idx %d' % (bm, bd, bt, ba, bp, bc))
EMIT.update(nD=len(D), nT=len(T), nA=len(A), nTA=len(TA), nDTA=len(DTA), nMN=len(MN), N=N)

# ------------------------------------------------------------------ (4) templates
hdr('(4) operand templates')
tl = collections.Counter(len(t) for t in T)
print('template length histogram', sorted(tl.items()))
slots = collections.Counter(s for t in T for s in t)
print('total slots over distinct templates', sum(len(t) for t in T), ' avg %.2f' % (sum(len(t) for t in T) / len(T)))
print('distinct slots', len(slots), ' distinct sources', len(set(s[0] for s in slots)),
      ' distinct access', len(set(s[1] for s in slots)),
      ' distinct (regtype, memtype)', len(set(s[2:] for s in slots)),
      ' distinct reg types', len(set(s[2] for s in slots)), ' distinct mem types', len(set(s[3] for s in slots)))
print('sources:', sorted(set(s[0] for s in slots)))
def overlap_merge(seqs):
    seqs = sorted(set(seqs), key=lambda s: -len(s))
    kept = []
    for s in seqs:                      # drop substrings
        if not any(any(k[i:i + len(s)] == s for i in range(len(k) - len(s) + 1)) for k in kept):
            kept.append(s)
    kept = [list(s) for s in kept]
    while True:
        best = (0, None, None)
        suf = collections.defaultdict(list)
        for i, s in enumerate(kept):
            for L in range(1, len(s)):
                suf[tuple(s[-L:])].append(i)
        for j, s in enumerate(kept):
            for L in range(len(s) - 1, 0, -1):
                if L <= best[0]:
                    break
                for i in suf.get(tuple(s[:L]), ()):
                    if i != j:
                        best = (L, i, j)
                        break
                if best[0] == L:
                    break
        if best[0] == 0:
            break
        L, i, j = best
        kept[i] = kept[i] + kept[j][L:]
        del kept[j]
    return sum(len(s) for s in kept), kept
raw_hdr = sum(1 + len(t) for t in T)
print('plan format (u16 count header + u16 slots), no overlap: %d entries = %d bytes' % (raw_hdr, raw_hdr * 2))
tot, _ = overlap_merge([(('H', len(t)),) + t for t in T])
print('plan format, overlap-merged: %d entries = %d bytes' % (tot, tot * 2))
raw = sum(len(t) for t in T)
tot2, merged2 = overlap_merge([t for t in T if t])
print('no header (count lives in the class record): no overlap %d, overlap-merged %d entries = %d bytes'
      % (raw, tot2, tot2 * 2))
if len(slots) <= 256:
    print('byte slot ids + slot table: %d + %d*2 = %d bytes (one more load per slot)'
          % (tot2, len(slots), tot2 + len(slots) * 2))
sb = bits(len(slots) + 1)
print('fixed word per template: 5 slots x %d bits = %d bits -> %d bytes each -> %d bytes + slot table %d'
      % (sb, 5 * sb, (5 * sb + 7) // 8, len(T) * ((5 * sb + 7) // 8), len(slots) * 2))
EMIT.update(tpl_entries_hdr=tot, tpl_entries_nohdr=tot2, nslots=len(slots))

# ------------------------------------------------------------------ sizes
hdr('row-record layouts (N = %d rows + 8 error rows)' % N)
NN = N + 8
nA, nT, nD, nTA, nDTA = len(A), len(T), len(D), len(TA), len(DTA)
tplb = tot2 * 2
attrb = nA * 8
flgb = len(FL) * 20 + len(IM) * 12
print('plan baseline with real counts: dsc %d + aux %d + tpl %d + attr %d + flg/impl %d'
      % (NN * 4, NN * 4, tot * 2, attrb, flgb))
lay = {}
lay['A plan lever: dsc u32, aux u16 pair idx, pair u32'] = (NN * 4, NN * 2 + nTA * 4)
bA = bm + bd + bp
lay['B one row word mnem|dscidx|pairidx (%d bits -> u32), dpool u32, pair u32' % bA] = (NN * 4 + nD * 4, nTA * 4)
bC = bm + bc
lay['C packed row mnem|cls (%d bits -> %d-bit entries), cls u64 {dsc bits, tpl off, attr idx}' % (bC, 8 * ((bC + 7) // 8))] = (NN * ((bC + 7) // 8) + nDTA * 8, 0)
lay['C2 bit-exact rows (%d bits), cls u64' % bC] = ((NN * bC + 7) // 8 + 3 + nDTA * 8, 0)
bC3 = bm + bd + bp
lay['D bit-exact row mnem|dscidx|pairidx (%d bits), dpool u32, pair u32' % bC3] = ((NN * bC3 + 7) // 8 + 3 + nD * 4, nTA * 4)
lay['E bit-exact row mnem|cls (%d bits), cls u32 {dscidx %d, pairidx %d}, dpool u32, pair u32'
    % (bC, bd, bp)] = ((NN * bC + 7) // 8 + 3 + nDTA * 4 + nD * 4, nTA * 4)
for k, (core, det) in lay.items():
    print('%-95s core %6d  detail-side %6d  sum %6d' % (k, core, det, core + det))
print('baseline core part (dsc) %d, detail part (aux) %d, sum %d' % (NN * 4, NN * 4, NN * 8))

# ------------------------------------------------------------------ (5) lt
hdr('(5) lt[] shapes')
IMMC = {'none': 0, 'imm8': 1, 'simm8': 1, 'imm8_is4': 1, 'imm16': 2, 'simmz': 3, 'immv': 4,
        'imm16_imm8': 5, 'farptr': 6, 'moffs': 7, 'rel8': 8, 'relz': 9, 'rel32': 9,
        'imm8_imm8': 10, 'abs64': 11, 'imm32': 12}
def shape(p):
    ic = IMMC[p['imm']]
    if p['iclass'] == 'XBEGIN':
        ic = 3
    return (bool(p['modrm']), ic, 'modany' if p['mod'] == 'any' else '')
cellshape = collections.defaultdict(lambda: collections.defaultdict(set))
for p in P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else \
              [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    for o in ops:
        for md in p['modes']:
            cellshape[(p['space'], p['map'], o)][64 if md == 64 else 32].add((shape(p), p['iclass']))
def cs(space, mp, o, md):
    s = cellshape.get((space, mp, o), {}).get(md, set())
    return frozenset(x[0] for x in s)
PFX = {0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3}
ESC = {0x0f, 0xc4, 0xc5, 0x62, 0x8f}
def lt0(o, md):
    if o in PFX:
        return 'PFX'
    if o in ESC:
        return 'ESC'
    if md == 64 and 0x40 <= o <= 0x4f:
        return 'REX'
    if md == 64 and o == 0xd5:
        return 'ESC'
    s = cs('legacy', 0, o, md)
    if not s:
        return 'INVALID'
    if len(s) > 1:
        return ('SPECIAL', tuple(sorted(s)))
    return next(iter(s))
diff = [o for o in range(256) if lt0(o, 32) != lt0(o, 64)]
print('map-0 cells whose shape byte differs between the 16/32-bit row and the 64-bit row: %d' % len(diff))
for o in diff:
    print('   %02X  16/32: %-40s 64: %s' % (o, lt0(o, 32), lt0(o, 64)))
print('   distinct 64-bit replacement values:', sorted(set(str(lt0(o, 64)) for o in diff)))
print('map-0 cells with more than one shape (need group-3 class or a slow kind):')
for md in (32, 64):
    for o in range(256):
        v = lt0(o, md)
        if isinstance(v, tuple) and v[0] == 'SPECIAL':
            who = sorted(set((x[0], x[1]) for x in cellshape[('legacy', 0, o)][md]))
            print('   mode %d  %02X  %s' % (md, o, sorted(set((s, ) for s, _ in who))), sorted(set(i for _, i in who))[:8])
print('uniformity of the other maps (shape = has ModRM, immediate class):')
lt_rows_needed = 2
for (space, mp) in SM:
    if (space, mp) == ('legacy', 0):
        continue
    c = collections.Counter()
    multi = []
    modediff = []
    for o in range(256):
        a, b = cs(space, mp, o, 32), cs(space, mp, o, 64)
        u = a | b
        if not u:
            continue
        if a and b and a != b:
            modediff.append(o)
        if len(u) > 1:
            multi.append(o)
        for s in u:
            c[s] += 1
    maj = c.most_common(1)[0][0]
    exc = []
    for o in range(256):
        u = cs(space, mp, o, 32) | cs(space, mp, o, 64)
        if u and u != {maj}:
            exc.append((o, sorted(u)))
    npop = sum(1 for o in range(256) if cs(space, mp, o, 32) | cs(space, mp, o, 64))
    print(' %s map %d: %d populated cells, majority %s, %d exception cells, %d cells with >1 shape, '
          '%d cells differing by mode, %d distinct shapes'
          % (space, mp, npop, maj, len(exc), len(multi), len(modediff), len(c)))
    if exc:
        lt_rows_needed += 1
    if exc and (len(exc) <= 40):
        for o, u in exc:
            ics = sorted(set(i for md in (32, 64) for _, i in cellshape[(space, mp, o)].get(md, ())))
            print('      %02X %s %s' % (o, u, ics[:6]))
    elif exc:
        print('      (too many to list: %d) shape histogram %s' % (len(exc), c.most_common()))
print('lt rows needed with whole-row granularity: %d (plan assumed 6)' % lt_rows_needed)
EMIT['lt_rows'] = lt_rows_needed

# ------------------------------------------------------------------ (6) bit packing
hdr('(6) bit-packed entry widths')
maxleaf = max(collections.Counter(r['space'] for r in rows).values()) + 8
nsel = sum(n[1] for n in nodes)
print('root/sel entry: leaf needs %d bits (largest space %d rows); selector node needs 4 kind + %d arg bits'
      % (bits(maxleaf), maxleaf, bits(max(1, nsel // 4))))
for b in (12, 13, 14, 16):
    print('   root runs %d x %d bits = %d bytes ; sel %d entries x %d bits = %d bytes'
          % (sum(runs), b, (sum(runs) * b + 7) // 8, nsel, b, (nsel * b + 7) // 8))
for b in (20, 21, 22, 23, 24, 32):
    print('   row word %d bits x %d rows = %d bytes' % (b, NN, (NN * b + 7) // 8))
print('selector model: %d nodes, %d entries x 2 = %d bytes (plan: 6,000 entries = 12,000)' % (len(nodes), nsel, nsel * 2))
EMIT.update(runs=runs, nsel=nsel)
if len(sys.argv) > 3:
    json.dump(EMIT, open(sys.argv[3], 'w'))
