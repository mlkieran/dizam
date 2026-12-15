# tc_emit.py - build the recommended compressed tables from the model, emit them as C
# (tc_tables.h) next to uncompressed reference arrays, and check the selector model.
# Run: python -I tc_emit.py model.pickle ../data/patterns.json tc_tables.h
import pickle, json, sys, collections, random, time
import tc_model as M
import importlib

t0 = time.time()
m = pickle.load(open(sys.argv[1], 'rb'))
P = json.load(open(sys.argv[2]))['patterns']
rows, root, nodes = m['rows'], m['root'], m['nodes']
N = len(rows)
SPACES = ['legacy', 'vex', 'evex', 'xop']
SM = sorted(set(k[:2] for k in root), key=lambda k: (SPACES.index(k[0]), k[1]))
NR = len(SM)
out = []
def arr(ty, name, vals, per=16):
    out.append('static const %s %s[%d] = {' % (ty, name, len(vals)))
    for i in range(0, len(vals), per):
        out.append('\t' + ','.join(str(v) for v in vals[i:i + per]) + ',')
    out.append('};')

# ---------------- root: value per token ----------------
def tok(t):
    if t[0] == 'E':
        return 0
    if t[0] == 'L':
        return 8 + t[1]              # rows 0..7 are error rows
    return 0x8000 | t[1]
grid = [[tok(root.get((s, mp, o), ('E',))) for o in range(256)] for (s, mp) in SM]
assert max(8 + N, 0) < 0x8000 and len(nodes) < 0x8000
ref_root = [v for g in grid for v in g]
# presence rank, 16-cell chunks, 24-bit entries: [15:0] bitmap, [23:16] entries before the chunk (row-relative)
rk = bytearray()
rootc = []
sm_root = []
for r, g in enumerate(grid):
    base = len(rootc)
    assert base < 0x800 and r < 32
    sm_root.append(r << 11 | base)
    cnt = 0
    for c in range(16):
        bm = 0
        pre = cnt
        for i in range(16):
            v = g[c * 16 + i]
            if v:
                bm |= 1 << i
                rootc.append(v)
                cnt += 1
        assert pre < 256
        rk += bytes((bm & 255, bm >> 8, pre))
rk += b'\0'
rootc.append(0)                      # pad: a clear bit in the last chunk may index one past the end
# variant P32: 32-cell chunks, u32 bitmap + u8 prefix
bm32, pre32 = [], []
for g in grid:
    cnt = 0
    for c in range(8):
        w = 0
        pre32.append(cnt)
        for i in range(32):
            if g[c * 32 + i]:
                w |= 1 << i
                cnt += 1
        bm32.append(w)
    assert max(pre32) < 256
print('root: %d rows; rk %d bytes + root %d entries x 2 = %d ; sm_root u16 (+64 over the u8 plan table)'
      % (NR, len(rk), len(rootc), len(rk) + 2 * len(rootc)))
print('root P32: bm %d + pre %d + root %d = %d' % (len(bm32) * 4, len(pre32), 2 * len(rootc),
                                                    len(bm32) * 4 + len(pre32) + 2 * len(rootc)))
arr('unsigned short', 'ref_root', ref_root)
arr('unsigned short', 'tc_sm_root', sm_root)
arr('unsigned char', 'tc_rk', list(rk), 24)
arr('unsigned short', 'tc_root', rootc)
rk5 = []
for w, pz in zip(bm32, pre32):
    rk5 += [w & 255, (w >> 8) & 255, (w >> 16) & 255, w >> 24, pz]
arr('unsigned char', 'tc_rk5', rk5, 20)
arr('unsigned int', 'tc_bm32', bm32, 8)
arr('unsigned char', 'tc_pre32', pre32, 8)

# ---------------- rows: mnem | shape | attr ----------------
mn_names = sorted(set(r['mnem'] for r in rows))
mn_id = {}
nid = 1
for n in mn_names:
    mn_id[n] = nid
    nid += 16 if n.endswith('cc') else 1
print('mnemonic ids used: %d (11 bits hold 2048)' % nid)
assert nid <= 2048
def intern(d, k):
    return d.setdefault(k, len(d))
Dd, Td, Ad, Xd = {}, {}, {}, {}
# template pool: slots as u16 ids, no header, overlap-merged
slot_id = {}
tseqs = {}
for r in rows:
    tseqs[r['tpl']] = tuple(intern(slot_id, s) for s in r['tpl'])
def overlap_merge(seqs):
    seqs = sorted(set(seqs), key=lambda s: (-len(s), s))
    kept = []
    for s in seqs:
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
            for L in range(len(s) - 1, best[0], -1):
                hit = [i for i in suf.get(tuple(s[:L]), ()) if i != j]
                if hit:
                    best = (L, hit[0], j)
                    break
        if best[0] == 0:
            break
        L, i, j = best
        kept[i] = kept[i] + kept[j][L:]
        del kept[j]
    return [x for s in kept for x in s]
pool = overlap_merge([s for s in tseqs.values() if s])
def find(pool, s):
    if not s:
        return 0
    for i in range(len(pool) - len(s) + 1):
        if tuple(pool[i:i + len(s)]) == s:
            return i
    raise ValueError
tpl_off = {t: find(pool, s) for t, s in tseqs.items()}
print('templates %d, distinct slots %d, pool %d entries = %d bytes' % (len(tseqs), len(slot_id), len(pool), 2 * len(pool)))
assert len(pool) < 2048
roww, ref_mn, ref_d, ref_off, ref_cnt, ref_attr = [0] * 8, [0] * 8, [0] * 8, [0] * 8, [0] * 8, [0] * 8
shape = []
for r in rows:
    d = intern(Dd, r['dsc'])
    a = intern(Ad, r['attr'])
    xk = (r['dsc'], r['tpl'])
    if xk not in Xd:
        Xd[xk] = len(Xd)
        # [16:0] descriptor bits (stand-in: the descriptor's index), [27:17] template offset, [30:28] operand count
        shape.append(d | tpl_off[r['tpl']] << 17 | len(r['tpl']) << 28)
    x = Xd[xk]
    assert x < 1024 and a < 2048
    roww.append(mn_id[r['mnem']] | x << 11 | a << 21)
    ref_mn.append(mn_id[r['mnem']]); ref_d.append(d); ref_off.append(tpl_off[r['tpl']])
    ref_cnt.append(len(r['tpl'])); ref_attr.append(a)
print('rows %d (+8 error rows) x 4 = %d ; shape records %d x 4 = %d ; attr records %d ; descriptors %d'
      % (N, 4 * len(roww), len(shape), 4 * len(shape), len(Ad), len(Dd)))
arr('unsigned int', 'tc_row', roww, 8)
arr('unsigned int', 'tc_shape', shape, 8)
arr('unsigned short', 'tc_tpl', pool + [0] * 4)
arr('unsigned short', 'ref_mn', ref_mn); arr('unsigned char', 'ref_d', ref_d)
arr('unsigned short', 'ref_off', ref_off); arr('unsigned char', 'ref_cnt', ref_cnt)
arr('unsigned short', 'ref_attr', ref_attr)
# reference template slots, flattened: per row its slot ids
flat, fidx = [], []
for r in rows:
    fidx.append(len(flat))
    flat += list(tseqs[r['tpl']])
arr('unsigned short', 'ref_slots', flat + [0]); arr('unsigned short', 'ref_slot_at', [0] * 8 + fidx)

# ---------------- lt ----------------
IMMC = {'none': 0, 'imm8': 1, 'simm8': 1, 'imm8_is4': 1, 'imm16': 2, 'simmz': 3, 'immv': 4,
        'imm16_imm8': 5, 'farptr': 6, 'moffs': 7, 'rel8': 8, 'relz': 9, 'rel32': 9,
        'imm8_imm8': 10, 'abs64': 11, 'imm32': 12}
cellshape = collections.defaultdict(lambda: collections.defaultdict(set))
for p in P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else \
              [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    ic = 3 if p['iclass'] == 'XBEGIN' else IMMC[p['imm']]
    if p['iclass'] == 'JMPABS':
        continue                       # REX2 + A1: handled by the REX2 slow path, not by lt
    for o in ops:
        for md in p['modes']:
            cellshape[(p['space'], p['map'], o)][64 if md == 64 else 32].add((bool(p['modrm']), ic))
PFX = [0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3]
PFXCODE = {0x26: 0, 0x2e: 1, 0x36: 2, 0x3e: 3, 0x64: 4, 0x65: 5, 0x66: 6, 0x67: 7, 0xf0: 8, 0xf2: 9, 0xf3: 10}
ESC = {0x0f: 0, 0xc4: 1, 0xc5: 2, 0x62: 3, 0x8f: 4}
INVALID, REX, REX2, SPECIAL = 0x7f, 0x50, 0x45, 0x60
def enc_shape(s, o, space, mp):
    if len(s) == 1:
        mr, ic = next(iter(s))
        return ic | (mr << 4)
    s = sorted(s)
    if s[0][1] == 0 and s[0][0] and s[1][0] and s[1][1] in (1, 3) and (o & 0xfe) == 0xf6:
        return 0x10 | (13 if s[1][1] == 1 else 14)     # group 3: /0 and /1 carry the immediate
    return SPECIAL                                      # slow kind
def lt0(o, md):
    if o in PFXCODE:
        return 0x20 | PFXCODE[o]
    if o in ESC:
        return 0x40 | ESC[o]
    if md == 64 and 0x40 <= o <= 0x4f:
        return REX
    if md == 64 and o == 0xd5:
        return REX2
    s = cellshape.get(('legacy', 0, o), {}).get(md, set())
    return enc_shape(s, o, 'legacy', 0) if s else INVALID
r32 = [lt0(o, 32) for o in range(256)]
r64 = [lt0(o, 64) for o in range(256)]
merged = []
ndiff = 0
for o in range(256):
    if r32[o] == r64[o]:
        merged.append(r32[o])
    else:
        ndiff += 1
        alt = REX if (o & 0xf0) == 0x40 else REX2 if o == 0xd5 else INVALID
        assert r64[o] == alt, (hex(o), r64[o])          # the closed form must reproduce the 64-bit row
        assert r32[o] < 0x80
        merged.append(r32[o] | 0x80)
print('lt map 0: %d cells differ between the 16/32 and 64-bit rows; merged into one row with bit 7' % ndiff)
arr('unsigned char', 'ref_lt32', r32); arr('unsigned char', 'ref_lt64', r64); arr('unsigned char', 'tc_lt0', merged)
# packed rows for the non-uniform slow-path maps
packed_maps = [('vex', 1), ('evex', 1), ('evex', 4)]
pal = []
nib_rows, ref_rows = [], []
for (space, mp) in packed_maps:
    full = []
    c = collections.Counter()
    for o in range(256):
        s = cellshape.get((space, mp, o), {})
        u = s.get(32, set()) | s.get(64, set())
        v = enc_shape(u, o, space, mp) if u else None
        full.append(v)
        if v is not None:
            c[v] += 1
    maj = c.most_common(1)[0][0]
    full = [maj if v is None else v for v in full]
    ref_rows += full
    for v in full:
        if v not in pal:
            pal.append(v)
    print('  %s map %d distinct shape bytes: %s' % (space, mp, sorted(set(full))))
assert len(pal) <= 16, pal
print('  shared palette: %d shape bytes %s' % (len(pal), [hex(x) for x in pal]))
for i in range(0, len(ref_rows), 2):
    nib_rows.append(pal.index(ref_rows[i]) | pal.index(ref_rows[i + 1]) << 4)
pal += [0] * (16 - len(pal))
arr('unsigned char', 'ref_ltx', ref_rows); arr('unsigned char', 'tc_ltn', nib_rows); arr('unsigned char', 'tc_ltpal', pal)
out.insert(0, '#define TC_NR %d\n#define TC_N %d\n#define TC_NPACK %d' % (NR, len(roww), len(packed_maps)))
open(sys.argv[3], 'w').write('/* generated by tc_emit.py - do not edit */\n' + '\n'.join(out) + '\n')
print('generator time so far %.2f s' % (time.time() - t0))

# ---------------- selector model check ----------------
pid2row = {}
for r in rows:
    for pid in r['pats']:
        pid2row[pid] = r['id']
cells = collections.defaultdict(list)
pcube = {}
for p in P:
    ops = [p['opcode']]
    if p['srm']:
        ops = [p['opcode'] | p['srm_fixed']] if p['srm_fixed'] is not None else \
              [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
    c = M.cube_of(p)
    pcube[p['id']] = (c, ops)
    for o in ops:
        cells[(p['space'], p['map'], o)].append((p['id'], c))
KIND = {k[0]: k for k in M.KINDS}
def kval(kind, atom, dv):
    name, ent, afn, comps = kind
    v = afn(atom) if afn else 0
    for d, sh in comps:
        x = dv[d]
        if d == 11:
            x = {16: 0, 32: 1, 64: 2}[x]
        v |= x << sh
    return v
def walk(t, atom, dv):
    steps = 0
    while t[0] == 'N':
        name, ent, kids = nodes[t[1]]
        t = kids[kval(KIND[name], atom, dv)]
        steps += 1
    return t, steps
def inside(c, atom, dv):
    return atom in c[0] and all(dv[i] in c[1][i] for i in range(len(dv)))
random.seed(7)
ok = over = bad = pts = 0
maxsteps = 0
bad_s = []
for p in P:
    c, ops = pcube[p['id']]
    al = sorted(c[0], key=str)
    for _ in range(40):
        atom = random.choice(al)
        dv = tuple(random.choice(sorted(d)) for d in c[1])
        o = random.choice(ops)
        t, st = walk(root[(p['space'], p['map'], o)], atom, dv)
        maxsteps = max(maxsteps, st)
        pts += 1
        want = pid2row[p['id']]
        if t == ('L', want):
            ok += 1
            continue
        holders = [(M.volume(c2), pid2row[q]) for q, c2 in cells[(p['space'], p['map'], o)] if inside(c2, atom, dv)]
        if t[0] == 'L' and t[1] in [h[1] for h in holders] and len(set(h[1] for h in holders)) > 1:
            if t[1] == min(holders)[1]:
                over += 1
                continue
        bad += 1
        if len(bad_s) < 10:
            bad_s.append((p['iclass'], p['space'], p['map'], hex(o), t))
print('selector model check: %d sample points (40 per pattern, %d patterns): %d reach the pattern\'s own row, '
      '%d reach a more specific overlapping pattern\'s row, %d wrong; longest walk %d nodes'
      % (pts, len(P), ok, over, bad, maxsteps))
for b in bad_s:
    print('   bad', b)

# ---------------- REG8 padding the plan's "aligned block of 8 rows" would need ----------------
pad = blocks = 0
for name, ent, kids in nodes:
    if name == 'reg' and all(k[0] != 'N' for k in kids):
        blocks += 1
        pad += sum(1 for k in kids[:8] if k[0] == 'E')
print('REG8 candidates (reg nodes with only leaves): %d blocks, %d padding rows if rows were block-aligned' % (blocks, pad))
json.dump({'N': len(roww), 'shape': len(shape), 'attr': len(Ad), 'dsc': len(Dd), 'pool': len(pool),
           'rootc': len(rootc), 'NR': NR, 'nsel': sum(n[1] for n in nodes), 'nflag': len(set(r['flags'] for r in rows)),
           'nimpl': len(set(r['impl'] for r in rows)), 'ntpl': len(tseqs),
           'tpl_hdr_entries': sum(1 + len(t) for t in tseqs), 'pairs': len(set((r['tpl'], r['attr']) for r in rows)),
           'rk5': len(rk5), 'ltn': len(nib_rows), 'mn_ids': nid}, open('counts.json', 'w'))
