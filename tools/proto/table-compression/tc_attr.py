# tc_attr.py - attribute-record factorisations, flag-record statistics, lt odd cells.
# Run: python -I tc_attr.py model.pickle ../data/patterns.json
import pickle, json, sys, collections, re, math
m = pickle.load(open(sys.argv[1], 'rb')); P = json.load(open(sys.argv[2]))['patterns']
rows = m['rows']
def nd(f): return len(set(f(r) for r in rows))
def bits(n): return max(1, math.ceil(math.log2(n)))
A = lambda r: r['attr']
# attr = (0 isa,1 category,2 cpl,3 modes,4 flags,5 pfxacc,6 misc,7 rex2,8 easz,9 caps,10 implicit,11 kept)
gid  = lambda r: tuple(r['attr'][i] for i in (0, 1, 2, 3, 11))
genc = lambda r: tuple(r['attr'][i] for i in (5, 6, 7, 8, 9))
fl   = lambda r: r['attr'][4]
im   = lambda r: r['attr'][10]
print('distinct: G_id(isa,cat,cpl,modes,kept)', nd(gid), ' G_enc(pfx,misc,rex2,easz,caps)', nd(genc),
      ' flags', nd(fl), ' impl', nd(im))
print('distinct (G_id, flags, impl)', nd(lambda r: (gid(r), fl(r), im(r))),
      ' (G_id,flags)', nd(lambda r: (gid(r), fl(r))), ' (flags,impl)', nd(lambda r: (fl(r), im(r))),
      ' (cat,flags,impl)', nd(lambda r: (r['attr'][1], fl(r), im(r))))
print('distinct (tpl, G_enc)', nd(lambda r: (r['tpl'], genc(r))), ' (dsc, G_enc)', nd(lambda r: (r['dsc'], genc(r))),
      ' (dsc, tpl, G_enc)', nd(lambda r: (r['dsc'], r['tpl'], genc(r))))
print('distinct isa', nd(lambda r: r['attr'][0]), ' (isa,cat)', nd(lambda r: r['attr'][:2]),
      ' (isa,cat,cpl,modes)', nd(lambda r: r['attr'][:4]))
nX = nd(lambda r: (r['dsc'], r['tpl'], genc(r)))            # "shape" class: how the bytes look
nY = nd(lambda r: (gid(r), fl(r), im(r)))                    # "meaning" class: what it is / touches
nXY = nd(lambda r: (r['dsc'], r['tpl'], r['attr']))
print('shape classes X=(dsc,tpl,G_enc):', nX, ' meaning classes Y=(G_id,flags,impl):', nY, ' (X,Y) pairs:', nXY)
N = len(rows) + 8
print('row = mnem | X | Y  -> %d + %d + %d = %d bits' % (11, bits(nX), bits(nY), 11 + bits(nX) + bits(nY)))
# sizes for a few factorisations (bytes)
def sz(label, core, det): print('  %-78s core %6d detail %6d total %6d' % (label, core, det, core + det))
nD = nd(lambda r: r['dsc']); nT = nd(lambda r: r['tpl']); nA = nd(A); nTA = nd(lambda r: (r['tpl'], r['attr']))
nGe = nd(genc); nGi = nd(gid)
sz('plan (real counts): dsc u32 + aux u32 + attr 8B', N * 4, N * 4 + nA * 8)
sz('plan lever: dsc u32 + aux u16 + pair u32 + attr 8B', N * 4, N * 2 + nTA * 4 + nA * 8)
sz('D: bit-exact 29-bit row (mnem,dscidx,pairidx) + dpool + pair u32 + attr 8B', (N * 29 + 7) // 8 + 3 + nD * 4, nTA * 4 + nA * 8)
bx, by = bits(nX), bits(nY)
# X record: dsc bits (17) + tpl offset (11) + tpl count (3) + G_enc idx
xbits = 17 + 11 + 3 + bits(nGe)
ybits = bits(nGi) + bits(nd(fl)) + bits(nd(im))
print('X record needs %d bits (17 dsc + 11 tpl off + 3 count + %d G_enc idx); Y record needs %d bits' % (xbits, bits(nGe), ybits))
sz('F: bit-exact %d-bit row (mnem,X,Y); X u64; Y u32; G_enc u32; G_id u32' % (11 + bx + by),
   (N * (11 + bx + by) + 7) // 8 + 3 + nX * 8, nY * 4 + nGe * 4 + nGi * 4)
sz('G: as F but X u32 {dscidx7, tploff11, cnt3, G_enc idx} + dpool u32', (N * (11 + bx + by) + 7) // 8 + 3 + nX * 4 + nD * 4,
   nY * 4 + nGe * 4 + nGi * 4)
# ---- flags ----
FLG = collections.Counter()
recs = set()
for r in rows:
    f = r['flags']
    recs.add(f)
def parse(s):
    out = {}
    if not isinstance(s, str): return None
    grp = re.findall(r'\[([^\]]*)\]', s)
    for g in grp[:1]:
        for t in g.split():
            n, a = t.rsplit('-', 1)
            out[n] = a
    return tuple(sorted(out.items()))
simple = [f for f in recs if isinstance(f, str)]
print('flag records: %d distinct, of which %d plain strings, %d mode/variant maps, None present: %s'
      % (len(recs), len(simple), sum(1 for f in recs if isinstance(f, tuple)), None in recs))
print('   multi-group strings (IMM0/IMM1/IMMx/REP qualifiers):', sum(1 for f in simple if f.count('[') > 1))
acts = collections.Counter(a for f in simple for _, a in (parse(f) or ()))
names = collections.Counter(n for f in simple for n, _ in (parse(f) or ()))
print('   actions', dict(acts)); print('   flag names', len(names), sorted(names))
cols = collections.defaultdict(set)
for f in simple:
    d = collections.defaultdict(set)
    for n, a in parse(f): d[a].add(n)
    for a in acts: cols[a].add(frozenset(d[a]))
print('   distinct masks per action column', {a: len(v) for a, v in cols.items()},
      ' union distinct', len(set().union(*cols.values())))
print('   3 bits per flag x %d flags = %d bits per record' % (len(names), 3 * len(names)))
# ---- lt odd cells ----
for p in P:
    if p['space'] == 'evex' and p['map'] == 4 and p['opcode'] in (0xF6, 0xF7) and p['mod'] == 'reg' and p['scc'] in (None, 0) and p['nd'] in (None, 0) and p['nf'] in (None, 0) and p['vex_pp'] == 0:
        print('   map4 %s /%s %s imm=%s' % (p['opcode_hex'], p['reg'], p['iclass'], p['imm']))
seen = set()
for p in P:
    if p['space'] == 'legacy' and p['map'] == 1 and p['opcode'] in (0x78, 0x79, 0xFF, 0x0F, 0xB8, 0x01, 0xA6, 0xA7):
        k = (p['opcode_hex'], p['iclass'], p['modrm'], p['imm'], p['pp'])
        if k not in seen: seen.add(k); print('   map1', k)
