# layout.py - arithmetic for the recommended layout; every input count is from m2.out (python -I m2.py)
def pk(n, w): return (n * w + 7) // 8 + 3
NN = 3053 + 8; POOL8 = 2152; IDX8 = 640; SEL = 4692; NDSC = 65; MN = 1985; PAIRS = 1501
TPL = 890; ATTR = 987; FLG = 132; IMPL = 228
T = [
 ('lt (map0 16/32, map0 64, map1 = VEX1 = EVEX1, EVEX map4)', 4 * 256, 8, 1024),
 ('mrm, imm_k, sm_shape, pfx_set+pfx_clr (plan, fixed)', None, None, 64 + 256 + 128 + 88),
 ('root_ix (row*32 + (op>>3)) -> pool offset', IDX8, 12, pk(IDX8, 12)),
 ('root_pool (overlapped deduped 8-blocks)', POOL8, 16, POOL8 * 2),
 ('sel', SEL, 16, SEL * 2),
 ('sm_root, sm_pool, fb, fn (plan)', None, None, 208),
 ('row: mnemonic 11 | dsc class 7', NN, 18, pk(NN, 18)),
 ('dsc_pool', NDSC, 32, NDSC * 4),
 ('aux: pair index', NN, 11, pk(NN, 11)),
 ('pair: tpl off 10 | count 3 | attr 10', PAIRS, 23, pk(PAIRS, 23)),
 ('tpl pool (overlap-merged, no header)', TPL, 16, TPL * 2),
 ('attr (8 B, plan; not measurable)', ATTR, 64, ATTR * 8),
 ('flg (20 B, plan)', FLG, 160, FLG * 20),
 ('impl (12 B, plan)', IMPL, 96, IMPL * 12),
]
for r in T: print('%-58s %6s %4s %7d' % (r[0], r[1] or '', r[2] or '', r[3]))
a = T[0][3] + T[1][3]; b = a + sum(r[3] for r in T[2:8]); c = b + sum(r[3] for r in T[8:])
print('(a) length %d  (b) length+decode %d  (c) +detail %d (detail part %d)' % (a, b, c, c - b))
print('lt packed 6-bit alt: %d' % pk(1024, 6))
print('plan layout with real counts: root 20x512=%d, dsc %d, aux %d' % (20 * 512, NN * 4, NN * 4))
