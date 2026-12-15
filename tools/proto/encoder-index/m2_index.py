# Scan-free encoder index: measure, build, verify, emit.
# usage: python -I m2_index.py re/rows.pickle re/keys.pickle <patterns.json> outdir
import sys, os, pickle, collections, random, struct, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from m1_common import *
C = collections.Counter
R = pickle.load(open(sys.argv[1], 'rb')); rows = R['rows']; names = R['mnems']
KK = pickle.load(open(sys.argv[2], 'rb')); accept = KK['accept']
outdir = sys.argv[4]
random.seed(20261215)
def hist(c): return ' '.join('%d:%d' % kv for kv in sorted(c.items()))
def sname(S):
    o = [CLSNAME.get((S >> 6 * i) & 63, '?%d' % ((S >> 6 * i) & 63)) for i in range(4)]
    while o and o[-1] == '-': o.pop()
    return ','.join(o) + ' /%d' % (16, 32, 64)[(S >> 24) & 3] + (' vsib%d' % ((S >> 26) & 3) if S >> 26 else '')

# ---------------------------------------------------------------- mnemonic ids (as PLAN 8.4: cc family = 16 consecutive ids)
CCn = ['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','P','NP','L','NL','LE','NLE']
CCT = CCn[:10] + ['T', 'F'] + CCn[12:]
fam_of = {}; fam_members = {}
for pre, cc in (('J', CCn), ('SET', CCn), ('CMOV', CCn), ('CFCMOV', CCn), ('CCMP', CCT), ('CTEST', CCT)):
    fam_members[pre + 'cc'] = [pre + c for c in cc]
    for c in cc: fam_of[pre + c] = pre + 'cc'
units = []; seenf = set()
for n in names:
    f = fam_of.get(n)
    if f:
        if f not in seenf: seenf.add(f); units.append((f, fam_members[f]))
    else: units.append((n, [n]))
mid = {}; ikey_of_id = [None]
for ik, mem in units:
    for n in mem: mid[n] = len(ikey_of_id); ikey_of_id.append(ik)
M = len(ikey_of_id)
bymn = collections.defaultdict(list)
for i, r in enumerate(rows): bymn[r['mn']].append(i)
pat = {p['id']: p for p in json.load(open(sys.argv[3]))['patterns']}

# ---------------------------------------------------------------- reference: (mnemonic, S, P) -> best row
def rowlen(r, key, cost):
    """byte length up to and including the immediate, without REX/66/SIB/disp (equal across rows for one operand list)"""
    p = pat[rows[r]['pats'][0]]; X = (key[5] >> 3) & 1
    if p['space'] == 'legacy': return cost[1] + ((2 - (p['map'] == 1)) if X else 0)
    return cost[1] + (1 if p['space'] == 'evex' else 0)
ref = {}; acc = {}; lens = {}; nkeys = nunreal = nconf = 0; keys_of = {}
for mn, a in accept.items():
    d = {}; da = {}; dl = {}; dk = collections.defaultdict(list)
    for k, rc in a.items():
        nkeys += 1
        if not realisable(k): nunreal += 1; continue
        sp = key_sp(k)
        best = min((c, r) for r, c in rc.items())[1]
        if d.setdefault(sp, best) != best: nconf += 1
        da.setdefault(sp, set()).update(rc)
        for r, c in rc.items(): dl[(sp, r)] = min(dl.get((sp, r), 99), rowlen(r, k, c))
        dk[sp].append(k)
    ref[mn] = d; acc[mn] = da; lens[mn] = dl; keys_of[mn] = dk
print('== reference oracle (keys.py)')
print('full-detail keys %d, dropped as unrealisable %d, distinct (mnemonic,S,P) %d, (S,P) collisions with different best row %d'
      % (nkeys, nunreal, sum(len(v) for v in ref.values()), nconf))

# ---------------------------------------------------------------- MEASURE 1: rows per mnemonic
print('== 1. rows per mnemonic (cc family = one index key; %d keys, %d rows)' % (len(bymn), len(rows)))
h = C(len(v) for v in bymn.values())
print('histogram rows:mnemonics  ' + hist(h))
print('mean %.3f  median %d  1 row: %d (%.1f%%)  <=2: %d  <=4: %d' % (len(rows) / len(bymn), sorted(len(v) for v in bymn.values())[len(bymn) // 2],
      h[1], 100 * h[1] / len(bymn), h[1] + h[2], sum(v for k, v in h.items() if k <= 4)))
print('worst 20: ' + ', '.join('%s %d' % (k, len(v)) for k, v in sorted(bymn.items(), key=lambda x: -len(x[1]))[:20]))

# ---------------------------------------------------------------- MEASURE 2: rows per (mnemonic, signature)
PN = {'g': ['acc', 'cl', 'dx', '?'], 'seg': ['seg#', 'seg#', 'seg#', '?'], 'st': ['st0', '?', '?', '?'], 'imm': ['imm==1', 'fits8', 'imm>u32', 'imm>s32'], 'rel': ['?', 'rel8', '?', '?']}
def pname(S, bit):
    if bit >= 16: return ('E(evex-only feature)', 'X(reg16-31)', 'A(abs mem/moffs)')[bit - 16]
    c = (S >> 6 * (bit >> 2)) & 63
    k = 'g' if c in (1, 3, 4, 5) else 'seg' if c == 6 else 'st' if c == 12 else 'imm' if c == 17 else 'rel' if c == 18 else None
    return PN[k][bit & 3] if k else '?'
def minmask(items, nbits, mask=None):
    """greedy: drop key bits while the map stays a function"""
    m = (1 << nbits) - 1 if mask is None else mask
    for bit in range(nbits - 1, -1, -1):
        if not (m >> bit) & 1: continue
        t = m & ~(1 << bit); d = {}
        for k, v in items:
            if d.setdefault(k & t, v) != v: break
        else: m = t
    return m
grp_acc = C(); grp_win = C(); worst = []; sigs = set(); sigs_nomode = set(); pos_codes = [set() for _ in range(4)]
predsets = C(); spaces_mix = C(); nd5 = 0
for mn, d in ref.items():
    byS = collections.defaultdict(dict)
    for (S, P), r in d.items(): byS[S][P] = r
    for S, pm in byS.items():
        sigs.add(S); sigs_nomode.add(S & ~(3 << 24))
        for i in range(4): pos_codes[i].add((S >> 6 * i) & 63)
        a = set()
        for P in pm: a |= acc[mn][(S, P)]
        w = set(pm.values())
        grp_acc[len(a)] += 1; grp_win[len(w)] += 1
        worst.append((len(a), len(w), mn, S))
        if len(w) > 1:
            m = minmask(list(pm.items()), 19)
            predsets[tuple(sorted({pname(S, b) for b in range(19) if (m >> b) & 1}))] += 1
            spaces_mix[tuple(sorted({rows[r]['space'] + ('4' if rows[r]['space'] == 'evex' and rows[r]['map'] == 4 else '') for r in w}))] += 1
ngrp = sum(grp_acc.values())
print('== 2. rows per (mnemonic, signature); signature = 4 class codes + mode + vsib class')
print('(mnemonic, signature) pairs: %d' % ngrp)
print('rows ACCEPTING the signature, rows:pairs  ' + hist(grp_acc) + '   mean %.3f' % (sum(k * v for k, v in grp_acc.items()) / ngrp))
print('rows actually SELECTED for some predicate value, rows:pairs  ' + hist(grp_win) + '   mean %.3f' % (sum(k * v for k, v in grp_win.items()) / ngrp))
print('worst (accepting, selected, mnemonic, signature):')
for a, w, mn, S in sorted(worst, key=lambda x: (-x[1], -x[0], x[2], x[3]))[:12]: print('   %2d %2d %-8s %s' % (a, w, mn, sname(S)))
print('what selects inside a multi-row pair (minimal predicate set : pairs):')
for k, v in predsets.most_common(40): print('   %5d  %s' % (v, ' + '.join(k)))
print('predicate sets: %d distinct' % len(predsets))
print('encoding spaces mixed inside multi-row pairs: ' + ', '.join('%s %d' % ('|'.join(k), v) for k, v in spaces_mix.most_common()))
print('== 3. signature alphabet')
print('distinct signatures: %d with mode, %d without mode' % (len(sigs), len(sigs_nomode)))
print('distinct class codes per operand position: ' + ' '.join(str(len(s)) for s in pos_codes), ' union', len(set().union(*pos_codes)))
dense = 1
for s in pos_codes: dense *= len(s)
print('dense mixed-radix signature: %d x 3 modes x 4 vsib = %.1f bits; fixed fields 4 x 6 + 2 + 2 = 28 bits (used)' % (dense, __import__('math').log2(dense * 12)))
allpairs = [(mn, S) for mn, d in ref.items() for S in {s for s, _ in d}]

# ---------------------------------------------------------------- row order inside a mnemonic
wins = collections.defaultdict(list)
for mn, d in ref.items():
    for sp, r in d.items(): wins[r].append((sp[0] & ~(3 << 24), sp[1], sp[0]))
for r in wins: wins[r].sort()
SPR = {'legacy': 0, 'vex': 1, 'xop': 1, 'evex': 2}
order = []; first = {}; delta = {}; unreach = []
for ik, mem in units:
    rl = sorted(bymn[ik], key=lambda r: (0 if r in wins else 1, SPR[rows[r]['space']], wins[r][0] if r in wins else (), wins.get(r, []), rows[r]['map'], rows[r]['opcode'], rows[r]['reg'] or 0, r))
    first[ik] = len(order)
    for j, r in enumerate(rl): delta[r] = j
    order += rl; unreach += [r for r in rl if r not in wins]
N = len(order); gid = {r: i for i, r in enumerate(order)}
print('== rows no operand list selects (alias / longer duplicate / ENCDELETE): %d' % len(unreach))
uc = C()
for r in unreach:
    p = pat[rows[r]['pats'][0]]
    uc['ENCDELETE' if all(pat[q]['enc_delete'] for q in rows[r]['pats']) else rows[r]['mn']] += 1
print('   by mnemonic: ' + ', '.join('%s %d' % kv for kv in uc.most_common(25)))

# ---------------------------------------------------------------- B: groups and shapes
shapes = {}; shape_list = []      # (pmask, frozenset((P&mask, d))) -> id
pairs = {}; pair_list = []        # (base, shape) -> id
def shape_id(pm):
    base = min(delta[r] for r in pm.values())
    items = [(P, delta[r] - base) for P, r in pm.items()]
    m = minmask(items, 19)
    key = (m, frozenset((P & m, d) for P, d in items))
    if key not in shapes: shapes[key] = len(shape_list); shape_list.append(dict(mask=m, map=dict(key[1]), n=0, ex=None))
    return base, shapes[key]
l1 = {}
for ik, mem in units:
    byS = collections.defaultdict(dict)
    for (S, P), r in ref[ik].items(): byS[S][P] = r
    m1 = {}
    for S, pm in byS.items():
        base, sh = shape_id(pm)
        shape_list[sh]['n'] += 1
        if shape_list[sh]['ex'] is None: shape_list[sh]['ex'] = (ik, S)
        m1[S] = (base, sh)
    l1[ik] = m1
# shape 0 must be the trivial one
triv = shapes[(0, frozenset([(0, 0)]))]
perm = sorted(range(len(shape_list)), key=lambda i: (i != triv, -shape_list[i]['n']))
inv = {o: n for n, o in enumerate(perm)}
shape_list = [shape_list[i] for i in perm]
for ik in l1: l1[ik] = {S: (b, inv[s]) for S, (b, s) in l1[ik].items()}
print('== B. group shapes (predicate -> row offset inside a form group)')
print('distinct shapes: %d (shape 0 = single row, used by %d of %d groups)' % (len(shape_list), shape_list[0]['n'], ngrp))
print('predicate bits per shape  bits:shapes  ' + hist(C(bin(s['mask']).count('1') for s in shape_list)))
print('rows per shape  rows:shapes  ' + hist(C(len(set(s['map'].values())) for s in shape_list)))
for i, s in enumerate(shape_list[:26]):
    ik, S = s['ex']
    print('   shape %2d  groups %5d  rows %d  preds [%s]  e.g. %s %s' % (i, s['n'], len(set(s['map'].values())),
          ' '.join(sorted({pname(S, b) for b in range(19) if (s['mask'] >> b) & 1})), ik, sname(S)))
# canonical predicate-name view of shapes (independent of operand position)
canon = C()
for s in shape_list:
    ik, S = s['ex']
    canon[(tuple(sorted(pname(S, b) for b in range(19) if (s['mask'] >> b) & 1)), len(set(s['map'].values())))] += 1
print('shapes by (predicate names, rows): %d distinct name sets' % len(canon))
for (k, nr), v in sorted(canon.items(), key=lambda x: -x[1]): print('   %2d positional shapes  rows %d  [%s]' % (v, nr, ' + '.join(k)))
bases = C(b for m1 in l1.values() for b, s in m1.values())
print('group base offsets used: max %d' % max(bases))
pairset = sorted({v for m1 in l1.values() for v in m1.values()})
pair_ix = {v: i for i, v in enumerate(pairset)}
print('distinct (base offset, shape) group descriptors: %d' % len(pairset))

# ---------------------------------------------------------------- A: hash builders
def find_hash(xs, mul_bits=16, tries=3000, bmin=0, cands=None):
    """xs: dict masked-key -> value.  smallest b such that ((x*a) mod 2^32) >> (32-b) keeps the function"""
    items = list(xs.items())
    if len(items) == 1 and items[0][0] == 0: return 1, 0, {0: items[0][1]}
    b = max(bmin, (len(set(xs.values())) - 1).bit_length())
    while True:
        s = 32 - b
        for it in range(len(cands) if cands else tries):
            a = cands[it] if cands else random.getrandbits(mul_bits) | 1
            tab = {}
            for x, v in items:
                sl = ((x * a) & M32) >> s if b else 0
                if tab.setdefault(sl, v) != v: break
            else: return a, b, tab
        b += 1
def place(blob, t):
    """first-fit overlay of table t (None = free slot) into blob"""
    n = len(t)
    for i in range(len(blob) + 1):
        ok = True
        for j in range(n):
            if i + j >= len(blob): break
            if t[j] is not None and blob[i + j] is not None and blob[i + j] != t[j]: ok = False; break
            if t[j] is None and False: pass
        if ok:
            # do not let a later table's holes be filled inconsistently: holes stay holes
            for j in range(n):
                if i + j >= len(blob): blob.append(t[j])
                elif blob[i + j] is None: blob[i + j] = t[j]
            return i
def build(mul_bits, cands=None):
    # level 1: classes
    classes = {}; cl = []; cls_of = {}
    for ik, mem in units:
        items = [(S, pair_ix[v]) for S, v in l1[ik].items()]
        m = minmask(items, 28)
        key = (m, frozenset((S & m, v) for S, v in items))
        if key not in classes: classes[key] = len(cl); cl.append(dict(mask=m, map=dict(key[1]), mns=[]))
        cls_of[ik] = classes[key]; cl[classes[key]]['mns'].append(ik)
    perm = sorted(range(len(cl)), key=lambda i: (-len(cl[i]['mns']), i)); inv = {o: n for n, o in enumerate(perm)}
    cl = [cl[i] for i in perm]; cls_of = {k: inv[v] for k, v in cls_of.items()}
    t1 = []
    for c in sorted(cl, key=lambda c: -len(c['map'])):
        c['a'], c['b'], tab = find_hash(c['map'], mul_bits, cands=cands)
        c['base'] = place(t1, [tab.get(i) for i in range(1 << c['b'])])
    t2 = []
    for s in sorted(shape_list, key=lambda s: -len(s['map'])):
        s['a'], s['b'], tab = find_hash(s['map'], mul_bits, cands=cands)
        s['base'] = place(t2, [tab.get(i) for i in range(1 << s['b'])])
    return cl, cls_of, t1, t2

# ---------------------------------------------------------------- variants, sizes
MULSET = [random.getrandbits(32) | 1 for _ in range(16)]
def sizes(cl, t1, t2, tag, shared_mul=0):
    nc = len(cl); ns = len(shape_list); npair = len(pairset)
    assert npair <= 256 and max(c['base'] for c in cl) < 65536 and len(t2) <= 256
    mn = ((M + 15) // 16) * 2 + M
    s = collections.OrderedDict()
    s['mn_blk+mn_off (first row, as baseline)'] = mn
    s['mn_cls u8 x %d' % M] = M
    s['class rec x %d (%s)' % (nc, 'mask28|b4 u32, base|mul index u16' if shared_mul else 'mask28|b4 u32, mul u32, base u16')] = nc * (6 if shared_mul else 10)
    s['t1 u8 x %d (group descriptor index)' % len(t1)] = len(t1)
    s['group descriptors u16 x %d (base4|shape6)' % npair] = npair * 2
    s['shape rec x %d (%s)' % (ns, 'mask|b u32, base|mul index u16' if shared_mul else 'mask|b u32, mul u32, base u8')] = ns * (6 if shared_mul else 9)
    s['t2 u8 x %d (row offset)' % len(t2)] = len(t2)
    if shared_mul: s['shared multipliers u32 x %d' % shared_mul] = shared_mul * 4
    tot = sum(s.values())
    print('-- variant %s: total %d bytes (index only, without mn_blk/mn_off: %d)' % (tag, tot, tot - mn))
    for k, v in s.items(): print('     %6d  %s' % (v, k))
    return tot
print('== A/B. built tables')
base_cand = (N + 8) * 4; base_mn = ((M + 15) // 16 + 1) * 2 + M
print('baseline at %d rows (+8 error rows): cand %d + mn_blk %d + mn_off %d = %d' % (N, base_cand, ((M + 15) // 16 + 1) * 2, M, base_cand + base_mn))
for nm in (16, 64):
    best = None
    for rep in range(6):
        ms = [random.getrandbits(32) | 1 for _ in range(nm)]
        v = build(32, ms)
        if best is None or len(v[2]) + len(v[3]) < len(best[2]) + len(best[3]): best = v
    sizes(best[0], best[2], best[3], 'V3 two-level, %d shared multipliers (sized only, lookup not re-verified)' % nm, nm)
cl, cls_of, t1, t2 = build(32)
tot_main = sizes(cl, t1, t2, 'V2 two-level, per-record 32-bit multipliers')
print('   classes %d (class 0 = single row: %d index keys), level-1 keys %d, t1 holes %d; class table bits b:classes %s; shape table bits %s'
      % (len(cl), len(cl[0]['mns']), sum(len(c['map']) for c in cl), t1.count(None), hist(C(c['b'] for c in cl)), hist(C(s['b'] for s in shape_list))))
print('   signature bits kept per class  bits:classes  ' + hist(C(bin(c['mask']).count('1') for c in cl)))
print('   t1 as u16 holding the descriptor directly (one load fewer): %+d bytes' % (len(t1) - 2 * len(pairset)))
# rank-coded mn_cls
nz = [0] + [1 if cls_of[ikey_of_id[i]] else 0 for i in range(1, M)]
print('   mn_cls via bitmap+rank (SWAR popcount): bitmap %d + rank u16 per 32 ids %d + class ids of non-trivial mnemonics %d = %d (instead of %d)'
      % ((M + 31) // 32 * 4, (M + 31) // 32 * 2, sum(nz), (M + 31) // 32 * 6 + sum(nz), M))
# A1: one global perfect hash over all (mnemonic, signature) pairs -- lower bound, not built
np_ = len(allpairs); np_nomode = len({(mn, S & ~(3 << 24)) for mn, S in allpairs})
print('-- variant V1 global perfect hash (mnemonic, signature) -> group, NOT built: %d pairs (%d without mode); at 3 bytes a slot (16-bit check + 7-bit descriptor) >= %d bytes before any displacement table'
      % (np_, np_nomode, np_ * 3))
print('   per-class signature check field instead of the template check: %d (class, masked signature) slots x 4 bytes = %d bytes extra' % (sum(len(c['map']) for c in cl), 4 * sum(len(c['map']) for c in cl)))
print('-- row-id indirection if rows cannot be mnemonic-contiguous: %d rows x 12 bits = %d bytes' % (N, (N * 12 + 7) // 8))
keep = (cl, cls_of, t1, t2, [dict(s) for s in shape_list])

# ---------------------------------------------------------------- final tables + python model of the C lookup
ids_first = [0] + [first[ikey_of_id[i]] for i in range(1, M)]
nblk = (M + 15) // 16
mn_blk = [min(ids_first[i] for i in range(max(b * 16, 1), min(b * 16 + 16, M))) for b in range(nblk)]
mn_off = [ids_first[i] - mn_blk[i >> 4] if i else 0 for i in range(M)]
assert all(0 <= o < 256 for o in mn_off)
mn_cls = [0] + [cls_of[ikey_of_id[i]] for i in range(1, M)]
ecm = [c['mask'] | c['b'] << 28 for c in cl]; eca = [c['a'] for c in cl]; ecb = [c['base'] for c in cl]
et1 = [0 if v is None else v for v in t1]
egd = [b | s << 4 for b, s in pairset]
esm = [s['mask'] | s['b'] << 28 for s in shape_list]; esa = [s['a'] for s in shape_list]; esb = [s['base'] for s in shape_list]
et2 = [0 if v is None else v for v in t2]
assert max(c['b'] for c in cl) <= 15 and max(b for b, s in pairset) <= 15
def lookup(m, S, P):
    f = mn_blk[m >> 4] + mn_off[m]; c = mn_cls[m]
    w = ecm[c]; h = ((S & w & 0x0fffffff) * eca[c]) & M32
    g = egd[et1[ecb[c] + ((h >> 16) >> (16 - (w >> 28)))]]
    s = g >> 4
    w = esm[s]; h = ((P & w & 0x0fffffff) * esa[s]) & M32
    return f + (g & 15) + et2[esb[s] + ((h >> 16) >> (16 - (w >> 28)))]
def precise(ik, key, g):
    """the template check every encoder path runs on the one selected row"""
    return g < N and rows[order[g]]['mn'] == ik and order[g] in accept[ik].get(key, ())

print('== VERIFY')
n = bad = 0
for ik, mem in units:
    for (S, P), r in ref[ik].items():
        for m in {mid[mem[0]], mid[mem[-1]]}:
            n += 1; bad += lookup(m, S, P) != gid[r]
print('a) every oracle (mnemonic id, S, P): %d lookups, mismatches %d' % (n, bad))

vec = open(os.path.join(outdir, 'vectors.bin'), 'wb'); nvec = 0
st = C(); row_exact = set(); row_short = set(); row_equal = set(); row_bad = set(); kmis = 0; examples = []
for ik, mem in units:
    m = mid[mem[-1]]
    for key, rc in accept[ik].items():
        if not realisable(key): continue
        sp = key_sp(key)
        for hi in (0, 1):
            outs, mode, E = concretise(key, hi)
            for ops in outs:
                S, P = c_key(ops, mode, E)
                if (S, P) != sp:
                    kmis += 1
                    if len(examples) < 5: examples.append((ik, key, sp, (S, P)))
                g = lookup(m, S, P); st['operand lists'] += 1
                vec.write(struct.pack('<HBBH2x', m, mode, E, g) + b''.join(struct.pack('<BBBBHHq', o['kind'], o['size'], o.get('rel8', 0), o['attr'], o['reg'], o['index'], o['val']) for o in ops[:4])); nvec += 1
                got = order[g] if g < N else None
                if got not in rc: st['MISMATCH returned row does not accept'] += 1; row_bad.update(rc); continue
                lg = lens[ik][(sp, got)]
                for r in rc:
                    lr = lens[ik][(sp, r)]
                    if r == got: st['row cases: exact'] += 1; row_exact.add(r)
                    elif lg < lr: st['row cases: strictly shorter row returned'] += 1; row_short.add(r)
                    elif lg == lr: st['row cases: equal-length preferred row returned'] += 1; row_equal.add(r)
                    else: st['MISMATCH longer row returned'] += 1; row_bad.add(r)
vec.close()
print('b) synthesised operand lists (lowest and highest registers, imm -129/-128/127/128/1/2^31/2^32, each memory size):')
for k, v in sorted(st.items()): print('     %8d  %s' % (v, k))
print('   concrete arithmetic (S,P) differs from the abstract key: %d %s' % (kmis, examples))
allr = set(range(N))
tested = row_exact | row_short | row_equal | row_bad
print('   rows: %d total; selected exactly by some list %d; never selected but a strictly shorter row is %d; only an equal-length twin is %d; no operand list at all %d; with a mismatch %d'
      % (N, len(row_exact), len(row_short - row_exact), len(row_equal - row_exact - row_short), N - len(tested), len(row_bad)))
eq_only = row_equal - row_exact - row_short
print('   equal-length-only rows by mnemonic: ' + ', '.join('%s %d' % kv for kv in C(rows[r]['mn'] for r in eq_only).most_common(12)))
print('   untested rows by mnemonic: ' + ', '.join('%s %d' % kv for kv in C(('ENCDELETE:' if all(pat[q]['enc_delete'] for q in rows[r]['pats']) else '') + rows[r]['mn'] for r in allr - tested).most_common(12)))

# invalid combinations
atoms_pos = [sorted({k[i] for a in accept.values() for k in a}) for i in range(5)]
allkeys = [(ik, k) for ik, a in accept.items() for k in a if realisable(k)]
def run_invalid(gen, label, want):
    n = 0; raw = C(); fp = 0
    while n < want:
        ik, key = gen()
        if key in accept[ik] or not realisable(key): continue
        outs, mode, E = concretise(key, random.getrandbits(1))
        ops = random.choice(outs)
        S, P = c_key(ops, mode, E)
        m = mid[random.choice(dict(units)[ik])] if False else mid[fam_members[ik][random.randrange(16)] if ik in fam_members else ik]
        g = lookup(m, S, P); n += 1
        if g >= N: raw['index row beyond table'] += 1
        elif rows[order[g]]['mn'] != ik: raw['index row of another mnemonic'] += 1
        else: raw['index row of this mnemonic'] += 1
        fp += precise(ik, key, g)
    print('c) %s: %d invalid combinations, returned a form after the template check: %d   (raw index output: %s)' % (label, n, fp, dict(raw)))
iks = [ik for ik, _ in units]
def gen_random():
    ik = random.choice(iks); nops = random.randrange(5)
    k = [random.choice(atoms_pos[i][1:] or [0]) if i < nops else 0 for i in range(5)]
    mode = random.randrange(3)
    return ik, tuple(k) + (mode | random.getrandbits(1) << 2 | (random.random() < .2) << 3,)
def gen_nearmiss():
    ik, key = random.choice(allkeys); k = list(key); i = random.randrange(4)
    k[i] = random.choice(atoms_pos[i])
    return ik, tuple(k)
def gen_othermn():
    ik, key = random.choice(allkeys)
    return random.choice(iks), key
run_invalid(gen_random, 'random operand lists', 20000)
run_invalid(gen_nearmiss, 'valid list with one operand replaced', 20000)
run_invalid(gen_othermn, 'valid list of another mnemonic', 20000)

# ---------------------------------------------------------------- C: ordering conflicts
print('== C. row numbering')
segs = [rows[r]['seg'] for r in order]
runs = 1 + sum(1 for i in range(1, N) if segs[i] != segs[i - 1])
print('mnemonic-major order: %d rows, segment changes along the order %d; mnemonics spanning >1 segment %d; (mnemonic, segment) runs %d'
      % (N, runs, sum(1 for ik in bymn if len({rows[r]['seg'] for r in bymn[ik]}) > 1), sum(len({rows[r]['seg'] for r in v}) for v in bymn.values())))
nw = (N + 31) // 32
print('   compile-time dropping with interleaved segments: dropped-row bitmap %d + rank u16 per 32 rows %d = %d bytes, reduced builds only' % (nw * 4, nw * 2, nw * 6))
def dropped(seg, cfg): return bool((cfg & 1 and seg in (2, 3)) or (cfg & 2 and seg == 4) or (cfg & 4 and seg in (1, 3, 6)))
for cfg, nm in ((1, 'DZ_NO_VEX'), (2, 'DZ_NO_EVEX'), (4, 'DZ_NO_AMD'), (3, 'DZ_NO_VEX+DZ_NO_EVEX')):
    ch = lost = 0
    for ik, a in accept.items():
        for key, rc in a.items():
            if not realisable(key): continue
            best = min((c, r) for r, c in rc.items())[1]
            if dropped(rows[best]['seg'], cfg):
                if any(not dropped(rows[r]['seg'], cfg) for r in rc): ch += 1
                else: lost += 1
    print('   %-22s keys whose best row is compiled out: %d have another compiled-in row (index answer would have to change), %d have none' % (nm, ch, lost))
grp = collections.defaultdict(lambda: collections.defaultdict(set))
for r in rows:
    if r['reg'] is not None: grp[(r['space'], r['map'], r['opcode'])][r['key'][4]].add((r['reg'], r['mn']))
cells = len(grp); blocks = sum(len(v) for v in grp.values())
dig_cell = sum(len({d for v in g.values() for d, _ in v}) for g in grp.values())
dig_blk = sum(len({d for d, _ in v}) for g in grp.values() for v in g.values())
multi = sum(1 for g in grp.values() for v in g.values() if len({m for _, m in v}) > 1)
regrows = sum(1 for r in rows if r['reg'] is not None)
print('/digit rows: %d rows in %d opcode cells (%d cell x prefix blocks); blocks holding more than one mnemonic: %d' % (regrows, cells, blocks, multi))
print('   aligned-8 padding rows (lower bound): %d per cell, %d per (cell, prefix) block' % (cells * 8 - dig_cell, blocks * 8 - dig_blk))
print('   decoder-side fix: REG8 leaf loads an 8-entry row list: %d..%d blocks x 8 x 12 bits = %d..%d bytes, one extra load on /digit opcodes, no padding rows'
      % (cells, blocks, cells * 12, blocks * 12))
print('   encoder-side fix: row-id list per mnemonic position: %d x 12 bits = %d bytes' % (N, (N * 12 + 7) // 8))

# ---------------------------------------------------------------- emit C tables
def arr(ty, name, v, per=16, fmt='%d'):
    o = ['\t/* %s */ {' % name]
    for i in range(0, len(v), per): o.append('\t\t' + ','.join(fmt % x for x in v[i:i + per]) + ',')
    o.append('\t},')
    return o
L = ['/* generated by m2_index.py: scan-free encoder index, %d rows, %d mnemonic ids */' % (N, M - 1),
     '#define DZ__EIX_NROW %d' % N, '#define DZ__EIX_NMN %d' % M,
     'struct dz__eix {', '\tdz_u32 cm[%d], ca[%d];' % (len(cl), len(cl)), '\tdz_u32 sm[%d], sa[%d];' % (len(esm), len(esm)),
     '\tdz_u16 mn_blk[%d], cb[%d], gd[%d];' % (nblk, len(cl), len(egd)),
     '\tdz_u8 mn_off[%d], mn_cls[%d], t1[%d], sb[%d], t2[%d];' % (M, M, len(et1), len(esb), len(et2)), '};',
     'static const struct dz__eix dz__eix = {']
L += arr('u32', 'cm', ecm, 8, '0x%08xu') + arr('u32', 'ca', eca, 8, '0x%08xu') + arr('u32', 'sm', esm, 8, '0x%08xu') + arr('u32', 'sa', esa, 8, '0x%08xu')
L += arr('u16', 'mn_blk', mn_blk) + arr('u16', 'cb', ecb) + arr('u16', 'gd', egd)
L += arr('u8', 'mn_off', mn_off, 32) + arr('u8', 'mn_cls', mn_cls, 32) + arr('u8', 't1', et1, 32) + arr('u8', 'sb', esb, 32) + arr('u8', 't2', et2, 32)
L.append('};')
open(os.path.join(outdir, 'dz_encidx_tab.h'), 'w').write('\n'.join(L) + '\n')
sz = 4 * (2 * len(cl) + 2 * len(esm)) + 2 * (nblk + len(cl) + len(egd)) + M + M + len(et1) + len(esb) + len(et2)
print('== emitted %s: sizeof(struct dz__eix) should be %d (+ padding); %d test vectors' % (os.path.join(outdir, 'dz_encidx_tab.h'), sz, nvec))
pickle.dump(dict(order=order, mid=mid, N=N, M=M, cl=cl, shapes=shape_list, pairset=pairset, t1=et1, t2=et2), open(os.path.join(outdir, 'index.pickle'), 'wb'))
