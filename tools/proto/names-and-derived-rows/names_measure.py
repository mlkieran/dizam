# Measure mnemonic name storage schemes.  python -I names_measure.py ../data/mnemonics.txt
import sys, os, collections, math
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from namelist import build

raw, order, text = build(sys.argv[1])
N = len(text)
ALPHA = sorted(set(''.join(text)))
print('names (ids incl INVALID):', N, ' chars:', sum(map(len, text)), ' alphabet:', len(ALPHA))


def lcp(a, b):
    n = 0
    while n < len(a) and n < len(b) and a[n] == b[n]:
        n += 1
    return n


# ---------------------------------------------------------------- A. plain
plain = sum(len(t) + 1 for t in text) + 2 * N
print('\n[A] plain NUL-terminated + u16 offsets: blob %d + off %d = %d' % (
    sum(len(t) + 1 for t in text), 2 * N, plain))

# ---------------------------------------------------------------- B. plan front coding, checkpoint every 8
def plan_fc(K=8):
    recs = []          # (shared, suffix)
    for i, t in enumerate(text):
        sh = 0 if i % K == 0 else min(15, lcp(text[i - 1], t))
        recs.append((sh, t[sh:]))
    return recs

recs = plan_fc()
hdr_extra = sum(1 for sh, s in recs if len(s) >= 15)
sfx = sum(len(s) for sh, s in recs)
ncp = (N + 7) // 8
b_bytes = N + hdr_extra + sfx + 2 * ncp
print('[B] plan front coding, cp/8: hdr %d (+%d ext) + suffix chars %d + cp %d = %d ; worst walk 7 steps' % (
    N, hdr_extra, sfx, 2 * ncp, b_bytes))

# ---------------------------------------------------------------- C. front coding + packed chars
def esc5_cost(strings):
    """5-bit codes: 26 letters + the 5 most frequent digits + 1 escape (escape + 5-bit = 2 codes)."""
    c = collections.Counter(''.join(strings))
    digs = sorted([k for k in c if k.isdigit()], key=lambda k: -c[k])
    direct = set(digs[:5])
    return sum(1 if (ch.isalpha() or ch in direct) else 2 for s in strings for ch in s), digs[:5]

def huff_bits(strings):
    c = collections.Counter(''.join(strings))
    import heapq
    h = [(v, i, k) for i, (k, v) in enumerate(c.items())]
    heapq.heapify(h)
    depth = collections.Counter()
    groups = {k: [k] for k in c}
    idc = len(h)
    while len(h) > 1:
        a = heapq.heappop(h); b = heapq.heappop(h)
        for k in groups[a[2]] + groups[b[2]]:
            depth[k] += 1
        nk = ('n', idc); idc += 1
        groups[nk] = groups[a[2]] + groups[b[2]]
        heapq.heappush(h, (a[0] + b[0], idc, nk))
    return sum(depth[k] * v for k, v in c.items()), max(depth.values())

sfxs = [s for sh, s in recs]
bits6 = 8 * (N + hdr_extra) + 6 * sfx
c5, direct = esc5_cost(sfxs)
bits5 = 8 * (N + hdr_extra) + 5 * c5
hb, hmax = huff_bits(sfxs)
bitsH = 8 * (N + hdr_extra) + hb
print('[C] 5-bit fixed is impossible: alphabet has %d symbols (%s)' % (len(ALPHA), ''.join(ALPHA)))
print('[C6] plan front coding + 6-bit chars  : %d bits = %d B + cp %d = %d' % (bits6, -(-bits6 // 8), 2 * ncp, -(-bits6 // 8) + 2 * ncp))
print('[C5] plan front coding + 5-bit+escape : %d codes, direct digits %s: %d B + cp %d = %d' % (
    c5, ''.join(direct), -(-bits5 // 8), 2 * ncp, -(-bits5 // 8) + 2 * ncp))
print('[CH] plan front coding + Huffman chars: %d B + cp %d = %d (+ decode table; max code len %d; needs per-code table decode)' % (
    -(-bitsH // 8), 2 * ncp, -(-bitsH // 8) + 2 * ncp, hmax))

# ---------------------------------------------------------------- D. tail merging
uniq = sorted(set(text), key=lambda s: s[::-1])
# a string that is a proper suffix of another unique string is free (NUL-terminated sharing)
kept = []
for i, s in enumerate(uniq):
    nxt = uniq[i + 1] if i + 1 < len(uniq) else None
    if nxt is not None and nxt.endswith(s):
        continue
    kept.append(s)
d_blob = sum(len(s) + 1 for s in kept)
print('\n[D1] tail merging (NUL strings, suffix sharing): blob %d + u16 off %d = %d  (%d of %d unique strings stored)' % (
    d_blob, 2 * N, d_blob + 2 * N, len(kept), len(uniq)))

def greedy_superstring(strs):
    strs = [s for s in set(strs) if s]
    strs = [s for s in strs if not any(s != t and s in t for t in strs)]
    # greedy merge by max overlap using suffix->prefix index
    alive = dict(enumerate(strs))
    import heapq
    def ov(a, b):
        m = min(len(a), len(b))
        for k in range(m, 0, -1):
            if a.endswith(b[:k]):
                return k
        return 0
    # prefix index
    changed = True
    while len(alive) > 1:
        best = (0, None, None)
        pre = collections.defaultdict(list)
        for j, b in alive.items():
            for k in range(1, len(b) + 1):
                pre[b[:k]].append(j)
        for i, a in alive.items():
            for k in range(min(len(a), 17), 0, -1):
                if k <= best[0]:
                    break
                c = [j for j in pre.get(a[-k:], ()) if j != i]
                if c:
                    best = (k, i, c[0])
                    break
        k, i, j = best
        if k == 0:
            break
        alive[i] = alive[i] + alive[j][k:]
        del alive[j]
    return ''.join(alive.values())

ss = greedy_superstring(text)
for t in text:
    assert t in ss
offbits = max(1, math.ceil(math.log2(len(ss))))
d2 = len(ss) + -(-N * (offbits + 5) // 8)
print('[D2] substring-of-superstring (greedy), (offset %d bits + length 5 bits) per name: blob %d + index %d = %d' % (
    offbits, len(ss), -(-N * (offbits + 5) // 8), d2))
print('     same with u16 offset + u8 length: %d' % (len(ss) + 3 * N))

# ---------------------------------------------------------------- E. O(1) head-relative front coding
def head_fc(K, clamp_sh=15):
    out = []
    for i, t in enumerate(text):
        if i % K == 0:
            out.append((0, t))
        else:
            sh = min(clamp_sh, lcp(text[i - i % K], t))
            out.append((sh, t[sh:]))
    return out

print()
for K in (4, 8, 16):
    r = head_fc(K)
    chars = sum(len(s) for sh, s in r)
    nb = (N + K - 1) // K
    mx = max(len(s) for i, (sh, s) in enumerate(r) if i % K)
    print('[E%d] head-relative front coding, block %d, raw chars: hdr %d + base %d + chars %d = %d ; max non-head suffix %d' % (
        K, K, N, 2 * nb, chars, N + 2 * nb + chars, mx))
    print('      with u8 per-name delta instead of length prefix-sum: +%d = %d' % (N, 2 * N + 2 * nb + chars))


# token dictionary over the suffix strings (flat n-grams, <= L chars, 2^w codes)
def tokenize(s, toks, L):
    """min-token segmentation by DP; returns list of tokens"""
    n = len(s)
    best = [0] + [10 ** 9] * n
    back = [0] * (n + 1)
    for i in range(1, n + 1):
        for l in range(1, min(L, i) + 1):
            if (l == 1 or s[i - l:i] in toks) and best[i - l] + 1 < best[i]:
                best[i] = best[i - l] + 1
                back[i] = l
    out = []
    i = n
    while i:
        out.append(s[i - back[i]:i]); i -= back[i]
    return out[::-1]


def build_dict(strings, ncodes, L):
    toks = set()
    lits = set(''.join(strings))
    budget = ncodes - len(lits)
    while True:
        segs = [tokenize(s, toks, L) for s in strings]
        used = collections.Counter(t for sg in segs for t in sg)
        # drop tokens that the optimal segmentation no longer uses much
        if len(toks) >= budget:
            break
        pairs = collections.Counter()
        for sg in segs:
            for k in (2, 3):
                for a in range(len(sg) - k + 1):
                    cand = ''.join(sg[a:a + k])
                    if len(cand) <= L and cand not in toks:
                        pairs[cand] += k - 1
        if not pairs:
            break
        add = budget - len(toks)
        step = max(1, min(add, len(toks) // 8 + 1))
        for cand, _ in pairs.most_common(step):
            toks.add(cand)
    # prune: replace least-used tokens while it helps (one refinement round)
    for _ in range(3):
        segs = [tokenize(s, toks, L) for s in strings]
        used = collections.Counter(t for sg in segs for t in sg if len(t) > 1)
        dead = [t for t in toks if used[t] <= 1]
        if not dead:
            break
        for t in dead:
            toks.discard(t)
        while len(toks) < budget:
            segs = [tokenize(s, toks, L) for s in strings]
            pairs = collections.Counter()
            for sg in segs:
                for k in (2, 3):
                    for a in range(len(sg) - k + 1):
                        cand = ''.join(sg[a:a + k])
                        if len(cand) <= L and cand not in toks:
                            pairs[cand] += k - 1
            if not pairs:
                break
            toks.add(pairs.most_common(1)[0][0])
    segs = [tokenize(s, toks, L) for s in strings]
    return sorted(lits) + sorted(toks), segs


if __name__ == '__main__':
    print()
    results = []
    for K in (4, 8, 16):
        r = head_fc(K)
        sf = [s for sh, s in r]
        nb = (N + K - 1) // K
        for w in (6, 7, 8):
            for L in (2, 3, 4):
                syms, segs = build_dict(sf, 1 << w, L)
                ncodes = sum(len(s) for s in segs)
                tokbytes = (2 if L == 2 else 4) * (1 << w)
                blob = -(-ncodes * w // 8)
                mxn = max(len(s) for i, s in enumerate(segs) if i % K)
                mxh = max(len(s) for i, s in enumerate(segs) if i % K == 0)
                tot = N + 2 * nb + blob + tokbytes
                results.append((tot, K, w, L))
                print('[E%d/w%d/L%d] hdr %d + base %d + codes %d (%d B) + tok %d = %d ; max codes non-head %d, head %d' % (
                    K, w, L, N, 2 * nb, ncodes, blob, tokbytes, tot, mxn, mxh))
    print('best:', sorted(results)[:5])
