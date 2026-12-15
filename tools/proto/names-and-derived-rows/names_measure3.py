# Bounded-depth parent trees inside a block (not a walk over entries: fixed depth, straight-line).
# python -I names_measure3.py ../data/mnemonics.txt
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv = sys.argv[:2]
import names_measure as M
text, N = M.text, M.N
def run(K, parent, label):
    r = []
    for i, t in enumerate(text):
        j = i % K
        if j == 0:
            r.append((0, t))
        else:
            p = text[i - j + parent(j)]
            sh = min(15, M.lcp(p, t))
            r.append((sh, t[sh:]))
    sf = [s for sh, s in r]
    nb = (N + K - 1) // K
    chars = sum(map(len, sf))
    for w, L in ((6, 4), (7, 4), (8, 4)):
        syms, segs = M.build_dict(sf, 1 << w, L)
        nc = sum(map(len, segs))
        blob = -(-nc * w // 8)
        tot = N + 2 * nb + blob + 4 * (1 << w)
        print('%s K%d w%d L%d: chars %d codes %d: hdr %d + base %d + blob %d + tok %d = %d ; max codes non-head %d head %d' % (
            label, K, w, L, chars, nc, N, 2 * nb, blob, 4 << w, tot,
            max(len(s) for i, s in enumerate(segs) if i % K), max(len(s) for i, s in enumerate(segs) if i % K == 0)))
run(8, lambda j: 0, 'depth1 (head)')
run(8, lambda j: 0 if j <= 4 else 4, 'depth2 (anchor at 4)')
run(8, lambda j: j & (j - 1), 'depth3 (clear low bit)')
run(16, lambda j: 0 if j % 4 == 0 else j & ~3, 'depth2 (anchors 4,8,12)')
run(16, lambda j: j & (j - 1), 'depth4 (clear low bit)')
run(8, lambda j: j - 1, 'chain (plan-like, walk)')
