# Variants of the O(1) scheme with 4-bit length nibbles and a per-block prefix.
# python -I names_measure2.py ../data/mnemonics.txt
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.argv = sys.argv[:2]
import names_measure as M
text, N = M.text, M.N

def block_prefix(K, clamp, flags):
    """returns list of (shared, suffix) and per-block plen"""
    out = []
    for b in range(0, N, K):
        blk = text[b:b + K]
        head = blk[0]
        best = None
        for p in range(0, min(clamp, len(head)) + 1):
            cost = len(head)
            ok = True
            for t in blk[1:]:
                if t[:p] == head[:p]:
                    cost += len(t) - p
                elif flags:
                    cost += len(t)
                else:
                    ok = False
            if ok and (best is None or cost < best[0]):
                best = (cost, p)
        p = best[1]
        out.append((0, head))
        for t in blk[1:]:
            if t[:p] == head[:p]:
                out.append((p, t[p:]))
            else:
                out.append((0, t))
    return out

res = []
for K in (4, 8):
    for clamp in (7, 15):
        for flags in (0, 1):
            r = block_prefix(K, clamp, flags)
            sf = [s for sh, s in r]
            nb = (N + K - 1) // K
            chars = sum(map(len, sf))
            for w in (6, 7, 8):
                for L in (2, 4):
                    syms, segs = M.build_dict(sf, 1 << w, L)
                    nc = sum(len(s) for s in segs)
                    mx = max(len(s) for s in segs)
                    tok = (2 if L == 2 else 4) * (1 << w)
                    lens = -(-N // 2)
                    base = 2 * nb
                    extra = (nb if flags else 0) + (-(-nb // 2) if clamp == 15 else 0)
                    blob = -(-nc * w // 8)
                    tot = lens + base + extra + blob + tok
                    res.append((tot, K, clamp, flags, w, L, mx))
                    print('K%d clamp%d flags%d w%d L%d: chars %d codes %d; lens %d + base %d + extra %d + blob %d + tok %d = %d ; max codes/name %d' % (
                        K, clamp, flags, w, L, chars, nc, lens, base, extra, blob, tok, tot, mx))
print('best', sorted(res)[:6])
