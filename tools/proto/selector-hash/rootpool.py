# rootpool.py - root[] compression as in m2.py: 8-entry blocks, distinct blocks greedily overlapped into one pool.
def place(blocks):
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
def pool_size(grid, B=8):
    blocks = {}
    for g in grid:
        for i in range(0, 256, B):
            blocks.setdefault(tuple(g[i:i + B]), len(blocks))
    return place(blocks.keys()), len(blocks)
