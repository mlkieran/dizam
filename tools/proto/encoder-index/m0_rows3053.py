# Stage 1 (new): rows of the reused fold model names-and-derived-rows/rows.py (3,053 rows), written in the
# pickle format keys.py expects.  usage: python -I m0_rows3053.py out.pickle
import sys, os, pickle, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'names-and-derived-rows'))
import rows as RM
from namelist import fold_iclass
C = collections.Counter
def seg(p):
    amd = 'amd' in p['file'].lower()
    s = p['space']
    if s == 'legacy': return 1 if amd else 0
    if s == 'vex': return 3 if amd else 2
    if s == 'evex': return 4
    return 6
out = []; mixseg = 0; mixmode = C(); issues = C()
for k, g in RM.ROWS.items():
    segs = C(seg(p) for p in g)
    if len(segs) > 1: mixseg += 1
    p0 = g[0]
    out.append(dict(mn=k[3], fam=k[3].endswith('cc') and k[3] != p0['iclass'], pats=[p['id'] for p in g],
                    seg=segs.most_common(1)[0][0], space=p0['space'], map=p0['map'], opcode=k[2], reg=p0['reg'],
                    mods=sorted(set(p['mod'] or '-' for p in g)), key=k))
    # critical checks of the fold: things merged into one row that an encoder index would have to tell apart
    if len({p['rex2'] == 'required' for p in g}) > 1: issues['row mixes REX2-required and other patterns'] += 1
    if len({str(p['feature']) for p in g}) > 1: issues['row mixes feature switches'] += 1
    if len({p['enc_delete'] for p in g}) > 1: issues['row mixes ENCDELETE and encodable patterns'] += 1
    if all(p['enc_delete'] for p in g): issues['row is ENCDELETE only'] += 1
    if len({p['implicit_one'] for p in g}) > 1: issues['row mixes implicit-1 and other'] += 1
    if len({p['vsib'] is not None for p in g}) > 1: issues['row mixes VSIB and plain'] += 1
    if len({p['modrm'] for p in g}) > 1: issues['row mixes modrm/no modrm'] += 1
    if len({fold_iclass(p['iclass']) for p in g}) > 1 and not k[3].endswith('cc'): issues['row mixes mnemonics'] += 1
allm = sorted({fold_iclass(p['iclass']) for p in RM.P})
print('rows', len(out), 'mnemonic ids', len(allm), 'index keys (cc family = 1)', len({r['mn'] for r in out}))
print('rows per segment', sorted(C(r['seg'] for r in out).items()), 'rows mixing segments', mixseg)
print('fold issues:', dict(issues))
# duplicate rows that differ only by pp (the 28 "66" rows PLAN mentions)
d = collections.defaultdict(list)
for r in out:
    k = r['key']; d[k[:4] + k[5:]].append(k[4])
print('row keys equal except pp:', sum(1 for v in d.values() if len(v) > 1), C(tuple(sorted(map(str, v))) for v in d.values() if len(v) > 1).most_common(8))
pickle.dump(dict(rows=out, mnems=allm), open(sys.argv[1], 'wb'))
