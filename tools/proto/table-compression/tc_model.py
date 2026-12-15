# tc_model.py - fold XED patterns into dizam rows (PLAN section 6) and build the
# decode-side table model.  Run:  python -I tc_model.py <patterns.json> <out.pickle>
# Reads the dataset as data only.  Standard library only.
import json, sys, re, pickle, collections, itertools

CC = ['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','P','NP','L','NL','LE','NLE']
CC_RE = re.compile(r'^(J|SET|CMOV|CCMP|CTEST|CFCMOV)(O|NO|B|NB|Z|NZ|BE|NBE|S|NS|P|NP|L|NL|LE|NLE|T|F)$')
REG_RE = re.compile(r'^(.*?)(_R3|_B3|_N3|_R|_B|_N|_SB|_SE)?(_NORSP|_ALIGN2)?$')
XT_BITS = re.compile(r'(\d+)$')

FOLDS = ['lockrep', 'cc', 'mod', 'vl', 'wosz', 'ndnf', 'brc']

def iclass_norm(ic, folds):
    cc = None
    n = ic
    if 'lockrep' in folds:
        if n.endswith('_LOCK'):
            n = n[:-5]
        for pre in ('REPNE_', 'REPE_', 'REP_'):
            if n.startswith(pre):
                n = n[len(pre):]
                break
    if 'cc' in folds:
        m = CC_RE.match(n)
        if m and not (m.group(1) == 'J' and m.group(2) in ('T', 'F')):
            cc = m.group(2)
            n = m.group(1) + 'cc'
    return n, cc

def reg_class(nt):
    if nt in ('MASK1',):
        return 'K'
    if nt == 'MASKNOT0':
        return 'KNOT0'
    m = REG_RE.match(nt)
    c = m.group(1) + (m.group(3) or '')
    if c.startswith('VGPR'):
        c = c[1:]
    if c == 'MASK':
        c = 'K'
    return c

VEC_BITS = {'XMM': 128, 'YMM': 256, 'ZMM': 512}

def slot_of(p, o, widths):
    """-> (src, rw, kind, typ)   typ is per-pattern; merged later"""
    k = o['kind']
    w = o.get('width') or o.get('width_implied')
    wb = tuple(widths[w]['bits']) if w in widths else None
    if wb == (0, 0, 0) or wb is None:
        wb = w
    if k == 'reg':
        src = o['reg_src']
        cls = reg_class(o['reg_nt'])
        if src == 'fixed':
            return ('F:' + o['reg_nt'], o['rw'], 'reg', ('fx',))
        s = {'modrm.reg': 'R', 'modrm.rm': 'M', 'vvvv': 'V', 'evex.aaa': 'K',
             'imm8.high4': 'IS4', 'opcode.low3': 'O'}[src]
        return (s, o['rw'], 'reg', ('r', cls))
    if k == 'reg_fixed':
        return ('F:' + o['reg'], o['rw'], 'reg', ('fx',))
    if k == 'mem':
        eb = None
        if 'TXT=BCASTSTR' in o['mods']:
            xt = o.get('xtype') or ''
            m = XT_BITS.search(xt)
            eb = int(m.group(1)) if m else xt
        src = 'M' if p['modrm'] else 'MOFFS'
        return (src, o['rw'], 'mem', ('m', wb, eb))
    if k == 'agen':
        return ('M', o['rw'], 'mem', ('agen',))
    if k == 'imm':
        if o['vis'] == 'IMPL':
            return ('ONE', o['rw'], 'imm', ('one',))
        return ('I' + o['name'][-1], o['rw'], 'imm', ('i', wb))
    if k == 'relbr':
        return ('REL', o['rw'], 'rel', ('rel', wb))
    if k == 'absbr':
        return ('ABS', o['rw'], 'rel', ('abs', wb))
    if k == 'farptr':
        return ('FAR', o['rw'], 'far', ('far', wb))
    raise ValueError(k)

DIMS = ('mode', 'osz', 'w', 'vl', 'pp', 'nd', 'nf', 'rep', 'lock', 'b', 'mod', 'easz')

def vkey(p):
    return (p['mode'], p['osz66'], p['w'], p['vl'] or p['vl_fix_round'],
            p['vex_pp'], p['nd'], p['nf'], p['rep'], p['lock'] == 'required',
            p['evex_b'], p['mod'], p['easz'])

def canon(items):
    """items: list of (vkey, value).  Drop every variant dim the value does not
    depend on.  -> value, or ('map', dims, frozenset((key, value)))"""
    vals = set(v for _, v in items)
    if len(vals) == 1:
        return next(iter(vals))
    keep = list(range(len(DIMS)))
    for d in list(range(len(DIMS))):
        trial = [k for k in keep if k != d]
        m = {}
        ok = True
        for vk, v in items:
            kk = tuple(vk[i] for i in trial)
            if m.setdefault(kk, v) != v:
                ok = False
                break
        if ok:
            keep = trial
    m = set()
    for vk, v in items:
        m.add((tuple(vk[i] for i in keep), v))
    return ('map', tuple(DIMS[i] for i in keep), frozenset(m))

def is_conflict(items):
    m = {}
    for vk, v in items:
        if m.setdefault(vk, v) != v:
            return True
    return False

def vec_ratio(typ, vl):
    """express a slot type relative to the vector length, if it has one"""
    if vl is None:
        return typ
    if typ[0] == 'r' and typ[1] in VEC_BITS:
        b = VEC_BITS[typ[1]]
        return ('rv', vl // b if vl >= b else -(b // vl))
    if typ[0] == 'm' and isinstance(typ[1], tuple) and typ[1][0] == typ[1][2] and typ[1][0]:
        b = typ[1][0]
        if b >= 64 and vl % b == 0 or b > vl:
            return ('mv', vl // b if vl >= b else -(b // vl), typ[2])
    if typ[0] == 'm' and typ[1] in ('vv', 'zv'):
        return ('mv', 1, typ[2])
    return typ

def norm_flags(p, folds, cc):
    if cc is not None:
        return 'CC'
    return p['flags']

ATTR_KEEP = ('AMDONLY', 'UNDOCUMENTED', 'RING0', 'PROTECTED_MODE', 'HLE_ACQ_ABLE',
             'HLE_REL_ABLE', 'MPX_PREFIX_ABLE', 'NOP', 'INDIRECT_BRANCH', 'FAR_XFER',
             'NO_RIP_REL', 'NO_SRC_DEST_MATCH', 'NO_REG_MATCH', 'GATHER', 'SCATTER',
             'MASK_AS_CONTROL', 'KMASK', 'X87_NOWAIT', 'NOTSX', 'NOTSX_COND')
ATTR_DROP_ALL = re.compile(r'^(DISP8_|MEMORY_FAULT_SUPPRESSION|REQUIRES_ALIGNMENT|NONTEMPORAL|'
                           r'SPECIAL_AGEN_REQUIRED|FIXED_BASE|LOCKED|LOCKABLE|APX_N|MASKOP_EVEX|'
                           r'BROADCAST_ENABLED|REP$|IMPLICIT_ONE|BYTEOP|MULTI)')

def build_rows(P, widths, folds):
    folds = set(folds)
    groups = collections.OrderedDict()
    for p in P:
        icn, cc = iclass_norm(p['iclass'], folds)
        opn = p['opcode']
        scc = p['scc']
        if cc is not None:
            if scc is None:
                opn &= ~15
            scc = None
        ops = [o for o in p['operands'] if o['vis'] in ('EXPL', 'IMPL')]
        impl = tuple(sorted((o['name'][:3] if o['kind'] != 'reg' else 'REG', o['kind'],
                             o.get('reg') or o.get('reg_nt') or '', o['rw'], o.get('width') or '')
                            for o in p['operands'] if o['vis'] not in ('EXPL', 'IMPL')
                            and o['kind'] != 'field'))
        sl = [slot_of(p, o, widths) for o in ops]
        rc = frozenset(m for o in ops for m in o['mods'] if m in ('TXT=ROUNDC', 'TXT=SAESTR'))
        zero = any('TXT=ZEROSTR' in o['mods'] for o in ops)
        nd1 = False
        if 'ndnf' in folds and p['nd'] == 1 and len(sl) >= 2 and sl[0][0] == 'V' and sl[0][1] == 'w':
            # ND=1: the new destination is vvvv; the rest is the ND=0 list with a read-only first source
            dst = sl[0]
            rest = sl[1:]
            if rest[0][1] == 'r':
                rest[0] = (rest[0][0], 'rw', rest[0][2], rest[0][3])
                sl = rest
                nd1 = True
        key = [p['space'], p['map'], opn, p['srm'],
               icn, p['reg'], tuple(p['reg_range'] or ()), p['rm'],
               tuple(sorted(p['feature'].items())),
               p['apx_nt'], p['category'], p['extension'], p['cpl'], scc,
               tuple((s[0], s[1]) for s in sl), p['imm'] == 'imm8_is4']
        if 'lockrep' not in folds:
            key += [p['rep'], p['lock']]
        if 'mod' not in folds:
            key += [p['mod'], p['mod_exact']]
        if 'vl' not in folds:
            key += [p['vl'], p['vl_fix_round'], p['isa_set']]
        if 'wosz' not in folds:
            key += [p['w'], p['osz66'], p['mode'], p['vex_pp'], p['imm'], tuple(p['osz_nts']),
                    p['rex2'], p['easz'], impl, tuple(s[3] for s in sl)]
        if 'ndnf' not in folds:
            key += [p['nd'], p['nf'], p['flags']]
        if 'brc' not in folds:
            key += [p['evex_b'], p['rounding'], p['sae'], rc]
        groups.setdefault(tuple(key), []).append((p, sl, impl, rc, zero, nd1, cc, icn))
    rows = []
    nconf = 0
    conf_samples = []
    for key, mem in groups.items():
        p0 = mem[0][0]
        icn = mem[0][7]
        ccfold = mem[0][6] is not None
        nsl = len(mem[0][1])
        # ---- template: per slot (src, rw, canonical type) ----
        tpl = []
        for i in range(nsl):
            src, rw = mem[0][1][i][0], mem[0][1][i][1]
            ra, rr, ma, mr = [], [], [], []
            for (p, sl, *_r) in mem:
                t = sl[i][3]
                vk = vkey(p)
                vl = p['vl'] or p['vl_fix_round']
                if sl[i][2] == 'mem':
                    ma.append((vk, t)); mr.append((vk, vec_ratio(t, vl)))
                else:
                    ra.append((vk, t)); rr.append((vk, vec_ratio(t, vl)))
            def pick(a, r):
                if not a:
                    return None
                ca, cr = canon(a), canon(r)
                if not (isinstance(ca, tuple) and ca and ca[0] == 'map'):
                    return ca
                if not (isinstance(cr, tuple) and cr and cr[0] == 'map'):
                    return cr
                return cr if len(cr[2]) <= len(ca[2]) else ca
            for lst in (ra, ma):
                if is_conflict(lst):
                    nconf += 1
                    if len(conf_samples) < 30:
                        conf_samples.append((icn, p0['space'], p0['map'], p0['opcode_hex'], 'slot', i))
            tpl.append((src, rw, pick(ra, rr), pick(ma, mr)))
        tpl = tuple(tpl)
        def prop(f, name=None):
            items = [(vkey(m[0]), f(m)) for m in mem]
            if is_conflict(items):
                nonlocal nconf
                nconf += 1
                if len(conf_samples) < 30:
                    conf_samples.append((icn, p0['space'], p0['map'], p0['opcode_hex'], name))
            return canon(items)
        # ---- descriptor (everything dsc[] holds except the mnemonic) ----
        evk = 0
        if p0['space'] == 'evex':
            if p0['apx_nt'] == 'EVAPX_SCC_DFV':
                evk = 4
            elif p0['apx_nt'] == 'EVAPX':
                evk = 5 if icn in ('PUSH2', 'POP2', 'PUSH2P', 'POP2P') else (3 if p0['map'] == 4 else 2)
            else:
                evk = 1
        mems = [m[0] for m in mem if m[0]['mod'] == 'mem']
        d8 = frozenset((p['disp8_tuple'], p['disp8_esize_bits']) for p in mems if p['disp8_tuple'])
        if len(d8) > 1:
            d8 = canon([(vkey(p), (p['disp8_tuple'], p['disp8_esize_bits'])) for p in mems])
        elif d8:
            d8 = next(iter(d8))
        else:
            d8 = None
        has_m = any(s[0] == 'M' for s in tpl)
        dsc = (ccfold,
               prop(lambda m: tuple(m[0]['osz_nts']), 'osz_nts'),
               evk, d8,
               prop(lambda m: m[0]['imm'], 'imm'),
               any(p['vsib'] for p in mems),
               any(m[0]['mod'] == 'any' for m in mem),
               bool(p0['modrm'] and not has_m and p0['rm'] is None),
               p0['imm'] == 'imm8_is4',
               bool(p0['modrm']))
        # ---- attribute record ----
        flags = prop(lambda m: norm_flags(m[0], folds, m[6]), 'flags')
        implc = prop(lambda m: m[2], 'impl')
        isa = prop(lambda m: m[0]['isa_set'], 'isa')
        pfxacc = frozenset((p['osz66'], p['rep'], tuple(p['rep_not'] or ()), p['vex_pp'],
                            p['lock'] == 'required') for p, *_ in mem)
        caps = (frozenset(x for m in mem for x in m[3]),            # RC / SAE
                any(m[4] for m in mem),                              # zeroing
                any(m[0]['has_broadcast'] for m in mem),
                frozenset(m[0]['nd'] for m in mem), frozenset(m[0]['nf'] for m in mem),
                frozenset(m[0]['evex_aaa'] for m in mem),
                frozenset(m[0]['evex_z'] for m in mem),
                frozenset(m[0]['vl'] or m[0]['vl_fix_round'] for m in mem),
                frozenset(m[0]['w'] for m in mem),
                any(m[0]['vvvv_1111'] for m in mem), any(m[0]['evex_vprime_1'] for m in mem),
                frozenset(m[0]['mod'] for m in mem))
        attr_min = (isa, p0['category'], p0['cpl'],
                    frozenset(x for m in mem for x in m[0]['modes']),
                    flags, pfxacc,
                    frozenset(x for m in mem for x in m[0]['misc_nts']),
                    prop(lambda m: m[0]['rex2'], 'rex2'),
                    frozenset(m[0]['easz'] for m in mem),
                    caps, implc,
                    frozenset(a for m in mem for a in m[0]['attributes'] if a in ATTR_KEEP))
        attr_all = attr_min + (frozenset(a for m in mem for a in m[0]['attributes']
                                         if not ATTR_DROP_ALL.match(a)),
                               frozenset(m[0]['exceptions'] for m in mem))
        rows.append({'id': len(rows), 'key': key, 'pats': [m[0]['id'] for m in mem],
                     'space': p0['space'], 'map': p0['map'], 'mnem': icn, 'cc': ccfold,
                     'tpl': tpl, 'dsc': dsc, 'attr': attr_min, 'attr_all': attr_all,
                     'flags': flags, 'impl': implc})
    return rows, nconf, conf_samples

# --------------------------------------------------------------------------
# selector model
FEATS = ['CET', 'CLDEMOTE', 'IBHF', 'LZCNT', 'TZCNT', 'MPXMODE', 'MODEP5', 'MODE_SHORT_UD0',
         'P4', 'PREFETCHIT', 'PREFETCHRST', 'WBNOINVD']
# dims: 0 mod3, 1 reg, 2 rm, 3 LL, 4 b, 5 nd, 6 nf, 7 z, 8 aaanz, 9 rex2, 10 anyb, 11 easz, 12.. feats
ND_BASE = 12

def cube_of(p):
    legacy = p['space'] == 'legacy'
    atoms = set()
    for mode in p['modes']:
        ws = [0, 1] if p['w'] is None else [p['w']]
        if legacy and mode != 64:
            ws = [w for w in ws if w == 0]
        if legacy:
            pf = [(o, r) for o in (0, 1) for r in (0, 2, 3)
                  if (p['osz66'] is None or p['osz66'] == o)
                  and (p['rep'] is None or p['rep'] == r)
                  and (not p['rep_not'] or r not in p['rep_not'])]
        else:
            pf = [0, 1, 2, 3] if p['vex_pp'] is None else [p['vex_pp']]
        for w in ws:
            for f in pf:
                atoms.add((mode, f, w))
    full2 = frozenset((0, 1))
    def b(v):
        return full2 if v is None else frozenset((v,))
    mod3 = {'mem': frozenset((0,)), 'reg': frozenset((1,))}.get(p['mod'], full2)
    if p['reg'] is not None:
        reg = frozenset((p['reg'],))
    elif p['reg_range']:
        reg = frozenset(range(p['reg_range'][0], p['reg_range'][1] + 1))
    else:
        reg = frozenset(range(8))
    rm = frozenset(range(8)) if p['rm'] is None else frozenset((p['rm'],))
    ll = frozenset(range(4)) if p['vl'] is None else frozenset(({128: 0, 256: 1, 512: 2}[p['vl']],))
    aa = full2
    if p['evex_aaa'] == 0 and p['apx_nt'] is None:
        aa = frozenset((0,))
    if any(o.get('reg_nt') == 'MASKNOT0' for o in p['operands']):
        aa = frozenset((1,))
    rex2 = {'required': frozenset((1,)), 'absent': frozenset((0,)),
            'forbidden': frozenset((0,))}.get(p['rex2'], full2)
    rb = p['rex_bits']
    anyb = full2
    if rb.get('REXB') == 1 or rb.get('REXB4') == 1:
        anyb = frozenset((1,))
    elif rb.get('REXB') == 0 and rb.get('REXB4') == 0:
        anyb = frozenset((0,))
    ez = {'16': (16,), '32': (32,), '64': (64,), 'not16': (32, 64)}.get(p['easz'], (16, 32, 64))
    dims = [mod3, reg, rm, ll, b(p['evex_b']), b(p['nd']), b(p['nf']), b(p['evex_z']), aa, rex2,
            anyb, frozenset(ez)]
    for f in FEATS:
        dims.append(b(p['feature'].get(f)))
    return (frozenset(atoms), tuple(dims))

def a_pp_legacy(a):
    o, r = a[1]
    return 2 if r == 3 else 3 if r == 2 else o
def a_pp(a):
    return a[1] if not isinstance(a[1], tuple) else a_pp_legacy(a)
def a_mode(a):
    return {16: 0, 32: 1, 64: 2}[a[0]]
def a_w(a):
    return a[2]
def a_osz(a):
    o = a[1][0] if isinstance(a[1], tuple) else int(a[1] == 1)
    if a[0] == 64:
        return 2 if a[2] else (0 if o else 1)
    return (0 if o else 1) if a[0] == 32 else (1 if o else 0)

# kind: (name, entries, atomfn or None, [(dim, shift)])
KINDS = [
    ('pp', 4, a_pp, []),
    ('modreg', 16, None, [(0, 3), (1, 0)]),
    ('rm', 8, None, [(2, 0)]),
    ('W_LL', 8, a_w, [(3, 1)]),
    ('mode', 4, a_mode, []),
    ('osz', 4, a_osz, []),
    ('asz', 4, None, [(11, 0)]),
    ('LL', 4, None, [(3, 0)]),
    ('W', 4, a_w, []),
    ('k10', 16, None, [(0, 0), (10, 1), (9, 2)]),
    ('k11', 16, None, [(5, 0), (6, 1), (8, 2), (7, 3)]),
    ('b', 8, None, [(4, 0)]),
    ('reg', 8, None, [(1, 0)]),
    ('mod3', 4, None, [(0, 0)]),
] + [('feat:' + f, 4, None, [(ND_BASE + i, 0)]) for i, f in enumerate(FEATS)]

def split(items, kind):
    name, ent, afn, comps = kind
    out = {}
    for row, (atoms, dims) in items:
        if afn:
            by = {}
            for a in atoms:
                by.setdefault(afn(a), set()).add(a)
            avals = [(v, frozenset(s)) for v, s in by.items()]
        else:
            avals = [(0, atoms)]
        dvals = []
        for d, sh in comps:
            vs = dims[d]
            if d == 11:
                dvals.append([(d, v, {16: 0, 32: 1, 64: 2}[v] << sh) for v in vs])
            else:
                dvals.append([(d, v, v << sh) for v in vs])
        for av, aset in avals:
            for combo in itertools.product(*dvals):
                val = av
                nd = list(dims)
                for d, v, sv in combo:
                    val |= sv
                    nd[d] = frozenset((v,))
                out.setdefault(val, []).append((row, (aset, tuple(nd))))
    return out

def volume(c):
    v = len(c[0])
    for d in c[1]:
        v *= len(d)
    return v

class Tree:
    def __init__(self):
        self.memo = {}
        self.nodes = {}      # (kindname, children tuple) -> id
        self.node_list = []
        self.ambig = 0
        self.ambig_samples = []
        self.depth_hist = collections.Counter()

    def build(self, items):
        key = frozenset(items)
        if key in self.memo:
            return self.memo[key]
        rows = set(r for r, _ in items)
        if len(rows) == 0:
            res = ('E',)
        elif len(rows) == 1:
            res = ('L', next(iter(rows)))
        else:
            best = None
            for kind in KINDS:
                ch = split(items, kind)
                rs = [set(r for r, _ in v) for v in ch.values()]
                if not any(len(x) < len(rows) for x in rs) and len(ch) >= 1:
                    # no child strictly smaller in rows -> no progress
                    continue
                score = (max(len(x) for x in rs), sum(len(x) for x in rs), kind[1])
                if best is None or score < best[0]:
                    best = (score, kind, ch)
            if best is None:
                # indistinguishable by any key: most specific pattern wins (XED rule)
                self.ambig += 1
                r = min(items, key=lambda it: (volume(it[1]), it[0]))[0]
                if len(self.ambig_samples) < 40:
                    self.ambig_samples.append(sorted(rows))
                res = ('L', r)
            else:
                _, kind, ch = best
                kids = tuple(self.build(ch[v]) if v in ch else ('E',) for v in range(kind[1]))
                nk = (kind[0], kids)
                if nk not in self.nodes:
                    self.nodes[nk] = len(self.node_list)
                    self.node_list.append((kind[0], kind[1], kids))
                res = ('N', self.nodes[nk])
        self.memo[key] = res
        return res

    def depth(self, t):
        if t[0] != 'N':
            return 0
        return 1 + max(self.depth(k) for k in self.node_list[t[1]][2])

def main():
    src, out = sys.argv[1], sys.argv[2]
    d = json.load(open(src))
    P = d['patterns']
    W = d['widths']
    print('patterns', len(P))
    # ---- staged fold counts ----
    stage = []
    print('leave-one-out: row count if one fold is NOT applied')
    r0, _, _ = build_rows(P, W, [])
    print('  no folds at all'.ljust(34), len(r0))
    for f in FOLDS:
        r, nc, cs = build_rows(P, W, [x for x in FOLDS if x != f])
        stage.append((f, len(r)))
        print(('  all folds except ' + f).ljust(34), len(r))
    rows, nconf, cs = build_rows(P, W, FOLDS)
    print('rows', len(rows), 'conflict props', nconf)
    for c in cs[:30]:
        print('   conflict', c)
    by_space = collections.Counter(r['space'] for r in rows)
    print('rows per space', dict(by_space))
    print('rows per (space,map)', sorted(collections.Counter((r['space'], r['map']) for r in rows).items()))
    print('distinct mnemonics after fold', len(set(r['mnem'] for r in rows)),
          'cc-folded rows', sum(r['cc'] for r in rows))
    # ---- cells and selector trees ----
    pid2row = {}
    for r in rows:
        for pid in r['pats']:
            pid2row[pid] = r['id']
    cells = collections.defaultdict(list)
    for p in P:
        ops = [p['opcode']]
        if p['srm']:
            if p['srm_fixed'] is not None:
                ops = [p['opcode'] | p['srm_fixed']]
            else:
                ops = [p['opcode'] | i for i in range(8) if not p['srm_not'] or i not in p['srm_not']]
        c = cube_of(p)
        for o in ops:
            cells[(p['space'], p['map'], o)].append((pid2row[p['id']], c))
    T = Tree()
    root = {}
    for k in sorted(cells):
        root[k] = T.build(cells[k])
    print('populated cells', len(cells), 'root rows', len(set(k[:2] for k in cells)))
    print('selector nodes', len(T.node_list), 'entries', sum(n[1] for n in T.node_list),
          'ambiguous (specificity) leaves', T.ambig)
    print('node kinds', collections.Counter(n[0] for n in T.node_list).most_common())
    dh = collections.Counter(T.depth(v) for v in root.values())
    print('cell depth histogram', sorted(dh.items()))
    for s in T.ambig_samples[:40]:
        print('   ambig', [(rows[r]['mnem'], rows[r]['space'], rows[r]['map']) for r in s])
    pickle.dump({'rows': rows, 'root': root, 'nodes': T.node_list, 'stage': stage,
                 'cells': {k: sorted(set(r for r, _ in v)) for k, v in cells.items()}},
                open(out, 'wb'))

if __name__ == '__main__':
    main()
