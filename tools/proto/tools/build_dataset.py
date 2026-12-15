# Stage 2: normalise every XED PATTERN line to a flat record and write patterns.json / mnemonics.txt.
# Usage: python -I build_dataset.py <xed_root> <out_dir>
# Standard library only. Reads XED text files as data; executes nothing from the XED tree.
import os, re, sys, json, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import xedparse

OSZ_NTS = {'DF64', 'FORCE64', 'IMMUNE66', 'IGNORE66', 'REFINING66', 'CR_WIDTH', 'IMMUNE66_LOOP64', 'IMMUNE_REXW'}
IMM_NTS = {'UIMM8', 'UIMM8_1', 'SIMM8', 'SIMMz', 'UIMM16', 'UIMM32', 'UIMMv', 'SE_IMM8',
           'BRDISP8', 'BRDISP32', 'BRDISP64', 'BRDISPz', 'MEMDISPv'}
VSIB_NTS = {'VMODRM_XMM': 'xmm', 'VMODRM_YMM': 'ymm', 'UISA_VMODRM_XMM': 'xmm', 'UISA_VMODRM_YMM': 'ymm',
            'UISA_VMODRM_ZMM': 'zmm'}
MISC_NTS = {'BRANCH_HINT', 'CET_NO_TRACK', 'OVERRIDE_SEG0', 'OVERRIDE_SEG1', 'REMOVE_SEGMENT'}
FEATURE_FIELDS = ['CET', 'CLDEMOTE', 'IBHF', 'LZCNT', 'TZCNT', 'MPXMODE', 'MODEP5', 'MODE_SHORT_UD0', 'P4',
                  'PREFETCHIT', 'PREFETCHRST', 'WBNOINVD']
IMM_KIND = {  # sorted tuple of immediate NTs in the pattern -> immediate kind
    (): 'none',
    ('UIMM8',): 'imm8', ('SIMM8',): 'simm8', ('SE_IMM8',): 'imm8_is4',
    ('UIMM16',): 'imm16', ('UIMM32',): 'imm32', ('SIMMz',): 'simmz', ('UIMMv',): 'immv',
    ('UIMM16', 'UIMM8_1'): 'imm16_imm8', ('UIMM8', 'UIMM8_1'): 'imm8_imm8',
    ('SE_IMM8', 'UIMM8_1'): 'imm8_is4_imm8',
    ('BRDISP8',): 'rel8', ('BRDISPz',): 'relz', ('BRDISP32',): 'rel32', ('BRDISP64',): 'abs64',
    ('MEMDISPv',): 'moffs', ('BRDISPz', 'UIMM16'): 'farptr',
}
VIS = {'EXPL', 'IMPL', 'SUPP', 'ECOND'}


def num(s):
    s = s.replace('_', '')
    if s.startswith('0b'):
        return int(s[2:], 2)
    if s.startswith('0x'):
        return int(s, 16)
    return int(s)


def clean_lines(f):
    for line in open(f, encoding='utf-8', errors='replace'):
        line = re.sub(r'#.*$', '', line).strip()
        if line:
            yield line


def load_widths(files):
    w = {}
    for f in files:
        for line in clean_lines(f):
            p = line.split()
            code, xt, vals = p[0], p[1], p[2:]
            vals = [int(v[:-4]) if v.endswith('bits') else int(v) * 8 for v in vals]
            if len(vals) == 1:
                vals = vals * 3
            w[code] = {'xtype': xt, 'bits': vals}   # bits at EOSZ 16, 32, 64
    return w


def load_xtypes(files):
    return {line.split()[0] for f in files for line in clean_lines(f)}


def load_field_vis(files):
    d = {}
    m = {'EXPLICIT': 'EXPL', 'SUPPRESSED': 'SUPP', 'IMPLICIT': 'IMPL', 'ECOND': 'ECOND'}
    for f in files:
        for line in clean_lines(f):
            p = line.split()
            if len(p) >= 5 and p[1] == 'SCALAR':
                d[p[0]] = m.get(p[4], p[4])
    return d


def load_extra_widths(files):
    nt = {}
    reg = {}
    for f in files:
        for line in clean_lines(f):
            p = line.split()
            if len(p) == 3 and p[0] == 'nt':
                nt[p[1]] = p[2]
            if len(p) == 3 and p[0] == 'reg':
                reg[p[1]] = p[2]
    return nt, reg


REG_SRC = [  # derived from the register-lookup NT name: which encoding field selects the register
    (r'^(MASK1|MASKNOT0)$', 'evex.aaa'),
    (r'_SB$', 'opcode.low3'), (r'_SE$', 'imm8.high4'),
    (r'_R3?$', 'modrm.reg'), (r'^(SEG|SEG_MOV)$', 'modrm.reg'),
    (r'_B3?(_NORSP|_ALIGN2)?$', 'modrm.rm'), (r'^X87$', 'modrm.rm'),
    (r'_N3?(_NORSP)?$', 'vvvv'),
    (r'^(O[re][A-Z]{2}|Ar[A-Z]{2}|rIP)$', 'fixed'),
]


def reg_source(nt):
    for rx, src in REG_SRC:
        if re.search(rx, nt):
            return src
    return 'unknown'


def parse_operand(s, ctx):
    ch = s.split(':')
    a = ch[0]
    o = collections.OrderedDict()
    o['idx'] = 0
    o['raw'] = s
    o['name'] = None
    o['kind'] = None
    o['rw'] = ch[1] if len(ch) > 1 else 'r'
    o['vis'] = None
    o['width'] = None
    o['xtype'] = None
    extra = []
    for i, c in enumerate(ch[2:], 2):
        if c in VIS and i in (2, 3):
            o['vis'] = c
        elif c.startswith('TXT='):
            extra.append(c)
        elif re.match(r'^MULTI(SOURCE|DEST|SOURCEDEST)\d+$', c):
            extra.append(c)
        elif o['width'] is None and re.match(r'^[a-z][a-z0-9]*$', c):
            o['width'] = c
        elif o['width'] is not None and c in ctx['xtypes']:
            o['xtype'] = c
        else:
            raise ValueError('operand chunk %r in %r' % (c, s))
    if o['width'] is not None and o['width'] not in ctx['widths']:
        raise ValueError('unknown width code %r in %r' % (o['width'], s))
    o['mods'] = extra
    m = re.match(r'^([A-Z0-9_]+)(!?=)(.*)$', a)
    if m:
        name, op, rhs = m.groups()
        if op == '!=':
            raise ValueError('!= operand ' + s)
    else:
        name, rhs = a, None
    o['name'] = name
    if o['vis'] is None:
        if name not in ctx['fieldvis']:
            raise ValueError('unknown operand field ' + name)
        o['vis'] = ctx['fieldvis'][name]
    if re.match(r'^REG\d$', name):
        if rhs is None:
            raise ValueError('REG without value ' + s)
        if rhs.endswith('()'):
            nt = rhs[:-2]
            o['kind'] = 'reg'
            o['reg_nt'] = nt
            o['reg_src'] = reg_source(nt)
            if o['width'] is None and nt in ctx['nt_width']:
                o['width_implied'] = ctx['nt_width'][nt]
        elif rhs.startswith('XED_REG_'):
            o['kind'] = 'reg_fixed'
            o['reg'] = rhs[8:]
            if o['width'] is None and rhs[8:] in ctx['reg_width']:
                o['width_implied'] = ctx['reg_width'][rhs[8:]]
        else:
            raise ValueError('REG rhs ' + s)
    elif name in ('MEM0', 'MEM1'):
        o['kind'] = 'mem'
    elif name == 'AGEN':
        o['kind'] = 'agen'
    elif name in ('IMM0', 'IMM1', 'IMM2'):
        o['kind'] = 'imm'
    elif name == 'RELBR':
        o['kind'] = 'relbr'
    elif name == 'ABSBR':
        o['kind'] = 'absbr'
    elif name == 'PTR':
        o['kind'] = 'farptr'
    elif name in ('BASE0', 'BASE1', 'SEG0', 'SEG1', 'INDEX', 'SCALE'):
        o['kind'] = 'memcomp'
        if rhs is not None:
            if rhs.endswith('()'):
                o['reg_nt'] = rhs[:-2]
            elif rhs.startswith('XED_REG_'):
                o['reg'] = rhs[8:]
            else:
                o['value'] = rhs
    else:
        o['kind'] = 'field'
        if rhs is not None:
            o['value'] = rhs
    if rhs is not None and o['kind'] in ('mem', 'agen', 'imm', 'relbr', 'absbr', 'farptr'):
        o['value'] = rhs
    return o


def eosz_table(n, nts):
    """Effective operand size (bits) reachable in each CPU mode, per XED's OSZ_NONTERM and the override NT
    named in the pattern.  Enumerates (mode, 66 prefix present, REX.W) and filters by the pattern's own
    MODE / EASZ=3 / OSZ / REXW constraints.  Legacy space only."""
    out = collections.OrderedDict()
    for mode in ('16', '32', '64'):
        if n['mode'] == 'not64':
            if mode == '64':
                continue
        elif n['mode'] not in ('any', mode):
            continue
        if n['easz'] == '64' and mode != '64':
            continue
        s = set()
        for p66 in (0, 1):
            if n['osz66'] is not None and n['osz66'] != p66:
                continue
            for w in ((0, 1) if mode == '64' else (0,)):
                if n['w'] is not None and n['w'] != w:
                    continue
                if mode == '16':
                    e = 32 if p66 else 16
                elif mode == '32':
                    e = 16 if p66 else 32
                else:
                    e = 64 if w else (16 if p66 else 32)
                for nt in nts:
                    if nt == 'DF64':
                        if mode == '64':
                            e = 64 if (w or not p66) else 16
                    elif nt == 'FORCE64':
                        if mode == '64':
                            e = 64
                    elif nt in ('REFINING66', 'IGNORE66'):
                        e = {'16': 16, '32': 32, '64': 64 if w else 32}[mode]
                    elif nt == 'IMMUNE66':
                        e = 64 if (mode == '64' and w) else 32
                    elif nt == 'CR_WIDTH':
                        e = 64 if mode == '64' else 32
                    elif nt == 'IMMUNE66_LOOP64':
                        if mode == '64':
                            e = 64
                    elif nt == 'IMMUNE_REXW':
                        if mode == '64':
                            e = 16 if (p66 and not w) else 32
                s.add(e)
        if s:
            out[mode] = sorted(s)
    return out


def normalise(r, ctx):
    toks = r['pattern'].split()
    n = {}
    hexes = []
    nts = []
    partial = None
    eq = {}
    ne = {}
    cap = {}
    unknown = []
    for t in toks:
        m = re.match(r'^0x([0-9A-Fa-f]{2})$', t)
        if m:
            hexes.append(int(m.group(1), 16))
            continue
        m = re.match(r'^0b([01]{4})_([01])$', t)
        if m:
            if partial is not None:
                unknown.append('second partial opcode ' + t)
            partial = int(m.group(1) + m.group(2), 2) << 3
            continue
        m = re.match(r'^([A-Za-z0-9_]+)\(\)$', t)
        if m:
            nts.append(m.group(1))
            continue
        m = re.match(r'^([A-Z0-9_]+)\[([^\]]+)\]$', t)
        if m:
            if m.group(1) in cap:
                unknown.append('duplicate capture ' + t)
            cap[m.group(1)] = m.group(2)
            continue
        m = re.match(r'^([A-Z0-9_]+)(!?=)(\S+)$', t)
        if m:
            f, op, v = m.groups()
            try:
                v = num(v)
            except ValueError:
                unknown.append('non-numeric ' + t)
                continue
            if op == '=':
                if f in eq and eq[f] != v:
                    unknown.append('conflicting %s=' % f)
                eq[f] = v
            else:
                ne.setdefault(f, []).append(v)
            continue
        unknown.append('token ' + t)
    used_eq = set()
    used_ne = set()
    used_cap = set()
    used_nt = set()

    def E(f):
        if f in eq:
            used_eq.add(f)
            return eq[f]
        return None

    def NE(f):
        if f in ne:
            used_ne.add(f)
            return ne[f]
        return None

    # ---- encoding space, map, opcode
    vv = E('VEXVALID')
    space = {None: 'legacy', 1: 'vex', 2: 'evex', 3: 'xop'}.get(vv)
    if space is None:
        unknown.append('VEXVALID=%r' % vv)
        space = '?'
    n['space'] = space
    mp = E('MAP')
    opcode = None
    extra = []
    amd3dnow = False
    if space == 'legacy':
        if mp is not None:
            unknown.append('MAP= in legacy pattern')
        h = list(hexes)
        if partial is not None:
            if h[:1] == [0x0F]:
                mapno = 1
                h = h[1:]
            else:
                mapno = 0
            opcode = partial
            extra = h
        elif h[:2] == [0x0F, 0x0F]:
            mapno = 15
            amd3dnow = True
            if len(h) != 3:
                unknown.append('3dnow hex count %d' % len(h))
            opcode = h[-1]
            extra = h[2:-1]
        elif h[:2] == [0x0F, 0x38]:
            mapno = 2
            opcode = h[2] if len(h) > 2 else None
            extra = h[3:]
        elif h[:2] == [0x0F, 0x3A]:
            mapno = 3
            opcode = h[2] if len(h) > 2 else None
            extra = h[3:]
        elif h[:1] == [0x0F]:
            mapno = 1
            opcode = h[1] if len(h) > 1 else None
            extra = h[2:]
        else:
            mapno = 0
            opcode = h[0] if h else None
            extra = h[1:]
    else:
        mapno = mp
        if mp is None:
            unknown.append('no MAP in vex/evex/xop pattern')
        if partial is not None:
            opcode = partial
            extra = list(hexes)
        else:
            opcode = hexes[0] if hexes else None
            extra = hexes[1:]
    if opcode is None:
        unknown.append('no opcode byte')
    if extra:
        unknown.append('extra hex bytes after opcode %r' % extra)
    n['map'] = mapno
    n['amd3dnow'] = amd3dnow
    n['opcode'] = opcode
    n['opcode_hex'] = None if opcode is None else '%02X' % opcode
    # ---- SRM (register in low 3 opcode bits)
    n['srm'] = partial is not None
    srm_val = None
    if 'SRM' in cap:
        used_cap.add('SRM')
        if partial is None:
            unknown.append('SRM without partial opcode')
        c = cap['SRM']
        if c != 'rrr':
            try:
                srm_val = num(c)
            except ValueError:
                unknown.append('SRM capture ' + c)
    elif partial is not None:
        unknown.append('partial opcode without SRM')
    v = E('SRM')
    if v is not None:
        if srm_val is not None and srm_val != v:
            unknown.append('conflicting SRM')
        srm_val = v
    n['srm_fixed'] = srm_val
    n['srm_not'] = NE('SRM')
    # ---- ModRM
    has_modrm = any(k in cap for k in ('MOD', 'REG', 'RM'))
    n['modrm'] = has_modrm
    mod = None
    mod_exact = None
    if 'MOD' in cap:
        used_cap.add('MOD')
        c = cap['MOD']
        if c == 'mm':
            mod = 'any'
        elif c == '0b11':
            mod = 'reg'
        else:
            unknown.append('MOD capture ' + c)
    v = E('MOD')
    if v is not None:
        if 'MOD' not in cap:
            unknown.append('MOD= without MOD[]')
        if v == 3:
            if mod == 'any' or mod == 'reg':
                mod = 'reg'
        else:
            if mod == 'reg':
                unknown.append('MOD[0b11] with MOD=%d' % v)
            mod = 'mem'
            mod_exact = v
    v = NE('MOD')
    if v is not None:
        if v == [3] and mod != 'reg':
            mod = 'mem'
        else:
            unknown.append('MOD!= %r with mod %r' % (v, mod))
    n['mod'] = mod if has_modrm else None
    n['mod_exact'] = mod_exact
    reg = None
    reg_range = None
    if 'REG' in cap:
        used_cap.add('REG')
        c = cap['REG']
        if c == 'rrr':
            pass
        elif re.match(r'^0b[01]{3}$', c):
            reg = num(c)
        elif re.match(r'^\d-\d$', c):
            reg_range = [int(c[0]), int(c[2])]
        else:
            unknown.append('REG capture ' + c)
    v = E('REG')
    if v is not None:
        reg = v
    n['reg'] = reg
    n['reg_range'] = reg_range
    rm = None
    if 'RM' in cap:
        used_cap.add('RM')
        c = cap['RM']
        if c == 'nnn':
            pass
        elif re.match(r'^0b[01]{3}$', c):
            rm = num(c)
        else:
            unknown.append('RM capture ' + c)
    v = E('RM')
    if v is not None:
        if rm is not None and rm != v:
            unknown.append('conflicting RM')
        rm = v
    n['rm'] = rm
    n['modrm_nt'] = 'MODRM' in nts
    used_nt.add('MODRM')
    vs = [VSIB_NTS[x] for x in nts if x in VSIB_NTS]
    used_nt.update(VSIB_NTS)
    if len(vs) > 1:
        unknown.append('multiple VSIB NTs')
    n['vsib'] = vs[0] if vs else None
    n['need_sib'] = E('NEED_SIB') == 1
    # ---- prefixes
    osz = E('OSZ')
    rep = E('REP')
    repne = NE('REP')
    vp = E('VEX_PREFIX')
    n['osz66'] = osz
    n['rep'] = rep
    n['rep_not'] = repne
    # XED numbers VEX_PREFIX 0=none 1=66 2=F2 3=F3; the encoded pp field is 0=none 1=66 2=F3 3=F2
    n['vex_pp'] = {None: None, 0: 0, 1: 1, 2: 3, 3: 2}.get(vp, '?')
    if space == 'legacy':
        if vp is not None:
            unknown.append('VEX_PREFIX in legacy')
        if rep not in (None, 0, 2, 3) or repne not in (None, [3]) or osz not in (None, 0, 1):
            unknown.append('REP/OSZ constraint value')
        if rep is not None and repne is not None:
            unknown.append('REP= with REP!=')
        if rep in (2, 3):
            pp = ('66+' if osz == 1 else '') + ('F2' if rep == 2 else 'F3') + (' no66' if osz == 0 else '')
        elif rep == 0 and osz == 0:
            pp = 'NP'
        elif rep == 0 and osz == 1:
            pp = '66'
        elif rep == 0:
            pp = 'noF2F3'
        elif osz == 1:
            pp = '66' if repne is None else '66 notF3'
        elif osz == 0:
            pp = 'no66' if repne is None else 'no66 notF3'
        elif repne is not None:
            pp = 'notF3'
        else:
            pp = 'any'
    else:
        if osz is not None or rep is not None or repne is not None:
            unknown.append('OSZ/REP in vex-class pattern')
        pp = {0: 'NP', 1: '66', 2: 'F2', 3: 'F3', None: 'any'}.get(vp, '?')
        if pp == '?':
            unknown.append('VEX_PREFIX value')
    n['pp'] = pp
    lk = E('LOCK')
    n['lock'] = {None: 'n/a', 0: 'forbidden', 1: 'required'}.get(lk, '?')
    n['asz67'] = E('ASZ')
    # ---- W
    n['w'] = E('REXW')
    if n['w'] not in (None, 0, 1):
        unknown.append('REXW value')
    n['w_skip_osz'] = E('SKIP_OSZ') == 1
    # ---- vector length
    vl = E('VL')
    n['vl'] = {None: None, 0: 128, 1: 256, 2: 512}.get(vl, '?')
    if vl not in (None, 0, 1, 2):
        unknown.append('VL=%r' % vl)
    fr = [x for x in nts if x.startswith('FIX_ROUND_LEN')]
    used_nt.update(fr)
    if len(fr) > 1:
        unknown.append('multiple FIX_ROUND_LEN')
    n['vl_fix_round'] = int(fr[0][13:]) if fr else None
    # ---- mode / address size
    md = E('MODE')
    mdn = NE('MODE')
    if md is not None:
        mode = {0: '16', 1: '32', 2: '64'}.get(md, '?')
    elif mdn == [2]:
        mode = 'not64'
    elif mdn is None:
        mode = 'any'
    else:
        mode = '?'
    if mode == '?' or (md is not None and mdn is not None):
        unknown.append('MODE constraint')
    n['mode'] = mode
    ea = E('EASZ')
    ean = NE('EASZ')
    if ea is not None:
        easz = {1: '16', 2: '32', 3: '64'}.get(ea, '?')
    elif ean == [1]:
        easz = 'not16'
    elif ean is None:
        easz = 'any'
    else:
        easz = '?'
    if easz == '?' or (ea is not None and ean is not None):
        unknown.append('EASZ constraint')
    n['easz'] = easz
    # ---- operand-size NTs and derived effective operand size per mode (legacy space only)
    on = [x for x in nts if x in OSZ_NTS]
    used_nt.update(OSZ_NTS)
    n['osz_nts'] = on
    n['eosz'] = eosz_table(n, on) if space == 'legacy' else None
    # ---- EVEX / VEX payload constraints
    n['evex_b'] = E('BCRC')
    n['evex_aaa'] = E('MASK')
    n['evex_z'] = E('ZEROING')
    n['evex_u'] = E('UBIT')
    n['nd'] = E('ND')
    n['nf'] = E('NF')
    n['scc'] = E('SCC')
    apx = [x for x in nts if x in ('EVAPX', 'EVAPX_SCC_DFV')]
    used_nt.update(('EVAPX', 'EVAPX_SCC_DFV'))
    if len(apx) > 1:
        unknown.append('multiple APX NTs')
    n['apx_nt'] = apx[0] if apx else None
    if n['apx_nt'] == 'EVAPX_SCC_DFV':
        # XED's SCCn macro expands to "SCC=n NF=(n>>2)&1 MASK=n&7": NF and MASK repeat the physical payload
        # bits P2[2:0] that hold the low three SCC bits.  Check that invariant so consumers can rely on it.
        if n['scc'] is None or n['nf'] != ((n['scc'] >> 2) & 1) or n['evex_aaa'] != (n['scc'] & 7):
            unknown.append('unexpected SCC/NF/MASK combination')
    elif n['scc'] is not None:
        unknown.append('SCC outside EVAPX_SCC_DFV')
    n['evexr4_one'] = 'EVEXR4_ONE' in nts
    used_nt.add('EVEXR4_ONE')
    vd210 = E('VEXDEST210')
    vd3 = E('VEXDEST3')
    vd4 = E('VEXDEST4')
    if (vd210 is None) != (vd3 is None):
        unknown.append('VEXDEST210/3 not paired')
    if vd210 not in (None, 7) or vd3 not in (None, 1) or vd4 not in (None, 0):
        unknown.append('VEXDEST value')
    n['vvvv_1111'] = vd210 == 7 and vd3 == 1
    n['evex_vprime_1'] = vd4 == 0
    rb = collections.OrderedDict()
    for f in ('REX', 'REXB', 'REXR', 'REXX', 'REXB4', 'REXR4', 'REXX4'):
        v = E(f)
        if v is not None:
            rb[f] = v
    n['rex_bits'] = rb
    r2 = E('REX2')
    nr2 = E('NOREX2')
    if nr2 is not None:
        if nr2 != 1 or r2 != 0:
            unknown.append('NOREX2 value / NOREX2 without REX2=0')
        rex2 = 'forbidden'
    elif r2 == 0:
        rex2 = 'absent'
    elif r2 == 1:
        rex2 = 'required'
    elif r2 is not None:
        rex2 = '?'
        unknown.append('REX2 value')
    elif space == 'legacy' and mapno in (0, 1) and mode in ('any', '64'):
        rex2 = 'optional'
    else:
        rex2 = 'n/a'
    n['rex2'] = rex2
    n['rounding'] = 'AVX512_ROUND' in nts
    n['sae'] = 'SAE' in nts
    used_nt.update(('AVX512_ROUND', 'SAE'))
    es = [x for x in nts if x.startswith('ESIZE_')]
    ne_ = [x for x in nts if x.startswith('NELEM_')]
    used_nt.update(es)
    used_nt.update(ne_)
    n['disp8_esize_bits'] = int(es[0].split('_')[1]) if es else None
    n['disp8_tuple'] = ne_[0][6:] if ne_ else None
    if len(es) > 1 or len(ne_) > 1:
        unknown.append('multiple ESIZE/NELEM')
    # ---- immediates
    imlist = [x for x in nts if x in IMM_NTS]
    used_nt.update(IMM_NTS)
    im = tuple(sorted(imlist))
    if im not in IMM_KIND:
        unknown.append('immediate combination %r' % (im,))
        n['imm'] = '?'
    else:
        n['imm'] = IMM_KIND[im]
    n['imm_nts'] = imlist
    n['implicit_one'] = 'ONE' in nts
    used_nt.add('ONE')
    # ---- misc
    n['misc_nts'] = [x for x in nts if x in MISC_NTS]
    used_nt.update(MISC_NTS)
    n['enc_delete'] = E('ENC_DELETE') == 1
    feat = collections.OrderedDict()
    for f in FEATURE_FIELDS:
        v = E(f)
        if v is not None:
            feat[f] = v
    n['feature'] = feat
    # ---- leftovers: every token must have been consumed by a rule above
    for f in eq:
        if f not in used_eq:
            unknown.append('unhandled %s=%s' % (f, eq[f]))
    for f in ne:
        if f not in used_ne:
            unknown.append('unhandled %s!=%s' % (f, ne[f]))
    for f in cap:
        if f not in used_cap:
            unknown.append('unhandled capture %s[%s]' % (f, cap[f]))
    for x in nts:
        if x not in used_nt:
            unknown.append('unhandled NT %s()' % x)
    if n['modrm_nt'] and not has_modrm:
        unknown.append('MODRM() without modrm captures')
    if has_modrm and not ('MOD' in cap and 'REG' in cap and 'RM' in cap):
        unknown.append('partial modrm captures')
    if has_modrm and n['srm']:
        unknown.append('SRM with modrm')
    return n, unknown


FIELD_ORDER = ('space', 'map', 'amd3dnow', 'opcode', 'opcode_hex', 'srm', 'srm_fixed', 'srm_not',
               'modrm', 'mod', 'mod_exact', 'reg', 'reg_range', 'rm', 'modrm_nt', 'vsib', 'need_sib',
               'pp', 'osz66', 'rep', 'rep_not', 'vex_pp', 'w', 'w_skip_osz', 'vl', 'vl_fix_round',
               'mode', 'easz', 'asz67', 'osz_nts', 'eosz',
               'evex_b', 'evex_aaa', 'evex_z', 'evex_u', 'nd', 'nf', 'scc', 'apx_nt', 'evexr4_one',
               'vvvv_1111', 'evex_vprime_1', 'rex_bits', 'rex2', 'lock', 'rounding', 'sae',
               'disp8_esize_bits', 'disp8_tuple', 'imm', 'imm_nts', 'implicit_one', 'misc_nts',
               'enc_delete', 'feature')


def build(root):
    recs, stats, files = xedparse.load(root)
    ctx = {'xtypes': load_xtypes(files['element-types']), 'fieldvis': load_field_vis(files['fields']),
           'widths': load_widths(files['widths'])}
    ctx['nt_width'], ctx['reg_width'] = load_extra_widths(files['extra-widths'])
    out = []
    fails = []
    for idx, r in enumerate(recs):
        n, unknown = normalise(r, ctx)
        ops = []
        operr = []
        for s in r['operands'].split():
            try:
                ops.append(parse_operand(s, ctx))
            except ValueError as e:
                operr.append(str(e))
        for i, o in enumerate(ops):
            o['idx'] = i
        rec = collections.OrderedDict()
        rec['id'] = idx
        rec['iclass'] = r['iclass']
        rec['iform'] = r['iform'] or None
        for k in FIELD_ORDER:
            rec[k] = n[k]
        md = {'any': [16, 32, 64], 'not64': [16, 32], '16': [16], '32': [32], '64': [64]}[n['mode']]
        if n['easz'] == '64':
            md = [m for m in md if m == 64]
        if n['easz'] == '16':
            md = [m for m in md if m != 64]
        rec['modes'] = md
        rec['operands'] = ops
        rec['has_mask_operand'] = any(o.get('reg_src') == 'evex.aaa' for o in ops)
        rec['has_zeroing'] = any('TXT=ZEROSTR' in o['mods'] for o in ops)
        rec['has_broadcast'] = any('TXT=BCASTSTR' in o['mods'] for o in ops)
        for o in ops:
            if o.get('reg_src') == 'unknown':
                operr.append('register NT with unknown encoding source: ' + o['reg_nt'])
        rec['n_explicit'] = sum(1 for o in ops if o['vis'] == 'EXPL')
        rec['extension'] = r.get('extension')
        rec['isa_set'] = r.get('isa_set') or r.get('extension')
        rec['category'] = r.get('category')
        rec['cpl'] = r.get('cpl')
        rec['attributes'] = sorted((r.get('attributes') or '').upper().split())
        rec['flags'] = r.get('flags')
        rec['exceptions'] = r.get('exceptions')
        rec['real_opcode'] = r.get('real_opcode', 'Y')
        rec['uname'] = r.get('uname')
        rec['version'] = int(r['version']) if 'version' in r else None
        rec['disasm'] = r.get('disasm')
        rec['disasm_intel'] = r.get('disasm_intel')
        rec['disasm_attsv'] = r.get('disasm_attsv')
        rec['comment'] = r.get('comment')
        rec['nt'] = r['nt']
        rec['file'] = r['file']
        rec['block'] = r['block']
        rec['sub'] = r['sub']
        rec['pattern'] = r['pattern']
        rec['pattern_src'] = r['pattern_unexpanded']
        rec['operands_src'] = r['operands']
        rec['normalise_errors'] = unknown + operr
        if unknown or operr:
            fails.append((idx, r['iclass'], r['pattern'], unknown + operr))
        out.append(rec)
    meta = collections.OrderedDict()
    meta['source'] = 'Intel XED datafiles (github.com/intelxed/xed), Apache-2.0'
    meta['xed_tag'] = open(os.path.join(root, 'VERSION')).read().strip()
    meta['n_patterns'] = len(out)
    meta['n_iclasses'] = len({x['iclass'] for x in out})
    meta['n_normalise_failures'] = len(fails)
    meta['stage1'] = stats
    meta['dec_instruction_files'] = [os.path.relpath(f, root).replace('\\', '/') for f in files['dec-instructions']]
    return meta, ctx, out, fails


def main():
    root, outdir = sys.argv[1], sys.argv[2]
    meta, ctx, out, fails = build(root)
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, 'patterns.json'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('{"meta": ' + json.dumps(meta) + ',\n"widths": ' + json.dumps(ctx['widths'], sort_keys=True)
                + ',\n"patterns": [\n')
        f.write(',\n'.join(json.dumps(x) for x in out))
        f.write('\n]}\n')
    with open(os.path.join(outdir, 'mnemonics.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(sorted({x['iclass'] for x in out})) + '\n')
    print('patterns', len(out), 'iclasses', meta['n_iclasses'], 'failures', len(fails))
    c = collections.Counter(e for _, _, _, es in fails for e in es)
    for e, k in c.most_common(60):
        print(k, e)
    for f in fails[:15]:
        print(f)


if __name__ == '__main__':
    main()
