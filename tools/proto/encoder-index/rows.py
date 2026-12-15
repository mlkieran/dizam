# Stage 1: fold XED patterns into dizam "rows" (PLAN section 6 folds), assign mnemonics.
# usage: python -I rows.py <patterns.json> <out.pickle>
import json,sys,collections,pickle,re
d=json.load(open(sys.argv[1]))
P=d['patterns']; W=d['widths']
C=collections.Counter
CC=['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','P','NP','L','NL','LE','NLE']
CCT=['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','T','F','L','NL','LE','NLE']
FAM={}
for pre,cc in (('J',CC),('SET',CC),('CMOV',CC),('CFCMOV',CC),('CCMP',CCT),('CTEST',CCT)):
    for i,c in enumerate(cc): FAM[pre+c]=(pre+'cc',i)
def mnem(ic):
    lock=rep=None
    if ic.endswith('_LOCK'): ic=ic[:-5]; lock=1
    m=re.match(r'(REPNE|REPE|REP)_(.*)',ic)
    if m: rep=m.group(1); ic=m.group(2)
    if ic.endswith('_NEAR'): ic=ic[:-5]
    return ic,lock,rep
def visible(p):
    out=[]
    for o in p['operands']:
        if o['vis'] not in('EXPL','IMPL'): continue
        if o['kind']=='reg' and o['reg_src']=='evex.aaa': continue
        if o.get('reg')=='BSR0': continue
        out.append(o)
    return out
def regcls(nt):
    for pre,c in (('GPR8','G8'),('VGPR','G'),('GPR','G'),('A_GPR','G'),('ArAX','G'),('OrAX','G'),('OeAX','G'),('XMM','V'),('YMM','V'),('ZMM','V'),('MMX','MM'),('MASK','K'),('SEG','SEG'),('CR','CR'),('DR','DR'),('X87','ST'),('BND','BND'),('TMM','TMM')):
        if nt.startswith(pre): return c
    raise Exception(nt)
VB={'XMM':128,'YMM':256,'ZMM':512}
def vl_of(p):
    return p['vl'] or p['vl_fix_round'] or 0
def odesc(p,o):
    k=o['kind']
    if k=='reg':
        c=regcls(o['reg_nt'])
        if o['reg_src']=='modrm.rm': 
            if c=='V':
                vl=vl_of(p); b=VB[o['reg_nt'][:3]]
                return ('RM','V',(b*8//vl) if vl else b)
            return ('RM',c)
        if c=='V':
            vl=vl_of(p); b=VB[o['reg_nt'][:3]]
            return ('V',o['reg_src'],(b*8//vl) if vl else b)
        if o['reg_src'] in('fixed','opcode.low3'): return (c,o['reg_src'],o['reg_nt'][:4])
        return (c,o['reg_src'])
    if k=='reg_fixed': return ('F',o['reg'])
    if k in('mem','agen'): return ('RM',) if p['modrm'] else ('MOFFS',)
    return (k,)
def foldkey(p,level=0):
    mn,lock,rep=mnem(p['iclass'])
    fam=FAM.get(mn)
    op=p['opcode']
    if fam:
        if p['scc'] is None: op&=0xF0
        mn=fam[0]
    vis=visible(p)
    ops=[]
    for o in vis:
        if p['nd'] is not None and o['kind']=='reg' and o['reg_src']=='vvvv' and p['apx_nt']: continue   # NDD dest folded
        dsc=odesc(p,o)
        if dsc[0]=='RM': dsc=('RM',)+((dsc[1:] if dsc[1:]and dsc[1]=='V' else ())if 0 else ())
        ops.append(dsc)
    pp=p['vex_pp'] if p['space']!='legacy' else (p['rep'] if rep is None else None, p['pp'] if p['map']>=1 else None)
    if p['apx_nt'] and p['vex_pp'] in(0,1): pp='osz'
    key=(mn,p['space'],p['map'],op,p['srm'],pp,p['reg'],p['rm'],p['imm'],tuple(ops),
         json.dumps(p['feature'],sort_keys=True),p['vsib'] is not None,p['has_mask_operand'],p['apx_nt'],p['rex2'] in('required',),p['amd3dnow'],p['srm_fixed'],p['enc_delete'],
         p['implicit_one'])
    if level>=1:
        key+=(tuple((o.get('width') or o.get('width_implied')) if not(o['kind']=='reg' and regcls(o['reg_nt'])=='V') else None for o in vis),tuple(o.get('reg_nt','')[:3] for o in vis))
    if level>=2: key+=(p['w'],p['mode'],p['easz'],p['osz66'])
    if level>=3: key+=(p['id'],)
    return key
def dims(p):
    mn,lock,rep=mnem(p['iclass'])
    fam=FAM.get(mn)
    return (p['mod'],p['mod_exact'],vl_of(p),p['w'],p['mode'],p['osz66'] if (p['space']=='legacy') else p['vex_pp'],lock,rep,p['nd'],p['nf'],fam and fam[1],p['evex_b'],p['rounding'],p['sae'],p['easz'],json.dumps(p['reg_range']),p['evex_aaa'],p['evex_z'],p['lock'],json.dumps(p['rex_bits']),p['rex2'],p['rep'],p['pp'],p['evex_u'],p['asz67'],tuple(p['osz_nts']))
groups=collections.defaultdict(list)
for p in P: groups[foldkey(p)].append(p)
stat=C()
final=[]
def settle(g,level):
    dd=C(dims(p) for p in g)
    if max(dd.values())==1 or level==3:
        final.append(g); stat[level]+=1; return
    sub=collections.defaultdict(list)
    for p in g: sub[foldkey(p,level+1)].append(p)
    for s in sub.values(): settle(s,level+1)
for g in groups.values(): settle(g,0)
print('patterns',len(P),'fold groups level0',len(groups),'rows after split',len(final),'split-level histogram',dict(stat))
def seg(p):
    amd='amd' in p['file'].lower()
    s=p['space']
    if s=='legacy': return 1 if amd else 0
    if s=='vex': return 3 if amd else 2
    if s=='evex': return 4
    return 6
rows=[]
for g in final:
    p0=g[0]; mn,_,_=mnem(p0['iclass']); fam=FAM.get(mn)
    segs=set(seg(p) for p in g)
    assert len(segs)==1,(mn,segs)
    rows.append(dict(mn=fam[0] if fam else mn, fam=bool(fam), pats=[p['id'] for p in g], seg=segs.pop(), space=p0['space'], map=p0['map'], opcode=p0['opcode'], reg=p0['reg'],
                     mods=sorted(set(p['mod'] or '-' for p in g))))
allm=set()
for p in P: allm.add(mnem(p['iclass'])[0])
print('mnemonic ids (LOCK/REP/_NEAR folded, cc members separate):',len(allm))
print('encoder index keys (cc families as one):',len(set(r['mn'] for r in rows)))
print('rows per segment',sorted(C(r['seg'] for r in rows).items()))
print('rows per space',sorted(C(r['space'] for r in rows).items()))
print('patterns per row histogram',sorted(C(len(r['pats']) for r in rows).items()))
pickle.dump(dict(rows=rows,mnems=sorted(allm)),open(sys.argv[2],'wb'))
