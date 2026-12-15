# Stage 2: enumerate every full-detail operand key each XED pattern accepts, pick the preferred
# pattern per (mnemonic, key) = reference answer of an exhaustive candidate scan.
# usage: python -I keys.py <patterns.json> <rows.pickle> <out.pickle>
import json,sys,collections,pickle,itertools
sys.path.insert(0,'.')
d=json.load(open(sys.argv[1])); P=d['patterns']; W=d['widths']
R=pickle.load(open(sys.argv[2],'rb')); rows=R['rows']
C=collections.Counter
pat2row={}
for i,r in enumerate(rows):
    for pid in r['pats']: pat2row[pid]=i
G,MEM,IMM,REL,FAR,VEC,MM,K,SEG,ST,CR,DR,BND,TMM=1,2,3,4,5,6,7,8,9,10,11,12,13,14
SZC={0:0,1:1,2:2,4:3,6:4,8:5,10:6,16:7,32:8,64:9}
def memcode(bits):
    return SZC.get(bits//8 if bits%8==0 else -1,0)
FIX={'AL':(0,0),'CL':(0,1),'AX':(1,0),'DX':(1,2),'EAX':(2,0),'ECX':(2,1),'EDX':(2,2),'RAX':(3,0),'RCX':(3,1),'RDX':(3,2)}
SEGN={'ES':0,'CS':1,'SS':2,'DS':3,'FS':4,'GS':5}
IMMV=[(0,0),(1,0),(1,1),(2,0),(2,1),(2,2),(2,3)]
def gsz(bits): return {8:0,16:1,32:2,64:3}[bits]
def visible(p):
    out=[]
    for o in p['operands']:
        if o['vis'] not in('EXPL','IMPL'): continue
        if o['kind']=='reg' and o['reg_src']=='evex.aaa': continue
        if o.get('reg')=='BSR0': continue
        out.append(o)
    return out
TUP={'FULL':1,'FULLMEM':1,'HALF':2,'HALFMEM':2,'QUARTER':4,'QUARTERMEM':4,'EIGHTHMEM':8}
def evex_membits(p,o):
    t=p['disp8_tuple']; es=p['disp8_esize_bits']; vl=p['vl'] or p['vl_fix_round'] or 128
    if t in TUP: return vl//TUP[t]
    if t=='ONE': return es
    if t=='TUPLE2': return es*2
    if t=='TUPLE4' or t=='TUPLE1_4X': return es*4
    if t=='TUPLE8': return es*8
    if t=='MEM128' : return 128
    if t=='MOVDDUP': return 64 if vl==128 else vl
    return 0
def ctxs(p):
    """yield (mode, eosz_bits or None, gprv sizes for non-legacy)"""
    for m in p['modes']:
        if p['rex2']=='required' and m!=64: continue
        if p['space']=='legacy':
            for e in p['eosz'].get(str(m),[]): yield m,e
        else:
            if p['apx_nt'] and p['vex_pp']==1 and p['w']!=1: es=[16]   # fix: 66 with W1 is a mandatory prefix, not a 16-bit size (keys.py lost 3 rows)
            else: es=[32,64] if m==64 else [32]
            if p['w']==0: es=[e for e in es if e!=64]
            if p['w']==1: es=[e for e in es if e==64]
            for e in es: yield m,e
def atoms(p,o,m,e,first64):
    k=o['kind']; ei={16:0,32:1,64:2}[e]
    if k=='reg':
        nt=o['reg_nt']; subs=(0,1,2,3)
        def g(bits,subs=subs): return [(G,gsz(bits)<<2|s) for s in subs]
        if nt.startswith('GPR8'): return g(8)
        if nt.startswith('GPRv'): return g(e)
        if nt.startswith('OrAX'): return g(e,(0,))
        if nt.startswith('OeAX'): return g(min(e,32),(0,))
        if nt.startswith('ArAX') or nt.startswith('A_GPR'):
            return [a for b in ((32,64) if m==64 else (16,32)) for a in g(b,(0,) if nt[1]=='r' else subs)]
        if nt.startswith('GPRy') or nt.startswith('VGPRy'): return g(64 if e==64 else 32)
        if nt.startswith('GPRz'): return g(16 if e==16 else 32)
        for pre,b in (('GPR16',16),('GPR32',32),('GPR64',64),('VGPR32',32),('VGPR64',64)):
            if nt.startswith(pre): return g(b)
        for pre,v in (('XMM',0),('YMM',1),('ZMM',2)):
            if nt.startswith(pre): return [(VEC,v)]
        if nt.startswith('MMX'): return [(MM,0)]
        if nt.startswith('MASK'): return [(K,0)]
        if nt.startswith('SEG'): return [(SEG,i) for i in range(6)]
        if nt.startswith('CR'): return [(CR,0)]
        if nt.startswith('DR'): return [(DR,0)]
        if nt.startswith('X87'): return [(ST,0),(ST,3)]
        if nt.startswith('BND'): return [(BND,0)]
        if nt.startswith('TMM'): return [(TMM,0)]
        raise Exception(nt)
    if k=='reg_fixed':
        r=o['reg']
        if r in FIX: return [(G,FIX[r][0]<<2|FIX[r][1])]
        if r in SEGN: return [(SEG,SEGN[r])]
        if r=='ST0': return [(ST,0)]
        raise Exception(r)
    if k=='agen': return [(MEM,0)]
    if k=='mem':
        w=o.get('width') or o.get('width_implied')
        bits=W[w]['bits'][ei] if w in W else 0
        if p['space']=='evex' and bits==0 and p['disp8_tuple']: bits=evex_membits(p,o)
        if w in('s','s64','mprefetch','mxsave','mfpxenv','ptr','a16','a32'): bits=0
        out=[(MEM,memcode(bits))]
        if 'TXT=BCASTSTR' in o['mods']:
            out.append((MEM,{16:10,32:11,64:12}[p['disp8_esize_bits']]))
        return out
    if k=='imm':
        kind=p['imm']
        if o['vis']=='IMPL': return [(IMM,0)]
        if kind=='simm8': nar=(0,1)
        else: nar=(0,1,2)
        if not first64: wide=(0,)
        elif kind=='immv': wide=(0,1,2,3)
        elif kind in('simm8','simmz','imm32'): wide=(0,1)
        else: wide=(0,1,2,3)
        return [(IMM,n|w<<2) for (n,w) in IMMV if n in nar and w in wide]
    if k=='relbr': return [(REL,0)] if p['imm']=='rel8' else [(REL,0),(REL,1)]
    if k=='absbr': return [(REL,0),(REL,1)]
    if k=='farptr': return [(FAR,0)]
    raise Exception(k)
IMMLEN={'none':0,'imm8':1,'simm8':1,'imm8_is4':1,'imm16':2,'imm32':4,'imm16_imm8':3,'imm8_imm8':2,'rel8':1,'rel32':4,'abs64':8,'farptr':6}
SPR={'legacy':0,'vex':1,'xop':1,'evex':2}
def cost(p,m,e,key):
    if p['imm']=='moffs': ln=0
    else:
        ln={0:1,1:2,2:3,3:3,15:3}[p['map']] if p['space']=='legacy' else 4
        if p['space']=='legacy' and p['map']>=1 and p['pp'] in('66','F2','F3'): ln+=1
        ln+=1 if p['modrm'] else 0
        im=p['imm']
        if im in IMMLEN: ln+=IMMLEN[im]
        elif im in('simmz','relz'): ln+=2 if e==16 else 4
        elif im=='immv':
            ln+=e//8
            if e==64:
                wide=[(a&15)>>2 for a in key[:5] if a>>4==IMM][0]
                ln+= {0:-4,2:-4,1:0,3:0}[wide]   # B8+r id (zero-extending) when the value fits u32
    vis=visible(p); dr=0
    regs=[o for o in vis if o['kind']=='reg']
    if p['mod']=='reg' and regs and regs[0]['reg_src']!='modrm.rm' and any(o['reg_src']=='modrm.rm' for o in regs): dr=1
    return (SPR[p['space']],ln,dr,p['map'],p['opcode'],p['id'])
def mnkey(p):
    return rows[pat2row[p['id']]]['mn']
best=collections.defaultdict(dict)    # mn -> key -> (cost,row)
accept=collections.defaultdict(lambda: collections.defaultdict(dict))  # mn -> key -> rows accepting
nkeys=0; maxvis=C()
for p in P:
    if p['enc_delete']: continue
    vis=visible(p); maxvis[len(vis)]+=1
    mn=mnkey(p); row=pat2row[p['id']]
    seen=set()
    for m,e in ctxs(p):
        # is first operand a 64-bit GPR/mem ?
        f64=False
        if vis:
            a0=atoms(p,vis[0],m,e,False)
            f64=any((a>>0)==a for a in ()) 
            f64=any((mj==G and mn_>>2==3) or (mj==MEM and mn_==5) for mj,mn_ in a0)
        lists=[atoms(p,o,m,e,f64) for o in vis]
        while len(lists)<5: lists.append([(0,0)])
        mode={16:0,32:1,64:2}[m]
        if p['space']=='legacy':
            Es=(0,); Xs=(0,1) if (m==64 and p['rex2'] in('optional','required')) else (0,)
        elif p['space']=='evex':
            Es=(0,1); Xs=(0,1) if m==64 else (0,)
        else: Es=(0,); Xs=(0,)
        hasmem=any(o['kind'] in('mem','agen') for o in vis)
        As=(1,) if p['imm']=='moffs' else ((0,1) if hasmem else (0,))
        VS=({'xmm':1,'ymm':2,'zmm':3}[p['vsib']],) if p['vsib'] else (0,)
        for combo in itertools.product(*lists):
            ops=tuple(mj<<4|mi for mj,mi in combo)
            for E in Es:
                for X in Xs:
                    for A in As:
                        key=ops+(mode|E<<2|X<<3|A<<4|VS[0]<<5,)
                        if key in seen: continue
                        seen.add(key)
                        c=cost(p,m,e,key)
                        b=best[mn].get(key)
                        if b is None or c<b[0]: best[mn][key]=(c,row)
                        if row not in accept[mn][key] or c<accept[mn][key][row]: accept[mn][key][row]=c
    nkeys+=len(seen)
print('visible operand count histogram',sorted(maxvis.items()))
print('pattern-level accepted keys (sum)',nkeys,' distinct (mnemonic,key):',sum(len(v) for v in best.values()))
amb=C()
for mn in accept:
    for k,s in accept[mn].items(): amb[len(s)]+=1
print('rows accepting one full key, histogram',sorted(amb.items()))
out={mn:{k:v[1] for k,v in b.items()} for mn,b in best.items()}
pickle.dump(dict(best=out,accept={mn:dict(a) for mn,a in accept.items()}),open(sys.argv[3],'wb'))
nomn=set(r['mn'] for r in rows)-set(out)
print('mnemonic keys without any encodable key:',len(nomn),sorted(nomn)[:20])
