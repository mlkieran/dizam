# Stage 4: build the scan-free encoder index, measure it, verify it exhaustively, emit C tables + vectors.
# usage: python -I index.py rows.pickle keys.pickle outdir [a16]
import sys,pickle,collections,random,struct,time,os
C=collections.Counter
R=pickle.load(open(sys.argv[1],'rb')); rows=R['rows']; names=R['mnems']
K=pickle.load(open(sys.argv[2],'rb')); accept=K['accept']
outdir=sys.argv[3]; A16=len(sys.argv)>4 and sys.argv[4]=='a16'
random.seed(12345)
GOLD=0x9E3779B1; M32=0xffffffff
# ---- mnemonic ids: alphabetical, each cc family a block of 16 placed where its first member sorts (PLAN 8.4)
CC=['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','P','NP','L','NL','LE','NLE']
CCT=['O','NO','B','NB','Z','NZ','BE','NBE','S','NS','T','F','L','NL','LE','NLE']
fam_of={}; fam_members={}
for pre,cc in (('J',CC),('SET',CC),('CMOV',CC),('CFCMOV',CC),('CCMP',CCT),('CTEST',CCT)):
    fam_members[pre+'cc']=[pre+c for c in cc]
    for c in cc: fam_of[pre+c]=pre+'cc'
units=[]; seenf=set()
for n in names:
    f=fam_of.get(n)
    if f:
        if f not in seenf: seenf.add(f); units.append((f,fam_members[f]))
    else: units.append((n,[n]))
mid={}; ikey_of_id=[None]   # id 0 = DZ_MN_INVALID
for ik,mem in units:
    for n in mem: mid[n]=len(ikey_of_id); ikey_of_id.append(ik)
M=len(ikey_of_id)
# ---- configs: bit0 DZ_NO_VEX (segments 2,3)  bit1 DZ_NO_EVEX (4)  bit2 DZ_NO_AMD (1,3,6)
def dropped(seg,cfg):
    return bool((cfg&1 and seg in(2,3)) or (cfg&2 and seg==4) or (cfg&4 and seg in(1,3,6)))
bymn=collections.defaultdict(list)
for i,r in enumerate(rows): bymn[r['mn']].append(i)
# reference answer per (mnemonic, full key, config) = cheapest accepting row still compiled in
ref={}
for mn,a in accept.items():
    d={}
    for k,rc in a.items():
        t=[]
        for cfg in range(8):
            c=[(cost,r) for r,cost in rc.items() if not dropped(rows[r]['seg'],cfg)]
            t.append(min(c)[1] if c else None)
        d[k]=tuple(t)
    ref[mn]=d
# ---- row order: mnemonic-major; inside a mnemonic reachable rows by (segment, first key won), unreachable last
order=[]; first={}; delta={}
for ik,mem in units:
    rl=bymn[ik]; wins=collections.defaultdict(list)
    for k,t in ref[ik].items():
        for r in set(t):
            if r is not None: wins[r].append(k)
    for r in wins: wins[r].sort()
    rl2=sorted(rl,key=lambda r:(0 if r in wins else 1, rows[r]['seg'], wins[r][0] if r in wins else (), wins.get(r,[]), rows[r]['map'],rows[r]['opcode'],rows[r]['reg'] or 0,r))
    first[ik]=len(order)
    for j,r in enumerate(rl2): delta[r]=j
    order+=rl2
N=len(order); gid={r:i for i,r in enumerate(order)}
# ---- classes
def pack(k):
    return (k[0]|k[1]<<8|k[2]<<16|k[3]<<24, k[5])
classes={}; cl=[]; cls_of={}
for ik,mem in units:
    fm={}
    for k,t in ref[ik].items():
        v=tuple(-1 if r is None else delta[r] for r in t)
        pk=pack(k)
        assert fm.setdefault(pk,v)==v,'5th operand matters'
    f=frozenset(fm.items())
    if f not in classes: classes[f]=len(cl); cl.append(dict(map=fm,mns=[]))
    cls_of[ik]=classes[f]; cl[classes[f]]['mns'].append(ik)
print('raw classes',len(cl))
# ---- mask minimisation (39 key bits), then merge classes equal after masking
def consistent(items,m0,m1):
    d={}
    for (k0,k1),v in items:
        kk=(k0&m0,k1&m1)
        if d.setdefault(kk,v)!=v: return None
    return d
merged={}; ml=[]
for c in cl:
    items=list(c['map'].items()); m0=M32; m1=0x7f
    for bit in list(range(32,39))+list(range(31,-1,-1)):
        if bit>=32:
            t=m1&~(1<<(bit-32))
            if consistent(items,m0,t) is not None: m1=t
        else:
            t=m0&~(1<<bit)
            if consistent(items,t,m1) is not None: m0=t
    d=consistent(items,m0,m1)
    sig=(m0,m1,frozenset(d.items()))
    if sig not in merged: merged[sig]=len(ml); ml.append(dict(m0=m0,m1=m1,map=d,mns=[]))
    ml[merged[sig]]['mns']+=c['mns']; c['final']=merged[sig]
for ik in cls_of: cls_of[ik]=cl[cls_of[ik]]['final']
# put the most used class first (id 0 = trivial)
perm=sorted(range(len(ml)),key=lambda i:(-len(ml[i]['mns']),i)); inv={o:n for n,o in enumerate(perm)}
ml=[ml[i] for i in perm]
for ik in cls_of: cls_of[ik]=inv[cls_of[ik]]
print('classes after masking+dedupe',len(ml),' class0 mnemonics',len(ml[0]['mns']),'mask0',hex(ml[0]['m0']),ml[0]['m1'])
print('masked keys per class: max',max(len(c['map']) for c in ml),'total',sum(len(c['map']) for c in ml))
print('distinct targets per class:',sorted(C(len(set(c['map'].values())) for c in ml).items()))
print('mask bits kept per class histogram:',sorted(C(bin(c['m0']).count('1')+bin(c['m1']).count('1') for c in ml).items()))
# ---- perfect (function-preserving) multiply-shift hash per class
def hx(k0,k1,m0,m1): return ((k0&m0)^(((k1&m1)*GOLD)&M32))
t0=time.time(); tries=0
for c in ml:
    xs={}
    for (k0,k1),v in c['map'].items():
        x=hx(k0,k1,c['m0'],c['m1']); assert xs.setdefault(x,v)==v
    xs=list(xs.items()); T=len(set(v for _,v in xs))
    b=max(1,(T-1).bit_length()); found=None
    while not found:
        s=32-b
        for it in range(4000):
            a=(random.getrandbits(16 if A16 else 32))|1
            tries+=1; tab={}
            for x,v in xs:
                sl=((x*a)&M32)>>s
                if tab.setdefault(sl,v)!=v: break
            else: found=(a,b,tab); break
        if not found: b+=1
    c['a'],c['b'],c['tab']=found
print('hash search: %.1fs, %d multiplier trials'%(time.time()-t0,tries))
# ---- lay out class tables (entries are deltas; config-dependent entries become macros in the source)
tabs=[]; blob=[]; 
def entry(v): return v if v is not None else (0,)*8
for c in ml:
    t=[c['tab'].get(i) for i in range(1<<c['b'])]
    filler=[v for v in t if v is not None][0]
    t=[v if v is not None else filler for v in t]
    # reuse an identical earlier run
    base=None
    for i in range(len(blob)-len(t)+1):
        if blob[i:i+len(t)]==t: base=i; break
    if base is None: base=len(blob); blob+=t
    c['base']=base
cfgdep=sum(1 for v in blob if len(set(x for x in v if x>=0))>1 or (-1 in v and any(x>=0 for x in v)))
print('class-table entries',len(blob),' of which config-dependent (macro in source)',cfgdep,' max delta',max(max(v) for v in blob))
ncls=len(ml)
sz_rec=ncls*(4+(2 if A16 else 4)+2+2)
sz_tab=len(blob)
# ---- mn tables
ids_first=[0]+[first[ikey_of_id[i]] for i in range(1,M)]
nblk=(M+15)//16
mn_blk=[]; mn_off=[]
for b in range(nblk):
    lo=b*16; base=min(ids_first[i] for i in range(max(lo,1),min(lo+16,M)))
    mn_blk.append(base)
for i in range(M):
    o=ids_first[i]-mn_blk[i>>4] if i else 0
    assert 0<=o<256; mn_off.append(o)
mn_cls=[0]+[cls_of[ikey_of_id[i]] for i in range(1,M)]
assert ncls<=256
sz_mn=nblk*2+M+M
# ---- compile-out rank table (only present in reduced builds)
nw=(N+31)//32
segbits=collections.defaultdict(lambda:[0]*nw)
for i,r in enumerate(order): segbits[rows[r]['seg']][i>>5]|=1<<(i&31)
def dropwords(cfg):
    w=[0]*nw
    for sgm,bits in segbits.items():
        if dropped(sgm,cfg): w=[x|y for x,y in zip(w,bits)]
    cum=[0]; 
    for x in w: cum.append(cum[-1]+bin(x).count('1'))
    return w,cum[:-1]
print('--- SIZES (bytes) ---')
print('rows N =',N,' mnemonic ids M =',M-1,'(+1 invalid)')
base_cand=N*4; base_mn=(( M+15)//16+1)*2+M
print('baseline: cand %d + mn_blk %d + mn_off %d = %d'%(base_cand,((M+15)//16+1)*2,M,base_cand+base_mn))
print('new: mn_blk %d + mn_off %d + mn_cls %d + class records %d x %d = %d + class tables %d = %d'%(nblk*2,M,M,ncls,sz_rec//ncls,sz_rec,sz_tab,sz_mn+sz_rec+sz_tab))
print('reduced builds only: drop bitmap %d + cumulative counts %d = %d'%(nw*4,nw*2,nw*6))
# ---- python model of the runtime path, exhaustive verification
def lookup(m,k0,k1,cfgi):
    f=mn_blk[m>>4]+mn_off[m]; c=ml[mn_cls[m]]
    h=(((k0&c['m0'])^(((k1&c['m1'])*GOLD)&M32))*c['a'])&M32
    v=blob[c['base']+(h>>(32-c['b']))][cfgi]
    return f+v if v>=0 else None
nchk=0; bad=0
physmaps={}
for cfg in range(8):
    w,cum=dropwords(cfg)
    physmaps[cfg]=(w,cum)
for ik,mem in units:
    for k,t in ref[ik].items():
        k0,k1=pack(k)
        for m in (mid[mem[0]],mid[mem[-1]]) if len(mem)>1 else (mid[mem[0]],):
            for cfg in range(8):
                g=lookup(m,k0,k1,cfg); nchk+=1
                want=None if t[cfg] is None else gid[t[cfg]]
                if g is not None:
                    w,cum=physmaps[cfg]
                    if (w[g>>5]>>(g&31))&1: g=None      # row compiled out
                if g!=want:
                    # a wildcard slot may return any row when no row is valid; the precise check rejects it
                    if want is None and g is not None and rows[order[g]]['mn']==ik and order[g] not in accept[ik][k]: continue
                    if want is None and g is not None and order[g] in accept[ik][k]: pass
                    bad+=1
print('exhaustive check: %d (mnemonic id, key, config) lookups, mismatches %d'%(nchk,bad))
# rank check
badr=0
for cfg in range(8):
    w,cum=physmaps[cfg]; phys=0
    for g in range(N):
        d=(w[g>>5]>>(g&31))&1
        calc=g-(cum[g>>5]+bin(w[g>>5]&((1<<(g&31))-1)).count('1'))
        if not d:
            if calc!=phys: badr+=1
            phys+=1
print('rank check over 8 configs x %d rows, mismatches %d'%(N,badr))
# ---- decoder side: REG8 groups
grp=collections.defaultdict(set)
for r in rows:
    if r['reg'] is not None: grp[(r['space'],r['map'],r['opcode'])].add(r['reg'])
print('opcode cells with /digit rows:',len(grp),' digits used:',sum(len(v) for v in grp.values()),' padding rows in aligned-8 baseline blocks (lower bound):',sum(8-len(v) for v in grp.values()))
pickle.dump(dict(ml=ml,blob=blob,mn_blk=mn_blk,mn_off=mn_off,mn_cls=mn_cls,order=order,mid=mid,units=units,N=N,M=M,physmaps=physmaps),open(os.path.join(outdir,'index.pickle'),'wb'))
# ---- emit C
if not A16:
    L=[]
    L.append('/* generated by index.py - encoder index model */')
    L.append('#define DZ__NROW %d\n#define DZ__NMN %d'%(N,M))
    L.append('#if defined(DZ_NO_VEX)\n#define DZ__CV 1\n#else\n#define DZ__CV 0\n#endif')
    L.append('#if defined(DZ_NO_EVEX)\n#define DZ__CE 2\n#else\n#define DZ__CE 0\n#endif')
    L.append('#if defined(DZ_NO_AMD)\n#define DZ__CA 4\n#else\n#define DZ__CA 0\n#endif')
    L.append('#define DZ__CFG (DZ__CV|DZ__CE|DZ__CA)')
    L.append('#define DZ__T(a,b,c,d,e,f,g,h) (dz_u8)(DZ__CFG==0?a:DZ__CFG==1?b:DZ__CFG==2?c:DZ__CFG==3?d:DZ__CFG==4?e:DZ__CFG==5?f:DZ__CFG==6?g:h)')
    def arr(t,n,v,per=16):
        s='static const %s %s[%d] = {\n'%(t,n,len(v))
        for i in range(0,len(v),per): s+='\t'+','.join(str(x) for x in v[i:i+per])+',\n'
        return s+'};'
    L.append(arr('dz_u16','mn_blk',mn_blk)); L.append(arr('dz_u8','mn_off',mn_off)); L.append(arr('dz_u8','mn_cls',mn_cls))
    L.append(arr('dz_u32','cl_m0',['0x%08xu'%c['m0'] for c in ml],8))
    L.append(arr('dz_u32','cl_mul',['0x%08xu'%c['a'] for c in ml],8))
    L.append(arr('dz_u16','cl_base',[c['base'] for c in ml]))
    L.append(arr('dz_u16','cl_sm',[(32-c['b'])|c['m1']<<5 for c in ml]))
    ent=[]
    for v in blob:
        vv=[255 if x<0 else x for x in v]
        ent.append(str(vv[0]) if len(set(vv))==1 else 'DZ__T(%s)'%','.join(map(str,vv)))
    L.append(arr('dz_u8','cl_tab',ent,8))
    L.append('#if DZ__CFG')
    L.append('#define DZ__W(l1,v2,v3,e4,x6) ((DZ__CA?l1|v3|x6:0u)|(DZ__CV?v2|v3:0u)|(DZ__CE?e4:0u))')
    L.append('#define DZ__C(l1,v2,v3,e4,x6) (dz_u16)((DZ__CA?l1+x6:0)+((DZ__CA|DZ__CV)?v3:0)+(DZ__CV?v2:0)+(DZ__CE?e4:0))')
    ws=[];cs=[];cum=C()
    for j in range(nw):
        ws.append('DZ__W(%s)'%','.join('0x%xu'%segbits[s][j] for s in (1,2,3,4,6)))
        cs.append('DZ__C(%s)'%','.join(str(cum[s]) for s in (1,2,3,4,6)))
        for s in (1,2,3,4,6): cum[s]+=bin(segbits[s][j]).count('1')
    L.append(arr('dz_u32','row_dw',ws,2)); L.append(arr('dz_u16','row_dc',cs,4)); L.append('#endif')
    open(os.path.join(outdir,'enc_index_tab.h'),'w').write('\n'.join(L)+'\n')
    # vectors: m, k0, k1, expected physical row per config (0xffff = none / don't care flagged 0xfffe)
    with open(os.path.join(outdir,'vectors.bin'),'wb') as f:
        n=0
        for ik,mem in units:
            for k,t in ref[ik].items():
                k0,k1=pack(k)
                for nm in mem:
                    exp=[]
                    for cfg in range(8):
                        if t[cfg] is None: exp.append(0xffff)
                        else:
                            g=gid[t[cfg]]; w,cum2=physmaps[cfg]
                            exp.append(g-(cum2[g>>5]+bin(w[g>>5]&((1<<(g&31))-1)).count('1')))
                    f.write(struct.pack('<HIH8H',mid[nm],k0,k1,*exp)); n+=1
        print('vectors written',n)
