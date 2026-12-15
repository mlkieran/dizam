# Stage 3: row order per mnemonic, selector classes, statistics.
# usage: python -I classes.py rows.pickle keys.pickle out.pickle
import sys,pickle,collections
C=collections.Counter
R=pickle.load(open(sys.argv[1],'rb')); rows=R['rows']; mnems=R['mnems']
Kp=pickle.load(open(sys.argv[2],'rb')); best=Kp['best']; accept=Kp['accept']
bymn=collections.defaultdict(list)
for i,r in enumerate(rows): bymn[r['mn']].append(i)
# --- forms per mnemonic
h=C(len(v) for v in bymn.values())
print('index keys (mnemonics, cc family = 1):',len(bymn),' rows:',len(rows))
print('forms per mnemonic histogram:',sorted(h.items()))
print('worst:',sorted(((len(v),k) for k,v in bymn.items()),reverse=True)[:15])
tot=len(rows); cum=0
for n in sorted(h):
    cum+=h[n]
print('mnemonics with 1 form: %d (%.1f%%), <=2: %d, <=4: %d'%(h[1],100*h[1]/len(bymn),h[1]+h[2],sum(v for k,v in h.items() if k<=4)))
# --- baseline 16-bit kind signature (reg 1, mem 2, imm/far 4, rel 8) sharing
def ksig(key):
    s=0
    for i,a in enumerate(key[:4]):
        mj=a>>4
        n=0 if mj==0 else 2 if mj==2 else 4 if mj in(3,5) else 8 if mj==4 else 1
        s|=n<<(4*i)
    return s
share=collections.defaultdict(set)
for mn,a in accept.items():
    for k,rs in a.items():
        for r in rs: share[(mn,ksig(k))].add(r)
hs=C(len(v) for v in share.values())
print('distinct (mnemonic, 4-nibble kind signature):',len(share))
print('forms sharing one (mnemonic, kind signature), histogram:',sorted(hs.items()))
print('  mean %.2f, worst:'%(sum(k*v for k,v in hs.items())/len(share)),sorted(((len(v),k[0],hex(k[1])) for k,v in share.items()),reverse=True)[:10])
# precise-check survivors: forms accepting the same FULL key
ha=C(); 
for mn,a in accept.items():
    for k,rs in a.items(): ha[len(rs)]+=1
print('forms accepting one full-detail key, histogram:',sorted(ha.items()))
# --- reachable rows, ordering, classes
order={}       # mn -> list of row ids in final order
cls_of={}      # mn -> class id
classes={}     # frozen map -> id
cl_list=[]
unreach=0; maxd=0; maxrank=0; nruns=0
segs_per=C()
for mn,rl in sorted(bymn.items()):
    b=best[mn]
    wins=collections.defaultdict(list)
    for k,r in b.items(): wins[r].append(k)
    for r in wins: wins[r].sort()
    def sk(r): return (rows[r]['seg'], 0 if r in wins else 1, wins[r][0] if r in wins else (), wins.get(r,[]), rows[r]['map'],rows[r]['opcode'],rows[r]['reg'] or 0, r)
    rl2=sorted(rl,key=sk)
    order[mn]=rl2
    unreach+=sum(1 for r in rl if r not in wins)
    segl=sorted(set(rows[r]['seg'] for r in rl))
    segs_per[tuple(segl)]+=1; nruns+=len(segl)
    pos={}
    cnt=C()
    for r in rl2:
        s=rows[r]['seg']; pos[r]=(segl.index(s),cnt[s]); cnt[s]+=1
    for r in wins:
        maxd=max(maxd,pos[r][1]); maxrank=max(maxrank,pos[r][0])
    fm=frozenset((k,pos[r]) for k,r in b.items())
    if fm not in classes: classes[fm]=len(cl_list); cl_list.append(dict(b={k:pos[r] for k,r in b.items()},mns=[]))
    cls_of[mn]=classes[fm]; cl_list[classes[fm]]['mns'].append(mn)
print('rows never chosen by the encoder (aliases, longer duplicates):',unreach)
print('segment sets per mnemonic:',sorted(segs_per.items(),key=lambda x:-x[1]))
print('(mnemonic,segment) runs:',nruns,' max rank',maxrank,' max delta within a run',maxd)
print('selector classes (distinct key->(rank,delta) maps):',len(cl_list))
triv=[c for c in cl_list if set(c['b'].values())=={(0,0)}]
print('classes whose map is constant (0,0):',len(triv),' mnemonics in them:',sum(len(c['mns']) for c in triv))
hc=C(len(set(c['b'].values())) for c in cl_list)
print('distinct targets per class histogram:',sorted(hc.items()))
print('keys per class: max',max(len(c['b']) for c in cl_list),' total',sum(len(c['b']) for c in cl_list))
print('largest classes by mnemonic count:',sorted(((len(c['mns']),len(set(c['b'].values())),c['mns'][:4]) for c in cl_list),reverse=True)[:12])
# 5th operand needed?
bad5=0
for c in cl_list:
    m={}
    for k,v in c['b'].items():
        k4=k[:4]+k[5:]
        if m.setdefault(k4,v)!=v: bad5+=1
print('classes entries where operand 5 changes the answer:',bad5)
pickle.dump(dict(order=order,cls_of=cls_of,classes=cl_list),open(sys.argv[3],'wb'))
