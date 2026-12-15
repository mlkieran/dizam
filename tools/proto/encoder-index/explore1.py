import json,sys,collections
d=json.load(open(sys.argv[1]))
P=d['patterns']; W=d['widths']
C=collections.Counter
nts=C(); fixed=C(); memw=C(); immw=C(); kinds=C(); vis=C(); src=C()
for p in P:
    for o in p['operands']:
        vis[(o['vis'],o['kind'])]+=1
        if o['vis'] in('EXPL','IMPL'):
            k=o['kind']
            if k=='reg': nts[(o['reg_nt'],o['reg_src'])]+=1
            elif k=='reg_fixed': fixed[(o['reg'],o['vis'])]+=1
            elif k in('mem','agen'): memw[(k,o['width'] or o.get('width_implied'))]+=1
            elif k=='imm': immw[(p['imm'],o['width'],o['vis'])]+=1
            else: kinds[(k,o['name'],o['width'])]+=1
print('VIS',sorted(vis.items()))
print('NTS',len(nts)); 
for k,v in sorted(nts.items()): print('  ',k,v)
print('FIXED',sorted(fixed.items()))
print('MEM',sorted(memw.items(),key=str))
print('IMM',sorted(immw.items(),key=str))
print('OTHER',sorted(kinds.items(),key=str))
print({k:v for k,v in W.items() if k in('v','z','y','b','dq','qq','zd','mem32real','p','s','pseudo','mskw','vv','zv')})
