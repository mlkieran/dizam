# Print selected records for hand spot checks.  Usage: python -I show.py <patterns.json>
import json,collections,sys
d=json.load(open(sys.argv[1]))
P=d['patterns']; C=collections.Counter
print('reg_src',C((o['reg_src']) for p in P for o in p['operands'] if o['kind']=='reg'))
def show(t,f,lim=8):
    print(t); k=0
    for p in P:
        if f(p):
            print('  #%d %s %s map%s %s | mod=%s reg=%s rm=%s pp=%s w=%s vl=%s mode=%s imm=%s nd=%s nf=%s scc=%s b=%s aaa=%s z=%s rex2=%s eosz=%s | %s || %s'%(p['id'],p['iclass'],p['space'],p['map'],p['opcode_hex'],p['mod'],p['reg'],p['rm'],p['pp'],p['w'],p['vl'],p['mode'],p['imm'],p['nd'],p['nf'],p['scc'],p['evex_b'],p['evex_aaa'],p['evex_z'],p['rex2'],json.dumps(p['eosz']),' '.join(o['raw'] for o in p['operands'] if o['vis']=='EXPL'),p['pattern_src'][:120]))
            k+=1
            if k>=lim: break
show('VADDPS evex',lambda p:p['iclass']=='VADDPS' and p['space']=='evex',10)
show('SETcc zu 0x44',lambda p:p['space']=='evex' and p['map']==4 and p['opcode']==0x44,6)
show('IMUL map4 6B',lambda p:p['space']=='evex' and p['map']==4 and p['opcode']==0x6B,12)
show('KMOVW',lambda p:p['iclass']=='KMOVW',10)
show('MOV_CR',lambda p:p['iclass']=='MOV_CR',10)
show('mod any',lambda p:p['mod']=='any',10)
show('CCMPB',lambda p:p['iclass']=='CCMPB',4)
show('PUSH2',lambda p:p['iclass'] in('PUSH2','PUSH2P'),4)
print('Jcc'); print(sorted((p['opcode_hex'],p['map'],p['iclass'],p['imm'],p['mode']) for p in P if p['space']=='legacy' and ((p['map']==0 and 0x70<=p['opcode']<=0x7F) or (p['map']==1 and 0x80<=p['opcode']<=0x8F))))
show('B0/B8',lambda p:p['space']=='legacy' and p['map']==0 and p['opcode'] in (0xB0,0xB8),6)
show('C7',lambda p:p['space']=='legacy' and p['map']==0 and p['opcode']==0xC7,8)
show('reg range',lambda p:p['reg_range'],4)
show('mask=3',lambda p:p['evex_aaa']==3,2)
show('ADD map4 01',lambda p:p['space']=='evex' and p['map']==4 and p['opcode']==0x01,12)
show('PUSH/POP 50/58',lambda p:p['space']=='legacy' and p['map']==0 and p['opcode'] in(0x50,0x58),8)
show('E8/E9',lambda p:p['space']=='legacy' and p['map']==0 and p['opcode'] in(0xE8,0xE9),8)
