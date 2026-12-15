import json,sys,collections
d=json.load(open(sys.argv[1]))
P=d['patterns']
C=collections.Counter
def brief(p):
    return (p['id'],p['iclass'],p['space'],p['map'],p['opcode_hex'],p['pp'],p['mod'],p['reg'],p['rm'],p['w'],p['vl'],p['mode'],p['nd'],p['nf'],p['imm'],p['rex2'],p['osz66'],p['eosz'] and {k:v for k,v in p['eosz'].items()},[o['raw'] for o in p['operands']])
print('--BSR0'); 
for p in P:
    if any(o.get('reg')=='BSR0' for o in p['operands']): print(brief(p)); break
print('--rex2 required/absent')
for p in P:
    if p['rex2'] in('required','absent'): print(brief(p))
print('--map4 ADD 01')
for p in P:
    if p['space']=='evex' and p['map']==4 and p['opcode']==1 and p['iclass'].startswith('ADD'): print(brief(p), p['pattern'])
print('--tuples', C((p['disp8_tuple'],p['disp8_esize_bits']) for p in P if p['space']=='evex'))
print('--amd files', C((p['file'],p['space']) for p in P if 'amd' in p['file'].lower()))
print('--ext by space for xop/3dnow', C((p['extension'],p['space']) for p in P if p['space']=='xop' or p['map']==15 or p['extension'] in('SSE4a','SVM','FMA4','TBM','LWP','3DNOW')))
print('--MOV legacy')
for p in P:
    if p['iclass']=='MOV' and p['space']=='legacy': print(brief(p))
print('--PUSH')
for p in P:
    if p['iclass']=='PUSH': print(brief(p))
print('--feature', C(json.dumps(p['feature']) for p in P if p['feature']))
print('--encdelete', sum(p['enc_delete'] for p in P))
print('--legacy pp', C((p['pp'],p['map']) for p in P if p['space']=='legacy'))
