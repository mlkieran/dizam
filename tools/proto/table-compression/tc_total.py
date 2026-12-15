# tc_total.py - totals from counts.json (written by tc_emit.py).  Run: python -I tc_total.py counts.json
import json, sys
c = json.load(open(sys.argv[1]))
N = c['N']
fixed = 64 + 256 + 128 + 88                      # mrm, imm_k, sm_shape, pfx_set+pfx_clr (PLAN 11, exact)
def show(name, parts):
    t = sum(v for _, v in parts)
    print('%-34s %6d   = %s' % (name, t, ' + '.join('%s %d' % p for p in parts)))
    return t
print('--- decode core (tiers 1-2) ---')
p0 = 45032
p1 = show('plan layout, real counts', [('lt', 6 * 256), ('fixed', fixed), ('root', c['NR'] * 512), ('sel', c['nsel'] * 2),
                                       ('sm/fb/fn', 208), ('dsc', N * 4)])
p2 = show('recommended', [('lt', 256 + 256 + c['ltn'] + 16), ('fixed', fixed), ('rk', c['rk5']), ('root', c['rootc'] * 2),
                          ('sel', c['nsel'] * 2), ('sm/fb/fn', 208 + 64), ('row', N * 4), ('shape', c['shape'] * 4)])
print('plan estimate %d ; real-count baseline %d ; recommended %d ; saved vs plan %d ; saved vs real-count baseline %d'
      % (p0, p1, p2, p0 - p2, p1 - p2))
print('--- detail (tier 3) ---')
d0 = 40360
d1 = show('plan layout, real counts', [('aux', N * 4), ('tpl', c['tpl_hdr_entries'] * 2), ('attr', c['attr'] * 8),
                                       ('flg', c['nflag'] * 20), ('impl', c['nimpl'] * 12)])
d2 = show('recommended', [('tpl', c['pool'] * 2), ('attr', c['attr'] * 8), ('flg', c['nflag'] * 20), ('impl', c['nimpl'] * 12)])
print('plan estimate %d ; real-count baseline %d ; recommended %d ; saved vs plan %d ; saved vs real-count baseline %d'
      % (d0, d1, d2, d0 - d2, d1 - d2))
print('--- both ---  plan %d ; real-count baseline %d ; recommended %d' % (p0 + d0, p1 + d1, p2 + d2))
print('plan aux lever with real counts: aux u16 %d + pair u32 %d = %d vs aux u32 %d'
      % (N * 2, c['pairs'] * 4, N * 2 + c['pairs'] * 4, N * 4))
print('length tier: plan %d ; recommended %d' % (6 * 256 + fixed, 256 + 256 + c['ltn'] + 16 + fixed))
