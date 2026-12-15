/* Three dz_mnem_name candidates. Freestanding: no includes, no libcalls. */
typedef unsigned char dz_u8;
typedef unsigned short dz_u16;
typedef unsigned int dz_u32;
typedef unsigned long long dz_usize;
#if defined(__clang__)
#define DZ__FN __attribute__((no_builtin, no_stack_protector))
#else
#define DZ__FN __attribute__((optimize("no-tree-loop-distribute-patterns"), no_stack_protector))
#endif
struct dz__u16 { dz_u16 v; } __attribute__((packed, may_alias));
struct dz__u32 { dz_u32 v; } __attribute__((packed, may_alias));
#define DZ__LD16(p) (((const struct dz__u16 *)(p))->v)
#define DZ__LD32(p) (((const struct dz__u32 *)(p))->v)
#define DZ__ST32(p, x) (((struct dz__u32 *)(p))->v = (x))
#include "names_tab.h"

#ifdef IMPL_TREE
struct dz__out {
	char *dst;
	dz_usize cap;
	dz_u32 n;
};

/* emit from the 6-bit code stream at code index pos; lim = max chars | max codes << 8 */
static __attribute__((noinline)) DZ__FN void dz__nm_seg(struct dz__out *o, dz_u32 pos, dz_u32 lim)
{
	dz_u32 t, n = o->n;

	pos *= 6;
	while ((lim & 0xff) && lim >= 0x100) {
		t = NM_TOK[(DZ__LD16(NM_BLOB + (pos >> 3)) >> (pos & 7)) & 63];
		pos += 6;
		lim -= 0x100;
		do {
			if (n < o->cap)
				o->dst[n] = (char)t;
			n++;
			t >>= 8;
		} while (--lim & 0xff && t);
	}
	o->n = n;
}

DZ__FN int dz_mnem_name(dz_u32 mn, char *dst, dz_usize cap)
{
	struct dz__out o __attribute__((uninitialized));
	const dz_u8 *h;
	dz_u8 xs[8] __attribute__((uninitialized));
	dz_u32 j, pe, base;
#if IMPL_TREE == 3
	dz_u32 c1, c2, s0, s1, s2;
#endif

	if (mn >= NM_COUNT)
		mn = 0;
	o.dst = dst;
	o.cap = cap;
	o.n = 0;
	h    = NM_HDR + (mn & ~7u);
	j    = mn & 7;
	base = NM_BASE[mn >> 3];
	/* x1:x0 = exclusive prefix sums of the eight length nibbles, one per byte */
	pe   = (DZ__LD32(h) & 0x0f0f0f0f) * 0x01010101u;
	DZ__ST32(xs, pe << 8);
	DZ__ST32(xs + 4, (((DZ__LD32(h + 4) & 0x0f0f0f0f) * 0x01010101u) << 8) + (pe >> 24) * 0x01010101u);
#define DZ__EX(m) (base + xs[m])
#if IMPL_TREE == 3
	c1 = j & (j - 1);                       /* parent: lowest set bit cleared */
	c2 = c1 & (c1 - 1);                     /* grandparent; its parent is the block head */
	s0 = h[j] >> 4;
	s1 = h[c1] >> 4;
	s2 = h[c2] >> 4;
	s1 = s1 < s0 ? s1 : s0;                 /* min(s0, s1) */
	s2 = s2 < s1 ? s2 : s1;                 /* min(s0, s1, s2) */
	dz__nm_seg(&o, base, 0xff00 | s2);
	dz__nm_seg(&o, DZ__EX(c2), 0xff00 | (s1 - s2));
	dz__nm_seg(&o, DZ__EX(c1), 0xff00 | (s0 - s1));
#else
	dz__nm_seg(&o, base, 0xff00 | (h[j] >> 4));
#endif
	dz__nm_seg(&o, DZ__EX(j), 0xff | (h[j] & 15) << 8);
	if (cap)
		dst[o.n < cap ? o.n : cap - 1] = 0;
	return (int)o.n;
}
#endif

#ifdef IMPL_BASE
/* PLAN 8.4 as written: walk up to 7 front-coded entries from a checkpoint */
DZ__FN int dz_mnem_name(dz_u32 mn, char *dst, dz_usize cap)
{
	const dz_u8 *p;
	char buf[32] __attribute__((uninitialized));
	dz_u32 k, h, sh, l, i, n;

	if (mn >= NM_COUNT)
		mn = 0;
	p = nmb_blob + nmb_cp[mn >> 3];
	k = mn & 7;
	for (;;) {
		h = *p++;
		sh = h >> 4;
		l = h & 15;
		if (l == 15)
			l = *p++;
		for (i = 0; i < l; i++)
			buf[(sh + i) & 31] = (char)p[i];
		p += l;
		if (!k--)
			break;
	}
	n = sh + l;
	for (i = 0; i < n; i++)
		if (i < cap)
			dst[i] = buf[i & 31];
	if (cap)
		dst[n < cap ? n : cap - 1] = 0;
	return (int)n;
}
#endif
