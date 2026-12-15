/*
 * scan32.c - loop-free legacy prefix scan, 32-bit host. Four u32 words of
 * four byte lanes. Only u32 arithmetic: no 64-bit shift or multiply.
 * Same contract, lane tests and flag byte as scan64.c.
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;
typedef dz_u32 __attribute__((aligned(1), may_alias)) dz__u32u;

#ifndef DZ__CLS_ATTR
#define DZ__CLS_ATTR	__attribute__((noinline))
#endif
#define DZ__LD32(p)	(*(const dz__u32u *)(p))
#define DZ__L		0x01010101u
#define DZ__B(c)	((dz_u32)(c) * DZ__L)
#define DZ__H		DZ__B(0x80)

/*
 * Returns bit 7 per lane: not a prefix. *fl per lane:
 *   0 `66`  1 `67`  2 F0  3 64/65  4 26/2E/36/3E  5 `2E`  6 `3E`  7 F2/F3
 * See scan64.c for the constants.
 */
static DZ__CLS_ATTR dz_u32 dz__cls(dz_u32 w, dz_u32 nm, dz_u32 *fl)
{
	dz_u32 a = w & ~DZ__H, w6 = w << 6, s, x, t, u, y, z;

	s = ((a ^ DZ__B(0x26)) & DZ__B(0x67)) + DZ__B(0x7f);
	x = ((a ^ DZ__B(0x64)) & DZ__B(0x7c)) + DZ__B(0x7f);
	t = ((a ^ DZ__B(0x40)) & DZ__B(0x70)) + DZ__B(0x7f);
	u = a ^ DZ__B(0x71);
	u = (u + DZ__B(0x7c)) | ~(u + DZ__B(0x7f));
	t = (((s & x & (t | nm)) & ~w) | (u & w)) & DZ__H;
	s = ~(s | w) & DZ__H;
	x = ~(x | w) & DZ__H;
	u = ~u & w & DZ__H;
	y = (x & w6) >> 7;
	z = (s & w << 4) >> 2;
	*fl = (y + (y & w)) | (z + (z & w << 1)) | (u & ~w6) >> 5 | (x & ~w6) >> 4 | s >> 3 | (u & w6);
	return t;
}

/* full lanes below the first non-prefix lane; 0 if an earlier word ended the run */
static inline dz_u32 dz__run(dz_u32 q, dz_u32 prev)
{
	return (((q & (0u - q)) >> 7) - 1) & (0u - (prev >> 31));
}

dz_u32 dz_pfx_scan32(const dz_u8 *p, dz_u32 mode)
{
	dz_u32 m64 = mode >> 1 & 1, nm = (m64 - 1) & DZ__H, n, c, g, k, z, v, pfx;
	dz_u32 r0, r1, r2, r3, e0, e1, e2, e3;

	r0 = dz__run(dz__cls(DZ__LD32(p), nm, &e0), ~0u);
	r1 = dz__run(dz__cls(DZ__LD32(p + 4), nm, &e1), r0);
	r2 = dz__run(dz__cls(DZ__LD32(p + 8), nm, &e2), r1);
	r3 = dz__run(dz__cls(DZ__LD32(p + 12), nm, &e3) | 1u << 31, r2);
	n  = ((r0 & DZ__L) + (r1 & DZ__L) + (r2 & DZ__L) + (r3 & DZ__L)) * DZ__L >> 24;
	e0 &= r0;
	e1 &= r1;
	e2 &= r2;
	e3 &= r3;

	g  = e0 | e1 | e2 | e3;
	g |= g >> 16;
	g |= g >> 8;
	pfx = (g & 7) | (g & 0x60) << 8;
	z  = (g >> 3 & m64) - 1;                /* 0: 64-bit mode with FS/GS, ES..DS drop out */
	/* plane i: segment lanes of word i, plane 4 + i: F2/F3 lanes of word i */
	z  = ((e0 >> 3 | (e0 >> 4 & z)) & DZ__L)
	   | ((e1 >> 3 | (e1 >> 4 & z)) & DZ__L) << 1
	   | ((e2 >> 3 | (e2 >> 4 & z)) & DZ__L) << 2
	   | ((e3 >> 3 | (e3 >> 4 & z)) & DZ__L) << 3
	   | (e0 >> 3 & DZ__B(0x10)) | (e1 >> 2 & DZ__B(0x20))
	   | (e2 >> 1 & DZ__B(0x40)) | (e3 & DZ__B(0x80));
	z |= z >> 8;
	z |= z >> 16;                           /* each plane smeared down to lane 0 */
	v  = z & 0xff;
	v |= v >> 1 & 0x77;
	v |= v >> 2 & 0x33;
	z |= (v >> 1 & 0x77) * DZ__L;           /* planes below the highest hit: full */
	z -= z >> 1 & DZ__B(0x55);
	z  = (z & DZ__B(0x33)) + (z >> 2 & DZ__B(0x33));
	c  = z * DZ__L >> 24;                   /* last seg lane + 1 | (last F2/F3 lane + 1) << 4 */
	k  = c >> 4;
	c &= 15;
	g  = p[k - (k != 0)];
	pfx |= (16u >> (g & 1)) & (0u - (k != 0));
	g  = p[c - (c != 0)];
	pfx |= ((g >> 3 & 3) + (g & 1) + (g >> 4 & 4) + 1) << 5 & (0u - (c != 0));

	g  = p[n - (n != 0)];
	k  = (g >> 4 == 4) & m64;
	return pfx | k << 8 | (g & 15 & (0u - k)) << 20 | n << 16 | ((n + 1) & 16) << 11;
}
