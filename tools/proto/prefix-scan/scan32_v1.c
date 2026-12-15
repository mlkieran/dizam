/*
 * scan32.c - loop-free legacy prefix scan, 32-bit host. Four u32 words,
 * four byte lanes each. Only u32 arithmetic: no 64-bit shift or multiply.
 * Same contract and lane tricks as scan64.c.
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;
typedef dz_u32 __attribute__((aligned(1), may_alias)) dz__u32u;

#define DZ__LD32(p)	(*(const dz__u32u *)(p))
#define DZ__L		0x01010101u
#define DZ__B(c)	((dz_u32)(c) * DZ__L)
#define DZ__H		DZ__B(0x80)

/* bit 7 of each lane: not a prefix (see scan64.c) */
static inline dz_u32 dz__np(dz_u32 w, dz_u32 nm)
{
	dz_u32 a = w & ~DZ__H, t, u;

	t = (((a ^ DZ__B(0x26)) & DZ__B(0x67)) + DZ__B(0x7f))
	  & (((a ^ DZ__B(0x64)) & DZ__B(0x7c)) + DZ__B(0x7f))
	  & ((((a ^ DZ__B(0x40)) & DZ__B(0x70)) + DZ__B(0x7f)) | nm);
	u = a ^ DZ__B(0x71);
	u = (u + DZ__B(0x7c)) | ~(u + DZ__B(0x7f));
	return (t ^ ((t ^ u) & w)) & DZ__H;
}

/* run mask of this word: full lanes below the first non-prefix, 0 if an earlier word ended the run */
static inline dz_u32 dz__run(dz_u32 q, dz_u32 prev)
{
	return (((q & (0u - q)) >> 7) - 1) & (0u - (prev >> 31));
}

/*
 * x: prefix, REX and zero lanes only. Returns per lane bit 0 `66`, 1 `67`,
 * 2 F0, 5 `2E`, 6 `3E`; *s bit 0 segment (FS/GS only when *fg is used),
 * *r3 / *r2 bit 0 F3 / F2. *fg bit 0: 64 or 65.
 */
static inline dz_u32 dz__cls(dz_u32 x, dz_u32 *fg, dz_u32 *sl, dz_u32 *r3, dz_u32 *r2)
{
	dz_u32 x1 = x >> 1, e, b, k, h, f, r;

	e   = (((x ^ DZ__B(0x10)) & DZ__B(0x73)) + DZ__B(0x10)) >> 7 & DZ__L;
	b   = e & x1;
	*fg = e ^ b;
	k   = ((x ^ DZ__B(0x40)) & DZ__B(0x60)) + DZ__B(0x20);
	*sl = k >> 7 & DZ__L;
	h   = k >> 2 & x << 2 & DZ__B(0x20);
	f   = x >> 7 & DZ__L;
	r   = f & x1;
	*r3 = r & x;
	*r2 = r ^ *r3;
	return (b + (b & x)) | (h + (h & x << 1)) | (f ^ r) << 2;
}

dz_u32 dz_pfx_scan32_v1(const dz_u8 *p, dz_u32 mode)
{
	dz_u32 m64 = mode >> 1 & 1, n, c, g, k, z, v, pfx, c3, c2;
	dz_u32 nm = (m64 - 1) & DZ__H;
	dz_u32 r0, r1, r2, r3, l;
	dz_u32 f0, f1, f2, f3, s0, s1, s2, s3;
	dz_u32 a0, a1, a2, a3, b0, b1, b2, b3;

	r0 = dz__run(dz__np(DZ__LD32(p), nm), ~0u);
	r1 = dz__run(dz__np(DZ__LD32(p + 4), nm), r0);
	r2 = dz__run(dz__np(DZ__LD32(p + 8), nm), r1);
	r3 = dz__run(dz__np(DZ__LD32(p + 12), nm) | 1u << 31, r2);
	n  = ((r0 & DZ__L) + (r1 & DZ__L) + (r2 & DZ__L) + (r3 & DZ__L)) * DZ__L >> 24;

	l  = dz__cls(DZ__LD32(p) & r0, &f0, &s0, &a0, &b0);
	l |= dz__cls(DZ__LD32(p + 4) & r1, &f1, &s1, &a1, &b1);
	l |= dz__cls(DZ__LD32(p + 8) & r2, &f2, &s2, &a2, &b2);
	l |= dz__cls(DZ__LD32(p + 12) & r3, &f3, &s3, &a3, &b3);
	l |= l >> 16;
	l |= l >> 8;
	pfx = (l & 7) | (l & 0x60) << 8;

	/* last of F2/F3: 128-bit compare of disjoint lane masks, word by word */
	c3 = a0 > b0;
	c2 = b0 > a0;
	c3 = a1 + c3 > b1;
	c2 = b1 + c2 > a1;
	c3 = a2 + c3 > b2;
	c2 = b2 + c2 > a2;
	pfx |= (dz_u32)(a3 + c3 > b3) << 3 | (dz_u32)(b3 + c2 > a3) << 4;

	k  = m64 & ((f0 | f1 | f2 | f3) != 0);
	z  = k - 1;
	/* bit k of each lane: word k */
	z  = f0 | (s0 & z) | (f1 | (s1 & z)) << 1 | (f2 | (s2 & z)) << 2 | (f3 | (s3 & z)) << 3;
	z |= z >> 8;
	z |= z >> 16;
	v  = z & 15;                            /* lane 0: which words hit */
	v |= v >> 1;
	v |= v >> 2;
	z |= (v >> 1) * DZ__L;                  /* words below the highest hit: full */
	c  = ((z & DZ__L) + (z >> 1 & DZ__L) + (z >> 2 & DZ__L) + (z >> 3 & DZ__L)) * DZ__L >> 24;
	g  = p[c - (c != 0)];
	pfx |= ((g >> 3 & 3) + (g & 1) + (g >> 4 & 4) + 1) << 5 & (0u - (c != 0));

	g  = p[n - (n != 0)];
	k  = (g >> 4 == 4) & m64;
	return pfx | k << 8 | (g & 15 & (0u - k)) << 20 | n << 16 | ((n + 1) & 16) << 11;
}
