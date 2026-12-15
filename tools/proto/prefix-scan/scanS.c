/*
 * scanS.c - loop-free prefix scan, chained form. u32 only, so the same
 * code serves 32- and 64-bit hosts. Same contract as scan64.c.
 *
 * Four applications of one 4-byte step, each reading the 4 bytes at p + n.
 * A step whose first byte is not a prefix changes nothing, so the run of up
 * to 15 needs no test between steps. Reads stay inside p[0..15]: a step
 * starts at n <= 4 * (steps done).
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;
typedef dz_u32 __attribute__((aligned(1), may_alias)) dz__u32u;

#define DZ__NOINL	__attribute__((noinline))
#define DZ__LD32(p)	(*(const dz__u32u *)(p))
#define DZ__L		0x01010101u
#define DZ__B(c)	((dz_u32)(c) * DZ__L)

struct dz__ps {
	dz_u32 n;       /* bytes consumed */
	dz_u32 seen;    /* 0 `66`, 1 `67`, 2 LOCK, 5 `2E`, 6 `3E` */
	dz_u32 rep;     /* last F2 / F3 byte, 0 none */
	dz_u32 seg;     /* last segment prefix byte, 0 none */
	dz_u32 fg;      /* last 64 / 65 byte, 0 none */
};

/* highest non-zero byte of v; old when v is 0 */
static DZ__NOINL dz_u32 dz__top(dz_u32 v, dz_u32 old)
{
	dz_u32 t;

	v |= old & ((dz_u32)(v != 0) - 1);
	t = (dz_u32)(v > 0xffff) << 4;
	v >>= t;
	t = (dz_u32)(v > 0xff) << 3;
	return v >> t;
}

/*
 * nm = 0x80808080 outside 64-bit mode. Lane tests as in scan64.c. Lane
 * 15 - n is byte 15 and is forced to "not a prefix".
 */
static DZ__NOINL void dz__step(const dz_u8 *p, struct dz__ps *c, dz_u32 nm)
{
	dz_u32 w = DZ__LD32(p + c->n), lim = 15 - c->n, a, t, u, r, x, x1, e, k, b, f, l;

	a  = w & DZ__B(0x7f);
	t  = (((a ^ DZ__B(0x26)) & DZ__B(0x67)) + DZ__B(0x7f))
	   & (((a ^ DZ__B(0x64)) & DZ__B(0x7c)) + DZ__B(0x7f))
	   & ((((a ^ DZ__B(0x40)) & DZ__B(0x70)) + DZ__B(0x7f)) | nm);
	u  = a ^ DZ__B(0x71);
	u  = (u + DZ__B(0x7c)) | ~(u + DZ__B(0x7f));
	t  = (t ^ ((t ^ u) & w)) & DZ__B(0x80);
	t |= (0x80u << (lim << 3 & 24)) & (0u - (dz_u32)(lim < 4));
	r  = ((t & (0u - t)) >> 7) - 1;         /* full lanes of the leading run */
	x  = w & r;
	x1 = x >> 1;
	c->n += (r & DZ__L) * DZ__L >> 24;

	e  = (((x ^ DZ__B(0x10)) & DZ__B(0x73)) + DZ__B(0x10)) >> 7 & DZ__L;   /* 64..67 */
	b  = e & x1;                            /* 66 67 */
	l  = b + (b & x);
	f  = e ^ b;                             /* 64 65 */
	k  = ((x ^ DZ__B(0x40)) & DZ__B(0x60)) + DZ__B(0x20);                  /* bit 7: 2x/3x */
	c->fg  = dz__top(x & f * 0xff, c->fg);
	c->seg = dz__top(x & (f | (k >> 7 & DZ__L)) * 0xff, c->seg);
	k  = k >> 2 & DZ__B(0x20) & x << 2;     /* 2E 3E */
	l |= k + (k & x << 1);
	e  = x >> 7 & DZ__L;                    /* F0 F2 F3 */
	b  = e & x1;                            /* F2 F3 */
	l |= (e ^ b) << 2;
	c->rep = dz__top(x & b * 0xff, c->rep);
	l |= l >> 16;
	c->seen |= l | l >> 8;
}

dz_u32 dz_pfx_scanS(const dz_u8 *p, dz_u32 mode)
{
	struct dz__ps c;
	dz_u32 m64 = mode >> 1 & 1, nm = (m64 - 1) & DZ__B(0x80), n, g, k, pfx;

	c.n = 0;
	c.seen = 0;
	c.rep = 0;
	c.seg = 0;
	c.fg = 0;
	dz__step(p, &c, nm);
	dz__step(p, &c, nm);
	dz__step(p, &c, nm);
	dz__step(p, &c, nm);
	n = c.n;
	g = c.seg ^ ((c.seg ^ c.fg) & (0u - (m64 & (c.fg != 0))));     /* 64-bit: FS/GS win */
	pfx = (c.seen & 7) | (c.seen & 0x60) << 8 | ((0x40u >> (c.rep & 3)) & 0x18)
	    | ((g >> 3 & 3) + (g & 1) + (g >> 6 << 2) + (g != 0)) << 5;
	g = p[n - (n != 0)];
	k = (g >> 4 == 4) & m64;
	return pfx | k << 8 | (g & 15 & (0u - k)) << 20 | n << 16 | ((n + 1) & 16) << 11;
}
