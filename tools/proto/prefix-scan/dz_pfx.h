/*
 * dz_pfx.h - prefix-scan lever: candidates and baselines.
 *
 * Every variant has the same contract:
 *
 *   dz_u32 f(const dz_u8 *p, dz_u32 m64)
 *
 * p     16 readable bytes (the slow path's 24-byte window)
 * m64   1 in 64-bit mode, else 0
 *
 * returns  pfx | n << 16
 *   n    bytes before the opcode (legacy prefixes and REX). n >= 15 means
 *        DZ_E_LONG and the pfx bits are then unspecified.
 *   pfx  PLAN 5.2 layout: 0 `66`, 1 `67`, 2 LOCK, 3 F3, 4 F2, [7:5] segment
 *        (1..6 = ES CS SS DS FS GS), 8 REX in effect, 13 `2E` seen, 14 `3E` seen
 *
 * No include, no libc, no switch, no 64-bit arithmetic anywhere.
 */
#ifndef DZ_PFX_H
#define DZ_PFX_H

typedef unsigned char dz_u8;
typedef unsigned short dz_u16;
typedef unsigned int dz_u32;

#define DZ__NOINL __attribute__((noinline))
typedef dz_u32 __attribute__((aligned(1), may_alias)) dz__u32u;
#define DZ__LD32(p) (*(const dz__u32u *)(p))

/* ------------------------------------------------------------------ */
/* REF: plain reference, written for obviousness, used only by tests   */
/* ------------------------------------------------------------------ */
#ifdef DZ_PFX_WANT_REF
static dz_u32 dz__pfx_ref(const dz_u8 *p, dz_u32 m64)
{
	dz_u32 pfx = 0, n = 0, rex = 0, b, seg;

	for (;;) {
		if (n == 15)
			return 15u << 16;
		b = p[n];
		seg = 0;
		if (b == 0x66) pfx |= 1;
		else if (b == 0x67) pfx |= 2;
		else if (b == 0xf0) pfx |= 4;
		else if (b == 0xf3) pfx = (pfx & ~0x10u) | 8;
		else if (b == 0xf2) pfx = (pfx & ~8u) | 0x10;
		else if (b == 0x26) seg = 1;
		else if (b == 0x2e) { seg = 2; pfx |= 0x2000; }
		else if (b == 0x36) seg = 3;
		else if (b == 0x3e) { seg = 4; pfx |= 0x4000; }
		else if (b == 0x64) seg = 5;
		else if (b == 0x65) seg = 6;
		else if (m64 && b >= 0x40 && b <= 0x4f) { rex = 1; n++; continue; }
		else break;
		if (seg && !(m64 && seg <= 4))
			pfx = (pfx & ~0xe0u) | seg << 5;
		rex = 0;
		n++;
	}
	return pfx | rex << 8 | n << 16;
}
#endif

/* ------------------------------------------------------------------ */
/* L0: PLAN 7.3 baseline. lt category/code + pfx_set/pfx_clr[22]       */
/* ------------------------------------------------------------------ */
#ifdef DZ_PFX_WANT_L0
extern const dz_u8 dz__lt[512];         /* row 0 16/32-bit, row 1 64-bit; exists anyway */
static const dz_u16 dz__pfx_set[22] = {
	0x20, 0x2040, 0x60, 0x4080, 0xa0, 0xc0, 1, 2, 4, 0x10, 8,
	0, 0x2000, 0, 0x4000, 0xa0, 0xc0, 1, 2, 4, 0x10, 8,
};
static const dz_u16 dz__pfx_clr[22] = {
	0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0xe0, 0, 0, 0, 8, 0x10,
	0, 0, 0, 0, 0xe0, 0xe0, 0, 0, 0, 8, 0x10,
};
static dz_u32 dz__pfx_l0(const dz_u8 *p, dz_u32 m64)
{
	const dz_u8 *lt = dz__lt + (m64 << 8);
	dz_u32 pfx = 0, n = 0, rex = 0, c, k;

	for (;;) {
		c = lt[p[n]];
		k = (c >> 5) - 1;
		if (k > 1 || n == 15)
			break;
		rex = k;
		n++;
		if (!k) {
			c = (c & 31) + (m64 << 3) + (m64 << 1) + m64;
			pfx = (pfx & ~(dz_u32)dz__pfx_clr[c]) | dz__pfx_set[c];
		}
	}
	return pfx | rex << 8 | n << 16;
}
#endif

/* ------------------------------------------------------------------ */
/* L1: loop, no table at all                                           */
/* ------------------------------------------------------------------ */
#ifdef DZ_PFX_WANT_L1
/*
 * One byte. s = pfx | rex << 8 | n << 16. Returns s unchanged when p[n] is
 * not a prefix, so applying it again is a no-op.
 *
 * k = b ^ 0x26 with bits 3,4 dropped is 0 for 26 2E 36 3E.
 * 64..67 index 0..3 = FS GS osz asz; F0 F2 F3 index 0 2 3.
 */
static inline dz_u32 dz__pfx1(const dz_u8 *p, dz_u32 s, dz_u32 m64)
{
	dz_u32 n = s >> 16, b = p[n], i = b & 3, t = s & ~0x100u, q;
	dz_u32 null = (dz_u32)(((b ^ 0x26) & 0xe7) == 0);
	dz_u32 c6 = (dz_u32)((b & 0xfc) == 0x64);
	dz_u32 cf = (dz_u32)((b & 0xfc) == 0xf0) & (0xdu >> i);
	dz_u32 rex = (dz_u32)((b & 0xf0) == 0x40) & m64;
	dz_u32 sg, st;

	/* segment code 1..6, 0 when this byte does not set the segment */
	sg = ((((b >> 3) & 3) + 1) & (0u - (null & ~m64))) | ((5 + i) & (0u - (c6 & (i < 2))));
	/* set bits: 66 67 from i - 2, LOCK, F2 0x10 / F3 0x08, hints */
	st = ((i >> 1) << (i & 1)) & (0u - c6);
	st |= ((0x08100004u >> (i << 3)) & 0xff) & (0u - cf);
	st |= ((b & 8) << 10 << ((b >> 4) & 1)) & (0u - null);
	q = (0u - (dz_u32)(sg != 0)) & 0xe0;            /* bits to clear */
	q |= (0u - (cf & (i >> 1))) & 0x18;
	t = (t & ~q) | st | sg << 5 | rex << 8;
	q = null | c6 | cf | rex;                       /* is a prefix */
	return s ^ ((s ^ (t + 0x10000)) & (0u - q));
}

static dz_u32 dz__pfx_l1(const dz_u8 *p, dz_u32 m64)
{
	dz_u32 s = 0, o;

	do {
		o = s;
		s = dz__pfx1(p, s, m64);
	} while (s != o && s < 15u << 16);
	return s;
}
#endif

/* ------------------------------------------------------------------ */
/* U: the L1 byte step applied 15 times through a call tree. No back   */
/* edge, but it is iteration unrolled, not closed form.                */
/* ------------------------------------------------------------------ */
#ifdef DZ_PFX_WANT_U
static DZ__NOINL dz_u32 dz__pfx_u1(const dz_u8 *p, dz_u32 s, dz_u32 m64)
{
	return dz__pfx1(p, s, m64);
}
static DZ__NOINL dz_u32 dz__pfx_u2(const dz_u8 *p, dz_u32 s, dz_u32 m64)
{
	return dz__pfx_u1(p, dz__pfx_u1(p, s, m64), m64);
}
static DZ__NOINL dz_u32 dz__pfx_u4(const dz_u8 *p, dz_u32 s, dz_u32 m64)
{
	return dz__pfx_u2(p, dz__pfx_u2(p, s, m64), m64);
}
static DZ__NOINL dz_u32 dz__pfx_u8(const dz_u8 *p, dz_u32 s, dz_u32 m64)
{
	return dz__pfx_u4(p, dz__pfx_u4(p, s, m64), m64);
}
static dz_u32 dz__pfx_u(const dz_u8 *p, dz_u32 m64)
{
	return dz__pfx_u8(p, dz__pfx_u8(p, 0, m64), m64);       /* 16 steps; n <= 16 */
}
#endif

/* ------------------------------------------------------------------ */
/* S: closed form. Four bytes per step in one u32, four chained steps. */
/* ------------------------------------------------------------------ */
#ifdef DZ_PFX_WANT_S
struct dz__pfx {
	dz_u32 n;       /* bytes consumed */
	dz_u32 seen;    /* 0 `66`, 1 `67`, 2 LOCK, 5 `2E`, 6 `3E` */
	dz_u32 rep;     /* last F2 / F3 byte, 0 none */
	dz_u32 seg;     /* last effective segment prefix byte, 0 none */
};

/* Highest non-zero byte of v; old when v is 0. */
static DZ__NOINL dz_u32 dz__pfx_top(dz_u32 v, dz_u32 old)
{
	dz_u32 t;

	v |= old & ((dz_u32)(v != 0) - 1);
	t = (dz_u32)(v > 0xffff) << 4;
	v >>= t;
	t = (dz_u32)(v > 0xff) << 3;
	return v >> t;
}

/*
 * nm = 0x80808080 outside 64-bit mode, 0 in 64-bit mode.
 *
 * Reads the four bytes at p + n. If the first of them is not a prefix the
 * step changes nothing, so four steps in a row consume a run of up to 16
 * without any test between them.
 *
 * Lane tests are carry chains: with the tested bits isolated (or inverted)
 * and the gaps filled by the addend, adding the low bit of the chain carries
 * into the bit above it exactly when every tested bit is set. Bit 7 of each
 * lane is cleared first, so no carry ever crosses a lane.
 */
static DZ__NOINL void dz__pfx4(const dz_u8 *p, struct dz__pfx *c, dz_u32 nm)
{
	dz_u32 w = DZ__LD32(p + c->n), a, t, u, r, x, x1, e, k, b, f, l;

	a  = w & 0x7f7f7f7f;
	t  = (((a ^ 0x26262626) & 0x67676767) + 0x7f7f7f7f)             /* 26 2E 36 3E */
	   & (((a ^ 0x64646464) & 0x7c7c7c7c) + 0x7f7f7f7f)             /* 64..67 */
	   & ((((a ^ 0x40404040) & 0x70707070) + 0x7f7f7f7f) | nm);     /* 40..4F */
	u  = a ^ 0x71717171;                                            /* F0 F2 F3 -> 1 3 2, F1 -> 0 */
	u  = (u + 0x7c7c7c7c) | ~(u + 0x7f7f7f7f);
	t  = (t ^ ((t ^ u) & w)) & 0x80808080;                          /* bit 7: lane is not a prefix */
	r  = ((t & (0u - t)) >> 7) - 1;                                 /* 0xff in each lane of the leading run */
	x  = w & r;                                                     /* from here every lane is a prefix or 0 */
	x1 = x >> 1;
	c->n += ((r & 0x01010101) * 0x01010101) >> 24;

	e  = (((x ^ 0x10101010) & 0x73737373) + 0x10101010) >> 7 & 0x01010101;  /* 64..67 */
	b  = e & x1;                                                    /* 66 67 */
	l  = b + (b & x);                                               /* 66 -> bit 0, 67 -> bit 1 */
	f  = e ^ b;                                                     /* 64 65 */
	k  = ((x ^ 0x40404040) & 0x60606060) + 0x20202020;              /* bit 7: 26 2E 36 3E */
	f |= (k & nm) >> 7;                                             /* they set the segment outside 64-bit mode */
	c->seg = dz__pfx_top(x & f * 0xff, c->seg);
	k  = k >> 2 & 0x20202020 & x << 2;                              /* 2E 3E */
	l |= k + (k & x << 1);                                          /* 2E -> bit 5, 3E -> bit 6 */
	e  = x >> 7 & 0x01010101;                                       /* F0 F2 F3 */
	b  = e & x1;                                                    /* F2 F3 */
	l |= (e ^ b) << 2;                                              /* F0 -> bit 2 */
	c->rep = dz__pfx_top(x & b * 0xff, c->rep);
	l |= l >> 16;
	c->seen |= l | l >> 8;
}

static dz_u32 dz__pfx_s(const dz_u8 *p, dz_u32 m64)
{
	struct dz__pfx c;
	dz_u32 nm = (m64 - 1) & 0x80808080, n, g, b;

	c.n = 0;
	c.seen = 0;
	c.rep = 0;
	c.seg = 0;
	dz__pfx4(p, &c, nm);
	dz__pfx4(p, &c, nm);
	dz__pfx4(p, &c, nm);
	dz__pfx4(p, &c, nm);
	n = c.n;
	g = c.seg;
	b = p[n - (n != 0)];                    /* the byte before the opcode; p[0] is never REX when n is 0 */
	return (c.seen & 7) | (c.seen & 0x60) << 8
	     | ((0x40u >> (c.rep & 3)) & 0x18)
	     | (((g >> 3) & 3) + (g & 1) + (g >> 6 << 2) + (g != 0)) << 5
	     | ((dz_u32)(b >> 4 == 4) & m64) << 8
	     | n << 16;
}
#endif

#endif
