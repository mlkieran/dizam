/*
 * scan64.c - loop-free legacy prefix scan, 64-bit host.
 *
 * dz_u32 dz_pfx_scan64(const dz_u8 *p, dz_u32 mode)
 *
 * p     16 readable bytes at the instruction
 * mode  PLAN convention, (mode >> 1) & 1 is 64-bit mode
 *
 * returns
 *   [14:0]   pfx, PLAN 5.2 layout (bit 8 = REX in effect)
 *   [15]     15 bytes before the opcode: DZ_E_LONG
 *   [19:16]  bytes before the opcode, 0..15 (legacy, void REX, REX)
 *   [23:20]  REX.WRXB, 0 when bit 8 is clear
 *
 * Lanes are bytes. Lane 15 is forced to "not a prefix", so the run is at
 * most 15 bytes and the state is that of those bytes.
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;
typedef unsigned long long dz_u64;
typedef dz_u64 __attribute__((aligned(1), may_alias)) dz__u64u;

#ifndef DZ__CLS_ATTR
#define DZ__CLS_ATTR	__attribute__((noinline))
#endif
#define DZ__LD64(p)	(*(const dz__u64u *)(p))
#define DZ__L		0x0101010101010101ull
#define DZ__B(c)	((dz_u64)(c) * DZ__L)
#define DZ__H		DZ__B(0x80)

/*
 * Classify 8 lanes. Returns bit 7 of each lane set iff the byte is not a
 * prefix. *fl gets one flag byte per lane:
 *   0 `66`  1 `67`  2 F0  3 64/65  4 26/2E/36/3E  5 `2E`  6 `3E`  7 F2/F3
 *
 * Bit 7 of the lane is dropped first (a), so v + 0x7f sets bit 7 iff
 * v != 0 and never carries into the next lane.
 *   s: a ^ 26 & 67 is 0 for 26 2E 36 3E (bits 3, 4 free)
 *   x: a ^ 64 & 7C is 0 for 64..67
 *   t: a ^ 40 & 70 is 0 for 40..4F, forced non-zero by nm outside 64-bit
 *   u: a ^ 71 is 1 3 2 for F0 F2 F3, 0 for F1, >= 4 otherwise; bit 7
 *      of the result is set for 0 or >= 4. Used only where w has bit 7.
 * In a prefix lane bit 1 tells 66/67 from 64/65 and F2/F3 from F0, bit 0
 * then 67 and F3, bit 3 tells 2E/3E, bit 4 then 3E.
 */
static DZ__CLS_ATTR dz_u64 dz__cls(dz_u64 w, dz_u64 nm, dz_u64 *fl)
{
	dz_u64 a = w & ~DZ__H, w6 = w << 6, s, x, t, u, y, z;

	s = ((a ^ DZ__B(0x26)) & DZ__B(0x67)) + DZ__B(0x7f);
	x = ((a ^ DZ__B(0x64)) & DZ__B(0x7c)) + DZ__B(0x7f);
	t = ((a ^ DZ__B(0x40)) & DZ__B(0x70)) + DZ__B(0x7f);
	u = a ^ DZ__B(0x71);
	u = (u + DZ__B(0x7c)) | ~(u + DZ__B(0x7f));
	t = (((s & x & (t | nm)) & ~w) | (u & w)) & DZ__H;
	s = ~(s | w) & DZ__H;                   /* 2x/3x group, bit 7 */
	x = ~(x | w) & DZ__H;                   /* 6x group */
	u = ~u & w & DZ__H;                     /* F group */
	y = (x & w6) >> 7;                      /* 66/67 at bit 0, + bit 0: 67 at bit 1 */
	z = (s & w << 4) >> 2;                  /* 2E/3E at bit 5, + bit 4: 3E at bit 6 */
	*fl = (y + (y & w)) | (z + (z & w << 1)) | (u & ~w6) >> 5 | (x & ~w6) >> 4 | s >> 3 | (u & w6);
	return t;
}

dz_u32 dz_pfx_scan64(const dz_u8 *p, dz_u32 mode)
{
	dz_u32 m64 = mode >> 1 & 1, n, c, g, k, pfx;
	dz_u64 nm = (0 - (dz_u64)(m64 ^ 1)) & DZ__H, q0, q1, r0, r1, e0, e1, z;

	q0 = dz__cls(DZ__LD64(p), nm, &e0);
	q1 = dz__cls(DZ__LD64(p + 8), nm, &e1) | 1ull << 63;
	/* lowest non-prefix lane isolated, >> 7 to bit 0, - 1: the full lanes below it */
	r0 = ((q0 & (0 - q0)) >> 7) - 1;
	r1 = (((q1 & (0 - q1)) >> 7) - 1) & (0 - (r0 >> 63));
	n  = (dz_u32)(((r0 & DZ__L) + (r1 & DZ__L)) * DZ__L >> 56);
	e0 &= r0;
	e1 &= r1;

	z  = e0 | e1;                           /* any-of flags */
	z |= z >> 32;
	g  = (dz_u32)z;
	g |= g >> 16;
	g |= g >> 8;
	pfx = (g & 7) | (g & 0x60) << 8;
	/* 64-bit mode with any FS/GS: ES/CS/SS/DS lanes drop out */
	z  = (dz_u64)(g >> 3 & m64) - 1;
	/*
	 * Planes: bit 0 seg lanes of word 0, 1 of word 1, 4 F2/F3 lanes of
	 * word 0, 5 of word 1. Smear each plane down to lane 0; a hit in word
	 * 1 fills word 0's plane. The lane sum is then (last seg lane + 1) in
	 * the low nibble and (last F2/F3 lane + 1) in the high nibble; both
	 * are <= 15 since lane 15 is never in the run.
	 */
	z  = ((e0 >> 3 | (e0 >> 4 & z)) & DZ__L) | ((e1 >> 3 | (e1 >> 4 & z)) & DZ__L) << 1
	   | (e0 >> 3 & DZ__B(0x10)) | (e1 >> 2 & DZ__B(0x20));
	z |= z >> 8;
	z |= z >> 16;
	z |= z >> 32;
	z |= (z >> 1 & 0x11) * DZ__L;
	c  = (dz_u32)(((z & DZ__B(0x11)) + (z >> 1 & DZ__B(0x11))) * DZ__L >> 56);
	k  = c >> 4;
	c &= 15;
	g  = p[k - (k != 0)];                   /* last F2/F3 */
	pfx |= (16u >> (g & 1)) & (0u - (k != 0));
	g  = p[c - (c != 0)];                   /* last segment prefix */
	/* 26 2E 36 3E 64 65 -> 1..6 */
	pfx |= ((g >> 3 & 3) + (g & 1) + (g >> 4 & 4) + 1) << 5 & (0u - (c != 0));

	g  = p[n - (n != 0)];                   /* p[0] is never REX when n is 0 */
	k  = (g >> 4 == 4) & m64;
	return pfx | k << 8 | (g & 15 & (0u - k)) << 20 | n << 16 | ((n + 1) & 16) << 11;
}
