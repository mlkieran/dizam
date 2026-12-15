/*
 * scan64.c - loop-free legacy prefix scan, 64-bit host.
 *
 * dz_u32 dz_pfx_scan64_v1(const dz_u8 *p, dz_u32 mode)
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
 * most 15 and the state is that of its first 15 bytes.
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;
typedef unsigned long long dz_u64;
typedef dz_u64 __attribute__((aligned(1), may_alias)) dz__u64u;

#define DZ__LD64(p)	(*(const dz__u64u *)(p))
#define DZ__L		0x0101010101010101ull
#define DZ__B(c)	((dz_u64)(c) * DZ__L)
#define DZ__H		DZ__B(0x80)

/*
 * Bit 7 of each lane: the byte is not a prefix. Bit 7 of the lane is
 * dropped first, so v + 0x7f sets bit 7 iff v != 0 and never carries out.
 * 26 2E 36 3E: ^26 &67 is 0. 64..67: ^64 &7C is 0. 40..4F: ^40 &70 is 0,
 * forced non-zero by nm outside 64-bit mode. Bytes with bit 7 set take u:
 * F0 F2 F3 ^F1 give 1 3 2, F1 gives 0, anything else >= 4.
 */
static inline dz_u64 dz__np(dz_u64 w, dz_u64 nm)
{
	dz_u64 a = w & ~DZ__H, t, u;

	t = (((a ^ DZ__B(0x26)) & DZ__B(0x67)) + DZ__B(0x7f))
	  & (((a ^ DZ__B(0x64)) & DZ__B(0x7c)) + DZ__B(0x7f))
	  & ((((a ^ DZ__B(0x40)) & DZ__B(0x70)) + DZ__B(0x7f)) | nm);
	u = a ^ DZ__B(0x71);
	u = (u + DZ__B(0x7c)) | ~(u + DZ__B(0x7f));
	return (t ^ ((t ^ u) & w)) & DZ__H;
}

/*
 * x holds only prefix bytes, REX bytes and zero lanes. Outputs, per lane:
 * *l   bit 0 `66`, 1 `67`, 2 F0, 5 `2E`, 6 `3E`
 * *fg  bit 0: 64 or 65
 * *sl  bit 0: 26 2E 36 3E
 * *r3  bit 0: F3        *r2  bit 0: F2
 * e: ^10 &73 is 70 only for 64..67, +10 reaches bit 7. k: ^40 &60 is 60
 * only for 2x/3x, +20 reaches bit 7. Bit 1 picks 66/67 and F2/F3, bit 0
 * then 67 and F3; bit 3 picks 2E/3E, bit 4 then 3E.
 */
static inline void dz__cls(dz_u64 x, dz_u64 *l, dz_u64 *fg, dz_u64 *sl, dz_u64 *r3, dz_u64 *r2)
{
	dz_u64 x1 = x >> 1, e, b, k, h, f, r;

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
	*l  = (b + (b & x)) | (h + (h & x << 1)) | (f ^ r) << 2;
}

dz_u32 dz_pfx_scan64_v1(const dz_u8 *p, dz_u32 mode)
{
	dz_u32 m64 = mode >> 1 & 1, n, c, g, k, pfx;
	dz_u64 nm = (0 - (dz_u64)(m64 ^ 1)) & DZ__H;
	dz_u64 w0 = DZ__LD64(p), w1 = DZ__LD64(p + 8), q0, q1, r0, r1;
	dz_u64 l0, l1, f0, f1, s0, s1, a0, a1, b0, b1, z;

	q0 = dz__np(w0, nm);
	q1 = dz__np(w1, nm) | 1ull << 63;
	/* lowest non-prefix lane isolated, >> 7 to bit 0, - 1: full lanes below it */
	r0 = ((q0 & (0 - q0)) >> 7) - 1;
	r1 = (((q1 & (0 - q1)) >> 7) - 1) & (0 - (r0 >> 63));
	n  = (dz_u32)(((r0 & DZ__L) + (r1 & DZ__L)) * DZ__L >> 56);

	dz__cls(w0 & r0, &l0, &f0, &s0, &a0, &b0);
	dz__cls(w1 & r1, &l1, &f1, &s1, &a1, &b1);

	l0 |= l1;
	l0 |= l0 >> 32;
	g   = (dz_u32)l0;
	g  |= g >> 16;
	g  |= g >> 8;
	pfx = (g & 7) | (g & 0x60) << 8;

	/*
	 * Last of F2/F3: lane masks compare as integers, the highest lane
	 * decides. Disjoint, so a1 == b1 only when both are 0, and
	 * a1 + (a0 > b0) > b1 is the 128-bit a > b.
	 */
	pfx |= (dz_u32)(a1 + (a0 > b0) > b1) << 3;
	pfx |= (dz_u32)(b1 + (b0 > a0) > a1) << 4;

	/* 64-bit mode with any FS/GS in the run: drop ES/CS/SS/DS */
	k  = m64 & ((f0 | f1) != 0);
	z  = (dz_u64)k - 1;
	/* plane 0 = low word, plane 1 = high word; smear down lane by lane */
	z  = f0 | (s0 & z) | (f1 | (s1 & z)) << 1;
	z |= z >> 8;
	z |= z >> 16;
	z |= z >> 32;
	z |= (z >> 1 & 1) * DZ__L;              /* high word hit: low word full */
	c  = (dz_u32)(((z & DZ__L) + (z >> 1 & DZ__L)) * DZ__L >> 56);  /* last seg lane + 1 */
	g  = p[c - (c != 0)];
	/* 26 2E 36 3E 64 65 -> 1..6 */
	pfx |= ((g >> 3 & 3) + (g & 1) + (g >> 4 & 4) + 1) << 5 & (0u - (c != 0));

	g  = p[n - (n != 0)];                   /* p[0] is never REX when n is 0 */
	k  = (g >> 4 == 4) & m64;
	return pfx | k << 8 | (g & 15 & (0u - k)) << 20 | n << 16 | ((n + 1) & 16) << 11;
}
