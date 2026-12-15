/* test.c - every variant against the reference loop. Hosted: prints. -DNOCRT: exit code = mismatches (capped 255). */
#define DZ_PFX_WANT_REF
#define DZ_PFX_WANT_L0
#define DZ_PFX_WANT_L1
#define DZ_PFX_WANT_U
#define DZ_PFX_WANT_S
#include "dz_pfx.h"
#ifndef NOCRT
#include <stdio.h>
#endif

const dz_u8 dz__lt[512] = {
	[0x26] = 0x20, [0x2e] = 0x21, [0x36] = 0x22, [0x3e] = 0x23, [0x64] = 0x24, [0x65] = 0x25,
	[0x66] = 0x26, [0x67] = 0x27, [0xf0] = 0x28, [0xf2] = 0x29, [0xf3] = 0x2a,
	[256 + 0x26] = 0x20, [256 + 0x2e] = 0x21, [256 + 0x36] = 0x22, [256 + 0x3e] = 0x23,
	[256 + 0x64] = 0x24, [256 + 0x65] = 0x25, [256 + 0x66] = 0x26, [256 + 0x67] = 0x27,
	[256 + 0xf0] = 0x28, [256 + 0xf2] = 0x29, [256 + 0xf3] = 0x2a,
	[256 + 0x40 ... 256 + 0x4f] = 0x40,
};

typedef dz_u32 (*fn_t)(const dz_u8 *, dz_u32);
static const fn_t fns[4] = { dz__pfx_l0, dz__pfx_l1, dz__pfx_u, dz__pfx_s };
static const char *const names[4] = { "L0 loop+tables", "L1 loop no table", "U call tree", "S closed form" };

static dz_u32 bad[4], hist[2][17];
static unsigned long long cases;
static dz_u32 rs = 0x9e3779b9u, rt = 0x12345u;

static dz_u32 rnd(void)
{
	rs ^= rs << 13; rs ^= rs >> 17; rs ^= rs << 5;
	rt = rt * 1664525u + 1013904223u;
	return rs ^ (rt >> 8);
}

static const dz_u8 pfxb[11] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3 };

static void check(const dz_u8 *p, dz_u32 m64, int count)
{
	dz_u32 r = dz__pfx_ref(p, m64), v, i;

	cases++;
	if (count)
		hist[m64][r >> 16]++;
	for (i = 0; i < 4; i++) {
		v = fns[i](p, m64);
		if (r >> 16 == 15 ? v >> 16 < 15 : v != r) {
			if (!bad[i]++) {
#ifndef NOCRT
				dz_u32 j;
				printf("FIRST MISMATCH %s m64=%u ref=%08x got=%08x bytes:", names[i], m64, r, v);
				for (j = 0; j < 16; j++) printf(" %02x", p[j]);
				printf("\n");
#endif
			}
		}
	}
}

static int run(void)
{
	static const dz_u8 alpha[18] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3,
					 0x40, 0x48, 0x4f, 0x90, 0xf1, 0x00, 0x6c };
	static const dz_u8 pads[4] = { 0x26, 0x67, 0x65, 0xf2 };
	dz_u8 buf[32];
	dz_u32 m64, i, j, k, pos, b, len, x, pd;

	for (m64 = 0; m64 < 2; m64++) {
		/* A: every string of 5 symbols from an 18-symbol alphabet, behind 0..11 pad prefixes of 4 kinds */
		for (pd = 0; pd < 4; pd++)
		for (k = 0; k < 12; k++)
			for (x = 0; x < 18u * 18 * 18 * 18 * 18; x++) {
				dz_u32 y = x;
				for (j = 0; j < 32; j++) buf[j] = 0x90;
				for (j = 0; j < k; j++) buf[j] = pads[pd];
				for (j = 0; j < 5; j++) { buf[k + j] = alpha[y % 18]; y /= 18; }
				check(buf, m64, 0);
			}
		/* B: all 256 values at each of 16 positions, 4000 random prefix contexts each */
		for (pos = 0; pos < 16; pos++)
			for (b = 0; b < 256; b++)
				for (i = 0; i < 4000; i++) {
					for (j = 0; j < 32; j++) {
						x = rnd();
						buf[j] = (x & 0x300) ? pfxb[(x & 0xff) % 11] : (dz_u8)(0x40 | (x >> 12 & 15));
					}
					if (i & 1)
						for (j = pos + 1; j < 32; j++) buf[j] = (dz_u8)rnd();
					buf[pos] = (dz_u8)b;
					check(buf, m64, 0);
				}
		/* C: random prefix strings, intended run 0..17, random tail */
		for (len = 0; len <= 17; len++)
			for (i = 0; i < 400000; i++) {
				for (j = 0; j < 32; j++) buf[j] = (dz_u8)rnd();
				for (j = 0; j < len; j++) {
					x = rnd();
					buf[j] = (x & 0x300) ? pfxb[(x & 0xff) % 11] : (dz_u8)(0x40 | (x >> 12 & 15));
				}
				if (i & 3)      /* 3 in 4: force a non-prefix byte after the run */
					buf[len] = (i & 4) ? 0x0f : (dz_u8)(0x80 + (rnd() & 0x3f));
				check(buf, m64, 1);
			}
	}
	return (int)(bad[0] + bad[1] + bad[2] + bad[3]);
}

#ifdef NOCRT
int entry(void)
{
	int r = run();
	return r > 255 ? 255 : r;       /* 0 = all variants agree with the reference */
}
#else
int main(void)
{
	dz_u32 i, m;
	int r = run();

	printf("cases %llu (per variant)\n", cases);
	for (i = 0; i < 4; i++)
		printf("%-18s mismatches %u\n", names[i], bad[i]);
	for (m = 0; m < 2; m++) {
		printf("random set C, m64=%u, cases per reference n:", m);
		for (i = 0; i <= 15; i++) printf(" %u:%u", i, hist[m][i]);
		printf("\n");
	}
	return r != 0;
}
#endif
