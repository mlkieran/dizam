/* drv.c - compares dz_pfx_scan64 and dz_pfx_scan32 with dz_pfx_ref. Hosted. */
#include <stdio.h>
#include <string.h>

typedef unsigned char dz_u8;
typedef unsigned int dz_u32;

dz_u32 dz_pfx_ref(const dz_u8 *p, dz_u32 mode);
dz_u32 dz_pfx_scan64(const dz_u8 *p, dz_u32 mode);
dz_u32 dz_pfx_scan32(const dz_u8 *p, dz_u32 mode);
dz_u32 dz_pfx_scanS(const dz_u8 *p, dz_u32 mode);
static const char *fname[3] = { "scan64", "scan32", "scanS " };

static const dz_u8 lp[11] = { 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67, 0xf0, 0xf2, 0xf3 };
static const dz_u8 term[6] = { 0x90, 0x0f, 0xf1, 0x00, 0x8b, 0xc4 };   /* non-prefix in every mode */
static const char *sname[3] = { "run 0..16 x single", "exhaustive <=4", "random 5M" };
static unsigned long long pass[3][3], fail[3][3], hist[17];
static dz_u32 rs = 0x9e3779b9u;

static dz_u32 rnd(void)
{
	rs ^= rs << 13;
	rs ^= rs >> 17;
	rs ^= rs << 5;
	return rs;
}

static void check(int set, const dz_u8 *b, dz_u32 mode)
{
	dz_u32 r = dz_pfx_ref(b, mode), v[3], i, j;

	v[0] = dz_pfx_scan64(b, mode);
	v[1] = dz_pfx_scan32(b, mode);
	v[2] = dz_pfx_scanS(b, mode);
	if (set == 2)
		hist[r >> 16 & 15]++;
	for (i = 0; i < 3; i++) {
		if (v[i] == r) {
			pass[set][i]++;
			continue;
		}
		if (!fail[set][i]++) {
			printf("MISMATCH %s %s mode %u ref %08x got %08x:", sname[set], fname[i], mode, r, v[i]);
			for (j = 0; j < 16; j++)
				printf(" %02x", b[j]);
			printf("\n");
		}
	}
}

int main(void)
{
	dz_u8 buf[32];
	dz_u32 mode, i, j, k, len, t, x, alpha[14], na = 0, cnt, d, rp = 0;

	for (i = 0; i < 11; i++)
		alpha[na++] = lp[i];
	alpha[na++] = 0x40;
	alpha[na++] = 0x48;
	alpha[na++] = 0x4f;

	for (mode = 0; mode < 3; mode++) {
		/* 1: every run length 0..16 of every single prefix (and every REX) value, 6 terminators */
		for (i = 0; i < 11 + 16; i++)
			for (len = 0; len <= 16; len++)
				for (t = 0; t < 6; t++) {
					for (j = 0; j < 32; j++)
						buf[j] = (dz_u8)rnd();
					for (j = 0; j < len; j++)
						buf[j] = i < 11 ? lp[i] : (dz_u8)(0x40 + i - 11);
					buf[len] = term[t];
					check(0, buf, mode);
				}
		/* 2: every sequence of 0..4 symbols over 11 prefixes + 40 48 4F, then a terminator, random tail */
		for (k = 0; k <= 4; k++) {
			for (cnt = 1, j = 0; j < k; j++)
				cnt *= na;
			for (x = 0; x < cnt; x++)
				for (t = 0; t < 6; t++) {
					for (j = 0; j < 32; j++)
						buf[j] = (dz_u8)rnd();
					for (d = x, j = 0; j < k; j++, d /= na)
						buf[j] = (dz_u8)alpha[d % na];
					buf[k] = term[t];
					check(1, buf, mode);
				}
		}
		/* 3: random strings, each byte a prefix or REX with p = 0.8 (REX 1 in 4 of those), else any byte */
		for (i = 0; i < 5000000; i++) {
			for (j = 0; j < 32; j++) {
				x = rnd();
				if ((x & 1023) < 819)
					buf[j] = (x >> 10 & 3) ? lp[(x >> 12) % 11] : (dz_u8)(0x40 | (x >> 20 & 15));
				else
					buf[j] = (dz_u8)(x >> 24);
			}
			check(2, buf, mode);
		}
	}
	for (i = 0; i < 3; i++)
		for (j = 0; j < 3; j++) {
			printf("%-20s %s  pass %llu  fail %llu\n", sname[i], fname[j], pass[i][j], fail[i][j]);
			rp |= fail[i][j] != 0;
		}
	printf("random set, ref opc_off histogram (all modes):");
	for (i = 0; i < 16; i++)
		printf(" %u:%llu", i, hist[i]);
	printf("\n");
	return (int)rp;
}
