/*
 * bench.c - mnemonic text: the fixed-offset pool of dizam.h against the 6-bit
 * token scheme of ../names-and-derived-rows, on the mnemonics of real code.
 *
 *   clang -O2 bench.c fixed.c token.c -o bench && bench <pe file>
 *
 * Every mnemonic id of the first 8 MiB of .text goes to each function in
 * program order; median of 5 runs after a warm-up, pinned to logical CPU 2.
 * "inline move" is what dz_format does: 24 bytes to the output, no bound.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "../../../dizam.h"

int tok_mnem_name(unsigned mn, char *dst, unsigned long long cap);
unsigned fixed_move(unsigned char *p, unsigned id);

#define RUNS 5
static unsigned short *ids;
static size_t nid;
static volatile unsigned long long sink;

static double now(void)
{
	LARGE_INTEGER f, c;

	QueryPerformanceFrequency(&f);
	QueryPerformanceCounter(&c);
	return (double)c.QuadPart / (double)f.QuadPart;
}

static double run(int k)
{
	char buf[64];
	unsigned long long sum = 0;
	double t = now();
	size_t i;

	for (i = 0; i < nid; i++) {
		if (k == 0)
			sum += fixed_move((unsigned char *)buf, ids[i]);
		else if (k == 1)
			sum += (unsigned)dz_mnem_name(ids[i], buf, 32);
		else
			sum += (unsigned)tok_mnem_name(ids[i], buf, 32);
		sum += (unsigned char)buf[0];
	}
	sink += sum;
	return (now() - t) * 1e9 / (double)nid;
}

static int cmp(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

int main(int argc, char **argv)
{
	static const char *const name[] = {"fixed offsets, inline move",
					   "fixed offsets, dz_mnem_name",
					   "6-bit tokens, dz_mnem_name"};
	unsigned char *b, *s, *text = NULL;
	size_t n, len = 0, off;
	unsigned pe, i;
	double t[RUNS];
	FILE *f = argc > 1 ? fopen(argv[1], "rb") : NULL;
	int k, r;

	if (!f)
		return 2;
	SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << 2);
	SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
	fseek(f, 0, SEEK_END);
	n = (size_t)ftell(f);
	fseek(f, 0, SEEK_SET);
	b = (unsigned char *)malloc(n);
	if (!b || fread(b, 1, n, f) != n)
		return 2;
	pe = *(unsigned *)(b + 0x3c);
	s = b + pe + 24 + *(unsigned short *)(b + pe + 20);
	for (i = *(unsigned short *)(b + pe + 6); i; i--, s += 40)
		if (!memcmp(s, ".text", 6)) {
			text = b + *(unsigned *)(s + 20);
			len = *(unsigned *)(s + 16);
		}
	if (!text)
		return 2;
	len = len < 8u << 20 ? len : 8u << 20;
	ids = (unsigned short *)malloc(len * sizeof(*ids));
	for (off = 0; off < len; off += r > 0 ? (size_t)r : 1) {
		struct dz_insn insn;

		r = dz_decode(&insn, text + off, len - off, DZ_64);
		if (r > 0)
			ids[nid++] = insn.mnem;
	}
	printf("%s: %zu instructions\n", argv[1], nid);
	for (k = 0; k < 3; k++) {
		run(k);
		for (r = 0; r < RUNS; r++)
			t[r] = run(k);
		qsort(t, RUNS, sizeof(*t), cmp);
		printf("%-28s %6.2f ns/name  (min %.2f max %.2f)\n", name[k], t[RUNS / 2], t[0],
		       t[RUNS - 1]);
	}
	return 0;
}
