/*
 * dec_bench.c - timing of dz_len, dz_decode, dz_ops, dz_detail, dz_format and
 * dz_mnem_name, optionally of HDE64.
 *
 *   clang -O2 tests/dec_bench.c -o build/bench/dec_bench
 *   clang -O2 -DDEC_HDE -Ibuild/hde/v1.3.3 tests/dec_bench.c -o build/bench/dec_bench_hde
 *   dec_bench <pe file> [rows.bin or -] [MiB]
 *
 * Input: the first MiB (default 8) of the .text section of a PE file, swept
 * linearly in 64-bit mode, and the valid 64-bit and other-mode encodings of
 * build/dec_vectors/rows.bin, one per row, each in its own mode.  Every
 * figure is the median of 5 timed runs after one warm-up run.  The thread is
 * pinned to logical CPU 2 (a P-core on the development machine) at high
 * priority.
 *
 * dz_ops, dz_detail, dz_format and dz_mnem_name are timed on instructions
 * decoded beforehand, 1024 at a time (their struct dz_insn fits the L2 cache),
 * so the figure is their own cost.  "decode+fmt" is one sweep that decodes and
 * formats each instruction.  -DDEC_NO_OPS leaves dz_ops and what follows it
 * out, for a header without them, -DDEC_NO_FMT the text functions.
 *
 * With -DDEC_HDE the file pulls in hde64.c from the include path and adds:
 * hde64_disasm over the same sweep (following its own lengths), and the
 * number of dz_len instruction starts at which the two lengths differ.
 *
 * Hosted test program: stdio and stdlib are fine here.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#ifdef DEC_HDE
#include "hde64.c"
#endif

#define DZ_IMPLEMENTATION
#include "../dizam.h"

#define PAD  64
#define RUNS 5

#ifndef DEC_FLAGS
#define DEC_FLAGS "?"
#endif

#if defined(__clang__)
#define CC_NAME "clang " __clang_version__
#elif defined(__GNUC__)
#define CC_NAME "gcc " __VERSION__
#else
#define CC_NAME "unknown"
#endif

static double now(void)
{
#ifdef _WIN32
	static LARGE_INTEGER f;
	LARGE_INTEGER c;

	if (!f.QuadPart)
		QueryPerformanceFrequency(&f);
	QueryPerformanceCounter(&c);
	return (double)c.QuadPart / (double)f.QuadPart;
#else
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec * 1e-9;
#endif
}

static void pin(void)
{
#ifdef _WIN32
	SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
	SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
	SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)1 << 2);
#endif
}

static unsigned char *slurp(const char *path, size_t *n)
{
	FILE *f = fopen(path, "rb");
	unsigned char *b;

	if (!f) {
		fprintf(stderr, "dec_bench: cannot open %s\n", path);
		exit(2);
	}
	fseek(f, 0, SEEK_END);
	*n = (size_t)ftell(f);
	fseek(f, 0, SEEK_SET);
	b = (unsigned char *)malloc(*n + PAD);
	if (!b || fread(b, 1, *n, f) != *n) {
		fprintf(stderr, "dec_bench: cannot read %s\n", path);
		exit(2);
	}
	memset(b + *n, 0x90, PAD);
	fclose(f);
	return b;
}

static unsigned rd16(const unsigned char *p)
{
	return p[0] | (unsigned)p[1] << 8;
}

static unsigned rd32(const unsigned char *p)
{
	return rd16(p) | rd16(p + 2) << 16;
}

/* PE/COFF: e_lfanew at 0x3c, then the section table after the optional header */
static unsigned char *pe_text(unsigned char *img, size_t n, size_t max, size_t *len)
{
	unsigned pe, nsec, opt, i;
	unsigned char *s;

	if (n < 0x40 || img[0] != 'M' || img[1] != 'Z')
		goto bad;
	pe = rd32(img + 0x3c);
	if (pe + 24 > n || rd32(img + pe) != 0x4550)
		goto bad;
	nsec = rd16(img + pe + 6);
	opt = rd16(img + pe + 20);
	s = img + pe + 24 + opt;
	for (i = 0; i < nsec; i++, s += 40) {
		unsigned raw = rd32(s + 16), off = rd32(s + 20);

		if (memcmp(s, ".text", 6) || (size_t)off + raw > n)
			continue;
		*len = raw < max ? raw : max;
		return img + off;
	}
bad:
	fprintf(stderr, "dec_bench: no .text section\n");
	exit(2);
}

static unsigned long long fnv(const unsigned char *p, size_t n)
{
	unsigned long long h = 0xcbf29ce484222325ull;

	while (n--)
		h = (h ^ *p++) * 0x100000001b3ull;
	return h;
}

static int cmp_d(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

static double median(double *t)
{
	qsort(t, RUNS, sizeof(*t), cmp_d);
	return t[RUNS / 2];
}

static unsigned char *code, *rows;
static size_t ncode, nrow, nrowb;
static unsigned *row_off, *row_mode;
static volatile unsigned long long sink;

#ifdef DEC_NO_OPS
#define DEC_NO_FMT
#endif

enum { K_LEN, K_DEC, K_ID, K_HDE, K_OPS, K_DETAIL, K_FMT, K_NAME, K_DECFMT };

static unsigned long sweep(int k)
{
	struct dz_insn insn;
#ifdef DEC_HDE
	hde64s hs;
#endif
	unsigned long long sum = 0;
	unsigned long cnt = 0;
	size_t off;
	int r;
#ifndef DEC_NO_FMT
	char text[DZ_FMT_MAX];
#endif

	for (off = 0; off < ncode; off += (size_t)r, cnt++) {
		if (k == K_LEN) {
			r = dz_len(code + off, ncode + PAD - off, DZ_64);
			if (r <= 0)
				r = 1;
		} else if (k == K_ID) {
			r = dz_id(&insn, code + off, ncode + PAD - off, DZ_64);
			sum += insn.mnem;
			if (r <= 0)
				r = insn.len ? insn.len : 1;
		} else if (k == K_DEC) {
			r = dz_decode(&insn, code + off, ncode + PAD - off, DZ_64);
			sum += insn.mnem;
			if (r <= 0)
				r = insn.len ? insn.len : 1;
#ifndef DEC_NO_FMT
		} else if (k == K_DECFMT) {
			r = dz_decode(&insn, code + off, ncode + PAD - off, DZ_64);
			if (r > 0)
				sum += (unsigned)dz_format(text, sizeof(text), &insn, off, 0) +
				       (unsigned char)text[0];
			else
				r = insn.len ? insn.len : 1;
#endif
		} else {
#ifdef DEC_HDE
			r = (int)hde64_disasm(code + off, &hs);
			sum += hs.opcode;
			if (r <= 0)
				r = 1;
#endif
		}
	}
	sink += sum;
	return cnt;
}

#ifndef DEC_NO_OPS
#define BLOCK 1024
static struct dz_insn block[BLOCK];

static unsigned long long run_block(int k, unsigned n)
{
	struct dz_op op[DZ_MAX_OPS];
	struct dz_info info;
#ifndef DEC_NO_FMT
	char text[DZ_FMT_MAX];
#endif
	unsigned long long sum = 0;
	unsigned i;

	for (i = 0; i < n; i++) {
		if (k == K_OPS) {
			sum += (unsigned)dz_ops(&block[i], op, DZ_MAX_OPS);
			sum += op[0].reg;
#ifndef DEC_NO_FMT
		} else if (k == K_FMT) {
			sum += (unsigned)dz_format(text, sizeof(text), &block[i], 0x140001000, 0);
			sum += (unsigned char)text[0];
		} else if (k == K_NAME) {
			sum += (unsigned)dz_mnem_name(block[i].mnem, text, sizeof(text));
			sum += (unsigned char)text[0];
#endif
		} else {
			dz_detail(&block[i], &info);
			sum += info.gpr_rd ^ info.fl_mod;
		}
	}
	return sum;
}

/* seconds spent in dz_ops or dz_detail over the sweep or the row encodings */
static double timed_blocks(int k, int over_rows, unsigned long *count)
{
	double t = 0, t0;
	size_t at = 0, end = over_rows ? nrow : ncode;
	unsigned n;
	int r;

	*count = 0;
	while (at < end) {
		for (n = 0; n < BLOCK && at < end;) {
			const unsigned char *p = over_rows ? rows + row_off[at] : code + at;
			size_t avail = over_rows ? nrowb + PAD - row_off[at] : ncode + PAD - at;

			r = dz_decode(&block[n], p, avail, over_rows ? row_mode[at] : DZ_64);
			n += r > 0;
			at += over_rows ? 1 : r > 0 ? (size_t)r : block[n].len ? block[n].len : 1;
		}
		sink += run_block(k, n); /* warm: the first pass is not timed */
		t0 = now();
		sink += run_block(k, n);
		t += now() - t0;
		*count += n;
	}
	return t;
}

static void time_blocks(int k, const char *name, int over_rows)
{
	double t[RUNS], m;
	unsigned long cnt = 0;
	int i;

	for (i = 0; i < RUNS; i++)
		t[i] = timed_blocks(k, over_rows, &cnt);
	m = median(t);
	printf("%-12s %-6s %9lu insns  %6.2f ns/insn  (min %.2f max %.2f)\n", name,
	       over_rows ? "rows" : "sweep", cnt, m * 1e9 / cnt, t[0] * 1e9 / cnt,
	       t[RUNS - 1] * 1e9 / cnt);
}
#endif

static void row_pass(int k, int reps)
{
	struct dz_insn insn;
	unsigned long long sum = 0;
	size_t i;
	int rep;

	for (rep = 0; rep < reps; rep++) {
		for (i = 0; i < nrow; i++) {
			const unsigned char *p = rows + row_off[i];
			size_t avail = nrowb + PAD - row_off[i];

			if (k == K_LEN) {
				sum += (unsigned)dz_len(p, avail, row_mode[i]);
			} else {
				dz_decode(&insn, p, avail, row_mode[i]);
				sum += insn.mnem;
			}
		}
	}
	sink += sum;
}

static void time_sweep(int k, const char *name)
{
	double t[RUNS], m, t0;
	unsigned long cnt = 0;
	int i;

	sweep(k);
	for (i = 0; i < RUNS; i++) {
		t0 = now();
		cnt = sweep(k);
		t[i] = now() - t0;
	}
	m = median(t);
	printf("%-12s sweep  %9lu insns  %6.2f ns/insn  %7.1f MB/s  (min %.2f max %.2f)\n", name,
	       cnt, m * 1e9 / cnt, ncode / m / 1e6, t[0] * 1e9 / cnt, t[RUNS - 1] * 1e9 / cnt);
}

static void time_rows(int k, const char *name)
{
	double t[RUNS], m, t0;
	int i, reps = 20;

	row_pass(k, reps);
	for (i = 0; i < RUNS; i++) {
		t0 = now();
		row_pass(k, reps);
		t[i] = now() - t0;
	}
	m = median(t) / reps;
	printf("%-12s rows   %9zu insns  %6.2f ns/insn  %7.1f MB/s\n", name, nrow, m * 1e9 / nrow,
	       nrowb / m / 1e6);
}

#ifdef DEC_HDE
/* at every dz_len start of the sweep: does hde64_disasm give the same length */
static void hde_agree(void)
{
	unsigned long starts = 0, diff = 0, herr = 0, vex = 0, map3 = 0;
	unsigned long rdiff = 0, r64 = 0;
	hde64s hs;
	size_t off, i;
	int r, h;

	for (off = 0; off < ncode; off += (size_t)r) {
		r = dz_len(code + off, ncode + PAD - off, DZ_64);
		if (r <= 0) {
			r = 1;
			continue;
		}
		starts++;
		h = (int)hde64_disasm(code + off, &hs);
		herr += !!(hs.flags & F_ERROR);
		if (h != r) {
			struct dz_insn insn;

			diff++;
			dz_decode(&insn, code + off, ncode + PAD - off, DZ_64);
			vex += (insn.enc >> 4) != 0;
			map3 += (insn.enc >> 4) == 0 && (insn.enc & 15) >= 2;
		}
	}
	printf("hde64 vs dz_len, sweep: %lu starts, %lu lengths differ (%lu VEX/EVEX/XOP, "
	       "%lu legacy 0F38/0F3A), hde F_ERROR on %lu\n",
	       starts, diff, vex, map3, herr);
	for (i = 0; i < nrow; i++) {
		if ((row_mode[i] & 3) != DZ_64)
			continue;
		r64++;
		r = dz_len(rows + row_off[i], nrowb + PAD - row_off[i], row_mode[i]);
		h = (int)hde64_disasm(rows + row_off[i], &hs);
		rdiff += h != r;
	}
	printf("hde64 vs dz_len, 64-bit row encodings: %lu, %lu lengths differ\n", r64, rdiff);
}
#endif

int main(int argc, char **argv)
{
	unsigned char *img, *vec = NULL;
	size_t nimg, nvec = 0, off, max = 8;

	if (argc < 2) {
		fprintf(stderr, "usage: dec_bench <pe file> [rows.bin or -] [MiB]\n");
		return 2;
	}
	if (argc > 3)
		max = (size_t)atoi(argv[3]);
	pin();
	img = slurp(argv[1], &nimg);
	code = pe_text(img, nimg, max << 20, &ncode);
	img = (unsigned char *)malloc(ncode + PAD);
	memcpy(img, code, ncode);
	memset(img + ncode, 0x90, PAD);
	code = img;
	printf("compiler: %s; flags: %s\n", CC_NAME, DEC_FLAGS);
	printf("input: %s .text, first %zu bytes, fnv1a64 %016llx\n", argv[1], ncode,
	       fnv(code, ncode));

	if (argc > 2 && strcmp(argv[2], "-")) {
		vec = slurp(argv[2], &nvec);
		rows = (unsigned char *)malloc(nvec + PAD);
		row_off = (unsigned *)malloc(sizeof(unsigned) * (nvec / 56 + 1));
		row_mode = (unsigned *)malloc(sizeof(unsigned) * (nvec / 56 + 1));
		/* record: u32 mode, u8 avail, i8 len, i8 ret, u8 0, bytes, 48 bytes */
		for (off = 0; off + 8 <= nvec; off += 8 + vec[off + 4] + 48) {
			int len = (signed char)vec[off + 5];

			if (len <= 0)
				continue;
			memcpy(rows + nrowb, vec + off + 8, (size_t)len);
			row_off[nrow] = (unsigned)nrowb;
			row_mode[nrow++] = rd32(vec + off);
			nrowb += (size_t)len;
		}
		memset(rows + nrowb, 0x90, PAD);
		printf("rows: %s, %zu encodings, %zu bytes, fnv1a64 %016llx\n", argv[2], nrow,
		       nrowb, fnv(rows, nrowb));
	}

	time_sweep(K_LEN, "dz_len");
	time_sweep(K_DEC, "dz_decode");
	time_sweep(K_ID, "dz_id");
#ifdef DEC_HDE
	time_sweep(K_HDE, "hde64");
#endif
#ifndef DEC_NO_OPS
	time_blocks(K_OPS, "dz_ops", 0);
	time_blocks(K_DETAIL, "dz_detail", 0);
#endif
#ifndef DEC_NO_FMT
	time_blocks(K_FMT, "dz_format", 0);
	time_blocks(K_NAME, "dz_mnem_name", 0);
	time_sweep(K_DECFMT, "decode+fmt");
#endif
	if (nrow) {
		time_rows(K_LEN, "dz_len");
		time_rows(K_DEC, "dz_decode");
#ifndef DEC_NO_OPS
		time_blocks(K_OPS, "dz_ops", 1);
		time_blocks(K_DETAIL, "dz_detail", 1);
#endif
#ifndef DEC_NO_FMT
		time_blocks(K_FMT, "dz_format", 1);
#endif
	}
#ifdef DEC_HDE
	hde_agree();
#endif
	return 0;
}
