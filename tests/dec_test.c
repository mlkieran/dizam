/*
 * dec_test.c - dz_len and dz_decode against the vectors of dec_vectors.py.
 *
 *   python -I tests/dec_vectors.py
 *   cc -O2 tests/dec_test.c -o build/dec_test && build/dec_test
 *
 * usage: dec_test [-d dir] [group ...]      (dir defaults to build/dec_vectors)
 *
 * Record (little-endian): u32 mode | u8 avail | i8 dz_len result | i8
 * dz_decode result | u8 0 | avail bytes | the 48 bytes dz_decode must leave.
 *
 * Checks per vector, counted per group:
 *   len     dz_len returns the expected value
 *   ret     dz_decode returns the expected value
 *   tier    README section 5: dz_len L > 0 -> dz_decode L, or DZ_E_INVALID
 *           with insn.len = L; dz_len error -> the same error and insn.len 0
 *   fill    the 48 bytes are the same after a 0x00 and a 0xFF pre-fill
 *   fields  every member of struct dz_insn equals the expectation
 *   poison  nothing changes when the bytes after avail are flipped (the
 *           input sits at the end of a buffer, followed by poison)
 *   tail    for a known length L: the same result with avail = L exactly and
 *           with 40 more readable bytes after the vector
 * With -DDEC_GUARD (Windows, POSIX) the input ends at an inaccessible page,
 * so a read past avail faults instead of going unnoticed.
 *
 * Hosted test program: this file may use stdio and stdlib.  The library
 * itself includes nothing.
 */
#define _CRT_SECURE_NO_WARNINGS /* fopen, sprintf under the UCRT headers */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef DEC_GUARD
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif
#endif

#define DZ_IMPLEMENTATION
#include "../dizam.h"

#ifdef DEC_TWO_STEP
/* every check again through the light call and its completion */
static int two_step(struct dz_insn *insn, const void *buf, dz_usize avail, dz_u32 mode)
{
	int r = dz_id(insn, buf, avail, mode);
	dz_u32 set = insn->flags & (DZ_IF_MODRM | DZ_IF_SIB | DZ_IF_REL);
	dz_u32 key = insn->err << 8 | insn->imm_sz;

	dz_fill(insn);
	dz_fill(insn); /* the second call must change nothing */
	/* what dz_id already gave must stand */
	if ((insn->flags & (DZ_IF_MODRM | DZ_IF_SIB | DZ_IF_REL)) != set ||
	    (insn->imm_sz | (dz_u32)insn->err << 8) != key)
		insn->len ^= 0x80;
	return r;
}
#define dz_decode two_step
#endif

#define MAXV  255 /* longest vector */
#define PAD   64  /* poison after the input */
#define NSHOW 5	  /* failures printed per group */

enum { C_LEN, C_RET, C_TIER, C_FILL, C_FIELDS, C_POISON, C_TAIL, C_N };
static const char *const check_name[C_N] = {
	"len", "ret", "tier", "fill", "fields", "poison", "tail",
};

struct tally {
	unsigned long n;
	unsigned long pass[C_N], fail[C_N];
	int shown;
};

static unsigned char *edge; /* inputs end here; PAD bytes of poison follow */
static int guarded;

static unsigned rd16(const unsigned char *p)
{
	return p[0] | (unsigned)p[1] << 8;
}

static dz_u32 rd32(const unsigned char *p)
{
	return rd16(p) | (dz_u32)rd16(p + 2) << 16;
}

static void setup_arena(void)
{
#ifdef DEC_GUARD
#ifdef _WIN32
	SYSTEM_INFO si;
	DWORD old;
	unsigned char *m;

	GetSystemInfo(&si);
	m = (unsigned char *)VirtualAlloc(NULL, 2 * si.dwPageSize, MEM_COMMIT | MEM_RESERVE,
					  PAGE_READWRITE);
	if (!m || !VirtualProtect(m + si.dwPageSize, si.dwPageSize, PAGE_NOACCESS, &old)) {
		fprintf(stderr, "dec_test: no guard page\n");
		exit(2);
	}
	edge = m + si.dwPageSize;
#else
	long ps = sysconf(_SC_PAGESIZE);
	unsigned char *m = (unsigned char *)mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE,
						 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (m == MAP_FAILED || mprotect(m + ps, ps, PROT_NONE)) {
		fprintf(stderr, "dec_test: no guard page\n");
		exit(2);
	}
	edge = m + ps;
#endif
	guarded = 1;
#else
	edge = (unsigned char *)malloc(MAXV + 41 + PAD);
	if (!edge)
		exit(2);
	edge += MAXV + 41;
#endif
}

/* put n bytes so that they end at `edge`; the PAD bytes after get `poison` */
static unsigned char *place(const unsigned char *data, unsigned n, int poison)
{
	memcpy(edge - n, data, n);
	if (!guarded)
		memset(edge, poison, PAD);
	return edge - n;
}

static void hex(const unsigned char *p, unsigned n)
{
	unsigned i;

	for (i = 0; i < n; i++)
		printf("%02x", p[i]);
}

#define FIELD(name, off, size) {#name, off, size}
static const struct {
	const char *name;
	int off, size;
} fields[] = {
	FIELD(len, 0, 1),     FIELD(opc_off, 1, 1),  FIELD(modrm_off, 2, 1), FIELD(disp_off, 3, 1),
	FIELD(imm_off, 4, 1), FIELD(disp_sz, 5, 1),  FIELD(imm_sz, 6, 1),    FIELD(enc, 7, 1),
	FIELD(mnem, 8, 2),    FIELD(form, 10, 2),    FIELD(opcode, 12, 1),   FIELD(modrm, 13, 1),
	FIELD(sib, 14, 1),    FIELD(szs, 15, 1),     FIELD(ext, 16, 4),	     FIELD(pfx, 20, 2),
	FIELD(seg, 22, 1),    FIELD(flags, 23, 1),   FIELD(reg, 24, 1),	     FIELD(rm, 25, 1),
	FIELD(base, 26, 1),   FIELD(index, 27, 1),   FIELD(scale, 28, 1),    FIELD(vvvv, 29, 1),
	FIELD(err, 30, 1),    FIELD(imm_cls, 31, 1), FIELD(disp, 32, 8),     FIELD(imm, 40, 8)};
#define NFIELDS ((int)(sizeof(fields) / sizeof(fields[0])))

/* the struct as the 48 little-endian bytes of the vector file */
static void insn_bytes(unsigned char *o, const struct dz_insn *i)
{
	int k;
	dz_u64 d = (dz_u64)i->disp, m = (dz_u64)i->imm;

	o[0] = i->len;
	o[1] = i->opc_off;
	o[2] = i->modrm_off;
	o[3] = i->disp_off;
	o[4] = i->imm_off;
	o[5] = i->disp_sz;
	o[6] = i->imm_sz;
	o[7] = i->enc;
	o[8] = (unsigned char)i->mnem;
	o[9] = (unsigned char)(i->mnem >> 8);
	o[10] = (unsigned char)i->form;
	o[11] = (unsigned char)(i->form >> 8);
	o[12] = i->opcode;
	o[13] = i->modrm;
	o[14] = i->sib;
	o[15] = i->szs;
	for (k = 0; k < 4; k++)
		o[16 + k] = (unsigned char)(i->ext >> (8 * k));
	o[20] = (unsigned char)i->pfx;
	o[21] = (unsigned char)(i->pfx >> 8);
	o[22] = i->seg;
	o[23] = i->flags;
	o[24] = i->reg;
	o[25] = i->rm;
	o[26] = i->base;
	o[27] = i->index;
	o[28] = i->scale;
	o[29] = i->vvvv;
	o[30] = i->err;
	o[31] = i->imm_cls;
	for (k = 0; k < 8; k++) {
		o[32 + k] = (unsigned char)(d >> (8 * k));
		o[40 + k] = (unsigned char)(m >> (8 * k));
	}
}

static void note(struct tally *t, int check, int ok, const unsigned char *data, unsigned avail,
		 dz_u32 mode, const char *fmt, ...)
{
	va_list ap;

	if (ok) {
		t->pass[check]++;
		return;
	}
	t->fail[check]++;
	if (t->shown >= NSHOW)
		return;
	t->shown++;
	printf("    FAIL %-6s ", check_name[check]);
	hex(data, avail);
	printf(" avail %u mode %#x: ", avail, (unsigned)mode);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

/* one decode with a pre-filled struct; returns the result, out[] = bytes */
static int decode_bytes(unsigned char *out, const unsigned char *p, unsigned avail, dz_u32 mode,
			int prefill)
{
	struct dz_insn insn;
	int r;

	memset(&insn, prefill, sizeof(insn));
	r = dz_decode(&insn, p, avail, mode);
	insn_bytes(out, &insn);
	if (prefill == 0) { /* the raw bytes too: no padding may be left unwritten */
		struct dz_insn again;

		memset(&again, 0xff, sizeof(again));
		(void)dz_decode(&again, p, avail, mode);
		if (memcmp(&insn, &again, sizeof(insn)))
			out[0] ^= 0x80; /* forces the fill check to fail */
	}
	return r;
}

static void run_vector(struct tally *t, dz_u32 mode, const unsigned char *data, unsigned avail,
		       int want_len, int want_dec, const unsigned char *want)
{
	unsigned char got0[48], got1[48], got2[48];
	unsigned char ext[MAXV + 41];
	const unsigned char *p;
	int len, r0, r1, len2, r2, k, ok;

	t->n++;
	p = place(data, avail, 0xff);
	len = dz_len(p, avail, mode);
	note(t, C_LEN, len == want_len, data, avail, mode, "dz_len %d, want %d", len, want_len);

	r0 = decode_bytes(got0, p, avail, mode, 0x00);
	r1 = decode_bytes(got1, p, avail, mode, 0xff);
	note(t, C_RET, r0 == want_dec, data, avail, mode, "dz_decode %d, want %d", r0, want_dec);
	note(t, C_FILL, r0 == r1 && !memcmp(got0, got1, 48), data, avail, mode,
	     "result depends on the bytes the struct held before the call");

	if (len > 0)
		ok = (r0 == len || r0 == DZ_E_INVALID) && got0[0] == len;
	else
		ok = r0 == len && got0[0] == 0 && len >= DZ_E_LONG;
	note(t, C_TIER, ok, data, avail, mode, "dz_len %d, dz_decode %d with insn.len %d", len, r0,
	     got0[0]);

	ok = 1;
	for (k = 0; k < NFIELDS && ok; k++) {
		if (memcmp(got0 + fields[k].off, want + fields[k].off, fields[k].size)) {
			dz_u64 g = 0, w = 0;
			int b;

			for (b = fields[k].size - 1; b >= 0; b--) {
				g = g << 8 | got0[fields[k].off + b];
				w = w << 8 | want[fields[k].off + b];
			}
			ok = 0;
			note(t, C_FIELDS, 0, data, avail, mode, "%s = %#llx, want %#llx (ret %d)",
			     fields[k].name, (unsigned long long)g, (unsigned long long)w, r0);
		}
	}
	if (ok)
		t->pass[C_FIELDS]++;

	/* the bytes after avail are not input */
	if (!guarded) {
		p = place(data, avail, 0x00);
		len2 = dz_len(p, avail, mode);
		r2 = decode_bytes(got2, p, avail, mode, 0x00);
		note(t, C_POISON, len2 == len && r2 == r0 && !memcmp(got0, got2, 48), data, avail,
		     mode,
		     "result changes with the bytes after avail (dz_len %d / %d, "
		     "dz_decode %d / %d)",
		     len, len2, r0, r2);
	} else {
		t->pass[C_POISON]++; /* a read past avail would have faulted */
	}

	/* bytes at or after the length do not matter either */
	if (want_len > 0) {
		ok = 1;
		if ((unsigned)want_len < avail) {
			p = place(data, (unsigned)want_len, 0xff);
			len2 = dz_len(p, (dz_usize)want_len, mode);
			r2 = decode_bytes(got2, p, (unsigned)want_len, mode, 0x00);
			ok &= len2 == len && r2 == r0 && !memcmp(got0, got2, 48);
		}
		memcpy(ext, data, avail);
		for (k = 0; k < 40; k++)
			ext[avail + k] = (unsigned char)(0xa5 ^ (k * 29) ^ (unsigned)want_len);
		p = place(ext, avail + 40, 0xff);
		len2 = dz_len(p, avail + 40, mode);
		r2 = decode_bytes(got2, p, avail + 40, mode, 0x00);
		ok &= len2 == len && r2 == r0 && !memcmp(got0, got2, 48);
		note(t, C_TAIL, ok, data, avail, mode,
		     "result changes with avail or with the bytes after the instruction");
	} else {
		t->pass[C_TAIL]++;
	}
}

static int run_file(const char *dir, const char *group, struct tally *t)
{
	char path[1024];
	unsigned char head[8], data[MAXV], want[48];
	FILE *f;

	sprintf(path, "%.900s/%.64s.bin", dir, group);
	f = fopen(path, "rb");
	if (!f) {
		printf("%-7s cannot open %s\n", group, path);
		return 1;
	}
	while (fread(head, 1, 8, f) == 8) {
		unsigned avail = head[4];

		if (fread(data, 1, avail, f) != avail || fread(want, 1, 48, f) != 48) {
			printf("%-7s %s: short record\n", group, path);
			fclose(f);
			return 1;
		}
		run_vector(t, rd32(head), data, avail, (signed char)head[5], (signed char)head[6],
			   want);
	}
	fclose(f);
	return 0;
}

/* the DZ_MN_* constants of the header are the ids dz_decode returns */
static int run_ids(struct tally *t)
{
	static const struct {
		const char *name;
		unsigned id;
		unsigned char n, code[6];
	} v[] = {
		{"ADD", DZ_MN_ADD, 2, {0x01, 0xc8}},
		{"MOV", DZ_MN_MOV, 2, {0x89, 0xc8}},
		{"JZ", DZ_MN_JZ, 2, {0x74, 0x00}},
		{"JE", DZ_MN_JE, 2, {0x74, 0x00}},
		{"JNLE", DZ_MN_JNLE, 2, {0x7f, 0x00}},
		{"JG", DZ_MN_JG, 2, {0x7f, 0x00}},
		{"JO", DZ_MN_JO, 2, {0x70, 0x00}},
		{"RET", DZ_MN_RET, 1, {0xc3}},
		{"CALL", DZ_MN_CALL, 5, {0xe8, 0x00, 0x00, 0x00, 0x00}},
		{"NOP", DZ_MN_NOP, 1, {0x90}},
		{"CMOVNZ", DZ_MN_CMOVNZ, 3, {0x0f, 0x45, 0xc1}},
		{"SETNLE", DZ_MN_SETNLE, 3, {0x0f, 0x9f, 0xc0}},
		{"VADDPS", DZ_MN_VADDPS, 4, {0xc5, 0xf8, 0x58, 0xc1}},
		{"CCMPB", DZ_MN_CCMPB, 6, {0x62, 0xf4, 0xc4, 0x02, 0x38, 0xc8}},
		{"CCMPO", DZ_MN_CCMPO, 6, {0x62, 0xf4, 0xc4, 0x00, 0x38, 0xc8}},
		{"CCMPNLE", DZ_MN_CCMPNLE, 6, {0x62, 0xf4, 0xc4, 0x0f, 0x38, 0xc8}},
	};
	unsigned k;

	for (k = 0; k < sizeof(v) / sizeof(v[0]); k++) {
		struct dz_insn insn;
		int r = dz_decode(&insn, place(v[k].code, v[k].n, 0xff), v[k].n, DZ_64);

		t->n++;
		note(t, C_RET, r == v[k].n, v[k].code, v[k].n, DZ_64, "dz_decode %d, want %d", r,
		     v[k].n);
		note(t, C_FIELDS, insn.mnem == v[k].id, v[k].code, v[k].n, DZ_64,
		     "mnem = %#x, want DZ_MN_%s = %#x", insn.mnem, v[k].name, v[k].id);
	}
	note(t, C_FIELDS, DZ_MN_INVALID == 0, v[0].code, 0, DZ_64, "DZ_MN_INVALID is not 0");
	return 0;
}

int main(int argc, char **argv)
{
	static const char *const all[] = {
		"rows", "edge", "flags", "mem", "trunc", "sweep", "rand16", "rand32", "rand64",
	};
	const char *dir = "build/dec_vectors";
	const char *const *groups = all;
	int ngroups = (int)(sizeof(all) / sizeof(all[0]));
	unsigned long total = 0, failed = 0, checks = 0;
	int g, c, bad = 0;

	if (argc > 2 && !strcmp(argv[1], "-d")) {
		dir = argv[2];
		argv += 2;
		argc -= 2;
	}
	if (argc > 1) {
		groups = (const char *const *)(argv + 1);
		ngroups = argc - 1;
	}
	setup_arena();
	printf("dec_test: dizam %u.%u.%u, %u-bit host, %s%s%s\n", (unsigned)(dz_version() >> 16),
	       (unsigned)(dz_version() >> 8) & 255, (unsigned)dz_version() & 255,
	       (unsigned)(8 * sizeof(void *)),
#ifdef DZ__X32
	       "DZ__X32, ",
#else
	       "64-bit shifts, ",
#endif
#ifdef DZ_PORTABLE_LOADS
	       "byte-wise loads",
#else
	       "word loads",
#endif
	       guarded ? ", guard page after the input" : "");
	for (g = 0; g <= ngroups; g++) {
		struct tally t;
		const char *name = g < ngroups ? groups[g] : "ids";

		memset(&t, 0, sizeof(t));
		if (g < ngroups)
			bad |= run_file(dir, name, &t);
		else
			bad |= run_ids(&t);
		printf("%-7s %9lu vectors:", name, t.n);
		for (c = 0; c < C_N; c++) {
			if (t.pass[c] + t.fail[c])
				printf(" %s %lu/%lu", check_name[c], t.pass[c],
				       t.pass[c] + t.fail[c]);
			failed += t.fail[c];
			checks += t.pass[c] + t.fail[c];
		}
		printf("%s\n", t.n ? "" : "  (no vectors)");
		if (!t.n)
			bad = 1;
		total += t.n;
	}
	printf("dec_test: %lu vectors, %lu checks, %lu failed: %s\n", total, checks, failed,
	       failed || bad ? "FAIL" : "pass");
	return failed || bad ? 1 : 0;
}
