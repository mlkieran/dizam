/*
 * fmt_test.c - dz_format and the name functions against fmt_vectors.py.
 *
 *   python -I tests/ops_vectors.py && python -I tests/fmt_vectors.py
 *   cc -O2 tests/fmt_test.c -o build/fmt_test && build/fmt_test
 *
 * usage: fmt_test [-d dir]                  (dir defaults to build/fmt_vectors)
 *        fmt_test -dump < lines             ("mode address fmt hexbytes")
 *
 * text.bin record (little-endian): u32 mode | u8 length | u8 text length |
 * u16 fmt | u64 address | the bytes | the text.
 *
 * Checks, counted by name:
 *   readme the sample lines of README.md, typed in by hand
 *   text   dz_format gives the expected text and returns its length
 *   room   the text leaves the reach of the last wide store inside the buffer
 *          dz_format writes directly to (DZ__FMT_BUF)
 *   cap    for every cap from 0 to the length + 2, and around the sizes where
 *          dz_format changes its way: the same return value, the text cut to
 *          cap - 1 characters, terminated, and no byte written at or past cap
 *   mnem   dz_mnem_name of every id, every cap, and of ids out of range
 *   reg    dz_reg_name of every 16-bit register id, every cap
 *   find   dz_mnem_find of every name gives the lowest id with that text, and
 *          0 for names cut short, extended, upper case, empty or unknown;
 *          the name is placed at the end of a heap block of its own size
 *
 * -dump prints the text and the operands for a round trip through another
 * tool: length, mnemonic id, form, pfx, the operands as ops_test -dump does,
 * a tab, the text.
 *
 * Hosted test program: this file may use stdio and stdlib.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* windows.h defines these; the header must not use them as names */
#define near
#define far
#define small char

#define DZ_CFG_NAME_LOOKUP
#define DZ_IMPLEMENTATION
#include "../dizam.h"

#define GUARD 32
#define FILL  0xa5
#define NSHOW 12

enum { C_README, C_TEXT, C_ROOM, C_CAP, C_MNEM, C_REG, C_FIND, C_N };
static const char *const check_name[C_N] = {"readme", "text", "room", "cap", "mnem", "reg", "find"};
static unsigned long pass[C_N], fail[C_N];

static int note(int check, int ok)
{
	if (ok)
		pass[check]++;
	else
		fail[check]++;
	return !ok && fail[check] <= NSHOW;
}

static dz_u64 rd(const unsigned char *p, int n)
{
	dz_u64 v = 0;

	while (n--)
		v = v << 8 | p[n];
	return v;
}

/* what a call with this cap left in buf, which was filled with FILL */
static int cut_ok(const char *buf, size_t size, size_t cap, const char *want, size_t n)
{
	size_t m = n < cap ? n : cap - 1, i;

	if (cap && (memcmp(buf, want, m) || buf[m]))
		return 0;
	for (i = cap; i < size; i++)
		if ((unsigned char)buf[i] != FILL)
			return 0;
	return 1;
}

static void check_text(const struct dz_insn *insn, dz_u64 addr, dz_u32 fmt, const char *want, int n,
		       const unsigned char *code, int len, dz_u32 mode)
{
	static const int around[] = {DZ__FMT_BUF - 1, DZ__FMT_BUF, DZ__FMT_BUF + 1, DZ_FMT_MAX};
	char buf[DZ_FMT_MAX + GUARD];
	int r, cap, i;

	r = dz_format(buf, DZ_FMT_MAX, insn, addr, fmt);
	if (note(C_TEXT, r == n && !strcmp(buf, want))) {
		printf("    FAIL text mode %#x fmt %u ", (unsigned)mode, (unsigned)fmt);
		for (i = 0; i < len; i++)
			printf("%02x", code[i]);
		printf(": \"%s\" (%d), want \"%s\"\n", buf, r, want);
	}
	if (note(C_ROOM, n <= DZ__FMT_LEN))
		printf("    FAIL room: %d characters\n", n);
	if (r != n)
		return;
	for (i = 0; i <= n + 2 + 4; i++) {
		cap = i <= n + 2 ? i : around[i - n - 3];
		memset(buf, FILL, sizeof(buf));
		r = dz_format(buf, (dz_usize)cap, insn, addr, fmt);
		if (note(C_CAP, r == n && cut_ok(buf, sizeof(buf), (size_t)cap, want, (size_t)n)))
			printf("    FAIL cap %d of \"%s\"\n", cap, want);
	}
}

static int run_vectors(const char *dir)
{
	char path[1024], want[256];
	unsigned char head[16], code[16];
	unsigned long count = 0;
	struct dz_insn insn;
	FILE *f;

	sprintf(path, "%.900s/text.bin", dir);
	f = fopen(path, "rb");
	if (!f) {
		printf("cannot open %s\n", path);
		return 1;
	}
	while (fread(head, 1, 16, f) == 16) {
		dz_u32 mode = (dz_u32)rd(head, 4);
		int len = head[4], n = head[5];

		if (len > 15 || fread(code, 1, (size_t)len, f) != (size_t)len ||
		    fread(want, 1, (size_t)n, f) != (size_t)n) {
			printf("%s: bad record\n", path);
			fclose(f);
			return 1;
		}
		want[n] = 0;
		if (dz_decode(&insn, code, (dz_usize)len, mode) != len) {
			fail[C_TEXT]++;
			continue;
		}
		check_text(&insn, rd(head + 8, 8), (dz_u32)rd(head + 6, 2), want, n, code, len,
			   mode);
		count++;
	}
	fclose(f);
	printf("%lu texts\n", count);
	return !count;
}

/* README.md sections 2, 7 and 11 */
static void run_readme(void)
{
	static const struct {
		dz_u32 fmt;
		const char *code, *text;
	} t[] = {
		{0, "488b442408", "mov rax, [rsp+0x8]"},
		{0, "f0480fc10f", "lock xadd [rdi], rcx"},
		{0, "62f17cc958c1", "vaddps zmm0{k1}{z}, zmm0, zmm1"},
		{0, "62f1ed1858cb", "vaddpd zmm1, zmm2, zmm3, {rn-sae}"},
		{0, "62f4fc1c01cb", "{nf} add rax, rbx, rcx"},
		{0, "62f174585800", "vaddps zmm0, zmm1, [rax]{1to16}"},
		{0, "d51801c8", "add r16, rcx"},
		{0, "62f4c40239d8", "ccmpb {dfv=of} rax, rbx"},
		{0, "488b0510000000", "mov rax, [rel 0x1017]"},
		{DZ_FMT_SIZES, "488b442408", "mov rax, qword [rsp+0x8]"},
		{DZ_FMT_UPPER, "f0480fc10f", "LOCK XADD [RDI], RCX"},
		{0, "ebfe", "jmp 0x1000"},
		{DZ_FMT_RELADDR, "ebfe", "jmp $+0x0"},
	};
	char buf[DZ_FMT_MAX];
	unsigned char code[16];
	struct dz_insn insn;
	unsigned x;
	size_t i;

	for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		const char *p = t[i].code;
		int n = 0, used;

		while (sscanf(p, " %2x%n", &x, &used) == 1) {
			code[n++] = (unsigned char)x;
			p += used;
		}
		buf[0] = 0;
		if (dz_decode(&insn, code, (dz_usize)n, DZ_64) == n)
			dz_format(buf, sizeof(buf), &insn, 0x1000, t[i].fmt);
		if (note(C_README, !strcmp(buf, t[i].text)))
			printf("    FAIL readme \"%s\", want \"%s\"\n", buf, t[i].text);
	}
}

static int find(const char *s, size_t n)
{
	char *p = (char *)malloc(n ? n : 1);
	int r;

	memcpy(p, s, n);
	r = dz_mnem_find(p, n);
	free(p);
	return r;
}

/* every cap of one name function; which: 0 mnemonic, 1 register */
static int name_ok(int which, dz_u32 id, const char *want)
{
	char buf[DZ_NAME_MAX + GUARD];
	int n = (int)strlen(want), cap, r, ok = n < DZ_NAME_MAX;

	for (cap = 0; cap <= DZ_NAME_MAX + 1; cap++) {
		memset(buf, FILL, sizeof(buf));
		r = which ? dz_reg_name(id, buf, (dz_usize)cap)
			  : dz_mnem_name(id, buf, (dz_usize)cap);
		ok &= r == n && cut_ok(buf, sizeof(buf), (size_t)cap, want, (size_t)n);
	}
	return ok;
}

#define MAX_ID 65536
static char names[MAX_ID][DZ_NAME_MAX + 8];

static int load_names(const char *dir, const char *file)
{
	char path[1024], text[32];
	int id, n = 0;
	FILE *f;

	memset(names, 0, sizeof(names));
	sprintf(path, "%.900s/%.64s", dir, file);
	f = fopen(path, "r");
	if (!f) {
		printf("cannot open %s\n", path);
		return 0;
	}
	while (fscanf(f, "%d %31s", &id, text) == 2 && id >= 0 && id < MAX_ID) {
		strcpy(names[id], text);
		n++;
	}
	fclose(f);
	return n;
}

static void check_find(int id, int count)
{
	char t[DZ_NAME_MAX + 8];
	int low, i, n = (int)strlen(names[id]), other;

	for (low = 0; strcmp(names[low], names[id]); low++)
		;
	if (note(C_FIND, find(names[id], (size_t)n) == low))
		printf("    FAIL find \"%s\": %d, want %d\n", names[id], find(names[id], (size_t)n),
		       low);
	/* near misses: one character less, one more, upper case */
	for (i = 0; i < 3; i++) {
		strcpy(t, names[id]);
		if (i == 0)
			t[n - 1] = 0;
		else if (i == 1)
			strcat(t, "x");
		else
			t[0] = (char)(t[0] - 'a' + 'A');
		for (other = 0; other < count && strcmp(names[other], t); other++)
			;
		if (note(C_FIND, find(t, strlen(t)) == (other < count ? other : 0)))
			printf("    FAIL find \"%s\"\n", t);
	}
}

static int run_names(const char *dir)
{
	static const char *const unknown[] = {
		"",
		"a",
		"mov ",
		" mov",
		"movv",
		"MOV",
		"xyzzy",
		"aaaaaaaaaaaaaaaaaaaaaaa",
		"aaaaaaaaaaaaaaaaaaaaaaaa",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	};
	int count = load_names(dir, "names.txt"), i;

	if (note(C_MNEM, count == DZ__NMNEM))
		printf("    FAIL %d names, the header has %d\n", count, DZ__NMNEM);
	for (i = 0; i < count; i++)
		if (note(C_MNEM, name_ok(0, (dz_u32)i, names[i])))
			printf("    FAIL mnemonic %d: want \"%s\"\n", i, names[i]);
	for (i = count; i < 4096; i++)
		note(C_MNEM, name_ok(0, (dz_u32)i, "(bad)"));
	note(C_MNEM, name_ok(0, DZ_MN_ADD | DZ_LOCK | DZ_NF, "add"));
	for (i = 0; i < count; i++)
		check_find(i, count);
	for (i = 0; i < (int)(sizeof(unknown) / sizeof(unknown[0])); i++)
		if (note(C_FIND, find(unknown[i], strlen(unknown[i])) == 0))
			printf("    FAIL find \"%s\"\n", unknown[i]);
	/* bytes after a name are not part of it */
	note(C_FIND, dz_mnem_find("movzx", 3) == DZ_MN_MOV);
	note(C_FIND, dz_mnem_find("mov\0\0", 5) == 0);

	if (!load_names(dir, "regs.txt"))
		return 1;
	for (i = 0; i < MAX_ID; i++)
		if (note(C_REG, name_ok(1, (dz_u32)i, names[i])))
			printf("    FAIL register %#x: want \"%s\"\n", (unsigned)i, names[i]);
	note(C_REG, name_ok(1, 0x7fffffff, ""));
	return !count;
}

static int dump(void)
{
	char line[256], text[DZ_FMT_MAX];
	unsigned mode, fmt, x;
	unsigned long long addr;
	int n, i, k;

	while (fgets(line, sizeof(line), stdin)) {
		unsigned char code[32];
		struct dz_insn insn;
		struct dz_op op[DZ_MAX_OPS];
		const char *p;

		if (sscanf(line, "%x %llx %x %n", &mode, &addr, &fmt, &k) != 3)
			return 1;
		n = 0;
		for (p = line + k; n < 32 && sscanf(p, "%2x", &x) == 1; p += 2)
			code[n++] = (unsigned char)x;
		k = dz_decode(&insn, code, (dz_usize)n, mode);
		if (k <= 0) {
			printf("%d\n", k);
			continue;
		}
		n = dz_ops(&insn, op, DZ_MAX_OPS);
		printf("%d %u %u %x", k, insn.mnem, insn.form, insn.pfx);
		for (i = 0; i < n; i++)
			printf(" %u:%u:%u:%x:%x:%x:%lld", op[i].kind, op[i].size, op[i].acc,
			       op[i].attr, op[i].reg, op[i].index, (long long)op[i].val);
		dz_format(text, sizeof(text), &insn, addr, fmt);
		printf("\t%s\n", text);
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *dir = "build/fmt_vectors";
	unsigned long bad = 0, all = 0;
	int c, broken;

	if (argc > 1 && !strcmp(argv[1], "-dump"))
		return dump();
	if (argc > 2 && !strcmp(argv[1], "-d"))
		dir = argv[2];
	run_readme();
	broken = run_vectors(dir);
	broken |= run_names(dir);
	for (c = 0; c < C_N; c++) {
		printf("%-6s %lu/%lu\n", check_name[c], pass[c], pass[c] + fail[c]);
		bad += fail[c];
		all += pass[c] + fail[c];
	}
	printf("fmt_test: %lu checks, %lu failed: %s\n", all, bad, bad || broken ? "FAIL" : "pass");
	return bad || broken;
}
