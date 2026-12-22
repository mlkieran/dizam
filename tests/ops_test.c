/*
 * ops_test.c - dz_ops, dz_detail and dz_target against ops_vectors.py.
 *
 *   python -I tests/ops_vectors.py
 *   cc -O2 tests/ops_test.c -o build/ops_test && build/ops_test
 *
 * usage: ops_test [-d dir] [group ...]      (dir defaults to build/ops_vectors)
 *        ops_test -dump < hex lines         ("mode hexbytes" per line)
 *
 * Record (little-endian): u32 mode | u8 length | u8 operand count | u16 0 |
 * u64 address | u64 dz_target result | the bytes | 16 bytes per operand
 * (struct dz_op) | the 48 bytes of struct dz_info.
 *
 * Checks per vector, counted per group:
 *   dec     dz_decode accepts the bytes with the expected length
 *   count   dz_ops returns the expected count
 *   ops     every operand equals the expectation
 *   detail  every member of struct dz_info equals the expectation
 *   target  dz_target at the vector's address
 *   fill    dz_ops and dz_detail give the same bytes after a 0x00 and a 0xFF
 *           pre-fill
 *   bound   for every max_ops from 0 to the count: the same return value, the
 *           same first operands, and nothing written after them
 *
 * -dump prints what dz_ops says as text for tests/ops_oracle.py.
 *
 * Hosted test program: this file may use stdio and stdlib.
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DZ_IMPLEMENTATION
#include "../dizam.h"

#define SLACK 3 /* operands of guard space after the array */
#define NSHOW 8

enum { C_DEC, C_COUNT, C_OPS, C_DETAIL, C_TARGET, C_FILL, C_BOUND, C_N };
static const char *const check_name[C_N] = {
	"dec", "count", "ops", "detail", "target", "fill", "bound",
};

struct tally {
	unsigned long n, pass[C_N], fail[C_N];
	int shown;
};

static dz_u64 rd(const unsigned char *p, int n)
{
	dz_u64 v = 0;

	while (n--)
		v = v << 8 | p[n];
	return v;
}

static void wr(unsigned char *p, dz_u64 v, int n)
{
	int i;

	for (i = 0; i < n; i++)
		p[i] = (unsigned char)(v >> (8 * i));
}

static void op_bytes(unsigned char *o, const struct dz_op *p)
{
	o[0] = p->kind;
	o[1] = p->size;
	o[2] = p->acc;
	o[3] = p->attr;
	wr(o + 4, p->reg, 2);
	wr(o + 6, p->index, 2);
	wr(o + 8, (dz_u64)p->val, 8);
}

static void info_bytes(unsigned char *o, const struct dz_info *p)
{
	wr(o, p->gpr_rd, 4);
	wr(o + 4, p->gpr_wr, 4);
	wr(o + 8, p->vec_rd, 4);
	wr(o + 12, p->vec_wr, 4);
	wr(o + 16, p->fl_test, 4);
	wr(o + 20, p->fl_mod, 4);
	wr(o + 24, p->fl_set, 4);
	wr(o + 28, p->fl_clr, 4);
	wr(o + 32, p->fl_undef, 4);
	wr(o + 36, p->isa, 2);
	o[38] = p->cat;
	o[39] = p->cpl;
	o[40] = p->k_rd;
	o[41] = p->k_wr;
	o[42] = p->x87;
	o[43] = p->misc;
	wr(o + 44, p->pfx_ok, 2);
	wr(o + 46, p->rsvd, 2);
}

static const struct {
	const char *name;
	int off, size;
} members[] = {
	{"gpr_rd", 0, 4},    {"gpr_wr", 4, 4},	{"vec_rd", 8, 4},  {"vec_wr", 12, 4},
	{"fl_test", 16, 4},  {"fl_mod", 20, 4}, {"fl_set", 24, 4}, {"fl_clr", 28, 4},
	{"fl_undef", 32, 4}, {"isa", 36, 2},	{"cat", 38, 1},	   {"cpl", 39, 1},
	{"k_rd", 40, 1},     {"k_wr", 41, 1},	{"x87", 42, 1},	   {"misc", 43, 1},
	{"pfx_ok", 44, 2},   {"rsvd", 46, 2},
};

static void hex(const unsigned char *p, int n)
{
	while (n-- > 0)
		printf("%02x", *p++);
}

/* count the check; 1 when a failure should be printed */
static int note(struct tally *t, int check, int ok, const unsigned char *code, int len, dz_u32 mode)
{
	if (ok) {
		t->pass[check]++;
		return 0;
	}
	t->fail[check]++;
	if (t->shown >= NSHOW)
		return 0;
	t->shown++;
	printf("    FAIL %-6s ", check_name[check]);
	hex(code, len);
	printf(" mode %#x: ", (unsigned)mode);
	return 1;
}

static void check_bound(struct tally *t, const struct dz_insn *insn, const struct dz_op *full,
			int n, const unsigned char *code, int len, dz_u32 mode)
{
	struct dz_op part[DZ_MAX_OPS + SLACK], guard;
	int m, i, ok = 1;

	memset(&guard, 0xa5, sizeof(guard));
	for (m = 0; m <= n; m++) {
		memset(part, 0xa5, sizeof(part));
		ok &= dz_ops(insn, part, (dz_u32)m) == n;
		for (i = 0; i < DZ_MAX_OPS + SLACK; i++)
			ok &= !memcmp(&part[i], i < m ? &full[i] : &guard, sizeof(guard));
	}
	ok &= dz_ops(insn, NULL, 0) == n;
	if (note(t, C_BOUND, ok, code, len, mode))
		printf("max_ops is not honoured\n");
}

static void run_vector(struct tally *t, const unsigned char *head, const unsigned char *code,
		       const unsigned char *want_ops, const unsigned char *want_info)
{
	dz_u32 mode = (dz_u32)rd(head, 4);
	int len = head[4], nops = head[5], r, n, i, ok;
	struct dz_insn insn;
	struct dz_op a[DZ_MAX_OPS + SLACK], b[DZ_MAX_OPS + SLACK];
	struct dz_info ia, ib;
	unsigned char got[48];
	dz_u64 v;

	t->n++;
	r = dz_decode(&insn, code, (dz_usize)len, mode);
	if (note(t, C_DEC, r == len, code, len, mode))
		printf("dz_decode %d\n", r);
	if (r != len)
		return;
	memset(a, 0x00, sizeof(a));
	memset(b, 0xff, sizeof(b));
	n = dz_ops(&insn, a, DZ_MAX_OPS);
	if (note(t, C_COUNT, n == nops, code, len, mode))
		printf("%d operands, want %d\n", n, nops);
	(void)dz_ops(&insn, b, DZ_MAX_OPS);
	for (i = 0; i < n && i < nops; i++) {
		op_bytes(got, &a[i]);
		ok = !memcmp(got, want_ops + 16 * i, 16);
		if (note(t, C_OPS, ok, code, len, mode)) {
			printf("operand %d is ", i);
			hex(got, 16);
			printf(", want ");
			hex(want_ops + 16 * i, 16);
			printf("\n");
		}
	}
	memset(&ia, 0x00, sizeof(ia));
	memset(&ib, 0xff, sizeof(ib));
	dz_detail(&insn, &ia);
	dz_detail(&insn, &ib);
	info_bytes(got, &ia);
	for (i = 0; i < (int)(sizeof(members) / sizeof(members[0])); i++) {
		int off = members[i].off, size = members[i].size;

		ok = !memcmp(got + off, want_info + off, (size_t)size);
		if (note(t, C_DETAIL, ok, code, len, mode))
			printf("%s = %#llx, want %#llx\n", members[i].name,
			       (unsigned long long)rd(got + off, size),
			       (unsigned long long)rd(want_info + off, size));
	}
	ok = !memcmp(a, b, sizeof(a[0]) * (size_t)n) && !memcmp(&ia, &ib, sizeof(ia));
	if (note(t, C_FILL, ok, code, len, mode))
		printf("result depends on the bytes held before the call\n");
	v = dz_target(&insn, rd(head + 8, 8));
	if (note(t, C_TARGET, v == rd(head + 16, 8), code, len, mode))
		printf("target %#llx, want %#llx\n", (unsigned long long)v,
		       (unsigned long long)rd(head + 16, 8));
	check_bound(t, &insn, a, n, code, len, mode);
}

static int run_file(const char *dir, const char *group, struct tally *t)
{
	char path[1024];
	unsigned char head[24], code[16], ops[16 * 16], info[48];
	FILE *f;

	sprintf(path, "%.900s/%.64s.bin", dir, group);
	f = fopen(path, "rb");
	if (!f) {
		printf("%-7s cannot open %s\n", group, path);
		return 1;
	}
	while (fread(head, 1, 24, f) == 24) {
		if (head[4] > 15 || head[5] > 16 || fread(code, 1, head[4], f) != head[4] ||
		    fread(ops, 16, head[5], f) != head[5] || fread(info, 1, 48, f) != 48) {
			printf("%-7s %s: bad record\n", group, path);
			fclose(f);
			return 1;
		}
		run_vector(t, head, code, ops, info);
	}
	fclose(f);
	return 0;
}

/* one line per input line: mnemonic id, form, then "kind:size:acc:attr:reg:index:val" */
static int dump(void)
{
	char line[256];
	unsigned mode, x;
	int n, i, k;

	while (fgets(line, sizeof(line), stdin)) {
		unsigned char code[32];
		struct dz_insn insn;
		struct dz_op op[DZ_MAX_OPS];
		const char *p;

		if (sscanf(line, "%x %n", &mode, &k) != 1)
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
		printf("\n");
	}
	return 0;
}

int main(int argc, char **argv)
{
	static const char *const all[] = {"rows", "regs", "mem", "wide", "edge", "sdm"};
	const char *dir = "build/ops_vectors";
	const char *const *groups = all;
	int ngroups = (int)(sizeof(all) / sizeof(all[0]));
	unsigned long total = 0, failed = 0, checks = 0;
	int g, c, bad = 0;

	if (argc > 1 && !strcmp(argv[1], "-dump"))
		return dump();
	if (argc > 2 && !strcmp(argv[1], "-d")) {
		dir = argv[2];
		argv += 2;
		argc -= 2;
	}
	if (argc > 1) {
		groups = (const char *const *)(argv + 1);
		ngroups = argc - 1;
	}
	for (g = 0; g < ngroups; g++) {
		struct tally t;

		memset(&t, 0, sizeof(t));
		bad |= run_file(dir, groups[g], &t);
		printf("%-7s %8lu vectors:", groups[g], t.n);
		for (c = 0; c < C_N; c++) {
			if (t.pass[c] + t.fail[c])
				printf(" %s %lu/%lu", check_name[c], t.pass[c],
				       t.pass[c] + t.fail[c]);
			failed += t.fail[c];
			checks += t.pass[c] + t.fail[c];
		}
		printf("\n");
		bad |= !t.n;
		total += t.n;
	}
	printf("ops_test: %lu vectors, %lu checks, %lu failed: %s\n", total, checks, failed,
	       failed || bad ? "FAIL" : "pass");
	return failed || bad ? 1 : 0;
}
