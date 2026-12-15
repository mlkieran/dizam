/* tc_test.c - exhaustive check of the compressed decode-side tables against the
 * uncompressed reference arrays emitted by tc_emit.py.  Freestanding-style lookups;
 * stdio only for the report.
 */
#include <stdio.h>
#include "tc_tables.h"

typedef unsigned char dz_u8;
typedef unsigned short dz_u16;
typedef unsigned int dz_u32;

struct dz__ld32 { dz_u32 v; } __attribute__((packed, may_alias));
#define DZ__LD32(p) (((const struct dz__ld32 *)(p))->v)

/* baseline: root[(row << 8) + op] */
__attribute__((noinline)) dz_u32 tc_root_base(dz_u32 row, dz_u32 op)
{
	return ref_root[(row << 8) + op];
}

/* recommended: presence bitmap + rank, 16 cells per 24-bit chunk; r = sm_root word */
__attribute__((noinline)) dz_u32 tc_root_rank(dz_u32 r, dz_u32 op)
{
	dz_u32 e = DZ__LD32(tc_rk + ((r >> 11) * 16 + (op >> 4)) * 3);
	dz_u32 b = op & 15, n = e & ((1u << b) - 1);

	n -= (n >> 1) & 0x5555;
	n  = (n & 0x3333) + ((n >> 2) & 0x3333);
	n  = (n + (n >> 4)) & 0x0f0f;
	n  = (n + (n >> 8)) & 31;
	return tc_root[(r & 0x7ff) + ((e >> 16) & 0xff) + n] & (0u - ((e >> b) & 1));
}

/* variant: 32 cells per chunk, u32 bitmap + u8 prefix (two loads) */
__attribute__((noinline)) dz_u32 tc_root_rank32(dz_u32 r, dz_u32 op)
{
	dz_u32 i = (r >> 11) * 8 + (op >> 5);
	dz_u32 w = tc_bm32[i], b = op & 31, n = w & ((1u << b) - 1);

	n -= (n >> 1) & 0x55555555;
	n  = (n & 0x33333333) + ((n >> 2) & 0x33333333);
	n  = (((n + (n >> 4)) & 0x0f0f0f0f) * 0x01010101) >> 24;
	return tc_root[(r & 0x7ff) + tc_pre32[i] + n] & (0u - ((w >> b) & 1));
}

/* recommended: 32 cells per 5-byte record {u32 bitmap, u8 entries before} */
__attribute__((noinline)) dz_u32 tc_root_rank5(dz_u32 r, dz_u32 op)
{
	const dz_u8 *p = tc_rk5 + ((r >> 11) * 8 + (op >> 5)) * 5;
	dz_u32 w = DZ__LD32(p), b = op & 31, n = w & ((1u << b) - 1);

	n -= (n >> 1) & 0x55555555;
	n  = (n & 0x33333333) + ((n >> 2) & 0x33333333);
	n  = (((n + (n >> 4)) & 0x0f0f0f0f) * 0x01010101) >> 24;
	return tc_root[(r & 0x7ff) + p[4] + n] & (0u - ((w >> b) & 1));
}

/* map-0 shape byte, one row for all modes: bit 7 = "not this shape in 64-bit mode" */
__attribute__((noinline)) dz_u32 tc_lt0_get(dz_u32 op, dz_u32 m64)
{
	dz_u32 la = tc_lt0[op];
	dz_u32 alt = ((op & 0xf0) == 0x40) ? 0x50 : (op == 0xd5) ? 0x45 : 0x7f;   /* slow path only */

	return (la & 0x80 & (0u - m64)) ? alt : (la & 0x7f);
}

/* fast-path form: only needs "leave the fast path", never the alt value */
__attribute__((noinline)) dz_u32 tc_lt0_fast(dz_u32 op, dz_u32 m64)
{
	return tc_lt0[op] & (0x7f | m64 << 7);
}

/* packed shape rows for the non-uniform slow-path maps: 4 bits per cell + palette */
__attribute__((noinline)) dz_u32 tc_ltn_get(dz_u32 row, dz_u32 op)
{
	return tc_ltpal[(tc_ltn[(row << 7) + (op >> 1)] >> ((op & 1) << 2)) & 15];
}

int main(void)
{
	dz_u32 r, op, f, i, bad = 0, n = 0;

	for (r = 0; r < TC_NR; r++)
		for (op = 0; op < 256; op++) {
			dz_u32 want = tc_root_base(r, op);

			n++;
			if (tc_root_rank(tc_sm_root[r], op) != want)
				bad++;
			if (tc_root_rank32(tc_sm_root[r], op) != want)
				bad++;
			if (tc_root_rank5(tc_sm_root[r], op) != want)
				bad++;
		}
	printf("root: %u cells checked (three rank variants), %u mismatches\n", n, bad);

	n = 0;
	for (f = 0; f < TC_N; f++) {
		dz_u32 w = tc_row[f];
		dz_u32 x = tc_shape[(w >> 11) & 0x3ff];

		n++;
		if ((w & 0x7ff) != ref_mn[f] || (w >> 21) != ref_attr[f])
			bad++;
		if (f >= 8) {
			if ((x & 0x1ffff) != ref_d[f] || ((x >> 17) & 0x7ff) != ref_off[f] ||
			    ((x >> 28) & 7) != ref_cnt[f])
				bad++;
			for (i = 0; i < ref_cnt[f]; i++)
				if (tc_tpl[((x >> 17) & 0x7ff) + i] != ref_slots[ref_slot_at[f] + i])
					bad++;
		}
	}
	printf("rows: %u rows checked (mnemonic, descriptor, template offset/count/slots, attr), %u mismatches\n", n, bad);

	n = 0;
	for (op = 0; op < 256; op++) {
		n += 2;
		if (tc_lt0_get(op, 0) != ref_lt32[op])
			bad++;
		if (tc_lt0_get(op, 1) != ref_lt64[op])
			bad++;
		/* fast path must stay on the fast path exactly when the mode's own row would */
		if ((tc_lt0_fast(op, 0) < 0x20) != (ref_lt32[op] < 0x20))
			bad++;
		if ((tc_lt0_fast(op, 1) < 0x20) != (ref_lt64[op] < 0x20))
			bad++;
		if (tc_lt0_fast(op, 0) < 0x20 && tc_lt0_fast(op, 0) != ref_lt32[op])
			bad++;
		if (tc_lt0_fast(op, 1) < 0x20 && tc_lt0_fast(op, 1) != ref_lt64[op])
			bad++;
	}
	for (r = 0; r < TC_NPACK; r++)
		for (op = 0; op < 256; op++) {
			n++;
			if (tc_ltn_get(r, op) != ref_ltx[(r << 8) + op])
				bad++;
		}
	printf("lt: %u shape bytes checked, %u mismatches\n", n, bad);
	printf(bad ? "FAIL\n" : "PASS\n");
	return bad != 0;
}
