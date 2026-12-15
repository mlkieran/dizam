/* usage: encidx_test vectors.bin   (vectors written by m2_index.py) */
#include <stdio.h>
#include <string.h>
typedef unsigned char dz_u8; typedef unsigned short dz_u16; typedef unsigned int dz_u32;
typedef unsigned long long dz_u64; typedef long long dz_i64;
struct dz_op { dz_u8 kind, size, acc, attr; dz_u16 reg, index; dz_i64 val; };   /* as dizam.h */
enum { DZ_OP_NONE, DZ_OP_REG, DZ_OP_MEM, DZ_OP_IMM, DZ_OP_REL, DZ_OP_FAR };
enum { DZ_RC_NONE, DZ_RC_GPR8, DZ_RC_GPR8H, DZ_RC_GPR16, DZ_RC_GPR32, DZ_RC_GPR64, DZ_RC_SEG, DZ_RC_XMM,
       DZ_RC_YMM, DZ_RC_ZMM, DZ_RC_MM, DZ_RC_K, DZ_RC_ST, DZ_RC_TMM, DZ_RC_CR, DZ_RC_DR, DZ_RC_BND, DZ_RC_IP };
#define DZ_OA_BCST 0x20
#include "re/out/dz_encidx_tab.h"
#include "dz_encidx.h"
int main(int argc, char **argv)
{
	FILE *f = fopen(argc > 1 ? argv[1] : "re/out/vectors.bin", "rb");
	unsigned char hd[8]; struct dz_op op[4], t[4]; unsigned long n = 0, bad = 0, bad2 = 0;
	if (!f) return 2;
	while (fread(hd, 1, 8, f) == 8 && fread(op, 16, 4, f) == 4) {
		dz_u32 mn = hd[0] | hd[1] << 8, want = hd[4] | hd[5] << 8, nops = 0, rel8, i;
		rel8 = op[0].acc | op[1].acc | op[2].acc | op[3].acc;
		for (i = 0; i < 4; i++) nops += op[i].kind != 0 && nops == i;
		n++;
		bad += dz__eix_row(hd[2], mn, op, 4, hd[3], rel8) != want;
		memset(t, 0xa5, sizeof(t));                 /* operands past nops must never be read */
		memcpy(t, op, 16 * (nops ? nops : 1));
		if (!nops) t[0].kind = 0xa5;
		bad2 += dz__eix_row(hd[2], mn, t, nops, hd[3], rel8) != want;
	}
	printf("sizeof(struct dz__eix) %u, vectors %lu, mismatches %lu (nops=4), %lu (exact nops, garbage tail)\n",
	       (unsigned)sizeof(struct dz__eix), n, bad, bad2);
	return bad || bad2;
}
