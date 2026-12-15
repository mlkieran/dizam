/* sel_code.c - code-size / instruction-count probe: the new selector against the PLAN 7.4 walk */
typedef unsigned char dz_u8; typedef unsigned short dz_u16; typedef unsigned int dz_u32;
#include "dz_sel_tabs.h"
#include "dz_sel.h"
dz_u32 new_sel(dz_u32 nd, dz_u32 fw) { return dz__sel(nd, fw); }
dz_u32 new_fw(dz_u32 x, dz_u32 e, dz_u32 pf, dz_u32 mode, dz_u32 ft, dz_u32 vec) { return dz__fw(x, e, pf, mode, ft, vec); }
/* the current walk, PLAN 7.4 (keys[] already built; dz__keys is not specified in the plan and is not counted) */
extern const dz_u16 old_sel_tab[];
#define DZ__NIB(k, n) (((k)[(n) >> 3] >> (((n) & 7) << 2)) & 15)
dz_u32 old_walk(dz_u32 nd, const dz_u32 *keys, dz_u32 pool, dz_u32 x)
{
	if (nd & 0x8000) {
		if (nd >= 0x8800) {
			do
				nd = old_sel_tab[pool + ((nd & 0x7ff) << 2) + DZ__NIB(keys, (nd >> 11) & 15)];
			while (nd >= 0x8800);
		}
		if (nd & 0x8000)
			nd = ((nd & 0x7ff) << 3) + ((x >> 11) & 7);
	}
	return nd;
}
