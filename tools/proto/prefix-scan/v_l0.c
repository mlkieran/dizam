/* size TU: variant L0 only */
#define DZ_PFX_WANT_L0
#include "dz_pfx.h"
dz_u32 dz__pfx(const dz_u8 *p, dz_u32 m64)
{
	return dz__pfx_l0(p, m64);
}
