/* size TU: variant U only */
#define DZ_PFX_WANT_U
#define DZ_PFX_WANT_L1 /* byte step, shared by L1 and U */
#include "dz_pfx.h"
dz_u32 dz__pfx(const dz_u8 *p, dz_u32 m64)
{
	return dz__pfx_u(p, m64);
}
