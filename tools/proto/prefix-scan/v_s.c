/* size TU: variant S only */
#define DZ_PFX_WANT_S
#include "dz_pfx.h"
dz_u32 dz__pfx(const dz_u8 *p, dz_u32 m64)
{
	return dz__pfx_s(p, m64);
}
