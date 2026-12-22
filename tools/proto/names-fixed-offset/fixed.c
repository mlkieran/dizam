/* the live scheme; fixed_move is the inlined part of dz_format as a call */
#define DZ_IMPLEMENTATION
#include "../../../dizam.h"

DZ__FN unsigned fixed_move(unsigned char *p, unsigned id)
{
	return (unsigned)(dz__put_name(p, id, 0) - p);
}
