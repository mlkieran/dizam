/*
 * ref.c - plain byte-at-a-time reference. Same contract as dz_pfx_scan64.
 */
typedef unsigned char dz_u8;
typedef unsigned int dz_u32;

dz_u32 dz_pfx_ref(const dz_u8 *p, dz_u32 mode)
{
	dz_u32 m64 = mode >> 1 & 1, pfx = 0, rex = 0, n, b, s;

	for (n = 0; n < 15; n++) {
		b = p[n];
		if (m64 && (b & 0xf0) == 0x40) {
			rex = b;                /* only the last one, and only if the opcode follows */
			continue;
		}
		s = 0;
		if (b == 0x66)
			pfx |= 1;
		else if (b == 0x67)
			pfx |= 2;
		else if (b == 0xf0)
			pfx |= 4;
		else if (b == 0xf3)
			pfx = (pfx & ~0x10u) | 8;
		else if (b == 0xf2)
			pfx = (pfx & ~8u) | 0x10;
		else if (b == 0x26)
			s = 1;
		else if (b == 0x2e) {
			s = 2;
			pfx |= 0x2000;
		} else if (b == 0x36)
			s = 3;
		else if (b == 0x3e) {
			s = 4;
			pfx |= 0x4000;
		} else if (b == 0x64)
			s = 5;
		else if (b == 0x65)
			s = 6;
		else
			break;
		rex = 0;                        /* a legacy prefix voids a preceding REX */
		/* 64-bit mode: ES CS SS DS never replace FS / GS */
		if (s && !(m64 && s < 5 && (pfx >> 5 & 7) >= 5))
			pfx = (pfx & ~0xe0u) | s << 5;
	}
	if (rex)
		pfx |= 0x100 | (rex & 15) << 20;
	return pfx | n << 16 | (dz_u32)(n == 15) << 15;
}
