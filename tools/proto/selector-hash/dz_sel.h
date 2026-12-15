/* dz_sel.h - loop-free row selector (replaces the PLAN 7.4 do/while walk).  Tables: dz_sel_tabs.h (build.py). */

/*
 * Filter word, built once per instruction.  Bits 11:0, 17:16 and 23 mean the same in every space:
 *   2:0 rm   5:3 reg   6 mod==3   7 64-bit mode   8 16-bit mode   9 easz==16   10 easz==64   11 67 prefix
 *   17:16 pp (legacy: F3 -> 2, F2 -> 3, else 66)   23 W
 * VEX/EVEX/XOP (taken straight from ext): 18 X4, 26 NF (aaa bit 2), 28 b/ND, 30:29 L'L, 31 z; 12 aaa != 0, 13 aaa[1:0] != 0
 * legacy: 12 66 prefix, 14:13 operand-size code (0/1/2 = 16/32/64), 15 REX2, 18 REX.B or B4, 22:19 and 31:24 feature flags
 *
 * x = opcode | modrm << 8;  e = ext (PLAN 5.3);  mode 0/1/2 = 16/32/64-bit;  vec != 0 for VEX/EVEX/XOP
 * pf: bit 0 66, bit 1 F2 is the active rep prefix, bit 2 F3 is, bit 3 67, bit 4 REX2;  ft: the 12 feature switches
 */
static dz_u32 dz__fw(dz_u32 x, dz_u32 e, dz_u32 pf, dz_u32 mode, dz_u32 ft, dz_u32 vec)
{
	dz_u32 m64 = mode >> 1, m16 = (mode ^ 1) & ~m64 & 1, a67 = (pf >> 3) & 1;
	dz_u32 p66 = pf & 1, f2 = (pf >> 1) & 1, f3 = (pf >> 2) & 1, w = (e >> 23) & 1;
	dz_u32 aaa = (e >> 24) & 7, v = 0u - (dz_u32)(vec != 0);
	dz_u32 fw, lg, vx;

	fw  = (x >> 8) & 0x3f;
	fw |= ((x >> 14) & (x >> 15) & 1) << 6;
	fw |= m64 << 7 | m16 << 8 | ((m16 ^ a67) & ~m64 & 1) << 9 | (m64 & ~a67) << 10 | a67 << 11;
	vx  = (e & 0xf4870000u) | (dz_u32)(aaa != 0) << 12 | (dz_u32)((aaa & 3) != 0) << 13;
	lg  = (f3 << 1 | f2 << 1 | f2 | (p66 & ~(f2 | f3))) << 16 | w << 23 | p66 << 12;
	lg |= ((m64 & w) << 1 | ((p66 ^ m16 ^ 1) & ~(m64 & w))) << 13;
	lg |= ((pf >> 4) & 1) << 15 | (((e >> 13) | (e >> 11)) & 1) << 18;
	lg |= (ft & 15) << 19 | (ft >> 4) << 24;
	return fw | (vx & v) | (lg & ~v);
}

/*
 * nd: root entry, [10:0] first row of the cell, [17:11] shape.  Returns the row, or 0 (error row) when no row
 * of the cell can have this key.  Shape 0 has no key and entry 0, so a single-row cell returns nd itself.
 * Table entry: 0..0x7e row offset, 0x7f no row, 0x80 | n second probe with shape DZ__NTOP + n.
 */
static dz_u32 dz__sel(dz_u32 nd, dz_u32 fw)
{
	dz_u32 s, r, t, u, m;

	s = dz__shp[nd >> 11];
	r = s & 31;
	t = dz__tab[(s >> 5) + (((fw & dz__rcp[2 * r]) * dz__rcp[2 * r + 1]) >> dz__rsh[r])];
	m = 0u - (t >> 7);
	s = dz__shp[(DZ__NTOP + (t & 0x7f)) & m];
	r = s & 31;
	u = dz__tab[(s >> 5) + (((fw & dz__rcp[2 * r]) * dz__rcp[2 * r + 1]) >> dz__rsh[r])];
	t ^= (t ^ u) & m;
	return ((nd & 0x7ff) + t) & (0u - (dz_u32)(t != 0x7f));
}
