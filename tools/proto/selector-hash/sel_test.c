/* sel_test.c - run dz__sel / dz__fw over the cases exported by verify.py */
#include <stdio.h>
#include <stdlib.h>
typedef unsigned char dz_u8; typedef unsigned short dz_u16; typedef unsigned int dz_u32;
#include "dz_sel_tabs.h"
#include "dz_sel.h"
int main(void)
{
	FILE *f = fopen("cases.bin", "rb");
	dz_u32 r[7];
	unsigned long n = 0, bad = 0, nfw = 0, badfw = 0;
	if (!f) return 2;
	while (fread(r, 4, 3, f) == 3) {
		n++;
		if (dz__sel(r[1], r[0]) != r[2]) bad++;
	}
	fclose(f);
	f = fopen("fwcases.bin", "rb");
	if (!f) return 2;
	while (fread(r, 4, 7, f) == 7) {
		nfw++;
		if (dz__fw(r[0], r[1], r[2], r[3], r[4], r[5]) != r[6]) badfw++;
	}
	fclose(f);
	printf("dz__sel: %lu cases, %lu mismatches;  dz__fw: %lu cases, %lu mismatches\n", n, bad, nfw, badfw);
	return bad || badfw;
}
