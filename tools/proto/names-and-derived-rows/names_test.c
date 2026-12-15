#include <stdio.h>
#include <string.h>
#include "names_expect.h"
int dz_mnem_name(unsigned mn, char *dst, unsigned long long cap);
#ifndef NM_COUNT
#define NM_COUNT (sizeof(nm_expect) / sizeof(nm_expect[0]))
#endif
int main(void)
{
	unsigned i, cap, bad = 0, checks = 0;
	char buf[40];
	for (i = 0; i < NM_COUNT; i++) {
		size_t want = strlen(nm_expect[i]);
		for (cap = 0; cap <= 24; cap++) {
			int n;
			memset(buf, 0x55, sizeof(buf));
			n = dz_mnem_name(i, buf + 4, cap);
			checks++;
			if ((size_t)n != want) { bad++; continue; }
			if (cap) {
				size_t m = want < cap ? want : cap - 1;
				if (memcmp(buf + 4, nm_expect[i], m) || buf[4 + m] != 0) bad++;
				if ((unsigned char)buf[4 + m + 1] != 0x55 && m + 1 < 36) bad++;
			} else if ((unsigned char)buf[4] != 0x55) bad++;
			if ((unsigned char)buf[3] != 0x55 || (unsigned char)buf[4 + cap] != 0x55) bad++;
		}
	}
	printf("%u names x 25 caps = %u checks, %u failures\n", (unsigned)NM_COUNT, checks, bad);
	return bad != 0;
}
