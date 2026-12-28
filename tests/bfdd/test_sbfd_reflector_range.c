// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The overlap check of sbfd reflector ranges against every pair of
 * entries.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "bfdd/sbfd_reflector_range.h"

/* Discriminators of one run: 1 .. SPAN plus the length of a range. */
#define SPAN 12

static uint64_t rnd_state = 0x9e3779b97f4a7c15ULL;

static uint32_t rnd(uint32_t bound)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return (uint32_t)(rnd_state % bound);
}

static bool all_ok = true;

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	all_ok = all_ok && ok;
}

static void dump(const char *what, const struct sbfd_reflector_range *ranges)
{
	char buf[SBFD_REFLECTOR_RANGE_STRLEN];
	unsigned int i;

	printf("  %s:", what);
	darr_foreach_i (ranges, i)
		printf(" %s", sbfd_reflector_range_str(ranges[i].first, ranges[i].last, buf,
						       sizeof(buf)));
	printf("\n");
}

/* The overlap check on sorted arrays that may overlap, against every pair. */
static bool overlaps(void)
{
	struct sbfd_reflector_range *ranges = NULL, range = {};
	unsigned int n, i, j, round;
	bool any, ok = true;
	int found;

	for (round = 0; round < 100000 && ok; round++) {
		darr_setlen(ranges, 0);
		n = rnd(5);
		for (i = 0; i < n; i++) {
			range.first = 1 + rnd(SPAN);
			range.last = range.first + rnd(4);
			darr_push(ranges, range);
		}
		sbfd_reflector_range_sort(ranges);
		any = false;
		for (i = 0; i < n; i++)
			for (j = i + 1; j < n; j++)
				if (ranges[i].first <= ranges[j].last &&
				    ranges[j].first <= ranges[i].last)
					any = true;
		found = sbfd_reflector_range_overlap(ranges);
		if (any != (found >= 0))
			ok = false;
		else if (found >= 0 && ranges[found].last < ranges[found + 1].first)
			ok = false;
		if (!ok)
			dump("overlap", ranges);
	}
	darr_free(ranges);
	return ok;
}

int main(int argc, char **argv)
{
	report("the overlap check finds every overlap", overlaps());
	return all_ok ? 0 : 1;
}
