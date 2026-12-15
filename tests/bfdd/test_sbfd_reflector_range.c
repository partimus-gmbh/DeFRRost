// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The sbfd reflector ranges against the set of discriminators the classic
 * commands kept, one discriminator at a time.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"

#include "bfdd/sbfd_reflector_range.h"

/* Discriminators of one run: base + 0 .. base + SPAN - 1. */
#define SPAN 12
/* Operations of one sequence and sequences of one run. */
#define STEPS	  24
#define SEQUENCES 20000

static struct in6_addr sources[3];

static uint64_t rnd_state = 0x9e3779b97f4a7c15ULL;

static uint32_t rnd(uint32_t bound)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return (uint32_t)(rnd_state % bound);
}

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

static void dump(const char *what, const struct sbfd_reflector_range *ranges)
{
	char buf[SBFD_REFLECTOR_RANGE_STRLEN];
	unsigned int i;

	printf("  %s:", what);
	darr_foreach_i (ranges, i)
		printf(" %s/%u",
		       sbfd_reflector_range_str(ranges[i].first, ranges[i].last, buf, sizeof(buf)),
		       ranges[i].source.s6_addr[15]);
	printf("\n");
}

/* Which source holds base + i in ranges: 0 none, else the index in sources. */
static int holder(const struct sbfd_reflector_range *ranges, uint32_t discr)
{
	const struct sbfd_reflector_range *range = sbfd_reflector_range_find(ranges, discr);
	int s;

	if (!range)
		return 0;
	for (s = 1; s < 3; s++)
		if (memcmp(&range->source, &sources[s], sizeof(sources[s])) == 0)
			return s;
	return -1;
}

/*
 * ranges is sorted, its entries are well formed and disjoint, each
 * discriminator has the source of want, and entering the entries again in
 * their order (as the running configuration does) gives the same entries.
 */
static bool check(const struct sbfd_reflector_range *ranges, uint32_t base, const int *want)
{
	struct sbfd_reflector_range *again = NULL;
	unsigned int i;
	bool ok = true;

	darr_foreach_i (ranges, i) {
		if (ranges[i].first > ranges[i].last)
			ok = false;
		if (ranges[i].first < base || ranges[i].last > base + (SPAN - 1))
			ok = false;
		if (i && ranges[i - 1].last >= ranges[i].first)
			ok = false;
	}
	if (sbfd_reflector_range_overlap(ranges) != -1)
		ok = false;
	for (i = 0; i < SPAN; i++)
		if (holder(ranges, base + i) != want[i])
			ok = false;

	darr_foreach_i (ranges, i)
		sbfd_reflector_range_add(&again, ranges[i].first, ranges[i].last,
					 &ranges[i].source);
	if (darr_len(again) != darr_len(ranges) ||
	    (darr_len(again) && memcmp(again, ranges, darr_len(again) * sizeof(*again))))
		ok = false;
	darr_free(again);
	return ok;
}

/* Random sequences of adds and removes against the classic set. */
static bool sequences(uint32_t base)
{
	struct sbfd_reflector_range *ranges = NULL, *before = NULL;
	int want[SPAN];
	uint32_t a, b, first, last;
	unsigned int seq, step, i;
	int src, op;

	for (seq = 0; seq < SEQUENCES; seq++) {
		darr_setlen(ranges, 0);
		memset(want, 0, sizeof(want));
		for (step = 0; step < STEPS; step++) {
			a = rnd(SPAN);
			b = rnd(SPAN);
			first = base + MIN(a, b);
			last = base + MAX(a, b);
			op = rnd(5);
			src = 1 + rnd(2);
			darr_setlen(before, 0);
			darr_foreach_i (ranges, i)
				darr_push(before, ranges[i]);

			if (op < 3) {
				sbfd_reflector_range_add(&ranges, first, last, &sources[src]);
				for (i = MIN(a, b); i <= MAX(a, b); i++)
					if (!want[i])
						want[i] = src;
			} else {
				sbfd_reflector_range_remove(&ranges, first, last);
				for (i = MIN(a, b); i <= MAX(a, b); i++)
					want[i] = 0;
			}
			if (!check(ranges, base, want)) {
				printf("  %s %u-%u source %d\n", op < 3 ? "add" : "remove", first,
				       last, src);
				dump("before", before);
				dump("after", ranges);
				darr_free(ranges);
				darr_free(before);
				return false;
			}
		}
	}
	darr_free(ranges);
	darr_free(before);
	return true;
}

static bool same(const struct sbfd_reflector_range *ranges, const uint32_t (*want)[3],
		 unsigned int count)
{
	unsigned int i;

	if (darr_len(ranges) != count)
		return false;
	for (i = 0; i < count; i++)
		if (ranges[i].first != want[i][0] || ranges[i].last != want[i][1] ||
		    memcmp(&ranges[i].source, &sources[want[i][2]], sizeof(sources[0])))
			return false;
	return true;
}

/* The steps of the topotest's other-source case, entry by entry. */
static bool other_source(void)
{
	struct sbfd_reflector_range *ranges = NULL;
	const uint32_t step1[][3] = { { 100, 199, 1 }, { 200, 250, 2 } };
	const uint32_t step2[][3] = { { 50, 99, 2 }, { 100, 199, 1 }, { 200, 300, 2 } };
	bool ok;

	sbfd_reflector_range_add(&ranges, 100, 199, &sources[1]);
	sbfd_reflector_range_add(&ranges, 150, 250, &sources[2]);
	ok = same(ranges, step1, array_size(step1));
	sbfd_reflector_range_add(&ranges, 120, 120, &sources[2]);
	ok = ok && same(ranges, step1, array_size(step1));
	sbfd_reflector_range_add(&ranges, 50, 300, &sources[2]);
	ok = ok && same(ranges, step2, array_size(step2));
	if (!ok)
		dump("got", ranges);
	darr_free(ranges);
	return ok;
}

/* The steps of the topotest's same-source case. */
static bool same_source(void)
{
	struct sbfd_reflector_range *ranges = NULL;
	const uint32_t step1[][3] = { { 100, 250, 1 }, { 300, 310, 1 } };
	const uint32_t step2[][3] = { { 100, 310, 1 } };
	bool ok;

	sbfd_reflector_range_add(&ranges, 100, 199, &sources[1]);
	sbfd_reflector_range_add(&ranges, 300, 310, &sources[1]);
	sbfd_reflector_range_add(&ranges, 150, 250, &sources[1]);
	ok = same(ranges, step1, array_size(step1));
	sbfd_reflector_range_add(&ranges, 240, 305, &sources[1]);
	ok = ok && same(ranges, step2, array_size(step2));
	if (!ok)
		dump("got", ranges);
	darr_free(ranges);
	return ok;
}

/* Cuts and splits, at both ends of the discriminators. */
static bool cuts(void)
{
	struct sbfd_reflector_range *ranges = NULL;
	const uint32_t want[][3] = {
		{ 2, 9, 1 },
		{ 11, 4294967293U, 1 },
	};
	bool ok;

	sbfd_reflector_range_add(&ranges, 1, UINT32_MAX, &sources[1]);
	sbfd_reflector_range_remove(&ranges, 10, 10);
	sbfd_reflector_range_remove(&ranges, 4294967294U, UINT32_MAX);
	sbfd_reflector_range_remove(&ranges, 0, 1);
	ok = same(ranges, want, array_size(want));
	sbfd_reflector_range_remove(&ranges, 0, UINT32_MAX);
	ok = ok && darr_len(ranges) == 0;
	if (!ok)
		dump("got", ranges);
	darr_free(ranges);
	return ok;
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
	sources[1].s6_addr[0] = 0x20;
	sources[1].s6_addr[15] = 1;
	sources[2].s6_addr[0] = 0x20;
	sources[2].s6_addr[15] = 2;

	report("add and remove against the classic set, discriminators 1-12", sequences(1));
	report("add and remove against the classic set, discriminators 4294967284-4294967295",
	       sequences(UINT32_MAX - (SPAN - 1)));
	report("a range over another source's entries adds only what they lack", other_source());
	report("a range over entries of its source merges with them", same_source());
	report("a remove cuts and splits entries up to 4294967295", cuts());
	report("the overlap check finds every overlap", overlaps());
	return 0;
}
