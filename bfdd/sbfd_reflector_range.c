// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * sbfd reflector ranges, see sbfd_reflector_range.h. The configuration
 * commands of bfdd and their checks use them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/printfrr.h"

#include "bfdd/sbfd_reflector_range.h"

static bool range_overlaps(const struct sbfd_reflector_range *range, uint32_t first, uint32_t last)
{
	return range->first <= last && range->last >= first;
}

static bool range_same_source(const struct sbfd_reflector_range *range,
			      const struct in6_addr *source)
{
	return memcmp(&range->source, source, sizeof(*source)) == 0;
}

static int range_cmp(const void *a, const void *b)
{
	const struct sbfd_reflector_range *ra = a, *rb = b;

	if (ra->first != rb->first)
		return ra->first < rb->first ? -1 : 1;
	return 0;
}

void sbfd_reflector_range_sort(struct sbfd_reflector_range *ranges)
{
	if (darr_len(ranges) > 1)
		qsort(ranges, darr_len(ranges), sizeof(*ranges), range_cmp);
}

static void range_push(struct sbfd_reflector_range **ranges, uint64_t first, uint64_t last,
		       const struct in6_addr *source)
{
	struct sbfd_reflector_range range = {
		.first = first,
		.last = last,
		.source = *source,
	};

	darr_push(*ranges, range);
}

void sbfd_reflector_range_add(struct sbfd_reflector_range **ranges, uint32_t first, uint32_t last,
			      const struct in6_addr *source)
{
	struct sbfd_reflector_range *out = NULL;
	const struct sbfd_reflector_range *range;
	/* 64 bits wide, so that the end of a range at UINT32_MAX has a next. */
	uint64_t lo = first, hi = last, next;
	unsigned int i;

	/*
	 * The entries of source the range overlaps hold discriminators that
	 * stay with source: they and the range are one interval.
	 */
	darr_foreach_i (*ranges, i) {
		range = &(*ranges)[i];
		if (range_same_source(range, source) && range_overlaps(range, first, last)) {
			lo = MIN(lo, range->first);
			hi = MAX(hi, range->last);
		}
	}

	/*
	 * Keep the entries outside lo..hi and those of other sources, which
	 * keep their discriminators. The gaps between the latter become
	 * entries of source.
	 */
	next = lo;
	darr_foreach_i (*ranges, i) {
		range = &(*ranges)[i];
		if (!range_overlaps(range, lo, hi)) {
			darr_push(out, *range);
			continue;
		}
		if (range_same_source(range, source))
			continue;
		darr_push(out, *range);
		if (range->first > next)
			range_push(&out, next, range->first - 1, source);
		next = MAX(next, (uint64_t)range->last + 1);
	}
	if (next <= hi)
		range_push(&out, next, hi, source);

	darr_free(*ranges);
	*ranges = out;
	sbfd_reflector_range_sort(*ranges);
}

void sbfd_reflector_range_remove(struct sbfd_reflector_range **ranges, uint32_t first,
				 uint32_t last)
{
	struct sbfd_reflector_range *out = NULL;
	const struct sbfd_reflector_range *range;
	unsigned int i;

	darr_foreach_i (*ranges, i) {
		range = &(*ranges)[i];
		if (!range_overlaps(range, first, last)) {
			darr_push(out, *range);
			continue;
		}
		/* The part below first and the part above last stay. */
		if (range->first < first)
			range_push(&out, range->first, first - 1, &range->source);
		if (range->last > last)
			range_push(&out, (uint64_t)last + 1, range->last, &range->source);
	}

	darr_free(*ranges);
	*ranges = out;
}

const struct sbfd_reflector_range *
sbfd_reflector_range_find(const struct sbfd_reflector_range *ranges, uint32_t discr)
{
	const struct sbfd_reflector_range *found = NULL;
	size_t lo = 0, hi = darr_len(ranges), mid;

	/* The entry with the greatest first not above discr. */
	while (lo < hi) {
		mid = lo + (hi - lo) / 2;
		if (ranges[mid].first <= discr) {
			found = &ranges[mid];
			lo = mid + 1;
		} else
			hi = mid;
	}
	if (found && found->last >= discr)
		return found;
	return NULL;
}

int sbfd_reflector_range_overlap(const struct sbfd_reflector_range *ranges)
{
	unsigned int i;

	for (i = 1; i < darr_len(ranges); i++)
		if (ranges[i - 1].last >= ranges[i].first)
			return i - 1;
	return -1;
}

const char *sbfd_reflector_range_str(uint32_t first, uint32_t last, char *buf, size_t size)
{
	if (first == last)
		snprintfrr(buf, size, "%u", first);
	else
		snprintfrr(buf, size, "%u-%u", first, last);
	return buf;
}
