// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * sbfd reflector ranges, see sbfd_reflector_range.h. frr-bfd's rules use
 * them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/darr.h"
#include "lib/printfrr.h"

#include "bfdd/sbfd_reflector_range.h"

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
