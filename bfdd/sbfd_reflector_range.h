// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * sbfd reflector ranges: the entries of the list sbfd-reflector of
 * frr-bfdd as an array, and what the configuration commands do to it.
 * Pure arithmetic, no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _SBFD_REFLECTOR_RANGE_H
#define _SBFD_REFLECTOR_RANGE_H

#include <stdint.h>
#include <stddef.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One entry: the discriminators first to last, answered from source. */
struct sbfd_reflector_range {
	uint32_t first;
	uint32_t last;
	struct in6_addr source;
};

/*
 * The functions below take and keep a darr of entries sorted by first that
 * do not overlap.
 */

/* Sort a darr of entries by first. */
extern void sbfd_reflector_range_sort(struct sbfd_reflector_range *ranges);

/*
 * Add first to last with source, as the classic command did one
 * discriminator at a time: a discriminator that is there keeps its source.
 * The entries of source that the range overlaps and the range become one
 * entry, the parts of it that entries of other sources do not hold become
 * entries of source.
 */
extern void sbfd_reflector_range_add(struct sbfd_reflector_range **ranges, uint32_t first,
				     uint32_t last, const struct in6_addr *source);

/*
 * Remove first to last: entries inside go, an entry across an end is cut,
 * an entry around the range is split in two.
 */
extern void sbfd_reflector_range_remove(struct sbfd_reflector_range **ranges, uint32_t first,
					uint32_t last);

/* The entry that holds discr, NULL if none does. */
extern const struct sbfd_reflector_range *
sbfd_reflector_range_find(const struct sbfd_reflector_range *ranges, uint32_t discr);

/*
 * In a darr sorted by first: the index of the first entry that overlaps the
 * one after it, -1 if no two entries overlap.
 */
extern int sbfd_reflector_range_overlap(const struct sbfd_reflector_range *ranges);

/*
 * The text of an entry as the commands take it: "N" for a single
 * discriminator, "N-M" for a range. buf holds at least
 * SBFD_REFLECTOR_RANGE_STRLEN bytes.
 */
#define SBFD_REFLECTOR_RANGE_STRLEN 24
extern const char *sbfd_reflector_range_str(uint32_t first, uint32_t last, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _SBFD_REFLECTOR_RANGE_H */
