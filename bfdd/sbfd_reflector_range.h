// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * sbfd reflector ranges: the entries of the list sbfd-reflector of
 * frr-bfd as an array, sorted and checked for overlaps. Pure arithmetic,
 * no I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _SBFD_REFLECTOR_RANGE_H
#define _SBFD_REFLECTOR_RANGE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One entry: the discriminators first to last. */
struct sbfd_reflector_range {
	uint32_t first;
	uint32_t last;
};

/* Sort a darr of entries by first. */
extern void sbfd_reflector_range_sort(struct sbfd_reflector_range *ranges);

/*
 * In a darr sorted by first: the index of the first entry that overlaps the
 * one after it, -1 if no two entries overlap.
 */
extern int sbfd_reflector_range_overlap(const struct sbfd_reflector_range *ranges);

/*
 * The text of an entry: "N" for a single discriminator, "N-M" for a
 * range. buf holds at least SBFD_REFLECTOR_RANGE_STRLEN bytes.
 */
#define SBFD_REFLECTOR_RANGE_STRLEN 24
extern const char *sbfd_reflector_range_str(uint32_t first, uint32_t last, char *buf, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* _SBFD_REFLECTOR_RANGE_H */
