// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a policy asks an AS path about a set of ASes: whether one of them stands
 * at a place, how often one of them is there, and how long the path is without
 * prepends. Functions without I/O and without state.
 *
 * They count as aspath_as_facts() does (bgp_own_as.h), where the elements and
 * the runs of a path are explained, with the segments of a confederation taken
 * out first. That one says all of one AS. Here the path is walked once for all
 * of the set, however many there are.
 */

#ifndef _FRR_BGP_ASPATH_ASK_H
#define _FRR_BGP_ASPATH_ASK_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct aspath;
struct policy_number_set;

/* No prepend moves an AS to another place. */
enum aspath_place {
	/* the first run */
	ASPATH_PLACE_NEIGHBOR,
	/* every run before the last one */
	ASPATH_PLACE_TRANSIT,
	/* the last run */
	ASPATH_PLACE_ORIGIN,
	ASPATH_PLACE_ANYWHERE,
};

enum aspath_counting {
	/* how often an AS is there */
	ASPATH_COUNTING_TOTAL,
	/* how many runs of it there are */
	ASPATH_COUNTING_SEPARATE,
	/* how long its longest run is */
	ASPATH_COUNTING_CONSECUTIVE,
};

/* No path is an empty one, and no set is one without members. */

/* An AS of the set stands at the place. In a set of the path one member is enough. */
extern bool aspath_has_at(const struct aspath *aspath, enum aspath_place place,
			  const struct policy_number_set *set);
/*
 * The largest number that one AS of the set has, never the sum of two. 0 where
 * none of them is in the path.
 */
extern uint32_t aspath_occurrences(const struct aspath *aspath, enum aspath_counting counting,
				   const struct policy_number_set *set);
/* The runs of the path. A set is one. */
extern uint32_t aspath_length_without_prepends(const struct aspath *aspath);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_ASPATH_ASK_H */
