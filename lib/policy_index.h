// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which entries of a policy statement can be left out for a prefix.
 *
 * An entry whose prefix list has no prefix that covers the one of the route does
 * not match, so it need not be asked. The index says no more than that: the walk
 * asks all others in their order, as it does without the index.
 *
 * It is built from the lists as they are, and built new when one changes.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_POLICY_INDEX_H
#define _FRR_POLICY_INDEX_H

#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

struct policy_prefix_set;
struct policy_index;

/* No entry. */
#define POLICY_INDEX_NONE UINT32_MAX

/* The entries of a statement, numbered from 0. */
struct policy_index_entry {
	/* its condition names a list, whose set may be NULL */
	bool listed;
	const struct policy_prefix_set *set;
};

/*
 * The lists are read here and not kept. An entry with a very long list is not
 * left out, so its change needs no more than the build of the others.
 */
extern struct policy_index *policy_index_new(const struct policy_index_entry *entries,
					     uint32_t count);
extern void policy_index_free(struct policy_index *index);

/* The entries that a route may match: rising numbers, one row for each prefix that covers it. */
struct policy_candidates {
	/* every entry */
	bool all;
	unsigned int count;
	struct {
		const uint32_t *next;
		const uint32_t *end;
	} row[IPV6_MAX_BITLEN + 2];
};

/*
 * The candidates for the prefix: all of them for a NULL index and for a route
 * whose prefix is not of IPv4 or IPv6.
 */
extern void policy_candidates_start(struct policy_candidates *candidates,
				    const struct policy_index *index, const struct prefix *prefix);
/* The first candidate at or behind entry, POLICY_INDEX_NONE for none. Never goes back. */
extern uint32_t policy_candidates_next(struct policy_candidates *candidates, uint32_t entry);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_INDEX_H */
