// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The two halves of a walk over a route-map (route_map_apply_ext()):
 *
 * - what follows from the answer of an entry (struct rmap_walk): the
 *   transition alone, without the entries, their clauses or the route;
 * - which entries can be left out (struct rmap_candidates): the prefix
 *   index of a map. An entry whose prefix list has nothing on the way from
 *   the prefix of the route to the root of the table does not match, so it
 *   need not be asked. The index says no more than that: the walk asks the
 *   others in the order of their sequences, as it does without the index.
 */

#ifndef _FRR_ROUTEMAP_WALK_H
#define _FRR_ROUTEMAP_WALK_H

#include "prefix.h"
#include "routemap.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rmap_walk {
	/* the verdict where the walk ends now */
	route_map_result_t ret;
};

/* What a walk does next. */
enum rmap_walk_next {
	/* the next entry */
	RMAP_WALK_ON,
	/* the first entry at or behind the sequence the entry names */
	RMAP_WALK_GOTO,
	/* the sets of the entry, then the map it calls, then rmap_walk_ran() */
	RMAP_WALK_RUN,
	/* nothing: ret is the verdict */
	RMAP_WALK_END,
};

/*
 * Start a walk for a route of family. A route that no entry takes is denied,
 * with one exception: a route without an IP prefix passes when every entry
 * ignores it (RMAP_NOOP).
 */
static inline void rmap_walk_start(struct rmap_walk *walk, uint8_t family)
{
	walk->ret = family == AF_INET || family == AF_INET6 ? RMAP_DENYMATCH : RMAP_PERMITMATCH;
}

/* An entry of type was asked and gave answer. Only RMAP_MATCH is a match. */
static inline enum rmap_walk_next rmap_walk_asked(struct rmap_walk *walk, enum route_map_type type,
						  enum route_map_cmd_result_t answer)
{
	if (answer == RMAP_NOOP)
		return RMAP_WALK_ON;
	if (answer != RMAP_MATCH) {
		walk->ret = RMAP_DENYMATCH;
		return RMAP_WALK_ON;
	}
	if (type == RMAP_PERMIT)
		return RMAP_WALK_RUN;
	walk->ret = RMAP_DENYMATCH;
	return RMAP_WALK_END;
}

/* Entries were left out: each would have said RMAP_NOMATCH. */
static inline void rmap_walk_left_out(struct rmap_walk *walk)
{
	(void)rmap_walk_asked(walk, RMAP_PERMIT, RMAP_NOMATCH);
}

/*
 * The sets of an entry ran, and the map it calls gave called
 * (RMAP_PERMITMATCH where it calls none).
 */
static inline enum rmap_walk_next rmap_walk_ran(struct rmap_walk *walk, route_map_end_t exitpolicy,
						route_map_result_t called)
{
	walk->ret = called;
	if (called == RMAP_DENYMATCH)
		return RMAP_WALK_END;

	switch (exitpolicy) {
	case RMAP_EXIT:
		return RMAP_WALK_END;
	case RMAP_NEXT:
		return RMAP_WALK_ON;
	case RMAP_GOTO:
		return RMAP_WALK_GOTO;
	}
	return RMAP_WALK_END;
}

struct rmap_index_entries;

/* The entries of a map that a route may match: one sorted run for each list that names them. */
struct rmap_candidates {
	/* every entry, there is no index for this route */
	bool all;
	unsigned int count;
	struct {
		struct route_map_index *const *next;
		struct route_map_index *const *end;
	} run[IPV6_MAX_BITLEN + 2];
};

/*
 * The candidates of map for prefix, by the index unless the map has none for
 * it (optimization_disabled, a route without an IP prefix). They are good
 * until the map or a list it names changes.
 */
extern void rmap_candidates_start(struct rmap_candidates *candidates, struct route_map *map,
				  const struct prefix *prefix);

/* The first candidate at or behind entry, NULL for none. Never goes back. */
extern struct route_map_index *rmap_candidates_next(struct rmap_candidates *candidates,
						    struct route_map_index *entry);

/*
 * The index of map for afi: the entries without a prefix list (prefix NULL),
 * then the entries at each prefix of their lists. Built where it is not.
 */
typedef void (*rmap_index_fn)(const struct prefix *prefix, struct route_map_index *const *entry,
			      unsigned int count, void *arg);
extern void rmap_index_iterate(struct route_map *map, afi_t afi, rmap_index_fn fn, void *arg);

/*
 * An index that is there is the one that would be built now. Whoever changes
 * what it is built from says so. The runs that this can change are made
 * again, with the entries that it can concern as the map and its lists are now:
 *
 * - an entry with prefix came into list, which map names, or went out of it;
 * - an entry of a map leaves the index while it has its matches, before it or
 *   one of them goes, and enters it when it has those it is to have. Between
 *   the two the index is that of the map without the entry.
 */
extern void rmap_index_correct(struct route_map *map, const char *list,
			       const struct prefix *prefix);
extern void rmap_index_entry_leaves(const struct route_map_index *entry);
extern void rmap_index_entry_enters(const struct route_map_index *entry);
/* Without an index the next walk builds one. */
extern void rmap_index_free(struct route_map *map);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_ROUTEMAP_WALK_H */
