// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Route-maps that write before they decide, for the programs that ask a
 * daemon's caller of a route-map what it keeps: the sets of an entry run
 * when the entry matches, and a later entry or a called map can still deny
 * the route. What the caller holds is then what it held before.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TESTS_LIB_ROUTEMAP_OBJECT_H
#define _TESTS_LIB_ROUTEMAP_OBJECT_H

#include "memory.h"
#include "routemap.h"

#define OBJECT_MAP	"SETS"
#define OBJECT_MAP_DENY "DENY-ALL"

/* how the walk goes on behind the entry with the sets */
enum object_end {
	OBJECT_ACCEPT,
	/* the next entry denies */
	OBJECT_LATER_DENY,
	/* the map that the entry calls denies */
	OBJECT_CALL_DENY,
	OBJECT_ENDS,
};

static const char *const object_end_names[OBJECT_ENDS] = {
	[OBJECT_ACCEPT] = "an accept",
	[OBJECT_LATER_DENY] = "a deny of a later entry",
	[OBJECT_CALL_DENY] = "a deny of a called map",
};

struct object_set {
	const char *rule;
	const char *value;
};

/* Make OBJECT_MAP again: one entry with the sets, up to the first without a rule. */
static inline struct route_map *object_map(const struct object_set *sets, enum object_end end)
{
	struct route_map_index *entry;
	struct route_map *map;

	map = route_map_lookup_by_name(OBJECT_MAP);
	if (map)
		route_map_delete(map);
	map = route_map_get(OBJECT_MAP);
	entry = route_map_index_get(map, RMAP_PERMIT, 10);
	for (; sets && sets->rule; sets++)
		assert(route_map_add_set(entry, sets->rule, sets->value) == RMAP_COMPILE_SUCCESS);

	switch (end) {
	case OBJECT_LATER_DENY:
		entry->exitpolicy = RMAP_NEXT;
		route_map_index_get(map, RMAP_DENY, 20);
		break;
	case OBJECT_CALL_DENY:
		route_map_index_get(route_map_get(OBJECT_MAP_DENY), RMAP_DENY, 10);
		entry->nextrm = XSTRDUP(MTYPE_ROUTE_MAP_NAME, OBJECT_MAP_DENY);
		break;
	case OBJECT_ACCEPT:
	case OBJECT_ENDS:
		break;
	}
	return map;
}

#endif /* _TESTS_LIB_ROUTEMAP_OBJECT_H */
