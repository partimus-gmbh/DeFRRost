// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "plist.h"
#include "plist_int.h"
#include "routemap.h"
#include "routemap_walk.h"
#include "table.h"

DEFINE_MTYPE_STATIC(LIB, ROUTE_MAP_PFX_INDEX, "Route map prefix index");

void rmap_walk_start(struct rmap_walk *walk, uint8_t family)
{
	walk->ret = family == AF_INET || family == AF_INET6 ? RMAP_DENYMATCH : RMAP_PERMITMATCH;
}

enum rmap_walk_next rmap_walk_asked(struct rmap_walk *walk, enum route_map_type type,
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

void rmap_walk_left_out(struct rmap_walk *walk)
{
	(void)rmap_walk_asked(walk, RMAP_PERMIT, RMAP_NOMATCH);
}

enum rmap_walk_next rmap_walk_ran(struct rmap_walk *walk, route_map_end_t exitpolicy,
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

/* Entries of one map in the order of their sequences, each once. */
struct rmap_index_entries {
	unsigned int count;
	unsigned int room;
	struct route_map_index *entry[];
};

/* The index of a map for one family. */
struct rmap_index {
	/* the prefixes of the lists, a struct rmap_index_entries at each */
	struct route_table *prefixes;
	/* the entries without a prefix list */
	struct rmap_index_entries *unlisted;
};

/* entry is the last of the map so far, so it is the last of the run as well. */
static void rmap_index_append(struct rmap_index_entries **run, struct route_map_index *entry)
{
	struct rmap_index_entries *entries = *run;
	unsigned int room = entries ? entries->room : 0;

	if (entries && entries->entry[entries->count - 1] == entry)
		return;
	if (!entries || entries->count == room) {
		room = room ? 2 * room : 1;
		entries = XREALLOC(MTYPE_ROUTE_MAP_PFX_INDEX, entries,
				   sizeof(*entries) + room * sizeof(entries->entry[0]));
		if (!*run)
			entries->count = 0;
		entries->room = room;
		*run = entries;
	}
	entries->entry[entries->count++] = entry;
}

static void rmap_index_prefix_cleanup(struct route_table *table, struct route_node *rn)
{
	XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, rn->info);
}

static void rmap_index_destroy(struct rmap_index **index)
{
	if (!*index)
		return;
	route_table_finish((*index)->prefixes);
	XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, (*index)->unlisted);
	XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, *index);
}

static const char *rmap_entry_prefix_list(const struct route_map_index *entry, afi_t afi)
{
	const struct route_map_rule *rule;

	for (rule = entry->match_list.head; rule; rule = rule->next)
		if (strmatch(rule->cmd->str, afi == AFI_IP ? RMAP_MATCH_IPV4_PREFIX_LIST
							   : RMAP_MATCH_IPV6_PREFIX_LIST))
			return rule->rule_str;
	return NULL;
}

static void rmap_index_add_list(struct rmap_index *index, struct route_map_index *entry,
				const struct prefix_list *plist)
{
	const struct prefix_list_entry *ple;
	struct rmap_index_entries *run;
	struct route_node *rn;

	for (ple = plist->head; ple; ple = ple->next) {
		rn = route_node_get(index->prefixes, &ple->prefix);
		/* the run holds the node */
		if (rn->info)
			route_unlock_node(rn);
		run = rn->info;
		rmap_index_append(&run, entry);
		rn->info = run;
	}
}

static struct rmap_index *rmap_index_build(const struct route_map *map, afi_t afi)
{
	struct rmap_index *index = XCALLOC(MTYPE_ROUTE_MAP_PFX_INDEX, sizeof(*index));
	const struct prefix_list *plist;
	struct route_map_index *entry;
	const char *name;

	index->prefixes = route_table_init();
	index->prefixes->cleanup = rmap_index_prefix_cleanup;

	for (entry = map->head; entry; entry = entry->next) {
		/* a list of the other family does not match */
		if (rmap_entry_prefix_list(entry, afi == AFI_IP ? AFI_IP6 : AFI_IP))
			continue;
		name = rmap_entry_prefix_list(entry, afi);
		if (!name) {
			rmap_index_append(&index->unlisted, entry);
			continue;
		}
		/* neither does a list that is not there */
		plist = prefix_list_lookup(afi, name);
		if (plist)
			rmap_index_add_list(index, entry, plist);
	}
	return index;
}

static struct rmap_index *rmap_index_get(struct route_map *map, afi_t afi)
{
	struct rmap_index **index = &map->prefix_index[afi == AFI_IP ? 0 : 1];

	if (!*index)
		*index = rmap_index_build(map, afi);
	return *index;
}

void rmap_index_iterate(struct route_map *map, afi_t afi, rmap_index_fn fn, void *arg)
{
	const struct rmap_index *index = rmap_index_get(map, afi);
	const struct rmap_index_entries *run;
	struct route_node *rn;

	if (index->unlisted)
		fn(NULL, index->unlisted->entry, index->unlisted->count, arg);
	for (rn = route_top(index->prefixes); rn; rn = route_next(rn)) {
		run = rn->info;
		if (run)
			fn(&rn->p, run->entry, run->count, arg);
	}
}

void rmap_index_free(struct route_map *map)
{
	rmap_index_destroy(&map->prefix_index[0]);
	rmap_index_destroy(&map->prefix_index[1]);
}

void rmap_index_stale(struct route_map *map)
{
	/* built anew by the next walk that needs it */
	rmap_index_free(map);
}

static void rmap_candidates_add(struct rmap_candidates *candidates,
				const struct rmap_index_entries *run)
{
	if (!run)
		return;
	candidates->run[candidates->count].next = run->entry;
	candidates->run[candidates->count].end = run->entry + run->count;
	candidates->count++;
}

void rmap_candidates_start(struct rmap_candidates *candidates, struct route_map *map,
			   const struct prefix *prefix)
{
	afi_t afi = family2afi(prefix->family);
	const struct rmap_index *index;
	struct route_node *rn;

	candidates->count = 0;
	candidates->all = map->optimization_disabled || (afi != AFI_IP && afi != AFI_IP6);
	if (candidates->all)
		return;

	index = rmap_index_get(map, afi);
	rmap_candidates_add(candidates, index->unlisted);
	rn = route_node_match(index->prefixes, prefix);
	if (!rn)
		return;
	/* the index holds the nodes, its walk needs no lock of its own */
	route_unlock_node(rn);
	for (; rn; rn = rn->parent)
		rmap_candidates_add(candidates, rn->info);
}

struct route_map_index *rmap_candidates_next(struct rmap_candidates *candidates,
					     struct route_map_index *entry)
{
	struct route_map_index *found = NULL;
	unsigned int i;

	if (candidates->all || !entry)
		return entry;

	for (i = 0; i < candidates->count; i++) {
		while (candidates->run[i].next < candidates->run[i].end &&
		       (*candidates->run[i].next)->pref < entry->pref)
			candidates->run[i].next++;
		if (candidates->run[i].next < candidates->run[i].end &&
		    (!found || (*candidates->run[i].next)->pref < found->pref))
			found = *candidates->run[i].next;
	}
	return found;
}
