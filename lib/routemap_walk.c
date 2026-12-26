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
	/* runs that were made again since the last walk */
	unsigned int corrected;
};

/* A commit that changes more prefixes than this drops the index, one build is cheaper then. */
#define RMAP_INDEX_CORRECTED_MAX 64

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

/*
 * Where entry stands in the index for afi: with the entries without a list
 * (true), else at each prefix of *plist, NULL for none.
 */
static bool rmap_entry_unlisted(const struct route_map_index *entry, afi_t afi,
				const struct prefix_list **plist)
{
	const char *name;

	*plist = NULL;
	/* a list of the other family does not match */
	if (rmap_entry_prefix_list(entry, afi == AFI_IP ? AFI_IP6 : AFI_IP))
		return false;
	name = rmap_entry_prefix_list(entry, afi);
	if (!name)
		return true;
	/* neither does a list that is not there */
	*plist = prefix_list_lookup(afi, name);
	return false;
}

static struct rmap_index *rmap_index_build(const struct route_map *map, afi_t afi)
{
	struct rmap_index *index = XCALLOC(MTYPE_ROUTE_MAP_PFX_INDEX, sizeof(*index));
	const struct prefix_list *plist;
	struct route_map_index *entry;

	index->prefixes = route_table_init();
	index->prefixes->cleanup = rmap_index_prefix_cleanup;

	for (entry = map->head; entry; entry = entry->next) {
		if (rmap_entry_unlisted(entry, afi, &plist))
			rmap_index_append(&index->unlisted, entry);
		else if (plist)
			rmap_index_add_list(index, entry, plist);
	}
	return index;
}

/*
 * The run at prefix (NULL: of the entries without a list), from the map and
 * its lists alone, without the entry except.
 */
static struct rmap_index_entries *rmap_index_run_build(const struct route_map *map, afi_t afi,
						       const struct prefix *prefix,
						       const struct route_map_index *except)
{
	struct rmap_index_entries *run = NULL;
	const struct prefix_list *plist;
	struct route_map_index *entry;

	for (entry = map->head; entry; entry = entry->next) {
		if (entry == except)
			continue;
		if (rmap_entry_unlisted(entry, afi, &plist)
			    ? !prefix
			    : prefix && plist && prefix_list_holds(plist, prefix))
			rmap_index_append(&run, entry);
	}
	return run;
}

static struct rmap_index **rmap_index_of(struct route_map *map, afi_t afi)
{
	return &map->prefix_index[afi == AFI_IP ? 0 : 1];
}

static struct rmap_index *rmap_index_get(struct route_map *map, afi_t afi)
{
	struct rmap_index **index = rmap_index_of(map, afi);

	if (!*index)
		*index = rmap_index_build(map, afi);
	(*index)->corrected = 0;
	return *index;
}

/* Make the run at prefix again, or drop the index where that was done often enough. */
static void rmap_index_correct_run(struct route_map *map, afi_t afi, const struct prefix *prefix,
				   const struct route_map_index *except)
{
	struct rmap_index **index = rmap_index_of(map, afi);
	struct route_node *rn;

	/* the next walk builds it */
	if (!*index)
		return;
	if (++(*index)->corrected > RMAP_INDEX_CORRECTED_MAX) {
		rmap_index_destroy(index);
		return;
	}
	if (!prefix) {
		XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, (*index)->unlisted);
		(*index)->unlisted = rmap_index_run_build(map, afi, NULL, except);
		return;
	}

	rn = route_node_get((*index)->prefixes, prefix);
	/* one lock for the run that is there, one for this function */
	if (rn->info) {
		XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, rn->info);
		route_unlock_node(rn);
	}
	rn->info = rmap_index_run_build(map, afi, prefix, except);
	if (!rn->info)
		route_unlock_node(rn);
}

void rmap_index_correct(struct route_map *map, const struct prefix *prefix)
{
	rmap_index_correct_run(map, family2afi(prefix->family), prefix, NULL);
}

/* Make each run again that entry can be in. */
static void rmap_index_correct_entry(const struct route_map_index *entry,
				     const struct route_map_index *except)
{
	static const afi_t afis[] = { AFI_IP, AFI_IP6 };
	const struct prefix_list_entry *ple;
	const struct prefix_list *plist;
	const char *name;
	unsigned int i;

	for (i = 0; i < array_size(afis); i++) {
		rmap_index_correct_run(entry->map, afis[i], NULL, except);
		name = rmap_entry_prefix_list(entry, afis[i]);
		plist = name ? prefix_list_lookup(afis[i], name) : NULL;
		for (ple = plist ? plist->head : NULL; ple && *rmap_index_of(entry->map, afis[i]);
		     ple = ple->next)
			rmap_index_correct_run(entry->map, afis[i], &ple->prefix, except);
	}
}

void rmap_index_entry_leaves(const struct route_map_index *entry)
{
	rmap_index_correct_entry(entry, entry);
}

void rmap_index_entry_enters(const struct route_map_index *entry)
{
	rmap_index_correct_entry(entry, NULL);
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
