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
	/* the entries of all runs at the prefixes, by which the work of a build goes */
	uint64_t members;
	/* the work of the runs that were made again since the last walk */
	uint64_t corrected;
};

/*
 * The work on the index, counted in entries of a map that are looked at. To
 * put one entry into a run, which a build does for each member, or to make a
 * run again at all counts as RMAP_INDEX_WORK of them.
 *
 * Runs are made again as long as that is no more work than one build is,
 * then the index is dropped and the next walk builds it. So however many
 * changes come between two walks, they cost about two builds at most. Work
 * up to RMAP_INDEX_WORK_FREE is always done, a small index stays.
 */
#define RMAP_INDEX_WORK	     64
#define RMAP_INDEX_WORK_FREE 65536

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

static unsigned int rmap_index_count(const struct rmap_index_entries *run)
{
	return run ? run->count : 0;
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
		index->members -= rmap_index_count(run);
		rmap_index_append(&run, entry);
		index->members += rmap_index_count(run);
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

/* What changed for the index of a map: a list, or one entry that leaves the index or enters it. */
struct rmap_index_change {
	const char *list;
	const struct route_map_index *entry;
	bool leaves;
};

/* Whether change can put entry into a run or take it out. */
static bool rmap_index_change_concerns(const struct rmap_index_change *change,
				       const struct route_map_index *entry, afi_t afi)
{
	const char *name;

	if (change->entry)
		return entry == change->entry;
	name = rmap_entry_prefix_list(entry, afi);
	return name && strmatch(name, change->list);
}

/* Whether entry belongs to the run at prefix (NULL: of the entries without a list). */
static bool rmap_index_belongs(const struct route_map_index *entry, afi_t afi,
			       const struct prefix *prefix)
{
	const struct prefix_list *plist;

	if (rmap_entry_unlisted(entry, afi, &plist))
		return !prefix;
	return prefix && plist && prefix_list_holds(plist, prefix);
}

/*
 * The run at prefix behind change, was is the one before it. An entry that
 * change concerns is asked, from the map and its lists as they are. The
 * others stand as they stood. The work is added to *work.
 */
static struct rmap_index_entries *rmap_index_run_again(const struct route_map *map, afi_t afi,
						       const struct prefix *prefix,
						       const struct rmap_index_change *change,
						       const struct rmap_index_entries *was,
						       uint64_t *work)
{
	struct rmap_index_entries *run = NULL;
	struct route_map_index *entry;
	unsigned int at = 0;
	bool in;

	*work += RMAP_INDEX_WORK;
	for (entry = map->head; entry; entry = entry->next) {
		(*work)++;
		in = at < rmap_index_count(was) && was->entry[at] == entry;
		if (in)
			at++;
		if (rmap_index_change_concerns(change, entry, afi))
			in = !change->leaves && rmap_index_belongs(entry, afi, prefix);
		if (in)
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

/* Make the run at prefix again, or drop the index where a build is less work. */
static void rmap_index_correct_run(struct route_map *map, afi_t afi, const struct prefix *prefix,
				   const struct rmap_index_change *change)
{
	struct rmap_index **at = rmap_index_of(map, afi), *index = *at;
	struct rmap_index_entries *run, *was;
	struct route_node *rn;

	/* the next walk builds it */
	if (!index)
		return;
	if (index->corrected > MAX(RMAP_INDEX_WORK * index->members, RMAP_INDEX_WORK_FREE)) {
		rmap_index_destroy(at);
		return;
	}
	if (!prefix) {
		run = rmap_index_run_again(map, afi, NULL, change, index->unlisted,
					   &index->corrected);
		XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, index->unlisted);
		index->unlisted = run;
		return;
	}

	rn = route_node_get(index->prefixes, prefix);
	was = rn->info;
	run = rmap_index_run_again(map, afi, prefix, change, was, &index->corrected);
	index->members += rmap_index_count(run);
	index->members -= rmap_index_count(was);
	/* one lock for the run that is there, one for this function */
	if (was) {
		XFREE(MTYPE_ROUTE_MAP_PFX_INDEX, was);
		route_unlock_node(rn);
	}
	rn->info = run;
	if (!run)
		route_unlock_node(rn);
}

void rmap_index_correct(struct route_map *map, const char *list, const struct prefix *prefix)
{
	const struct rmap_index_change change = { .list = list };

	rmap_index_correct_run(map, family2afi(prefix->family), prefix, &change);
}

/* Make each run again that entry can be in. */
static void rmap_index_correct_entry(const struct route_map_index *entry, bool leaves)
{
	const struct rmap_index_change change = { .entry = entry, .leaves = leaves };
	static const afi_t afis[] = { AFI_IP, AFI_IP6 };
	const struct prefix_list_entry *ple;
	const struct prefix_list *plist;
	const char *name;
	unsigned int i;

	for (i = 0; i < array_size(afis); i++) {
		rmap_index_correct_run(entry->map, afis[i], NULL, &change);
		name = rmap_entry_prefix_list(entry, afis[i]);
		plist = name ? prefix_list_lookup(afis[i], name) : NULL;
		for (ple = plist ? plist->head : NULL; ple && *rmap_index_of(entry->map, afis[i]);
		     ple = ple->next)
			rmap_index_correct_run(entry->map, afis[i], &ple->prefix, &change);
	}
}

void rmap_index_entry_leaves(const struct route_map_index *entry)
{
	if (entry->linked)
		rmap_index_correct_entry(entry, true);
}

void rmap_index_entry_enters(const struct route_map_index *entry)
{
	if (entry->linked)
		rmap_index_correct_entry(entry, false);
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
