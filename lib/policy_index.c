// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "memory.h"
#include "policy_index.h"
#include "policy_prefix_set.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_INDEX, "Policy prefix index");

/*
 * An entry whose list has more prefixes than POLICY_INDEX_LIST_MAX is not in
 * the index but asked for every route, which is one search in the list. So the
 * change of the one long list of a statement costs the index next to nothing.
 * Where more than POLICY_INDEX_LONG_MAX entries have such a list, these
 * searches add up for each route, and all of them are in the index.
 */
#define POLICY_INDEX_LIST_MAX 1024
#define POLICY_INDEX_LONG_MAX 4

struct policy_index {
	/* the prefixes of all lists in the index, each takes what is below it */
	struct policy_prefix_set *prefixes;
	/*
	 * Of a prefix, by the number that policy_prefix_set_decider() has for
	 * it: the next shorter one that covers it, and its entries, from
	 * first[number] to first[number + 1].
	 */
	uint32_t *parent;
	uint32_t *first;
	uint32_t *entries;
	/* the entries that every route asks, a darr */
	uint32_t *always;
};

/* The most prefixes that a list in the index of these entries has. */
static uint32_t index_list_max(const struct policy_index_entry *entries, uint32_t count)
{
	uint32_t i, longer = 0;

	for (i = 0; i < count; i++)
		longer += policy_prefix_set_count(entries[i].set) > POLICY_INDEX_LIST_MAX;
	return longer > POLICY_INDEX_LONG_MAX ? UINT32_MAX : POLICY_INDEX_LIST_MAX;
}

static bool entry_indexed(const struct policy_index_entry *entry, uint32_t list_max)
{
	return entry->listed && policy_prefix_set_count(entry->set) <= list_max;
}

static struct policy_prefix_set *index_prefixes(const struct policy_index_entry *entries,
						uint32_t count, uint32_t list_max)
{
	struct policy_prefix_builder *builder = policy_prefix_builder_new();
	struct policy_prefix_entry prefix;
	uint32_t i, k;

	for (i = 0; i < count; i++) {
		if (!entry_indexed(&entries[i], list_max))
			continue;
		for (k = 0; k < policy_prefix_set_count(entries[i].set); k++) {
			policy_prefix_set_entry(entries[i].set, k, &prefix);
			(void)policy_prefix_builder_add(builder, &prefix.prefix,
							POLICY_PREFIX_ORLONGER, 0, 0);
		}
	}
	return policy_prefix_builder_finish(builder, NULL);
}

/* The longest prefix above the one of the number. */
static uint32_t index_parent(const struct policy_prefix_set *prefixes, uint32_t number)
{
	struct policy_prefix_entry above;

	policy_prefix_set_entry(prefixes, number, &above);
	if (!above.prefix.prefixlen)
		return POLICY_PREFIX_NONE;
	above.prefix.prefixlen--;
	return policy_prefix_set_decider(prefixes, &above.prefix, false);
}

/* An entry of the statement at a prefix of the index. */
struct member {
	uint32_t number;
	uint32_t entry;
};

/* The members in the order of the entries. A prefix that a list has twice has the entry twice. */
static struct member *index_members(const struct policy_prefix_set *prefixes,
				    const struct policy_index_entry *entries, uint32_t count,
				    uint32_t list_max)
{
	struct member *members = NULL;
	struct policy_prefix_entry prefix;
	uint32_t i, k, number;

	for (i = 0; i < count; i++) {
		if (!entry_indexed(&entries[i], list_max))
			continue;
		for (k = 0; k < policy_prefix_set_count(entries[i].set); k++) {
			policy_prefix_set_entry(entries[i].set, k, &prefix);
			number = policy_prefix_set_decider(prefixes, &prefix.prefix, false);
			*darr_append(members) = (struct member){ number, i };
		}
	}
	return members;
}

struct policy_index *policy_index_new(const struct policy_index_entry *entries, uint32_t count)
{
	struct policy_index *index = XCALLOC(MTYPE_POLICY_INDEX, sizeof(*index));
	struct member *members, *member;
	uint32_t list_max = index_list_max(entries, count), prefixes, i;

	for (i = 0; i < count; i++)
		if (!entry_indexed(&entries[i], list_max))
			*darr_append(index->always) = i;

	index->prefixes = index_prefixes(entries, count, list_max);
	prefixes = policy_prefix_set_count(index->prefixes);
	members = index_members(index->prefixes, entries, count, list_max);

	index->parent = XCALLOC(MTYPE_POLICY_INDEX, (prefixes + 1) * sizeof(*index->parent));
	index->first = XCALLOC(MTYPE_POLICY_INDEX, (prefixes + 2) * sizeof(*index->first));
	index->entries = XCALLOC(MTYPE_POLICY_INDEX,
				 (darr_len(members) + 1) * sizeof(*index->entries));
	for (i = 0; i < prefixes; i++)
		index->parent[i] = index_parent(index->prefixes, i);

	/* first[number + 2] counts, then first[number + 1] is where the next member goes */
	darr_foreach_p (members, member)
		index->first[member->number + 2]++;
	for (i = 2; i <= prefixes + 1; i++)
		index->first[i] += index->first[i - 1];
	darr_foreach_p (members, member)
		index->entries[index->first[member->number + 1]++] = member->entry;
	darr_free(members);
	return index;
}

void policy_index_free(struct policy_index *index)
{
	if (!index)
		return;
	policy_prefix_set_free(index->prefixes);
	XFREE(MTYPE_POLICY_INDEX, index->parent);
	XFREE(MTYPE_POLICY_INDEX, index->first);
	XFREE(MTYPE_POLICY_INDEX, index->entries);
	darr_free(index->always);
	XFREE(MTYPE_POLICY_INDEX, index);
}

static void candidates_add(struct policy_candidates *candidates, const uint32_t *next,
			   const uint32_t *end)
{
	if (next == end)
		return;
	candidates->row[candidates->count].next = next;
	candidates->row[candidates->count].end = end;
	candidates->count++;
}

void policy_candidates_start(struct policy_candidates *candidates,
			     const struct policy_index *index, const struct prefix *prefix)
{
	uint32_t number;

	candidates->count = 0;
	candidates->all = !index || (prefix->family != AF_INET && prefix->family != AF_INET6);
	if (candidates->all)
		return;

	candidates_add(candidates, index->always, index->always + darr_len(index->always));
	for (number = policy_prefix_set_decider(index->prefixes, prefix, false);
	     number != POLICY_PREFIX_NONE; number = index->parent[number])
		candidates_add(candidates, &index->entries[index->first[number]],
			       &index->entries[index->first[number + 1]]);
}

uint32_t policy_candidates_next(struct policy_candidates *candidates, uint32_t entry)
{
	uint32_t found = POLICY_INDEX_NONE;
	unsigned int i;

	if (candidates->all)
		return entry;
	for (i = 0; i < candidates->count; i++) {
		while (candidates->row[i].next < candidates->row[i].end &&
		       *candidates->row[i].next < entry)
			candidates->row[i].next++;
		if (candidates->row[i].next < candidates->row[i].end)
			found = MIN(found, *candidates->row[i].next);
	}
	return found;
}
