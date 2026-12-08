// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgp_listen_range.h"
#include "bgpd/bgp_network.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_LISTEN_RANGE, "BGP listen range");

static int bgp_listen_range_cmp(void *a, void *b)
{
	const struct bgp_listen_range *ra = a, *rb = b;
	int ret = strcmp(ra->group, rb->group);

	if (ret)
		return ret;
	return (int)family2afi(ra->prefix.family) - (int)family2afi(rb->prefix.family);
}

/*
 * Whether the prefixes of range and p are of one family and one holds the
 * other: prefix_match() of a prefix of length 0 holds every family.
 */
static bool bgp_listen_range_holds(const struct prefix *range, const struct prefix *p)
{
	return range->family == p->family && prefix_match(range, p);
}

static void bgp_listen_range_free(struct bgp_listen_range *range)
{
	XFREE(MTYPE_BGP_LISTEN_RANGE, range->group);
	XFREE(MTYPE_BGP_LISTEN_RANGE, range->password);
	XFREE(MTYPE_BGP_LISTEN_RANGE, range);
}

void bgp_listen_range_init(struct bgp *bgp)
{
	if (bgp->listen_ranges)
		return;
	bgp->listen_ranges = list_new();
	bgp->listen_ranges->cmp = bgp_listen_range_cmp;
}

void bgp_listen_range_finish(struct bgp *bgp)
{
	struct bgp_listen_range *range;

	if (!bgp->listen_ranges)
		return;
	while ((range = listnode_head(bgp->listen_ranges))) {
		listnode_delete(bgp->listen_ranges, range);
		bgp_listen_range_free(range);
	}
	list_delete(&bgp->listen_ranges);
}

const struct bgp_listen_range *bgp_listen_range_find(const struct bgp *bgp,
						     const struct prefix *prefix)
{
	struct listnode *node;
	struct bgp_listen_range *range;

	for (BGP_LISTEN_RANGES(bgp, node, range))
		if (prefix_same(&range->prefix, prefix))
			return range;
	return NULL;
}

int bgp_listen_range_add(struct bgp *bgp, const struct prefix *prefix, const char *group,
			 const char *password)
{
	const struct bgp_listen_range *found = bgp_listen_range_find(bgp, prefix);
	struct bgp_listen_range *range;

	if (found)
		return strcmp(found->group, group) ? BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_EXISTS : 0;

	range = XCALLOC(MTYPE_BGP_LISTEN_RANGE, sizeof(*range));
	prefix_copy(&range->prefix, prefix);
	range->group = XSTRDUP(MTYPE_BGP_LISTEN_RANGE, group);
	if (password)
		range->password = XSTRDUP(MTYPE_BGP_LISTEN_RANGE, password);
	listnode_add_sort(bgp->listen_ranges, range);

	if (range->password)
		bgp_md5_set_prefix(bgp, &range->prefix, range->password);
	return 0;
}

/* Take range out of the table, its key off the listeners, and free it. */
static void bgp_listen_range_remove(struct bgp *bgp, struct bgp_listen_range *range)
{
	listnode_delete(bgp->listen_ranges, range);
	if (range->password)
		bgp_md5_unset_prefix(bgp, &range->prefix);
	bgp_listen_range_free(range);
}

int bgp_listen_range_del(struct bgp *bgp, const struct prefix *prefix, const char *group)
{
	struct listnode *node;
	struct bgp_listen_range *range;

	for (BGP_LISTEN_RANGES(bgp, node, range))
		if (prefix_same(&range->prefix, prefix) && strcmp(range->group, group) == 0) {
			bgp_listen_range_remove(bgp, range);
			return 0;
		}
	return BGP_ERR_DYNAMIC_NEIGHBORS_RANGE_NOT_FOUND;
}

void bgp_listen_range_del_group(struct bgp *bgp, const char *group)
{
	struct listnode *node, *nnode;
	struct bgp_listen_range *range;

	if (!bgp->listen_ranges)
		return;
	for (ALL_LIST_ELEMENTS(bgp->listen_ranges, node, nnode, range))
		if (!group || strcmp(range->group, group) == 0)
			bgp_listen_range_remove(bgp, range);
}

void bgp_listen_range_password_set(struct bgp *bgp, const char *group, const char *password)
{
	struct listnode *node;
	struct bgp_listen_range *range;

	for (BGP_LISTEN_RANGES(bgp, node, range)) {
		if (strcmp(range->group, group))
			continue;
		XFREE(MTYPE_BGP_LISTEN_RANGE, range->password);
		if (password)
			range->password = XSTRDUP(MTYPE_BGP_LISTEN_RANGE, password);
		bgp_md5_set_prefix(bgp, &range->prefix, range->password);
	}
}

const struct bgp_listen_range *
bgp_listen_range_lookup_group(const struct bgp *bgp, const char *group, const struct prefix *host)
{
	struct listnode *node;
	struct bgp_listen_range *range;

	for (BGP_LISTEN_RANGES(bgp, node, range))
		if ((!group || strcmp(range->group, group) == 0) &&
		    bgp_listen_range_holds(&range->prefix, host))
			return range;
	return NULL;
}

const struct bgp_listen_range *bgp_listen_range_lookup(const struct bgp *bgp,
						       const struct prefix *host)
{
	return bgp_listen_range_lookup_group(bgp, NULL, host);
}

const struct bgp_listen_range *bgp_listen_range_overlap(const struct bgp *bgp,
							const struct prefix *prefix)
{
	struct listnode *node;
	struct bgp_listen_range *range;

	for (BGP_LISTEN_RANGES(bgp, node, range))
		if (bgp_listen_range_holds(&range->prefix, prefix) ||
		    bgp_listen_range_holds(prefix, &range->prefix))
			return range;
	return NULL;
}

unsigned int bgp_listen_range_count(const struct bgp *bgp, const char *group, afi_t afi)
{
	struct listnode *node;
	struct bgp_listen_range *range;
	unsigned int count = 0;

	for (BGP_LISTEN_RANGES(bgp, node, range))
		if ((!group || strcmp(range->group, group) == 0) &&
		    (afi == AFI_UNSPEC || family2afi(range->prefix.family) == afi))
			count++;
	return count;
}

bool bgp_dynamic_neighbor_room(const struct bgp *bgp)
{
	return bgp->dynamic_neighbors_count < bgp->dynamic_neighbors_limit;
}

int bgp_dynamic_neighbor_count_up(struct bgp *bgp)
{
	return ++bgp->dynamic_neighbors_count;
}

int bgp_dynamic_neighbor_count_down(struct bgp *bgp)
{
	if (bgp->dynamic_neighbors_count)
		bgp->dynamic_neighbors_count--;
	return bgp->dynamic_neighbors_count;
}
