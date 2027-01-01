// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The domains of the contributors of an aggregate: see bgp_dpath_aggregate.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"

#include "bgpd/bgp_dpath_aggregate.h"
#include "bgpd/bgp_dpath_wire.h"

static int group_cmp(const struct bgp_dpath_group *group, enum bgp_dpath_way way,
		     const struct bgp_dpath_wire *path)
{
	const size_t size = path ? path->size : 0, has = group->path ? group->path->size : 0;

	if (group->way != way)
		return numcmp(group->way, way);
	if (has != size)
		return numcmp(has, size);
	return (size ? memcmp(group->path->octets, path->octets, size) : 0)
		       ?: numcmp(bgp_dpath_of(group->path)->written, bgp_dpath_of(path)->written);
}

static void contributors_ask(struct bgp_dpath_contributors *all)
{
	struct bgp_dpath_aggregate aggregate = {};
	const struct bgp_dpath_group *group;
	bool partial = false;

	darr_foreach_p (all->groups, group) {
		const struct bgp_dpath *path = bgp_dpath_of(group->path);
		const struct bgp_dpath_from from = bgp_dpath_from(group->way, path);

		bgp_dpath_aggregate_add(&aggregate, &from, path);
		partial |= group->partial;
	}
	all->from = aggregate.from;
	all->path = aggregate.path.length ? all->groups[0].path : NULL;
	all->partial = all->path && partial;
}

void bgp_dpath_contributor_add(struct bgp_dpath_contributors *all, enum bgp_dpath_way way,
			       struct bgp_dpath_wire *path, bool partial)
{
	struct bgp_dpath_group *group;
	unsigned int at = 0;

	while (at < darr_len(all->groups) && group_cmp(&all->groups[at], way, path) < 0)
		at++;
	if (at < darr_len(all->groups) && !group_cmp(&all->groups[at], way, path)) {
		all->groups[at].count++;
		all->groups[at].partial += partial;
		contributors_ask(all);
		return;
	}
	group = darr_insertz(all->groups, at);
	group->way = way;
	group->path = path ? bgp_dpath_wire_intern(path) : NULL;
	group->count = 1;
	group->partial = partial;
	contributors_ask(all);
}

void bgp_dpath_contributor_remove(struct bgp_dpath_contributors *all, enum bgp_dpath_way way,
				  struct bgp_dpath_wire *path, bool partial)
{
	for (unsigned int at = 0; at < darr_len(all->groups); at++) {
		if (group_cmp(&all->groups[at], way, path))
			continue;
		all->groups[at].partial -= partial;
		if (!--all->groups[at].count) {
			bgp_dpath_wire_unintern(&all->groups[at].path);
			darr_remove(all->groups, at);
		}
		contributors_ask(all);
		return;
	}
}

void bgp_dpath_contributors_clear(struct bgp_dpath_contributors *all)
{
	struct bgp_dpath_group *group;

	darr_foreach_p (all->groups, group)
		bgp_dpath_wire_unintern(&group->path);
	darr_free(all->groups);
	contributors_ask(all);
}

bool bgp_dpath_contributors_differ(const struct bgp_dpath_contributors *all)
{
	return darr_len(all->groups) && all->from.origin == BGP_DPATH_NOT_KNOWN;
}

bool bgp_dpath_from_same(const struct bgp_dpath_from *a, const struct bgp_dpath_from *b)
{
	return a->origin == b->origin && a->leaked == b->leaked &&
	       a->crossed_fabric == b->crossed_fabric;
}
