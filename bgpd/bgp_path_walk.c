// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A walk over the paths of a destination whose steps change paths.
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_PATH_WALK, "BGP path walk");

/* The paths of dest that peer sent, all of them with NULL. */
static void bgp_path_walk_take(struct bgp_path_walk *walk, struct bgp_dest *dest,
			       const struct peer *peer)
{
	struct bgp_path_info *pi;
	unsigned int i = 0;

	walk->dest = dest;
	walk->paths = walk->few;
	walk->count = 0;
	walk->given = 0;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		walk->count += !peer || bgp_path_sent_by(pi, peer);
	if (!walk->count)
		return;
	if (walk->count > array_size(walk->few))
		walk->paths = XCALLOC(MTYPE_BGP_PATH_WALK, walk->count * sizeof(*walk->paths));
	for (pi = bgp_dest_get_bgp_path_info(dest); i < walk->count; pi = pi->next)
		if (!peer || bgp_path_sent_by(pi, peer))
			walk->paths[i++] = bgp_path_info_lock(pi);
}

void bgp_path_walk_start(struct bgp_path_walk *walk, struct bgp_dest *dest)
{
	bgp_path_walk_take(walk, dest, NULL);
}

void bgp_path_walk_start_peer(struct bgp_path_walk *walk, struct bgp_dest *dest,
			      const struct peer *peer)
{
	assert(peer);
	bgp_path_walk_take(walk, dest, peer);
}

/* pi is in the list of dest: a reap takes a path out of it and clears its links. */
static bool bgp_path_walk_listed(struct bgp_dest *dest, const struct bgp_path_info *pi)
{
	return pi->prev || bgp_dest_get_bgp_path_info(dest) == pi;
}

struct bgp_path_info *bgp_path_walk_next(struct bgp_path_walk *walk)
{
	struct bgp_path_info *pi;

	while (walk->given < walk->count) {
		if (walk->given)
			bgp_path_info_unlock(walk->paths[walk->given - 1]);
		pi = walk->paths[walk->given++];
		if (bgp_path_walk_listed(walk->dest, pi))
			return pi;
	}
	bgp_path_walk_end(walk);
	return NULL;
}

void bgp_path_walk_end(struct bgp_path_walk *walk)
{
	unsigned int i;

	for (i = walk->given ? walk->given - 1 : 0; i < walk->count; i++)
		bgp_path_info_unlock(walk->paths[i]);
	if (walk->paths != walk->few)
		XFREE(MTYPE_BGP_PATH_WALK, walk->paths);
	walk->paths = walk->few;
	walk->count = 0;
	walk->given = 0;
}
