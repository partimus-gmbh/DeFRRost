// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A walk over the paths of a destination whose steps change paths.
 *
 * The list of the paths of a destination is in no order a walk could keep a
 * place in: a path that is marked for the selection goes to its head
 * (bgp_path_info_unsorted()), and what follows the change of one path can mark
 * others of the same destination. A path that starts or stops being usable
 * can bring or end the summary of an aggregate, which then suppresses or frees
 * the other paths. A walk that saved the next path before its step passes over
 * the ones that moved.
 *
 * So this walk takes the paths as they stand at its start and holds a lock on
 * each. It gives every one of them once, in the order of the list at the
 * start, whatever its steps do to the list. It leaves out a path that was
 * reaped from the destination in the meantime. A path added in the meantime
 * is not part of it. For n paths it does n steps.
 *
 * To use where the step changes a path of a table and the walk goes on after
 * it. A walk that only reads, or that ends with its first change, needs none.
 *
 *	bgp_path_walk_start(&walk, dest);
 *	while ((pi = bgp_path_walk_next(&walk)))
 *		...
 *
 * A walk for what one peer sent in the family of the table (bgp_path_sent_by(),
 * no copies of its routes of other tables) starts with
 * bgp_path_walk_start_peer(). It runs once per peer over a whole table where
 * many sessions go at once, so it takes a lock on the paths of its peer only,
 * not on those of all the others.
 *
 * The caller holds a lock on dest from the start to the end of the walk. A
 * walk that is left early ends with bgp_path_walk_end().
 */

#ifndef _FRR_BGP_PATH_WALK_H
#define _FRR_BGP_PATH_WALK_H

struct bgp_dest;
struct bgp_path_info;
struct peer;

/* Most destinations have no more paths than this: their walks allocate nothing. */
#define BGP_PATH_WALK_FEW 8

struct bgp_path_walk {
	struct bgp_dest *dest;
	/* count paths, given of them given: the last one given and all after it are locked */
	struct bgp_path_info **paths;
	unsigned int count;
	unsigned int given;
	struct bgp_path_info *few[BGP_PATH_WALK_FEW];
};

extern void bgp_path_walk_start(struct bgp_path_walk *walk, struct bgp_dest *dest);
extern void bgp_path_walk_start_peer(struct bgp_path_walk *walk, struct bgp_dest *dest,
				     const struct peer *peer);
/* The next path, allocated until the next call. NULL ends the walk. */
extern struct bgp_path_info *bgp_path_walk_next(struct bgp_path_walk *walk);
/* Once more after the end it does nothing. */
extern void bgp_path_walk_end(struct bgp_path_walk *walk);

#endif /* _FRR_BGP_PATH_WALK_H */
