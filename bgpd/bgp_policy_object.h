// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a policy reads and writes when bgpd asks it about a route.
 *
 * The clauses of a policy get a path. They read it, and they set the
 * attribute it names and the color of SR-TE in its extra part. So the path is
 * one made for the question, with an extra part of its own that has all that a
 * clause can look for: no clause makes a part, and none reaches the path in
 * the table. What the extra part points to is the path's in the table and is
 * there to read.
 *
 * bgp_policy_object_make() makes the attribute too, a working copy of the one
 * given (bgp_attr_working_copy()). It has one of two ends: the attribute the
 * policy made goes to the caller's, or it is dropped. The color is read before
 * that, in obj->extra.srte_color, where a caller has a use for it.
 *
 * bgp_policy_object_over() is for a caller whose own attribute is made for this
 * question already: the policy sets that one, the caller ends it, and the
 * object has nothing to end.
 *
 * The clauses of bgpd/bgp_policy_clauses.h get the object itself.
 * bgp_policy_route_ops makes and ends the copy of it that a called statement
 * changes (lib/policy_statement.h).
 */

#ifndef _FRR_BGP_POLICY_OBJECT_H
#define _FRR_BGP_POLICY_OBJECT_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"

struct bgp_own_as_grant;

struct bgp_policy_object {
	/*
	 * The neighbor that sent the route to this router, peer_self of an
	 * instance for a route that this router made. A leaked route came from
	 * the neighbor of the route it is a copy of.
	 */
	const struct peer *received_from;
	/* The neighbor the route is about to be sent to, NULL where it is not sent. */
	const struct peer *sent_to;
	/*
	 * The attribute of the path in the table, NULL for a route that has
	 * none. On the way out the length of the next hop in the working copy
	 * is made for the session already, this one is as the route has it.
	 */
	const struct attr *stored;
	/* An action set the next hop, which a condition behind it reads. */
	bool next_hop_set;
	/* The last word of the next hop was one of its address leaves, which add up. */
	bool next_hop_addresses;
	/*
	 * A word of the next hop ran. came has the one before the first did,
	 * those fields alone (bgp_attr_next_hop_copy()).
	 */
	bool came_known;
	struct attr came;
	/* What the last action allow-own-as gave the route, the entry's. NULL: none ran. */
	struct bgp_own_as_grant *own_as_grant;

	/* the route as the clauses see it */
	struct bgp_path_info path;
	struct bgp_path_info_extra extra;
	struct bgp_path_info_extra_evpn evpn;
	/* the working copy, not used by bgp_policy_object_over() */
	struct attr attr;
};

/*
 * dest: the entry of the route. source: its path in the table, whose type,
 * flags and extra part the policy reads. NULL for a route that has none (yet).
 * peer and from: the neighbors that the match clauses ask for.
 */
extern void bgp_policy_object_make(struct bgp_policy_object *obj, struct bgp_dest *dest,
				   const struct bgp_path_info *source, struct peer *peer,
				   struct peer *from, const struct attr *attr);
extern void bgp_policy_object_over(struct bgp_policy_object *obj, struct bgp_dest *dest,
				   const struct bgp_path_info *source, struct peer *peer,
				   struct peer *from, struct attr *working);

/* The ends of bgp_policy_object_make(). */
extern void bgp_policy_object_take(struct bgp_policy_object *obj, struct attr *to);
extern void bgp_policy_object_drop(struct bgp_policy_object *obj);

struct policy_route_ops;
extern const struct policy_route_ops bgp_policy_route_ops;

#endif /* _FRR_BGP_POLICY_OBJECT_H */
