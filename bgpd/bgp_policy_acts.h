// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a changed policy means to each place of bgpd that names one.
 *
 * Every binding of bgpd has a row here, with what it needs when the policy
 * it holds is in the set of the release step (policy_release.h). A place
 * that needs nothing says so and why. bgp_policy_release.c walks the
 * bindings and does what is written here, the functions of this file only
 * decide.
 */

#ifndef _FRR_BGP_POLICY_ACTS_H
#define _FRR_BGP_POLICY_ACTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "policy_object.h"

/* The places of bgpd that name a policy. */
enum bgp_policy_place {
	/* of a neighbor in a family */
	BGP_PLACE_IN_MAP,
	BGP_PLACE_IN_PREFIX_LIST,
	BGP_PLACE_IN_ACCESS_LIST,
	BGP_PLACE_IN_AS_PATH_LIST,
	BGP_PLACE_ALLOW_OWN_AS,
	BGP_PLACE_ADVERTISE,
	BGP_PLACE_CONDITION,
	/* of a neighbor in a family, held by its update group too */
	BGP_PLACE_OUT_MAP,
	BGP_PLACE_OUT_PREFIX_LIST,
	BGP_PLACE_OUT_ACCESS_LIST,
	BGP_PLACE_OUT_AS_PATH_LIST,
	BGP_PLACE_UNSUPPRESS,
	BGP_PLACE_DEFAULT_ORIGINATE,
	/* of an instance */
	BGP_PLACE_NETWORK,
	BGP_PLACE_AGGREGATE,
	BGP_PLACE_AGGREGATE_SUPPRESS,
	BGP_PLACE_TABLE_MAP,
	BGP_PLACE_REDISTRIBUTE,
	BGP_PLACE_TYPE5,
	BGP_PLACE_VPN_IMPORT,
	BGP_PLACE_VPN_EXPORT,
	BGP_PLACE_DISTANCE,
	/* asked at each use, nothing is kept of the answer */
	BGP_PLACE_SRV6_UNICAST,
	BGP_PLACE_DEBUG,
	BGP_PLACE_BMP,
	/* the first value that is not a place */
	BGP_PLACE_END,
};

/* Who acts for a place. */
enum bgp_policy_scope {
	BGP_SCOPE_NONE,
	/* the plan of the neighbor's session (bgp_session_hold.h) */
	BGP_SCOPE_NEIGHBOR,
	/* the walk of the update groups, behind the plans */
	BGP_SCOPE_GROUP,
	/* the instance, in the step itself */
	BGP_SCOPE_INSTANCE,
	/* nobody: the place reads the policy anew each time */
	BGP_SCOPE_READER,
};

/* What is due, as bits. */
enum bgp_policy_act {
	/* the received routes go through the policies again */
	BGP_ACT_REPLAY = 1 << 0,
	/* the prefix list that the neighbor was told as its outbound filter is another one */
	BGP_ACT_FILTER = 1 << 1,
	/* the scanner evaluates the condition again, and the family is announced */
	BGP_ACT_CONDITION = 1 << 2,
	/* the group's routes are announced again */
	BGP_ACT_ANNOUNCE = 1 << 3,
	/* the group's default route is evaluated again */
	BGP_ACT_DEFAULT = 1 << 4,
	/* the network is made again, or taken back */
	BGP_ACT_NETWORK = 1 << 5,
	/* the suppressed routes of the aggregate are chosen again, in front of its route */
	BGP_ACT_SUPPRESS = 1 << 6,
	BGP_ACT_AGGREGATE = 1 << 7,
	/* zebra gets the table of the family again */
	BGP_ACT_TABLE = 1 << 8,
	/* zebra is asked for the redistributed routes again */
	BGP_ACT_RESEND = 1 << 9,
	/* the type 5 routes of the VRF are made again */
	BGP_ACT_TYPE5 = 1 << 10,
	/* the leak pass of the VRF, out of the VPN table or into it */
	BGP_ACT_LEAK = 1 << 11,
};

struct bgp_policy_row {
	const char *name;
	enum bgp_policy_scope scope;
	unsigned int acts;
};

extern const struct bgp_policy_row bgp_policy_table[BGP_PLACE_END];

/* A binding: the place, and the list or the chain it holds, both NULL when it names nothing. */
struct bgp_policy_binding {
	enum bgp_policy_place place;
	const struct policy_object *object;
	const struct policy_chain *chain;
};

/* What is due for bindings, each act once: those that hold something of the set that is open. */
extern unsigned int bgp_policy_due(const struct bgp_policy_binding *bindings, size_t count);
/* The same behind the steps, for the sets they kept (policy_release_keep()). */
extern unsigned int bgp_policy_due_behind(const struct bgp_policy_binding *bindings, size_t count);

/* Why the routes received in a family go through the policies again, as bits. */
enum bgp_in_cause {
	/* a policy or a setting that is applied to what is stored */
	BGP_IN_CAUSE_REPLAY = 1 << 0,
	/* the filter that the neighbor was told is another one */
	BGP_IN_CAUSE_FILTER = 1 << 1,
	/* what is stored is filled anew */
	BGP_IN_CAUSE_REFILL = 1 << 2,
};

/* What bgpd knows of the family of an established session. */
struct bgp_in_state {
	/* the session carries the family */
	bool negotiated;
	/* the routes of the family were deleted and are ignored (peer_af_rx_disable()) */
	bool disabled;
	/* the received routes are stored as they came */
	bool stored;
	/* the neighbor takes an outbound filter, and bgpd sends one */
	bool filter_told;
	/* the neighbor sends its routes again when it is asked */
	bool refresh;
};

/* How they do. */
enum bgp_in_way {
	BGP_IN_WAY_NONE,
	/* out of the store */
	BGP_IN_WAY_STORED,
	/* the neighbor sends them again */
	BGP_IN_WAY_ASK,
	/* the same, with the filter of now in front */
	BGP_IN_WAY_FILTER,
	/* only a new session brings them */
	BGP_IN_WAY_RESET,
};

/*
 * A neighbor that was told a filter keeps back what that filter refuses. So
 * the store holds what the old filter let through, and a new filter always
 * asks the neighbor.
 */
extern enum bgp_in_way bgp_policy_in_way(const struct bgp_in_state *state, unsigned int causes);

#endif /* _FRR_BGP_POLICY_ACTS_H */
