// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which route of a prefix ospfd announces, of those that zebra gave it for
 * redistribution.
 *
 * zebra tells of one route for each prefix of the VRF's own table: a new one takes
 * the place of the one before, whatever type and instance that had. The routes of
 * a numbered table (table-direct) are told of beside that, one for each table. So a
 * prefix can have one of the own table and one of each table that is redistributed,
 * and each comes and goes by itself.
 *
 * One of them is the source of the prefix: the first one, the own table's before the
 * lowest table number, that the settings of its redistribution accept, or the first
 * one of all where none is. It alone is in the external information of the instance
 * (ospf->external), which all that announces goes by. The others wait here.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_OSPF_REDIST_SOURCE_H
#define _ZEBRA_OSPF_REDIST_SOURCE_H

#include "lib/if.h"
#include "lib/prefix.h"

struct external_info;
struct ospf;

struct ospf_given_route {
	/* DEFAULT_ROUTE for the default route, whatever its type is */
	uint8_t type;
	unsigned short instance;
	/* of the table that the instance names, not of the VRF's own */
	bool numbered_table;

	ifindex_t ifindex;
	struct in_addr nexthop;
	route_tag_t tag;
	uint32_t metric;
	/* the session with the zebra that gave it, zclient_told_now() */
	uint32_t told;
};

extern void ospf_redist_source_init(struct ospf *ospf);
/*
 * The instance ends. Nothing waits any more, and the default route of a numbered
 * table is gone: what goes from now on is followed by none.
 */
extern void ospf_redist_source_finish(struct ospf *ospf);

/*
 * Each of these makes the route that is the source now the announced one, by
 * ospf_redistributed_route_set(), where that is another one than before.
 */

/* zebra gave a route. */
extern void ospf_redist_source_given(struct ospf *ospf, struct prefix_ipv4 p,
				     const struct ospf_given_route *route);
/*
 * zebra took back a route, of which the type, the instance and the kind of its
 * table count. False: it did not wait, and no other one follows it.
 */
extern bool ospf_redist_source_ended(struct ospf *ospf, struct prefix_ipv4 p,
				     const struct ospf_given_route *route);
/*
 * The route that zebra gave for the prefix in the place that the new one takes, of
 * the VRF's own table or of the numbered one. False: there is none.
 */
extern bool ospf_redist_source_in_place_of(struct ospf *ospf, struct prefix_ipv4 p,
					   const struct ospf_given_route *route,
					   struct ospf_given_route *before);
/* A redistribution ends. A route of it that no other one follows is the caller's to take out. */
extern void ospf_redist_source_withdrawn(struct ospf *ospf, uint8_t type, unsigned short instance);
/* What the redistributions accept may have changed. */
extern void ospf_redist_source_again(struct ospf *ospf);
/* The routes that wait and that the zebra that came back did not give again are gone. */
extern void ospf_redist_source_forget_old(struct ospf *ospf);
/*
 * Whether the policy of the default route accepts one of the routes that wait: it is
 * a condition on all that zebra gave.
 */
extern bool ospf_redist_source_waiting_lets_default(struct ospf *ospf,
						    const struct external_info *default_ei);

#endif /* _ZEBRA_OSPF_REDIST_SOURCE_H */
