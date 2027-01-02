// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The default route that OSPFv3 announces as an external route
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef OSPF6_DEFAULT_H
#define OSPF6_DEFAULT_H

#include "prefix.h"
#include "lib/route_types.h"

struct ospf6;

/* The default route of the table, as zebra told of it last. */
struct ospf6_default_table {
	bool there;
	uint8_t type;
	ifindex_t ifindex;
	unsigned int nexthop_num;
	struct in6_addr nexthop;
	route_tag_t tag;
	uint32_t metric;
	/* the session with that zebra, zclient_told_now() */
	uint32_t told;
};

/* Who can give the default route its values, in the order in which they are asked. */
enum ospf6_default_source {
	OSPF6_DEFAULT_NOBODY_YET,
	/* the route of the table */
	OSPF6_DEFAULT_TABLE,
	/* the setting alone: there is a default route without one in the table */
	OSPF6_DEFAULT_SETTING,
	OSPF6_DEFAULT_NOBODY,
};

/* The next one to ask behind asked, which the policy refused. */
extern enum ospf6_default_source ospf6_default_next(int originate, bool table,
						    enum ospf6_default_source asked);

/*
 * Announce the default route with the values of the first source that the
 * policy accepts, or take it out when there is none. Nothing else takes it
 * out: whatever changes a source, the setting or the policy calls this.
 */
extern void ospf6_default_update(struct ospf6 *ospf6);

/* zebra told of the default route of the table, or that it is gone. */
extern void ospf6_default_table_set(struct ospf6 *ospf6, const struct ospf6_default_table *table);
extern void ospf6_default_table_gone(struct ospf6 *ospf6);

/* The setting: one of DEFAULT_ORIGINATE_*. */
extern void ospf6_default_originate_set(struct ospf6 *ospf6, int originate);

/* The LSAs of the process are gone: announce the default route as a new one. */
extern void ospf6_default_reset(struct ospf6 *ospf6);

#endif /* OSPF6_DEFAULT_H */
