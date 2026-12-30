// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The default route that OSPFv3 announces as an external route
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "vrf.h"
#include "zclient.h"

#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_default.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_zebra.h"

static struct prefix default_prefix = { .family = AF_INET6 };

enum ospf6_default_source ospf6_default_next(int originate, bool table,
					     enum ospf6_default_source asked)
{
	if (originate != DEFAULT_ORIGINATE_NONE && table && asked < OSPF6_DEFAULT_TABLE)
		return OSPF6_DEFAULT_TABLE;
	if (originate == DEFAULT_ORIGINATE_ALWAYS && asked < OSPF6_DEFAULT_SETTING)
		return OSPF6_DEFAULT_SETTING;
	return OSPF6_DEFAULT_NOBODY;
}

/*
 * zebra tells of the default route of the table to who asked for it, and to who
 * asked for the routes of its type. Without either it does not tell that the
 * route is gone.
 */
static bool table_is_heard(const struct ospf6 *ospf6)
{
	return vrf_bitmap_check(&ospf6_zclient->default_information[AFI_IP6], ospf6->vrf_id) ||
	       ospf6_zebra_is_redistribute(ospf6->default_table.type, ospf6->vrf_id);
}

static bool announce(struct ospf6 *ospf6, enum ospf6_default_source source)
{
	static const struct ospf6_default_table setting = {};
	const struct ospf6_default_table *from = &setting;

	if (source == OSPF6_DEFAULT_TABLE)
		from = &ospf6->default_table;

	return ospf6_asbr_redistribute_try(DEFAULT_ROUTE, from->ifindex, &default_prefix,
					   from->nexthop_num, &from->nexthop, from->tag, ospf6,
					   from->metric);
}

void ospf6_default_update(struct ospf6 *ospf6)
{
	enum ospf6_default_source source = OSPF6_DEFAULT_NOBODY_YET;

	if (ospf6->default_table.there && !table_is_heard(ospf6))
		ospf6->default_table.there = false;

	do {
		source = ospf6_default_next(ospf6->default_originate, ospf6->default_table.there,
					    source);
	} while (source != OSPF6_DEFAULT_NOBODY && !announce(ospf6, source));

	if (source == OSPF6_DEFAULT_NOBODY)
		ospf6_asbr_redistribute_remove(DEFAULT_ROUTE, 0, &default_prefix, ospf6);
}

void ospf6_default_table_set(struct ospf6 *ospf6, const struct ospf6_default_table *table)
{
	ospf6->default_table = *table;
	/*
	 * The one that OSPFv3 brought into the table is another router's:
	 * announced from here as well, it would hold that router's own, learned
	 * from here, when nobody else has one any more. For OSPFv3 the table has
	 * none then.
	 */
	ospf6->default_table.there = table->type != ZEBRA_ROUTE_OSPF6;
	ospf6_default_update(ospf6);
}

void ospf6_default_table_gone(struct ospf6 *ospf6)
{
	ospf6->default_table.there = false;
	ospf6_default_update(ospf6);
}

void ospf6_default_originate_set(struct ospf6 *ospf6, int originate)
{
	ospf6->default_originate = originate;
	/* always takes the route of the table only when its type is redistributed */
	zclient_redistribute_default(originate == DEFAULT_ORIGINATE_ZEBRA
					     ? ZEBRA_REDISTRIBUTE_DEFAULT_ADD
					     : ZEBRA_REDISTRIBUTE_DEFAULT_DELETE,
				     ospf6_zclient, AFI_IP6, ospf6->vrf_id);
	ospf6_default_update(ospf6);
}

void ospf6_default_reset(struct ospf6 *ospf6)
{
	ospf6_asbr_redistribute_remove(DEFAULT_ROUTE, 0, &default_prefix, ospf6);
	ospf6_default_update(ospf6);
}
