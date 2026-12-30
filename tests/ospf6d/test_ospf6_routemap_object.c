// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospf6d keeps of the route-map of a redistribution: the route in its
 * external table has what the accepting walk set and nothing of an earlier
 * walk, and a route that the map denies is not in the table, whatever the
 * walk set before the deny.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "plist.h"
#include "policy_object.h"
#include "printfrr.h"
#include "privs.h"
#include "vrf.h"

#include "libospf.h"
#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_zebra.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_area.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6d.h"

#include "tests/lib/routemap_object.h"
#include "tests/lib/routemap_takers.h"

#define ROUTE_METRIC 10
#define ROUTE_TAG    5

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The route that the map leaves in the external table, NULL for none. */
static struct ospf6_route *redistributed(struct ospf6 *ospf6, const struct object_set *sets,
					 enum object_end end)
{
	struct prefix p;

	assert(str2prefix("2001:db8:1::/48", &p));
	object_map(sets, end);
	ospf6_asbr_redistribute_add(DEFAULT_ROUTE, 0, &p, 0, NULL, ROUTE_TAG, ospf6, ROUTE_METRIC);
	return ospf6_route_lookup(&p, ospf6->external_table);
}

static bool has(const struct ospf6_route *route, uint32_t cost, uint8_t metric_type,
		route_tag_t tag)
{
	const struct ospf6_external_info *info;

	if (!route) {
		printf("   no route\n");
		return false;
	}
	info = route->route_option;
	if (route->path.cost == cost && route->path.metric_type == metric_type && info->tag == tag)
		return true;
	printf("   cost %u, type %u, tag %u\n", route->path.cost, route->path.metric_type,
	       (unsigned int)info->tag);
	return false;
}

static bool list_exists(const char *name)
{
	return policy_object_find(POLICY_PREFIX_LIST, AFI_IP6, POLICY_SPACE_CONFIG, name) ||
	       policy_object_find(POLICY_ACCESS_LIST, AFI_IP6, POLICY_SPACE_CONFIG, name);
}

/* The lists of an area are its own from their configuration to the end of the area. */
static void area_list_cases(struct ospf6 *ospf6)
{
	struct ospf6_area *oa = ospf6_area_create(htonl(1), ospf6, OSPF6_AREA_FMT_DOTTEDQUAD);

	prefix_list_bind(&oa->plist_in, AFI_IP6, "IN");
	prefix_list_bind(&oa->plist_out, AFI_IP6, "OUT");
	access_list_bind(&oa->import_list, AFI_IP6, "IMPORT");
	access_list_bind(&oa->export_list, AFI_IP6, "EXPORT");
	ospf6_area_no_config_delete(oa);
	check("an area whose lists nothing defines is configured all the same",
	      listnode_lookup(ospf6->area_list, oa) && list_exists("IN") && list_exists("OUT") &&
		      list_exists("IMPORT") && list_exists("EXPORT"));
	ospf6_area_delete(oa);
	check("the lists of an area end with it", !list_exists("IN") && !list_exists("OUT") &&
							  !list_exists("IMPORT") &&
							  !list_exists("EXPORT"));
}

int main(int argc, char **argv)
{
	static const struct object_set sets[] = {
		{ "metric", "100" }, { "metric-type", "type-1" }, { "tag", "7" }, {}
	};
	static const struct object_set none[] = { {} };
	static struct ospf6_redist red = { .dmetric = { .type = 2, .value = 20 } };
	static struct ospf6 ospf6 = { .vrf_id = VRF_DEFAULT, .fd = -1 };
	char what[128];

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf6_master_init(master);
	/* the node of the commands that ospf6_asbr_init() installs */
	ospf6_top_init();
	ospf6_asbr_init();
	ospf6_routemap_init();

	ospf6.name = XSTRDUP(MTYPE_TMP, VRF_DEFAULT_NAME);
	ospf6.area_list = list_new();
	ospf6.lsdb = ospf6_lsdb_create(&ospf6);
	ospf6.lsdb_self = ospf6_lsdb_create(&ospf6);
	ospf6.external_table = OSPF6_ROUTE_TABLE_CREATE(GLOBAL, EXTERNAL_ROUTES);
	ospf6.external_table->scope = &ospf6;
	ospf6.rt_aggr_tbl = route_table_init();
	ospf6.external_id = OSPF6_EXT_INIT_LS_ID;
	ospf6.redist[DEFAULT_ROUTE] = list_new();
	ospf6.redistribute = 1;
	route_map_bind(&red.route_map, OBJECT_MAP);
	listnode_add(ospf6.redist[DEFAULT_ROUTE], &red);

	check("an accept gives the route what the map sets",
	      has(redistributed(&ospf6, sets, OBJECT_ACCEPT), 100, 1, 7));
	check("a map without a set gives the route its own values",
	      has(redistributed(&ospf6, none, OBJECT_ACCEPT), 20, 2, ROUTE_TAG));
	for (int end = OBJECT_LATER_DENY; end < OBJECT_ENDS; end++) {
		snprintfrr(what, sizeof(what), "%s takes the route away", object_end_names[end]);
		check(what, redistributed(&ospf6, sets, OBJECT_ACCEPT) &&
				    !redistributed(&ospf6, sets, end));
		snprintfrr(what, sizeof(what), "%s leaves nothing for the next accept",
			   object_end_names[end]);
		check(what, has(redistributed(&ospf6, none, OBJECT_ACCEPT), 20, 2, ROUTE_TAG));
	}
	area_list_cases(&ospf6);
	check("the values that each rule takes are those of the list, and the table says so",
	      routemap_takers_check(ROUTEMAP_DAEMON_OSPF6D));
	return failed ? 1 : 0;
}
