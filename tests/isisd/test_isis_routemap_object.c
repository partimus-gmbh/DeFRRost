// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What isisd keeps of the route-map of a redistribution: the walk of an area
 * and level writes into the entry made for them. The route that isisd holds
 * for all areas stays as zebra gave it, and a route that the map denies is
 * not in the area, whatever the walk set before the deny.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "policy_object.h"
#include "printfrr.h"
#include "qobj.h"
#include "srcdest_table.h"
#include "zclient.h"

#include "isisd/isisd.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_routemap.h"
#include "isisd/isis_zebra.h"

#include "tests/isisd/test_common.h"
#include "tests/lib/routemap_object.h"

#define ROUTE_METRIC  10
#define ROUTE_TAG     5
#define REDIST_METRIC 20
#define PREFIX	      "10.150.0.0/24"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The entry of the prefix in a table of external routes, NULL for none. */
static struct isis_ext_info *entry_of(struct route_table *table)
{
	struct route_node *rn;
	struct prefix p;

	assert(str2prefix(PREFIX, &p));
	rn = srcdest_rnode_lookup(table, &p, NULL);
	if (!rn)
		return NULL;
	route_unlock_node(rn);
	return rn->info;
}

/* What the map leaves in the area. The route in isis is checked beside it. */
static struct isis_ext_info *redistributed(struct isis_area *area, const struct object_set *sets,
					   enum object_end end)
{
	const struct isis_ext_info *info;
	struct prefix p;

	assert(str2prefix(PREFIX, &p));
	object_map(sets, end);
	isis_redist_add(area->isis, ZEBRA_ROUTE_STATIC, &p, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	info = entry_of(area->isis->ext_info[0]);
	if (!info || info->metric != ROUTE_METRIC || info->tag != ROUTE_TAG ||
	    info->distance != 1) {
		printf("   the route of all areas changed\n");
		failed++;
	}
	return entry_of(area->ext_reach[0][0]);
}

static bool has(const struct isis_ext_info *info, uint32_t metric)
{
	if (info && info->metric == metric && info->tag == ROUTE_TAG)
		return true;
	printf("   metric %u, expected %u\n", info ? info->metric : 0, metric);
	return false;
}

/* The users that the map of the name counts, 0 for a map that is not there. */
static unsigned int users(const char *name)
{
	struct route_map *map = route_map_lookup_by_name(name);

	return map ? map->holders : 0;
}

/* A redistribution uses its map from its configuration to its end, and no other one. */
static void map_user_cases(struct isis_area *area)
{
	route_map_get("FIRST");
	route_map_get("SECOND");
	isis_redist_set(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, REDIST_METRIC, "FIRST", 0,
			0);
	check("a redistribution uses the map it names", users("FIRST") == 1);
	isis_redist_set(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, REDIST_METRIC, "SECOND",
			0, 0);
	check("a redistribution that names another map uses that one alone",
	      users("FIRST") == 0 && users("SECOND") == 1);
	isis_redist_unset(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, 0);
	check("a redistribution that ends uses no map", users("SECOND") == 0);
	isis_redist_set(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, REDIST_METRIC, "LATER", 0,
			0);
	route_map_get("LATER");
	check("a redistribution uses the map that comes after it", users("LATER") == 1);
	isis_redist_unset(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, 0);
	check("such a map has no user behind the end either", users("LATER") == 0);
}

static bool list_exists(enum policy_kind kind, afi_t afi, const char *name)
{
	return policy_object_find(kind, afi, POLICY_SPACE_CONFIG, name) != NULL;
}

/* The lists that an area names are its own from one name to the next. */
static void area_list_cases(struct isis_area *area)
{
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, "FIRST");
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, "FIRST");
	check("the lists that an area names are held before they are there",
	      list_exists(POLICY_ACCESS_LIST, AFI_IP, "FIRST") &&
		      list_exists(POLICY_ACCESS_LIST, AFI_IP6, "FIRST") &&
		      list_exists(POLICY_PREFIX_LIST, AFI_IP, "FIRST"));
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, "SECOND");
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, "SECOND");
	check("an area that names other lists keeps none of the first ones",
	      !list_exists(POLICY_ACCESS_LIST, AFI_IP, "FIRST") &&
		      !list_exists(POLICY_ACCESS_LIST, AFI_IP6, "FIRST") &&
		      !list_exists(POLICY_PREFIX_LIST, AFI_IP, "FIRST") &&
		      list_exists(POLICY_ACCESS_LIST, AFI_IP6, "SECOND") &&
		      list_exists(POLICY_PREFIX_LIST, AFI_IP, "SECOND"));
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, NULL);
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, NULL);
	check("an area that names no list any more keeps none",
	      !list_exists(POLICY_ACCESS_LIST, AFI_IP, "SECOND") &&
		      !list_exists(POLICY_ACCESS_LIST, AFI_IP6, "SECOND") &&
		      !list_exists(POLICY_PREFIX_LIST, AFI_IP, "SECOND"));
}

int main(int argc, char **argv)
{
	static const struct object_set sets[] = { { "metric", "100" }, {} };
	static const struct object_set none[] = { {} };
	static struct isis_redist redist = { .redist = 1, .metric = REDIST_METRIC };
	static struct isis_area area;
	static struct isis isis;
	char what[128];

	qobj_init();
	cmd_init(0);
	isis_master_init(NULL);
	isis_route_map_init();

	isis_area_list_init(&isis.area_list);
	isis.ext_info[0] = srcdest_table_init();
	area.isis = &isis;
	area.ext_reach[0][0] = srcdest_table_init();
	area.redist_settings[0][ZEBRA_ROUTE_STATIC][0] = list_new();
	isis_area_list_add_tail(&isis.area_list, &area);
	route_map_bind(&redist.map, OBJECT_MAP);
	listnode_add(area.redist_settings[0][ZEBRA_ROUTE_STATIC][0], &redist);

	check("an accept gives the area what the map sets",
	      has(redistributed(&area, sets, OBJECT_ACCEPT), 100));
	check("a map without a set gives the area the metric of the redistribution",
	      has(redistributed(&area, none, OBJECT_ACCEPT), REDIST_METRIC));
	for (int end = OBJECT_LATER_DENY; end < OBJECT_ENDS; end++) {
		snprintfrr(what, sizeof(what), "%s takes the route away", object_end_names[end]);
		check(what, redistributed(&area, sets, OBJECT_ACCEPT) &&
				    !redistributed(&area, sets, end));
		snprintfrr(what, sizeof(what), "%s leaves nothing for the next accept",
			   object_end_names[end]);
		check(what, has(redistributed(&area, none, OBJECT_ACCEPT), REDIST_METRIC));
	}
	isis_instance_list_add_tail(&im->isis, &isis);
	isis_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	map_user_cases(&area);
	area_list_cases(&area);
	fflush(stdout);
	return failed ? 1 : 0;
}
