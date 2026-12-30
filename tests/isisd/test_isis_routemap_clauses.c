// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The route-map clauses of isisd: a list of one family does not match a
 * route of the other, and set metric takes a metric and nothing that starts
 * with a sign, which means an addition or a subtraction.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "qobj.h"

#include "isisd/isisd.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_routemap.h"

#include "tests/isisd/test_common.h"
#include "tests/lib/routemap_family.h"
#include "tests/lib/routemap_takers.h"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The metric that set metric arg leaves of 77. */
static uint32_t metric_after(const char *arg)
{
	struct route_map *map = route_map_get("METRIC");
	struct route_map_index *entry = route_map_index_get(map, RMAP_PERMIT, 10);
	struct isis_ext_info info = { .metric = 77 };
	struct prefix prefix;

	assert(str2prefix(FAMILY_ROUTE4, &prefix));
	(void)route_map_add_set(entry, "metric", arg);
	assert(route_map_apply(map, &prefix, &info) == RMAP_PERMITMATCH);
	route_map_delete(map);
	return info.metric;
}

int main(int argc, char **argv)
{
	struct isis_ext_info info = {};

	qobj_init();
	cmd_init(0);
	prefix_list_init();
	access_list_init();
	isis_master_init(NULL);
	isis_route_map_init();
	family_lists();

	check("a clause of the other family is false, one with an empty list too",
	      !family_check(&info));
	check("set metric 5 sets 5", metric_after("5") == 5);
	check("set metric +5 does not set 5", metric_after("+5") == 77);
	check("set metric -5 does not set anything", metric_after("-5") == 77);

	check("the values that each rule takes are those of the list, and the table says so",
	      routemap_takers_check(ROUTEMAP_DAEMON_ISISD));

	route_map_finish();
	access_list_reset();
	prefix_list_reset();
	return failed ? 1 : 0;
}
