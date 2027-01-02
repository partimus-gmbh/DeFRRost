// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The metric of a redistributed route and its bounds.
 *
 * In one route-map entry the bounds run before the metric, so what cuts the
 * metric of an entry is what the entry says of its bounds: a bound that an
 * earlier entry left and that this one replaces does not. A bound of an
 * earlier entry that this one does not name holds, and a bound without a
 * metric cuts the metric it finds. Where no entry set one that is the metric of
 * the redistribution, and the route keeps to it unless a bound cuts it. A minimum
 * above the maximum wins in the entry that has both, else the bound that is set
 * last.
 *
 * The program redistributes an external route through ospfd's own clauses,
 * each map with its set clauses configured in the order
 * written and in the reverse of it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "log.h"
#include "privs.h"
#include "routemap.h"
#include "vrf.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_zebra.h"

#include "tests/lib/routemap_takers.h"

#define ROUTE_METRIC 10
/* no metric of the map's own */
#define UNSET	     -1
#define ENTRIES	     2
#define SETS	     3

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static int failures;

struct set {
	const char *rule;
	const char *value;
};

#define SET_METRIC(v) { "metric", v }
#define SET_MAX(v)    { "max-metric", v }
#define SET_MIN(v)    { "min-metric", v }

static const struct {
	const char *name;
	struct set entries[ENTRIES][SETS];
	int metric;
} metric_maps[] = {
	{ "a raised maximum frees the metric",
	  { { SET_MAX("20") }, { SET_MAX("200"), SET_METRIC("100") } },
	  100 },
	{ "a lowered minimum frees the metric",
	  { { SET_MIN("200") }, { SET_MIN("50"), SET_METRIC("100") } },
	  100 },
	{ "a raised maximum beside a minimum frees the metric",
	  { { SET_MAX("20") }, { SET_MIN("50"), SET_MAX("200"), SET_METRIC("100") } },
	  100 },
	{ "a lowered minimum beside a maximum frees the metric",
	  { { SET_MIN("200") }, { SET_MIN("50"), SET_MAX("150"), SET_METRIC("100") } },
	  100 },
	{ "a raised maximum frees a relative metric",
	  { { SET_MAX("12") }, { SET_MAX("200"), SET_METRIC("+5") } },
	  ROUTE_METRIC + 5 },
	{ "the maximum cuts the metric of its entry", { { SET_MAX("20"), SET_METRIC("100") } }, 20 },
	{ "the minimum lifts the metric of its entry",
	  { { SET_MIN("200"), SET_METRIC("100") } },
	  200 },
	{ "a maximum alone cuts the metric it finds",
	  { { SET_METRIC("100") }, { SET_MAX("20") } },
	  20 },
	{ "a minimum alone lifts the metric it finds",
	  { { SET_METRIC("100") }, { SET_MIN("200") } },
	  200 },
	{ "a maximum holds for the metric of a later entry",
	  { { SET_MAX("20") }, { SET_METRIC("100") } },
	  20 },
	{ "a minimum holds for the metric of a later entry",
	  { { SET_MIN("200") }, { SET_METRIC("100") } },
	  200 },
	{ "a minimum above the maximum wins, with a metric",
	  { { SET_MIN("50"), SET_MAX("20"), SET_METRIC("10") } },
	  50 },
	{ "a minimum above the maximum wins, without a metric",
	  { { SET_METRIC("10") }, { SET_MIN("50"), SET_MAX("20") } },
	  50 },
	{ "a maximum alone above the metric of the redistribution cuts nothing",
	  { { SET_MAX("30") } },
	  UNSET },
	{ "a maximum alone cuts the metric of the redistribution", { { SET_MAX("15") } }, 15 },
	{ "a minimum alone below the metric of the redistribution lifts nothing",
	  { { SET_MIN("15") } },
	  UNSET },
	{ "a minimum alone lifts the metric of the redistribution", { { SET_MIN("30") } }, 30 },
	{ "a maximum below an earlier minimum holds",
	  { { SET_MIN("50") }, { SET_MAX("20"), SET_METRIC("100") } },
	  20 },
	{ "a minimum above an earlier maximum holds",
	  { { SET_MAX("20") }, { SET_MIN("200"), SET_METRIC("100") } },
	  200 },
};

static struct route_map *make_map(size_t c, bool reverse)
{
	struct route_map *map = route_map_get("R");
	struct route_map_index *index;
	const struct set *set;

	for (int e = 0; e < ENTRIES; e++) {
		index = route_map_index_get(map, RMAP_PERMIT, 10 * (e + 1));
		index->exitpolicy = RMAP_NEXT;
		for (int s = 0; s < SETS; s++) {
			set = &metric_maps[c].entries[e][reverse ? SETS - 1 - s : s];
			if (set->rule)
				route_map_add_set(index, set->rule, set->value);
		}
	}
	return map;
}

/* The metric the map gives a new external route. */
static int metric_of(struct ospf *ospf, struct route_map *map)
{
	struct ospf_redist *red = ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0);
	struct in_addr nexthop = { .s_addr = INADDR_ANY };
	struct external_info *ei;
	struct prefix_ipv4 p;
	int metric = -1;

	str2prefix_ipv4("10.150.0.0/24", &p);
	ei = ospf_external_info_add(ospf, ZEBRA_ROUTE_STATIC, 0, p, 0, nexthop, 0, ROUTE_METRIC);
	route_map_bind(&red->route_map, map->name);
	if (ei && ospf_redistribute_check(ospf, ei, NULL))
		metric = ROUTEMAP_METRIC(ei);
	route_map_bind(&red->route_map, NULL);
	ospf_external_info_delete(ospf, ZEBRA_ROUTE_STATIC, 0, p);
	return metric;
}

int main(int argc, char **argv)
{
	struct route_map *map;
	struct ospf *ospf;
	bool ok;
	int got;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf_master_init(master);
	ospf_route_map_init();
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);

	for (size_t c = 0; c < array_size(metric_maps); c++) {
		ok = true;
		for (int reverse = 0; reverse < 2; reverse++) {
			map = make_map(c, reverse);
			got = metric_of(ospf, map);
			route_map_delete(map);
			if (got == metric_maps[c].metric)
				continue;
			printf("   metric %d, expected %d%s\n", got, metric_maps[c].metric,
			       reverse ? ", configured in reverse" : "");
			ok = false;
		}
		printf("%s: %s\n", metric_maps[c].name, ok ? "OK" : "failed!");
		if (!ok)
			failures++;
	}
	ok = routemap_takers_check(ROUTEMAP_DAEMON_OSPFD);
	printf("the values that each rule takes are those of the list, and the table says so: %s\n",
	       ok ? "OK" : "failed!");
	return failures || !ok ? 1 : 0;
}
