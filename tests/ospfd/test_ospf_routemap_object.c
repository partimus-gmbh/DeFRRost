// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospfd keeps of the route-map of a redistribution and of the one that
 * says whether the default route is originated. The route of a redistribution
 * has what the last accepting walk set and nothing of an earlier walk or of
 * one that denied. The map of the default route is a condition on the routes
 * it is asked about: it changes neither them nor the default route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "log.h"
#include "printfrr.h"
#include "privs.h"
#include "routemap.h"
#include "vrf.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_asbr.h"
#include "ospfd/ospf_lsa.h"
#include "ospfd/ospf_zebra.h"

#include "tests/lib/routemap_object.h"

#define ROUTE_METRIC 10
#define ROUTE_TAG    5

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* NULL: zebra says nothing new of the route */
static struct external_info *route_told(struct ospf *ospf, uint8_t type, const char *prefix,
					route_tag_t tag)
{
	struct in_addr nexthop = { .s_addr = INADDR_ANY };
	struct prefix_ipv4 p;

	assert(str2prefix_ipv4(prefix, &p));
	return ospf_external_info_add(ospf, type, 0, p, 0, nexthop, tag, ROUTE_METRIC);
}

static struct external_info *route_add(struct ospf *ospf, uint8_t type, const char *prefix)
{
	return route_told(ospf, type, prefix, ROUTE_TAG);
}

static bool has(const struct external_info *ei, int metric, int metric_type, route_tag_t tag)
{
	if (ROUTEMAP_METRIC(ei) == metric && ROUTEMAP_METRIC_TYPE(ei) == metric_type &&
	    ei->tag == tag)
		return true;
	printf("   metric %d, type %d, tag %u, expected %d, %d, %u\n", ROUTEMAP_METRIC(ei),
	       ROUTEMAP_METRIC_TYPE(ei), (unsigned int)ei->tag, metric, metric_type,
	       (unsigned int)tag);
	return false;
}

/* The redistribution asks its map, bound anew, about the route. */
static bool redistributed(struct ospf *ospf, struct external_info *ei,
			  const struct object_set *sets, enum object_end end, int *changed)
{
	struct ospf_redist *red = ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0);

	/* nobody holds the map while it is made again */
	route_map_bind(&red->route_map, NULL);
	object_map(sets, end);
	route_map_bind(&red->route_map, OBJECT_MAP);
	return ospf_redistribute_check(ospf, ei, changed);
}

static const struct object_set all_sets[] = { { "metric", "100" },
					      { "metric-type", "type-1" },
					      { "tag", "7" },
					      {} };
static const struct object_set other_sets[] = { { "metric", "33" },
						{ "metric-type", "type-2" },
						{ "tag", "8" },
						{} };

static void check_redistribution(struct ospf *ospf)
{
	static const struct object_set bounds[] = {
		{ "min-metric", "200" }, { "max-metric", "300" }, { "metric", "250" }, {}
	};
	static const struct object_set low[] = { { "metric", "100" }, {} };
	static const struct object_set high[] = { { "metric", "400" }, {} };
	static const struct object_set none[] = { {} };
	struct external_info *ei = route_add(ospf, ZEBRA_ROUTE_STATIC, "10.150.0.0/24");
	struct ospf_redist *red = ospf_redist_add(ospf, ZEBRA_ROUTE_STATIC, 0);
	struct external_info before;
	char what[128];
	int changed = 0;
	bool ok;

	ok = redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, &changed);
	check("an accept gives the route what the map sets",
	      ok && changed && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7));

	memcpy(&before, ei, sizeof(before));
	ok = redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, &changed);
	check("the same accept again changes nothing",
	      ok && !changed && !memcmp(ei, &before, sizeof(before)));

	for (int end = OBJECT_LATER_DENY; end < OBJECT_ENDS; end++) {
		ok = !redistributed(ospf, ei, other_sets, end, &changed);
		snprintfrr(what, sizeof(what), "%s leaves the route alone", object_end_names[end]);
		check(what, ok && !changed && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7) &&
				    !memcmp(ei, &before, sizeof(before)));
		/* what the next case starts from */
		redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, NULL);
	}

	ok = redistributed(ospf, ei, bounds, OBJECT_ACCEPT, NULL) && has(ei, 250, -1, ROUTE_TAG);
	ok = ok && redistributed(ospf, ei, low, OBJECT_ACCEPT, NULL);
	check("a minimum of an earlier walk does not lift the metric",
	      ok && has(ei, 100, -1, ROUTE_TAG));
	redistributed(ospf, ei, bounds, OBJECT_ACCEPT, NULL);
	ok = redistributed(ospf, ei, high, OBJECT_ACCEPT, NULL);
	check("a maximum of an earlier walk does not cut the metric",
	      ok && has(ei, 400, -1, ROUTE_TAG));

	redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, NULL);
	ok = redistributed(ospf, ei, none, OBJECT_ACCEPT, &changed);
	check("a map without a set gives the route its own values",
	      ok && changed && has(ei, -1, -1, ROUTE_TAG));

	redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, NULL);
	route_map_bind(&red->route_map, NULL);
	ok = ospf_redistribute_check(ospf, ei, &changed);
	check("without a map the route has its own values", ok && has(ei, -1, -1, ROUTE_TAG));
	check("a route that loses its map is told as changed", changed);
	ospf_redistribute_check(ospf, ei, &changed);
	check("a route without a map is told as unchanged", !changed);
}

/* zebra gives the route another tag while a map sets one */
static void check_zebra_tag(struct ospf *ospf)
{
	static const char prefix[] = "10.152.0.0/24";
	static const struct object_set tag_ten[] = { { "tag", "10" }, {} };
	struct external_info *ei = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 1);
	struct external_info *told;
	bool ok;

	ok = redistributed(ospf, ei, tag_ten, OBJECT_ACCEPT, NULL) && has(ei, -1, -1, 10);
	told = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 1);
	check("the same tag of zebra is nothing new under a map that sets one", ok && !told);
	if (told)
		ei = told;

	/* the map has set it again */
	redistributed(ospf, ei, tag_ten, OBJECT_ACCEPT, NULL);
	told = route_told(ospf, ZEBRA_ROUTE_STATIC, prefix, 10);
	check("a new tag of zebra is new, also the one that the map sets", told);
	if (told)
		ei = told;
	route_map_bind(&ospf_redist_lookup(ospf, ZEBRA_ROUTE_STATIC, 0)->route_map, NULL);
	ok = ospf_redistribute_check(ospf, ei, NULL);
	check("without the map the route has the new tag", ok && has(ei, -1, -1, 10));
}

static void check_default(struct ospf *ospf)
{
	struct external_info *ei, *default_ei;
	struct external_info before, default_before;
	struct ospf_redist *red;
	char what[128];
	bool ok;

	ospf->default_originate = DEFAULT_ORIGINATE_ZEBRA;
	ei = route_add(ospf, ZEBRA_ROUTE_STATIC, "10.151.0.0/24");
	default_ei = route_add(ospf, DEFAULT_ROUTE, "0.0.0.0/0");
	red = ospf_redist_add(ospf, DEFAULT_ROUTE, 0);
	assert(ei && default_ei);

	/* the route has values of its own redistribution */
	redistributed(ospf, ei, all_sets, OBJECT_ACCEPT, NULL);
	memcpy(&before, ei, sizeof(before));
	memcpy(&default_before, default_ei, sizeof(default_before));
	route_map_bind(&ospf_redist_lookup(ospf, ZEBRA_ROUTE_STATIC, 0)->route_map, NULL);

	for (int end = 0; end < OBJECT_ENDS; end++) {
		route_map_bind(&red->route_map, NULL);
		object_map(other_sets, end);
		route_map_bind(&red->route_map, OBJECT_MAP);
		ok = ospf_external_info_apply_default_routemap(ospf, ei, default_ei) ==
		     (end == OBJECT_ACCEPT);
		snprintfrr(what, sizeof(what), "default: %s leaves the route alone",
			   object_end_names[end]);
		check(what, ok && has(ei, 100, EXTERNAL_METRIC_TYPE_1, 7) &&
				    !memcmp(ei, &before, sizeof(before)));
		snprintfrr(what, sizeof(what), "default: %s leaves the default route alone",
			   object_end_names[end]);
		check(what, !memcmp(default_ei, &default_before, sizeof(default_before)));
		memcpy(ei, &before, sizeof(before));
	}
	route_map_bind(&red->route_map, NULL);
}

int main(int argc, char **argv)
{
	struct ospf *ospf;

	master = event_master_create(NULL);
	cmd_init(1);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	ospf_master_init(master);
	ospf_route_map_init();
	ospf = ospf_new_alloc(0, VRF_DEFAULT_NAME);

	check_redistribution(ospf);
	check_zebra_tag(ospf);
	check_default(ospf);
	return failed ? 1 : 0;
}
