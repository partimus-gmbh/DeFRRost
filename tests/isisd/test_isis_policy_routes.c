// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What isisd keeps of the policy of a redistribution: what the policy sets for
 * an area and a level is in the entry made for them. The route that isisd holds
 * for all areas stays as zebra gave it, and a route that the policy rejects is
 * not in the area, whatever was set before the reject. It holds the route while
 * one level of an area asks zebra for it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "linklist.h"
#include "memory.h"
#include "policy_config.h"
#include "policy_object.h"
#include "printfrr.h"
#include "qobj.h"
#include "srcdest_table.h"
#include "zclient.h"

#include "isisd/isisd.h"
#include "isisd/isis_policy_bind.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_zebra.h"

#include "tests/isisd/test_common.h"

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

/* how the policy goes on behind the entry with the metric */
enum end { ACCEPTS, REJECTS, GONE, ENDS };

static const char *const end_names[ENDS] = {
	[ACCEPTS] = "an accept",
	[REJECTS] = "a reject behind the change",
	[GONE] = "a policy that nothing defines",
};

#define MAP   "MAP"
#define UNSET -1

static struct policy_body *body_of(int metric, enum end end)
{
	struct policy_builder *builder = policy_builder_new();
	uint32_t *value;

	policy_builder_entry(builder, "metric", end == ACCEPTS ? POLICY_ACCEPT : POLICY_NEXT_ENTRY);
	if (metric != UNSET) {
		value = isis_policy_value_new(sizeof(*value));
		*value = metric;
		(void)policy_builder_action(builder, &isis_policy_set_metric, value);
	}
	(void)policy_builder_default(builder, POLICY_REJECT);
	return policy_builder_finish(builder);
}

/* What a policy that sets metric leaves in the area. The route in isis is checked beside it. */
static struct isis_ext_info *redistributed(struct isis_area *area, int metric, enum end end)
{
	const struct isis_ext_info *info;
	struct prefix p;

	policy_commit_begin();
	if (end == GONE)
		policy_config_undefine(policy_config_find(POLICY_STATEMENT, MAP));
	else
		policy_config_statement_set(policy_config_define(POLICY_STATEMENT, MAP),
					    body_of(metric, end), NULL);
	policy_config_settle();
	policy_commit_end();

	assert(str2prefix(PREFIX, &p));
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

static bool is_held(enum policy_kind kind, afi_t afi, const char *name)
{
	return policy_object_find(kind, afi, POLICY_SPACE_CONFIG, name) != NULL;
}

static void connected_set(struct isis_area *area, const char *policy)
{
	isis_redist_set(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, REDIST_METRIC, policy, 0,
			0);
}

/* A redistribution holds its policy from its configuration to its end, and no other one. */
static void hold_cases(struct isis_area *area)
{
	connected_set(area, "FIRST");
	check("a redistribution holds the policy it names, before something defines it",
	      is_held(POLICY_STATEMENT, 0, "FIRST"));
	connected_set(area, "SECOND");
	check("a redistribution that names another policy holds that one alone",
	      !is_held(POLICY_STATEMENT, 0, "FIRST") && is_held(POLICY_STATEMENT, 0, "SECOND"));
	connected_set(area, "SECOND");
	check("the same name again is the same policy", is_held(POLICY_STATEMENT, 0, "SECOND"));
	isis_redist_unset(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_CONNECT, 0);
	check("a redistribution that ends holds no policy",
	      !is_held(POLICY_STATEMENT, 0, "SECOND"));
}

static bool zebra_is_asked(int type)
{
	return vrf_bitmap_check(&isis_zclient->redist[AFI_IP][type], VRF_DEFAULT);
}

static void kernel_set(struct isis_area *area, int level)
{
	isis_redist_set(area, level, AF_INET, ZEBRA_ROUTE_KERNEL, REDIST_METRIC, NULL, 0, 0);
}

static int routes_in(struct route_table *table)
{
	struct route_node *rn;
	int count = 0;

	for (rn = route_top(table); rn; rn = srcdest_route_next(rn))
		count += rn->info != NULL;
	return count;
}

/* What zebra said holds while it would say that it is over. */
static void asked_cases(struct isis_area *area)
{
	static struct isis_area other;
	struct isis *isis = area->isis;
	struct prefix p, q, none;
	int stays;

	assert(str2prefix("192.0.2.0/24", &p) && str2prefix("0.0.0.0/0", &none));
	/* the one of the cases before */
	assert(str2prefix(PREFIX, &q));
	isis_redist_delete(isis, ZEBRA_ROUTE_STATIC, &q, NULL, 0);
	assert(str2prefix("192.0.3.0/24", &q));

	kernel_set(area, ISIS_LEVEL1);
	kernel_set(area, ISIS_LEVEL2);
	isis_redist_add(isis, ZEBRA_ROUTE_KERNEL, &p, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	isis_redist_unset(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_KERNEL, 0);
	check("one level asks for the routes when the other one ends to",
	      zebra_is_asked(ZEBRA_ROUTE_KERNEL));
	isis_redist_add(isis, ZEBRA_ROUTE_KERNEL, &q, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	check("and has what it had, and what comes",
	      routes_in(area->ext_reach[0][ISIS_LEVEL1 - 1]) == 0 &&
		      routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 2);

	isis_redist_set(area, ISIS_LEVEL2, AF_INET, DEFAULT_ROUTE, REDIST_METRIC, NULL,
			DEFAULT_ORIGINATE, 0);
	isis_redist_add(isis, ZEBRA_ROUTE_KERNEL, &none, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	isis_redist_unset(area, ISIS_LEVEL2, AF_INET, ZEBRA_ROUTE_KERNEL, 0);
	check("nobody asks for the routes any more", !zebra_is_asked(ZEBRA_ROUTE_KERNEL));
	check("the default route is asked for by itself",
	      routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 1);
	/* zebra has not answered yet */
	kernel_set(area, ISIS_LEVEL2);
	check("who asks again has nothing of before",
	      routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 1);

	isis_redist_unset(area, ISIS_LEVEL2, AF_INET, ZEBRA_ROUTE_KERNEL, 0);
	isis_redist_unset(area, ISIS_LEVEL2, AF_INET, DEFAULT_ROUTE, 0);
	check("nothing is left", routes_in(isis->ext_info[0]) == 0);

	/* imported from a table, whose number is the instance of the route */
	isis_redist_set(area, ISIS_LEVEL2, AF_INET, DEFAULT_ROUTE, REDIST_METRIC, NULL,
			DEFAULT_ORIGINATE, 0);
	isis_redist_add(isis, ZEBRA_ROUTE_TABLE, &none, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 20);
	check("the default route is announced whatever instance it has",
	      routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 1);
	isis_redist_delete(isis, ZEBRA_ROUTE_TABLE, &none, NULL, 20);
	check("and ends with it", routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 0);
	isis_redist_set(area, ISIS_LEVEL2, AF_INET, DEFAULT_ROUTE, REDIST_METRIC, NULL,
			DEFAULT_ORIGINATE_ALWAYS, 0);
	isis_redist_add(isis, ZEBRA_ROUTE_TABLE, &none, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 20);
	isis_redist_delete(isis, ZEBRA_ROUTE_TABLE, &none, NULL, 20);
	check("the one of always follows it",
	      routes_in(area->ext_reach[0][ISIS_LEVEL2 - 1]) == 1);
	isis_redist_unset(area, ISIS_LEVEL2, AF_INET, DEFAULT_ROUTE, 0);
	/* what always announces is not from zebra and stays with the VRF */
	stays = routes_in(isis->ext_info[0]);

	other.isis = isis;
	isis_area_list_add_tail(&isis->area_list, &other);
	for (int level = ISIS_LEVEL1; level <= ISIS_LEVEL2; level++) {
		kernel_set(&other, level);
		isis_redist_set(&other, level, AF_INET, ZEBRA_ROUTE_CONNECT, REDIST_METRIC, NULL,
				0, 0);
	}
	kernel_set(area, ISIS_LEVEL1);
	isis_redist_add(isis, ZEBRA_ROUTE_KERNEL, &p, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	isis_redist_add(isis, ZEBRA_ROUTE_CONNECT, &q, NULL, 1, ROUTE_METRIC, ROUTE_TAG, 0);
	isis_redist_area_finish(&other);
	isis_area_list_del(&isis->area_list, &other);
	check("an area that ends leaves the others what they ask for, and that alone",
	      zebra_is_asked(ZEBRA_ROUTE_KERNEL) && !zebra_is_asked(ZEBRA_ROUTE_CONNECT) &&
		      routes_in(isis->ext_info[0]) == stays + 1);
	isis_redist_unset(area, ISIS_LEVEL1, AF_INET, ZEBRA_ROUTE_KERNEL, 0);
}

/* The lists that an area names are its own from one name to the next. */
static void area_list_cases(struct isis_area *area)
{
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, "FIRST");
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, "FIRST");
	check("the lists that an area names are held before they are there",
	      is_held(POLICY_ACCESS_LIST, AFI_IP, "FIRST") &&
		      is_held(POLICY_ACCESS_LIST, AFI_IP6, "FIRST") &&
		      is_held(POLICY_PREFIXES, 0, "FIRST"));
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, "SECOND");
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, "SECOND");
	check("an area that names other lists keeps none of the first ones",
	      !is_held(POLICY_ACCESS_LIST, AFI_IP, "FIRST") &&
		      !is_held(POLICY_ACCESS_LIST, AFI_IP6, "FIRST") &&
		      !is_held(POLICY_PREFIXES, 0, "FIRST") &&
		      is_held(POLICY_ACCESS_LIST, AFI_IP6, "SECOND") &&
		      is_held(POLICY_PREFIXES, 0, "SECOND"));
	isis_area_spf_priority_list_set(area, SPF_PREFIX_PRIO_HIGH, NULL);
	isis_area_rlfa_list_set(area, ISIS_LEVEL2, NULL);
	check("an area that names no list any more keeps none",
	      !is_held(POLICY_ACCESS_LIST, AFI_IP, "SECOND") &&
		      !is_held(POLICY_ACCESS_LIST, AFI_IP6, "SECOND") &&
		      !is_held(POLICY_PREFIXES, 0, "SECOND"));
}

int main(int argc, char **argv)
{
	static struct isis_redist redist = { .redist = 1, .metric = REDIST_METRIC };
	static struct isis_area area;
	static struct isis isis;
	char what[128];

	qobj_init();
	cmd_init(0);
	isis_master_init(NULL);

	isis_area_list_init(&isis.area_list);
	isis.ext_info[0] = srcdest_table_init();
	area.isis = &isis;
	area.ext_reach[0][0] = srcdest_table_init();
	area.redist_settings[0][ZEBRA_ROUTE_STATIC][0] = list_new();
	isis_area_list_add_tail(&isis.area_list, &area);
	isis_policy_bind(&redist.policy, MAP);
	listnode_add(area.redist_settings[0][ZEBRA_ROUTE_STATIC][0], &redist);

	check("an accept gives the area what the policy sets",
	      has(redistributed(&area, 100, ACCEPTS), 100));
	check("a policy without a metric gives the area the metric of the redistribution",
	      has(redistributed(&area, UNSET, ACCEPTS), REDIST_METRIC));
	check("a metric of 0 is a metric", has(redistributed(&area, 0, ACCEPTS), 0));
	for (int end = REJECTS; end < ENDS; end++) {
		snprintfrr(what, sizeof(what), "%s takes the route away", end_names[end]);
		check(what, redistributed(&area, 100, ACCEPTS) && !redistributed(&area, 100, end));
		snprintfrr(what, sizeof(what), "%s leaves nothing for the next accept",
			   end_names[end]);
		check(what, has(redistributed(&area, UNSET, ACCEPTS), REDIST_METRIC));
	}
	isis_instance_list_add_tail(&im->isis, &isis);
	isis_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	hold_cases(&area);
	asked_cases(&area);
	area_list_cases(&area);
	fflush(stdout);
	return failed ? 1 : 0;
}
