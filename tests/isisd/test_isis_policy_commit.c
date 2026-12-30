// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commits that name a policy or a prefix list in an instance of isisd: each
 * place holds the one of its leaf, changes it with the leaf, asks it about the
 * routes that are there and holds none without it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "affinitymap.h"
#include "filter.h"
#include "frrevent.h"
#include "if.h"
#include "keychain.h"
#include "lib_vty.h"
#include "linklist.h"
#include "qobj.h"
#include "srcdest_table.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "isisd/isisd.h"
#include "isisd/isis_nb.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_zebra.h"

#include "tests/isisd/test_common.h"
#include "tests/ospfd/policy_bind_test.h"

#define AREA "/frr-isisd:isis/instance[area-tag='1'][vrf='default']"

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,	&frr_interface_info, &frr_key_chain_nb_info, &frr_isisd_info,
	&frr_affinity_map_info, &frr_policy_info,    &frr_vrf_info,
};

#define V4 AREA "/redistribute/ipv4"
#define V6 AREA "/redistribute/ipv6"
#define DF AREA "/default-information-originate"

/* A place that names a policy in a level, and a route that it is asked about. */
static const struct place {
	const char *name;
	/* the entry of the protocol and the level, and what holds the policy */
	const char *entry, *holder;
	int family, type, level;
	uint16_t table;
	const char *prefix;
} places[] = {
	{ "redistribute ipv4", V4 "[protocol='static'][level='level-2']",
	  V4 "[protocol='static'][level='level-2']", AF_INET, ZEBRA_ROUTE_STATIC, ISIS_LEVEL2, 0,
	  "10.150.0.0/24" },
	{ "redistribute ipv6", V6 "[protocol='static'][level='level-1']",
	  V6 "[protocol='static'][level='level-1']", AF_INET6, ZEBRA_ROUTE_STATIC, ISIS_LEVEL1, 0,
	  "2001:db8:150::/64" },
	{ "a table of ipv4", V4 "[protocol='table'][level='level-2']",
	  V4 "[protocol='table'][level='level-2']/table[table='10']", AF_INET, ZEBRA_ROUTE_TABLE,
	  ISIS_LEVEL2, 10, "10.151.0.0/24" },
	{ "a table of ipv6", V6 "[protocol='table'][level='level-1']",
	  V6 "[protocol='table'][level='level-1']/table[table='10']", AF_INET6, ZEBRA_ROUTE_TABLE,
	  ISIS_LEVEL1, 10, "2001:db8:151::/64" },
	{ "default route ipv4", DF "/ipv4[level='level-2']", DF "/ipv4[level='level-2']", AF_INET,
	  DEFAULT_ROUTE, ISIS_LEVEL2, 0, "0.0.0.0/0" },
	{ "default route ipv6", DF "/ipv6[level='level-1']", DF "/ipv6[level='level-1']", AF_INET6,
	  DEFAULT_ROUTE, ISIS_LEVEL1, 0, "::/0" },
};

static struct list *settings_of(const struct isis_area *area, const struct place *place)
{
	return area->redist_settings[place->family == AF_INET6][place->type][place->level - 1];
}

/* The policy that the area holds for place, NULL for none. */
static const char *held(const struct isis_area *area, const struct place *place)
{
	const struct isis_redist *redist;
	const struct listnode *node;

	if (!settings_of(area, place))
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(settings_of(area, place), node, redist))
		if (redist->table == place->table)
			return redist->policy ? redist->policy->text : NULL;
	return NULL;
}

static bool is_named(const char *held, const char *name)
{
	if (held && name ? strmatch(held, name) : held == name)
		return true;
	printf("   %s in place of %s\n", held ? held : "nothing", name ? name : "nothing");
	return false;
}

/* The route of place is told to the neighbors of the level. */
static bool is_told(struct isis_area *area, const struct place *place, bool expected)
{
	struct route_table *told = get_ext_reach(area, place->family, place->level);
	struct route_node *rn;
	struct prefix p;
	bool found;

	assert(str2prefix(place->prefix, &p));
	rn = told ? srcdest_rnode_lookup(told, &p, NULL) : NULL;
	found = rn && rn->info;
	if (rn)
		route_unlock_node(rn);
	if (found != expected)
		printf("   %s is %stold\n", place->prefix, found ? "" : "not ");
	return found == expected;
}

static void route_add(struct isis_area *area, const struct place *place)
{
	struct prefix p;

	assert(str2prefix(place->prefix, &p));
	/* zebra tells a default route with the type that it has */
	isis_redist_add(area->isis, place->type == DEFAULT_ROUTE ? ZEBRA_ROUTE_KERNEL : place->type,
			&p, NULL, 1, 10, 0, place->table);
}

/* Nothing defines FIRST and SECOND: a route that is asked about is not told. */
static void place_case(struct isis_area *area, const struct place *place)
{
	char xpath[XPATH_MAXLEN];
	char what[128];
	bool ok;

	snprintfrr(xpath, sizeof(xpath), "%s/policy", place->holder);
	bind_edit(NB_OP_MODIFY, xpath, "FIRST");
	ok = commits() && is_named(held(area, place), "FIRST");
	bind_edit(NB_OP_MODIFY, xpath, "SECOND");
	ok = ok && commits() && is_named(held(area, place), "SECOND");
	bind_edit(NB_OP_DESTROY, xpath, NULL);
	ok = ok && commits() && is_named(held(area, place), NULL);
	snprintfrr(what, sizeof(what), "%s: the policy of the leaf", place->name);
	check(what, ok);

	route_add(area, place);
	ok = is_told(area, place, true);
	bind_edit(NB_OP_MODIFY, xpath, "FIRST");
	ok = commits() && ok && is_told(area, place, false);
	bind_edit(NB_OP_DESTROY, xpath, NULL);
	ok = commits() && ok && is_told(area, place, true);
	snprintfrr(what, sizeof(what), "%s: a policy that changes alone is asked", place->name);
	check(what, ok);

	/* no other table than the one that the entry names */
	ok = settings_of(area, place) && listcount(settings_of(area, place)) == 1;
	bind_edit(NB_OP_MODIFY, xpath, "FIRST");
	ok = commits() && ok;
	bind_edit(NB_OP_DESTROY, place->entry, NULL);
	ok = commits() && ok && is_told(area, place, false) &&
	     (!settings_of(area, place) || !listcount(settings_of(area, place)));
	snprintfrr(what, sizeof(what), "%s: one redistribution, which goes with its entry",
		   place->name);
	check(what, ok);
}

static const char *list_of(const struct isis_area *area, int level)
{
	const struct policy_config *prefixes = area->rlfa_prefixes[level - 1];

	return prefixes ? prefixes->obj.name : NULL;
}

static void list_case(const struct isis_area *area)
{
	static const char *const levels[] = {
		AREA "/fast-reroute/level-1/remote-lfa/prefix-list",
		AREA "/fast-reroute/level-2/remote-lfa/prefix-list",
	};
	bool ok;

	bind_edit(NB_OP_MODIFY, levels[0], "ONE");
	bind_edit(NB_OP_MODIFY, levels[1], "TWO");
	ok = commits() && is_named(list_of(area, ISIS_LEVEL1), "ONE") &&
	     is_named(list_of(area, ISIS_LEVEL2), "TWO");
	bind_edit(NB_OP_DESTROY, levels[0], NULL);
	ok = ok && commits() && is_named(list_of(area, ISIS_LEVEL1), NULL) &&
	     is_named(list_of(area, ISIS_LEVEL2), "TWO");
	check("remote LFA: the prefix list of each level", ok);
}

int main(int argc, char **argv)
{
	struct isis_area *area;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	master = event_master_create("test isis policy commit");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	policy_module_start(&isis_policy_daemon, NULL);
	policy_hold_step_set(render_step_none);
	nb_init(master, modules, array_size(modules), false);
	vrf_init(NULL, NULL, NULL, NULL);
	isis_master_init(master);
	isis_zclient = zclient_new(master, &zclient_options_default, NULL, 0);

	bind_edit(NB_OP_CREATE, AREA, NULL);
	bind_edit(NB_OP_CREATE, AREA "/area-address[.='49.0001.0000.0000.0001.00']", NULL);
	check("an instance", commits());
	area = isis_area_lookup("1", VRF_DEFAULT);
	if (!area) {
		printf("   no area\n");
		return 1;
	}
	for (size_t i = 0; i < array_size(places); i++)
		place_case(area, &places[i]);
	list_case(area);
	return failed ? 1 : 0;
}
