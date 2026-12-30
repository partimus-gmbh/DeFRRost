// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The commits that name a policy or a prefix list in an instance of isisd: each
 * place holds the one of its leaf, changes it with the leaf and holds none
 * without it.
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

/* A place that names a policy in a level. */
static const struct place {
	const char *name;
	const char *xpath;
	int protocol, type, level;
	uint16_t table;
} places[] = {
	{ "redistribute ipv4", AREA "/redistribute/ipv4[protocol='static'][level='level-2']", 0,
	  ZEBRA_ROUTE_STATIC, ISIS_LEVEL2, 0 },
	{ "redistribute ipv6", AREA "/redistribute/ipv6[protocol='static'][level='level-1']", 1,
	  ZEBRA_ROUTE_STATIC, ISIS_LEVEL1, 0 },
	{ "default route ipv4", AREA "/default-information-originate/ipv4[level='level-2']", 0,
	  DEFAULT_ROUTE, ISIS_LEVEL2, 0 },
	{ "default route ipv6", AREA "/default-information-originate/ipv6[level='level-1']", 1,
	  DEFAULT_ROUTE, ISIS_LEVEL1, 0 },
};

/* The policy that the area holds for place, NULL for none. */
static const char *held(const struct isis_area *area, const struct place *place)
{
	struct list *settings =
		area->redist_settings[place->protocol][place->type][place->level - 1];
	const struct isis_redist *redist;
	const struct listnode *node;

	if (!settings)
		return NULL;
	for (ALL_LIST_ELEMENTS_RO(settings, node, redist))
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

static void place_case(const struct isis_area *area, const struct place *place)
{
	char xpath[XPATH_MAXLEN];
	char what[128];
	bool ok;

	snprintfrr(xpath, sizeof(xpath), "%s/policy", place->xpath);
	bind_edit(NB_OP_MODIFY, xpath, "FIRST");
	ok = commits() && is_named(held(area, place), "FIRST");
	bind_edit(NB_OP_MODIFY, xpath, "SECOND");
	ok = ok && commits() && is_named(held(area, place), "SECOND");
	bind_edit(NB_OP_DESTROY, xpath, NULL);
	ok = ok && commits() && is_named(held(area, place), NULL);
	snprintfrr(what, sizeof(what), "%s: the policy of the leaf", place->name);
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
	const struct isis_area *area;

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
