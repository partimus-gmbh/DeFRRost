// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What isisd does about the policies that a commit changed: once behind the
 * commit, and for who names them. An area names a prefix list for each level
 * and access lists for the priorities of prefixes, and its LSPs are made again
 * for a change. A redistribution names a route-map and is gone over again.
 * Both are counted and not done.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "linklist.h"
#include "northbound.h"
#include "plist.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "printfrr.h"
#include "qobj.h"
#include "routemap.h"
#include "vty.h"

#include "isisd/isisd.h"
#include "isisd/isis_lsp.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_routemap.h"

#include "tests/isisd/test_common.h"
#include "tests/isisd/test_isis_policy_step.h"

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

/* The areas whose LSPs are made again, the redistributions that are gone over. */
static unsigned int areas, redists;
static const struct isis_area *last_area;
static int last_level, last_type;

int __wrap__lsp_regenerate_schedule(struct isis_area *area, int level, int all_pseudo,
				    bool postpone, const char *func, const char *file, int line)
{
	areas++;
	last_area = area;
	return ISIS_OK;
}

void __wrap_isis_redist_update(struct isis_area *area, int level, int family, int type,
			       uint16_t table)
{
	redists++;
	last_area = area;
	last_level = level;
	last_type = type;
}

static struct nb_config *candidate;

static void edit(enum nb_operation op, const char *xpath, const char *value)
{
	if (!candidate)
		candidate = nb_config_dup(running_config);
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK) {
		printf("   not edited: %s\n", xpath);
		failed++;
	}
}

static bool commit(void)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	candidate = NULL;
	return ret == NB_OK;
}

/* The commit of what was edited gives this. */
static bool gives(unsigned int want_areas, unsigned int want_redists)
{
	bool ok;

	areas = redists = 0;
	last_area = NULL;
	last_level = last_type = 0;
	ok = commit();
	printf("   %u areas, %u redistributions\n", areas, redists);
	return ok && areas == want_areas && redists == want_redists;
}

#define LIST(kind, name) "/frr-filter:lib/" kind "[type='ipv4'][name='" name "']"
#define PLIST(name)	 LIST("prefix-list", name)
#define ACCESS(name)	 LIST("access-list", name)
#define ENTRY		 "/entry[sequence='5']"
#define MAP(name)	 "/frr-route-map:lib/route-map[name='" name "']"
#define MAP_ENTRY(name)	 MAP(name) "/entry[sequence='10']"
#define MAP_LIST(name)                                                                            \
	MAP_ENTRY(name)                                                                           \
	"/match-condition[condition='frr-route-map:ipv4-prefix-list']"                            \
	"/rmap-match-condition/list-name"

static void list_edit(const char *list, const char *action)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "%s" ENTRY "/action", list);
	edit(NB_OP_MODIFY, xpath, action);
	snprintfrr(xpath, sizeof(xpath), "%s" ENTRY "/ipv4-prefix", list);
	edit(NB_OP_MODIFY, xpath, "10.0.0.0/8");
}

static void area_new(struct isis *isis, struct isis_area *area)
{
	area->isis = isis;
	area->is_type = IS_LEVEL_1_AND_2;
	isis_area_list_add_tail(&isis->area_list, area);
}

static void redist_new(struct isis_area *area, int type, int level, struct isis_redist *redist,
		       const char *map)
{
	redist->redist = 1;
	route_map_bind(&redist->map, map);
	area->redist_settings[0][type][level - 1] = list_new();
	listnode_add(area->redist_settings[0][type][level - 1], redist);
}

static void list_cases(struct isis_area *area)
{
	list_edit(PLIST("ONE"), "permit");
	list_edit(PLIST("TWO"), "permit");
	check("the lists of both levels of an area are one change of it",
	      gives(1, 0) && last_area == area);
	list_edit(PLIST("TWO"), "deny");
	check("the list of one level is a change of the area", gives(1, 0) && last_area == area);
	list_edit(PLIST("UNUSED"), "permit");
	check("a prefix list that nothing names does nothing", gives(0, 0));
	edit(NB_OP_DESTROY, PLIST("ONE"), NULL);
	check("a prefix list that goes is told like a change", gives(1, 0) && last_area == area);

	list_edit(ACCESS("PRIORITY"), "permit");
	check("an access list of a priority is a change of the area",
	      gives(1, 0) && last_area == area);
	list_edit(ACCESS("UNUSED"), "permit");
	check("an access list that nothing names does nothing", gives(0, 0));
}

static void map_cases(struct isis_area *area)
{
	edit(NB_OP_MODIFY, MAP_ENTRY("FIRST") "/action", "permit");
	check("a route-map that arrives is for its redistribution alone",
	      gives(0, 1) && last_area == area && last_level == ISIS_LEVEL1 &&
		      last_type == ZEBRA_ROUTE_STATIC);
	list_edit(PLIST("ROUTES"), "permit");
	edit(NB_OP_MODIFY, MAP_LIST("FIRST"), "ROUTES");
	check("a route-map and its new list are one change", gives(0, 1));
	list_edit(PLIST("ROUTES"), "deny");
	check("a prefix list in the route-map is for the redistribution",
	      gives(0, 1) && last_level == ISIS_LEVEL1);
	edit(NB_OP_MODIFY, MAP_ENTRY("SECOND") "/action", "permit");
	edit(NB_OP_MODIFY, MAP_ENTRY("FIRST") "/action", "deny");
	check("two route-maps are for the redistribution of each, once", gives(0, 2));
	edit(NB_OP_MODIFY, MAP_ENTRY("UNUSED") "/action", "permit");
	check("a route-map that nothing names does nothing", gives(0, 0));
	edit(NB_OP_DESTROY, MAP("SECOND"), NULL);
	check("a route-map that goes is told like a change",
	      gives(0, 1) && last_level == ISIS_LEVEL2 && last_type == ZEBRA_ROUTE_CONNECT);
}

int main(int argc, char **argv)
{
	static const struct frr_yang_module_info *const modules[] = {
		&frr_filter_info,
		&frr_route_map_info,
	};
	static struct isis isis;
	static struct isis_area area, other;
	static struct isis_redist first, second;

	setvbuf(stdout, NULL, _IOLBF, 0);
	qobj_init();
	cmd_init(1);
	master = event_master_create("test isis policy step");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	isis_master_init(master);
	access_list_init_new(true);
	prefix_list_init();
	isis_init();
	isis_route_map_init();

	check("a step for the policies, a hook for access lists alone",
	      policy_hold_has_step() && access_list_hooked() && !prefix_list_hooked() &&
		      !route_map_hooked());

	/* the second area names nothing */
	isis_area_list_init(&isis.area_list);
	area_new(&isis, &area);
	area_new(&isis, &other);
	isis_instance_list_add_tail(&im->isis, &isis);
	isis_area_rlfa_list_set(&area, ISIS_LEVEL1, "ONE");
	isis_area_rlfa_list_set(&area, ISIS_LEVEL2, "TWO");
	isis_area_spf_priority_list_set(&area, SPF_PREFIX_PRIO_HIGH, "PRIORITY");
	redist_new(&area, ZEBRA_ROUTE_STATIC, ISIS_LEVEL1, &first, "FIRST");
	redist_new(&area, ZEBRA_ROUTE_CONNECT, ISIS_LEVEL2, &second, "SECOND");

	list_cases(&area);
	map_cases(&area);
	return failed ? 1 : 0;
}
