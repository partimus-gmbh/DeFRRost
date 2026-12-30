// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospf6d does about the policies that a commit changed: once behind the
 * commit, and for who names them. The areas of an instance name prefix lists
 * and access lists, for the task of an area border router. An interface names
 * one for what it advertises, a redistribution names a route-map. The task and
 * the interface are counted and not done, so is what zebra is asked for.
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
#include "log.h"
#include "northbound.h"
#include "plist.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "printfrr.h"
#include "privs.h"
#include "routemap.h"
#include "vrf.h"
#include "vty.h"

#include "libospf.h"
#include "ospf6d/ospf6_proto.h"
#include "ospf6d/ospf6_lsa.h"
#include "ospf6d/ospf6_lsdb.h"
#include "ospf6d/ospf6_route.h"
#include "ospf6d/ospf6_zebra.h"
#include "ospf6d/ospf6_top.h"
#include "ospf6d/ospf6_area.h"
#include "ospf6d/ospf6_interface.h"
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_abr.h"
#include "ospf6d/ospf6d.h"

#include "tests/ospf6d/test_ospf6_policy_step.h"

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

static int failed;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed!");
	if (!ok)
		failed++;
}

static unsigned int tasks, advertised, withdrawn, asked;
static const struct ospf6 *task_of;

void __wrap_ospf6_schedule_abr_task(struct ospf6 *ospf6)
{
	tasks++;
	task_of = ospf6;
}

void __wrap_ospf6_interface_advertise_update(struct ospf6_interface *oi)
{
	advertised++;
}

void __wrap_ospf6_zebra_no_redistribute(int type, vrf_id_t vrf_id)
{
	withdrawn++;
}

void __wrap_ospf6_zebra_redistribute(int type, vrf_id_t vrf_id)
{
	asked++;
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

/* The routes of a redistribution: left alone, asked for again when the delay is over, or now. */
enum routes { ALONE, LATER, NOW };

/* The commit of what was edited gives this. */
static bool gives(struct ospf6 *ospf6, unsigned int want_tasks, unsigned int want_advertised,
		  enum routes want_routes)
{
	enum routes routes = ALONE;
	bool ok;

	event_cancel(&ospf6->t_distribute_update);
	tasks = advertised = withdrawn = asked = 0;
	task_of = NULL;
	ok = commit();
	if (event_is_scheduled(ospf6->t_distribute_update))
		routes = LATER;
	else if (withdrawn || asked)
		routes = NOW;
	printf("   %u tasks, %u advertised, %u withdrawn, %u asked, routes %d\n", tasks,
	       advertised, withdrawn, asked, routes);
	return ok && tasks == want_tasks && advertised == want_advertised &&
	       routes == want_routes && withdrawn == asked && asked == (routes == NOW);
}

#define LIST(kind, name) "/frr-filter:lib/" kind "[type='ipv6'][name='" name "']"
#define PLIST(name)	 LIST("prefix-list", name)
#define ACCESS(name)	 LIST("access-list", name)
#define ENTRY		 "/entry[sequence='5']"
#define MAP		 "/frr-route-map:lib/route-map[name='MAP']"
#define MAP_ENTRY	 MAP "/entry[sequence='10']"
#define MAP_LIST                                                                                  \
	MAP_ENTRY "/match-condition[condition='frr-route-map:ipv6-prefix-list']"                  \
		  "/rmap-match-condition/list-name"

static void list_edit(const char *list, const char *action)
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "%s" ENTRY "/action", list);
	edit(NB_OP_MODIFY, xpath, action);
	snprintfrr(xpath, sizeof(xpath), "%s" ENTRY "/ipv6-prefix", list);
	edit(NB_OP_MODIFY, xpath, "2001:db8::/32");
}

/* An instance that is an area border router. */
static void instance_new(struct ospf6 *ospf6, const char *name)
{
	ospf6->vrf_id = VRF_DEFAULT;
	ospf6->fd = -1;
	ospf6->name = XSTRDUP(MTYPE_TMP, name);
	ospf6->area_list = list_new();
	ospf6->lsdb = ospf6_lsdb_create(ospf6);
	ospf6->lsdb_self = ospf6_lsdb_create(ospf6);
	ospf6->external_table = OSPF6_ROUTE_TABLE_CREATE(GLOBAL, EXTERNAL_ROUTES);
	ospf6->external_table->scope = ospf6;
	for (uint32_t id = 0; id < 2; id++)
		SET_FLAG(ospf6_area_create(htonl(id), ospf6, OSPF6_AREA_FMT_DOTTEDQUAD)->flag,
			 OSPF6_AREA_ENABLE);
	listnode_add(om6->ospf6, ospf6);
}

static void commit_cases(struct ospf6 *ospf6, struct ospf6_interface *oi, struct ospf6_redist *red)
{
	struct ospf6_area *area = ospf6->backbone;

	list_edit(PLIST("IN"), "permit");
	list_edit(PLIST("OUT"), "permit");
	check("two lists of an area are one task", gives(ospf6, 1, 0, ALONE));
	check("an instance that names no list has no task", task_of == ospf6);
	list_edit(PLIST("UNUSED"), "permit");
	check("a prefix list that nothing names does nothing", gives(ospf6, 0, 0, ALONE));
	list_edit(PLIST("INTERFACE"), "permit");
	list_edit(PLIST("UNUSED"), "deny");
	check("the list of an interface is for that interface, once", gives(ospf6, 0, 1, ALONE));
	prefix_list_bind(&area->plist_in, AFI_IP6, "INTERFACE");
	list_edit(PLIST("INTERFACE"), "deny");
	check("a list of both an area and an interface is for both", gives(ospf6, 1, 1, ALONE));

	edit(NB_OP_MODIFY, MAP_ENTRY "/action", "permit");
	check("a route-map that arrives is for its redistribution", gives(ospf6, 0, 0, LATER));
	list_edit(PLIST("ROUTES"), "permit");
	edit(NB_OP_MODIFY, MAP_LIST, "ROUTES");
	check("a route-map that changes is for its redistribution", gives(ospf6, 0, 0, LATER));
	list_edit(PLIST("ROUTES"), "deny");
	check("a prefix list in the route-map is for the redistribution",
	      gives(ospf6, 0, 0, LATER));

	list_edit(ACCESS("UNUSED"), "permit");
	check("an access list that nothing names does nothing", gives(ospf6, 0, 0, ALONE));
	list_edit(ACCESS("ACCESS"), "permit");
	check("an access list of an area is one task", gives(ospf6, 1, 0, ALONE));

	edit(NB_OP_DESTROY, PLIST("OUT"), NULL);
	edit(NB_OP_DESTROY, PLIST("INTERFACE"), NULL);
	check("lists that go are told like a change", gives(ospf6, 1, 1, ALONE));
	edit(NB_OP_DESTROY, MAP, NULL);
	check("a route-map that goes takes the routes with it at once", gives(ospf6, 0, 0, NOW));
	check("the redistribution still names it",
	      red->route_map && !strcmp(red->route_map->name, "MAP") && !ROUTEMAP(red));
}

int main(int argc, char **argv)
{
	static const struct frr_yang_module_info *const modules[] = {
		&frr_filter_info,
		&frr_route_map_info,
	};
	static struct ospf6 ospf6, other;
	static struct ospf6_interface oi;
	static struct interface ifp;
	static struct ospf6_redist red;

	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	access_list_init_new(true);
	prefix_list_init();
	ospf6_master_init(master);
	ospf6_init(master);

	check("a step for the policies, a hook for access lists alone",
	      policy_hold_has_step() && access_list_hooked() && !prefix_list_hooked() &&
		      !route_map_hooked());

	/* the second one names no list */
	instance_new(&ospf6, VRF_DEFAULT_NAME);
	instance_new(&other, "other");
	prefix_list_bind(&ospf6.backbone->plist_in, AFI_IP6, "IN");
	prefix_list_bind(&ospf6.backbone->plist_out, AFI_IP6, "OUT");
	access_list_bind(&ospf6.backbone->import_list, AFI_IP6, "ACCESS");
	oi.interface = &ifp;
	prefix_list_bind(&oi.plist, AFI_IP6, "INTERFACE");
	listnode_add(ospf6.backbone->if_list, &oi);
	route_map_bind(&red.route_map, "MAP");
	ospf6.redist[ZEBRA_ROUTE_STATIC] = list_new();
	listnode_add(ospf6.redist[ZEBRA_ROUTE_STATIC], &red);

	commit_cases(&ospf6, &oi, &red);
	return failed ? 1 : 0;
}
