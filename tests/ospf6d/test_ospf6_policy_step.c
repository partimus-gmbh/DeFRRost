// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What ospf6d does about the policies that a commit changed: once behind the
 * commit, and for who names them. The areas of an instance name prefix lists
 * and access lists, for the task of an area border router. An interface names
 * one for what it advertises, a redistribution names a policy. The task and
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
#include "policy_chain.h"
#include "policy_hold.h"
#include "policy_hold_engines.h"
#include "printfrr.h"
#include "privs.h"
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
#include "ospf6d/ospf6_policy_bind.h"
#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6d.h"

#include "tests/ospf6d/test_ospf6_policy_step.h"
#include "tests/ospfd/policy_bind_test.h"

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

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
	ok = commits();
	if (event_is_scheduled(ospf6->t_distribute_update))
		routes = LATER;
	else if (withdrawn || asked)
		routes = NOW;
	printf("   %u tasks, %u advertised, %u withdrawn, %u asked, routes %d\n", tasks,
	       advertised, withdrawn, asked, routes);
	return ok && tasks == want_tasks && advertised == want_advertised &&
	       routes == want_routes && withdrawn == asked && asked == (routes == NOW);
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
	ospf6->rt_aggr_tbl = route_table_init();
	ospf6->external_id = OSPF6_EXT_INIT_LS_ID;
	for (uint32_t id = 0; id < 2; id++)
		SET_FLAG(ospf6_area_create(htonl(id), ospf6, OSPF6_AREA_FMT_DOTTEDQUAD)->flag,
			 OSPF6_AREA_ENABLE);
	listnode_add(om6->ospf6, ospf6);
}

static void commit_cases(struct ospf6 *ospf6, struct ospf6_interface *oi, struct ospf6_redist *red)
{
	struct ospf6_area *area = ospf6->backbone;

	prefixes_edit("IN", "2001:db8::/32");
	prefixes_edit("OUT", "2001:db8::/32");
	check("two lists of an area are one task", gives(ospf6, 1, 0, ALONE));
	check("an instance that names no list has no task", task_of == ospf6);
	prefixes_edit("UNUSED", "2001:db8::/32");
	check("a prefix list that nothing names does nothing", gives(ospf6, 0, 0, ALONE));
	prefixes_edit("INTERFACE", "2001:db8::/32");
	prefixes_edit("UNUSED", NULL);
	check("the list of an interface is for that interface, once", gives(ospf6, 0, 1, ALONE));
	ospf6_prefixes_bind(&area->prefixes_in, "INTERFACE");
	prefixes_edit("INTERFACE", NULL);
	check("a list of both an area and an interface is for both", gives(ospf6, 1, 1, ALONE));

	policy_edit("MAP", "ten", "action/tag", "7");
	check("a policy that arrives is for its redistribution", gives(ospf6, 0, 0, LATER));
	prefixes_edit("ROUTES", "2001:db8::/32");
	policy_edit("MAP", "ten", "from/prefix-list", "ROUTES");
	check("a policy that changes is for its redistribution", gives(ospf6, 0, 0, LATER));
	prefixes_edit("ROUTES", NULL);
	check("a prefix list in the policy is for the redistribution", gives(ospf6, 0, 0, LATER));

	access_edit("ipv6", "UNUSED", "2001:db8::/32", "permit");
	check("an access list that nothing names does nothing", gives(ospf6, 0, 0, ALONE));
	access_edit("ipv6", "ACCESS", "2001:db8::/32", "permit");
	check("an access list of an area is one task", gives(ospf6, 1, 0, ALONE));

	prefixes_remove("OUT");
	prefixes_remove("INTERFACE");
	check("lists that go are told like a change", gives(ospf6, 1, 1, ALONE));
	policy_remove("MAP");
	check("a policy that goes takes the routes with it at once", gives(ospf6, 0, 0, NOW));
	check("the redistribution still names it", red->policy &&
							   strmatch(red->policy->text, "MAP") &&
							   !red->policy->policies[0]->present);
}

/* The cost of the default route in the external table, 0 for no route. */
static uint32_t default_cost(struct ospf6 *ospf6)
{
	struct prefix p = { .family = AF_INET6 };
	struct ospf6_route *route = ospf6_route_lookup(&p, ospf6->external_table);

	return route ? route->path.cost : 0;
}

/* The commit of what was edited gives the default route this cost, and zebra is not asked. */
static bool default_gives(struct ospf6 *ospf6, enum routes when, uint32_t cost)
{
	struct event event;
	bool ok;

	withdrawn = asked = 0;
	ok = commits() && event_is_scheduled(ospf6->t_distribute_update) == (when == LATER);
	/* the timer of the policies alone: this instance has no routes for a calculation */
	while (event_is_scheduled(ospf6->t_distribute_update) && event_fetch(master, &event))
		if (!event_is_scheduled(ospf6->t_distribute_update))
			event_call(&event);
	printf("   %u withdrawn, %u asked, cost %u\n", withdrawn, asked, default_cost(ospf6));
	return ok && !withdrawn && !asked && default_cost(ospf6) == cost;
}

/* The default route is of no protocol that zebra knows: its policy is asked about it here. */
static void default_cases(struct ospf6 *ospf6)
{
	static struct ospf6_redist red = { .dmetric = { .type = 2, .value = 20 } };

	ospf6->default_originate = DEFAULT_ORIGINATE_ALWAYS;
	ospf6->redist[DEFAULT_ROUTE] = list_new();
	listnode_add(ospf6->redist[DEFAULT_ROUTE], &red);
	ospf6_policy_bind(&red.policy, "DEFAULT");

	policy_edit("DEFAULT", "ten", "action/metric/set", "4");
	check("default: a policy that arrives originates it", default_gives(ospf6, LATER, 4));
	policy_edit("DEFAULT", "ten", "action/metric/set", "5");
	check("default: a policy that changes gives it other values",
	      default_gives(ospf6, LATER, 5));
	policy_edit("DEFAULT", "ten", "from/tag", "99");
	check("default: a policy that rejects it takes it away", default_gives(ospf6, LATER, 0));
	policy_edit("DEFAULT", "ten", "from/tag", "0");
	check("default: a policy that accepts it again", default_gives(ospf6, LATER, 5));
	policy_remove("DEFAULT");
	check("default: a policy that goes takes it away at once", default_gives(ospf6, NOW, 0));
}

int main(int argc, char **argv)
{
	static struct ospf6 ospf6, other;
	static struct ospf6_interface oi;
	static struct interface ifp;
	static struct ospf6_redist red;

	master = event_master_create(NULL);
	bind_begin(master, &ospf6_policy_daemon, ospf6_policy_vote, &frr_filter_info);
	vty_init(master, false);
	lib_cmd_init();
	zlog_aux_init("NONE: ", ZLOG_DISABLED);
	access_list_init_new(true);
	ospf6_master_init(master);
	ospf6_init(master);

	check("a step for the policies, a hook for access lists",
	      policy_hold_has_step() && access_list_hooked());

	/* the second one names no list */
	instance_new(&ospf6, VRF_DEFAULT_NAME);
	instance_new(&other, "other");
	ospf6_prefixes_bind(&ospf6.backbone->prefixes_in, "IN");
	ospf6_prefixes_bind(&ospf6.backbone->prefixes_out, "OUT");
	access_list_bind(&ospf6.backbone->import_list, AFI_IP6, "ACCESS");
	oi.interface = &ifp;
	ospf6_prefixes_bind(&oi.prefixes, "INTERFACE");
	listnode_add(ospf6.backbone->if_list, &oi);
	ospf6_policy_bind(&red.policy, "MAP");
	ospf6.redist[ZEBRA_ROUTE_STATIC] = list_new();
	listnode_add(ospf6.redist[ZEBRA_ROUTE_STATIC], &red);

	commit_cases(&ospf6, &oi, &red);
	default_cases(&other);
	return failed ? 1 : 0;
}
