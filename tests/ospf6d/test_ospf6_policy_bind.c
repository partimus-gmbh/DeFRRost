// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the lines of ospf6d name. Only ospf6d knows these lines,
 * so it refuses a commit of /policy that leaves one of them with a policy that
 * it can not apply, and a line that names such a policy. A policy that is not
 * there is taken at both.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "policy_config.h"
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
#include "ospf6d/ospf6_asbr.h"
#include "ospf6d/ospf6_policy_bind.h"
#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6d.h"

#include "tests/ospfd/policy_bind_test.h"

struct event_loop *master;
struct zebra_privs_t ospf6d_privs;

/* An instance without its socket. */
static struct ospf6 *instance_new(const char *name)
{
	struct ospf6 *ospf6 = XCALLOC(MTYPE_TMP, sizeof(*ospf6));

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
	QOBJ_REG(ospf6, ospf6);
	listnode_add(om6->ospf6, ospf6);
	return ospf6;
}

static void at(struct ospf6 *ospf6)
{
	vty->node = OSPF6_NODE;
	VTY_PUSH_CONTEXT(OSPF6_NODE, ospf6);
}

int main(int argc, char **argv)
{
	struct ospf6 *ospf6, *red;

	master = event_master_create(NULL);
	bind_begin(master, &ospf6_policy_daemon, ospf6_policy_vote, NULL);
	vty_init(master, false);
	lib_cmd_init();
	vrf_init(NULL, NULL, NULL, NULL);
	access_list_init_new(true);
	ospf6_master_init(master);
	ospf6_init(master);
	policy_hold_step_set(render_step_none);
	vty = vty_new();
	ospf6 = instance_new(VRF_DEFAULT_NAME);
	red = instance_new("red");

	policy_edit("MAP", "ten", "action/metric/set", "igp");
	check("a policy that nothing names is for nobody to refuse", commits());

	at(ospf6);
	check("a line that names it is refused",
	      line_refused("redistribute static route-map MAP",
			   "router ospf6, redistribute static route-map \"MAP\", entry \"ten\": igp"));
	check("a refused line leaves no redistribution",
	      !ospf6_redist_lookup(ospf6, ZEBRA_ROUTE_STATIC, 0));
	check("a refused line of the default route leaves none",
	      line_refused("default-information originate route-map MAP",
			   "router ospf6, default-information originate route-map \"MAP\"") &&
		      !ospf6_redist_lookup(ospf6, DEFAULT_ROUTE, 0));

	check("a line that names a policy that is not there is taken",
	      line_taken("redistribute static route-map ABSENT"));
	check("a refused line leaves the redistribution that is there",
	      line_refused("redistribute static metric 9 route-map MAP", "entry \"ten\": igp") &&
		      ospf6_redist_lookup(ospf6, ZEBRA_ROUTE_STATIC, 0)->dmetric.value == -1);

	policy_edit("ABSENT", "ten", "action/metric/set", "aigp");
	check("a commit that brings it with a metric of BGP is refused",
	      commit_refused(
		      "router ospf6, redistribute static route-map \"ABSENT\", entry \"ten\": igp"));
	policy_edit("ABSENT", "ten", "action/metric/maximum", "7");
	check("a commit that brings it with an action of ospfd is refused",
	      commit_refused(
		      "redistribute static route-map \"ABSENT\", entry \"ten\": ospf6d changes"));
	policy_edit("ABSENT", "ten", "from/next-hop/address", "2001:db8::1");
	check("a commit that brings it with a condition of another place is refused",
	      commit_refused(
		      "redistribute static route-map \"ABSENT\", entry \"ten\": ospf6d asks"));
	policy_edit("ABSENT", "ten", "action/metric/set", "0");
	policy_edit("ABSENT", "ten", "action/metric-type", "type-1");
	policy_edit("ABSENT", "ten", "action/tag", "7");
	check("a commit that brings it with what ospf6d changes is taken", commits());

	check("the default route names a policy that is not there",
	      line_taken("default-information originate always route-map DEFAULT"));
	policy_edit("DEFAULT", "ten", "action/metric/add", "round-trip-time");
	check("a commit that brings it with a metric of BGP is refused for the default route",
	      commit_refused("router ospf6, default-information originate route-map \"DEFAULT\""));
	policy_edit("DEFAULT", "ten", "action/metric/set", "5");
	check("the policy of the default route sets its metric", commits());

	at(red);
	check("a redistribution of an instance in a VRF",
	      line_taken("redistribute connected route-map INSTANCE"));
	policy_edit("INSTANCE", "ten", "action/metric/add", "round-trip-time");
	check("the refusal names the VRF",
	      commit_refused("router ospf6 vrf red, redistribute connected route-map \"INSTANCE\""));

	policy_remove("ABSENT");
	check("a commit that takes the policy of a line away is taken", commits());
	return failed ? 1 : 0;
}
