// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the lines of ospfd name. Only ospfd knows these lines, so
 * it refuses a commit of /policy that leaves one of them with a policy that it
 * can not apply, and a line that names such a policy. A policy that is not
 * there is taken at both.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "frrevent.h"
#include "json.h"
#include "lib_vty.h"
#include "policy_config.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"

#include "ospfd/ospfd.h"
#include "ospfd/ospf_interface.h"
#include "ospfd/ospf_policy_bind.h"
#include "ospfd/ospf_policy_clauses.h"
#include "ospfd/ospf_vty.h"
#include "ospfd/ospf_zebra.h"

#include "tests/ospfd/policy_bind_test.h"

struct event_loop *master;

/* Referenced by ospfd objects that are linked in but not exercised here. */
struct zebra_privs_t ospfd_privs;

static struct ospf *instance_new(unsigned short id, const char *vrf)
{
	struct ospf *ospf = ospf_new_alloc(id, vrf);

	ospf->oi_running = 1;
	listnode_add(om->ospf, ospf);
	return ospf;
}

static void at(struct ospf *ospf)
{
	vty->node = OSPF_NODE;
	VTY_PUSH_CONTEXT(OSPF_NODE, ospf);
}

int main(int argc, char **argv)
{
	struct ospf *ospf, *red;

	master = event_master_create(NULL);
	bind_begin(master, &ospf_policy_daemon, ospf_policy_vote, NULL);
	vty_init(master, false);
	lib_cmd_init();
	vrf_init(NULL, NULL, NULL, NULL);
	access_list_init_new(true);
	ospf_master_init(master);
	ospf_if_init();
	ospf_vty_init();
	ospf_zebra_init(master, 0);
	policy_hold_step_set(render_step_none);
	vty = vty_new();
	ospf = instance_new(0, VRF_DEFAULT_NAME);
	red = instance_new(3, "red");

	policy_edit("MAP", "ten", "action/metric/set", "igp");
	check("a policy that nothing names is for nobody to refuse", commits());

	at(ospf);
	check("a line that names it is refused",
	      line_refused("redistribute static route-map MAP",
			   "router ospf, redistribute static route-map \"MAP\", entry \"ten\": igp"));
	check("a refused line leaves no redistribution",
	      !ospf_redist_lookup(ospf, ZEBRA_ROUTE_STATIC, 0));
	check("a refused line of the default route leaves none",
	      line_refused("default-information originate route-map MAP",
			   "router ospf, default-information originate route-map \"MAP\"") &&
		      !ospf_redist_lookup(ospf, DEFAULT_ROUTE, 0));

	check("a line that names a policy that is not there is taken",
	      line_taken("redistribute static route-map ABSENT"));
	policy_edit("OTHER", "ten", "action/metric/set", "aigp");
	check("a commit that does not bring it is taken", commits());

	policy_edit("ABSENT", "ten", "action/metric/set", "aigp");
	check("a commit that brings it with a metric of BGP is refused",
	      commit_refused(
		      "router ospf, redistribute static route-map \"ABSENT\", entry \"ten\": igp"));
	policy_edit("ABSENT", "ten", "action/next-hop/ipv4-address", "192.0.2.1");
	check("a commit that brings it with a next hop is refused",
	      commit_refused(
		      "redistribute static route-map \"ABSENT\", entry \"ten\": ospfd changes"));
	policy_edit("ABSENT", "ten", "from/protocol", "static");
	check("a commit that brings it with a condition of another place is refused",
	      commit_refused("redistribute static route-map \"ABSENT\", entry \"ten\": ospfd asks"));
	policy_edit("ABSENT", "ten", "action/metric/set", "0");
	policy_edit("ABSENT", "ten", "action/metric-type", "type-1");
	policy_edit("ABSENT", "ten", "action/tag", "7");
	check("a commit that brings it with what ospfd changes is taken", commits());

	policy_edit("ABSENT", "ten", "from/policy", "MAP");
	check("a commit that asks a policy of BGP in it is refused",
	      commit_refused(
		      "route-map \"ABSENT\", entry \"ten\", policy \"MAP\", entry \"ten\": igp"));

	policy_edit("DEFAULT", "ten", "from/tag", "7");
	check("a policy of the default route comes", commits());
	check("the default route names it",
	      line_taken("default-information originate always route-map DEFAULT"));
	policy_edit("DEFAULT", "ten", "action/metric/set", "5");
	check("a commit that changes a route in it is refused: the default route has its own values",
	      commit_refused(
		      "router ospf, default-information originate route-map \"DEFAULT\", entry \"ten\": "));

	at(red);
	check("a redistribution of an instance in a VRF",
	      line_taken("redistribute ospf 4 route-map INSTANCE"));
	policy_edit("INSTANCE", "ten", "action/metric/add", "round-trip-time");
	check("the refusal names the instance and the VRF",
	      commit_refused("router ospf 3 vrf red, redistribute ospf 4 route-map \"INSTANCE\""));

	policy_remove("ABSENT");
	check("a commit that takes the policy of a line away is taken", commits());
	return failed ? 1 : 0;
}
