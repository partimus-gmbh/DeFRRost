// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the lines of fabricd name. Only fabricd knows these lines,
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
#include "qobj.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "isisd/isisd.h"
#include "isisd/isis_circuit.h"
#include "isisd/isis_policy_bind.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"
#include "isisd/isis_zebra.h"

#include "tests/isisd/test_common.h"
#include "tests/ospfd/policy_bind_test.h"

int main(int argc, char **argv)
{
	char tag[301];
	char line[512];

	master = event_master_create(NULL);
	bind_begin(master, &isis_policy_daemon, isis_policy_vote, NULL);
	vty_init(master, false);
	lib_cmd_init();
	vrf_init(NULL, NULL, NULL, NULL);
	access_list_init_new(true);
	isis_master_init(master);
	isis_init();
	isis_redist_init();
	isis_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
	policy_hold_step_set(render_step_none);
	vty = vty_new();
	vty->node = CONFIG_NODE;

	check("an area", line_taken("router openfabric fabric"));
	policy_edit("MAP", "ten", "action/metric/set", "igp");
	check("a policy that nothing names is for nobody to refuse", commits());
	check("a line that names it is refused",
	      line_refused("redistribute ipv4 static route-map MAP",
			   "router openfabric fabric, redistribute ipv4 static route-map \"MAP\", entry \"ten\": igp"));
	check("a refused line of the default route",
	      line_refused("default-information originate ipv6 always route-map MAP",
			   "router openfabric fabric, default-information originate ipv6 route-map \"MAP\""));

	check("a line that names a policy that is not there is taken",
	      line_taken("redistribute ipv4 static route-map ABSENT"));
	policy_edit("ABSENT", "ten", "action/metric/set", "aigp");
	check("a commit that brings it with a metric of BGP is refused",
	      commit_refused(
		      "router openfabric fabric, redistribute ipv4 static route-map \"ABSENT\", entry \"ten\": igp"));
	policy_edit("ABSENT", "ten", "action/tag", "7");
	check("a commit that brings it with an action of another daemon is refused",
	      commit_refused("redistribute ipv4 static route-map \"ABSENT\", entry \"ten\": "));
	policy_edit("ABSENT", "ten", "action/metric/set", "7");
	check("a commit that brings it with a metric is taken", commits());

	check("the default route of the other family names a policy",
	      line_taken("default-information originate ipv6 always route-map DEFAULT"));
	policy_edit("DEFAULT", "ten", "action/metric/set", "igp");
	check("a commit that brings that with a metric of BGP is refused",
	      commit_refused("default-information originate ipv6 route-map \"DEFAULT\""));

	/* the name of an area has no bound of its own */
	memset(tag, 'a', sizeof(tag) - 1);
	tag[sizeof(tag) - 1] = '\0';
	snprintfrr(line, sizeof(line), "router openfabric %s", tag);
	vty->node = CONFIG_NODE;
	check("an area with a long name", line_taken(line));
	snprintfrr(line, sizeof(line),
		   "router openfabric %s, redistribute ipv4 static route-map \"MAP\", entry \"ten\": igp",
		   tag);
	check("a refusal has the whole line of an area with a long name",
	      line_refused("redistribute ipv4 static route-map MAP", line));

	policy_remove("ABSENT");
	check("a commit that takes the policy of a line away is taken", commits());
	return failed ? 1 : 0;
}
