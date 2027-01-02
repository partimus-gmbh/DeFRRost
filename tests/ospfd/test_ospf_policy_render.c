// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in ospfd: every row of the daemon, from the tree.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "ospfd/ospf_policy_clauses.h"

#include "tests/lib/policy_render_cases.h"

DEFINE_MGROUP(OSPFD, "ospfd");

static const struct row_reader readers[] = {
	{ "from/prefix-list", read_prefix_list },
	{ "from/next-hop/address", read_address },
	{ "from/next-hop/prefix-list", read_prefix_list },
	{ "from/next-hop/type", NULL, "blackhole" },
	{ "from/next-hop/interface", read_text },
	{ "from/tag", read_number },
	{ "action/metric/set", read_number },
	{ "action/metric/add", read_number },
	{ "action/metric/subtract", read_number },
	{ "action/metric/minimum", read_number },
	{ "action/metric/maximum", read_number },
	{ "action/metric-type", read_type_number },
	{ "action/tag", read_number },
	{},
};

static const enum policy_place places[] = { POLICY_PLACE_OSPF_REDISTRIBUTE,
					    POLICY_PLACE_OSPF_DEFAULT };

int main(int argc, char **argv)
{
	static const struct render_program program = {
		.daemon = &ospf_policy_daemon,
		.readers = readers,
		.places = places,
		.count = array_size(places),
		.runs = metric_is_number,
	};

	return render_cases_main(&program);
}
