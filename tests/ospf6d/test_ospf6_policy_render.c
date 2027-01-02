// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in ospf6d: every row of the daemon, from the tree.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "ospf6d/ospf6_policy_clauses.h"

#include "tests/lib/policy_render_cases.h"

static void read_ipv6(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%pI6", path, (const struct in6_addr *)value);
}

DEFINE_MGROUP(OSPF6D, "ospf6d");

static const struct row_reader readers[] = {
	{ "from/prefix-list", read_prefix_list },
	{ "from/next-hop/interface", read_text },
	{ "from/tag", read_number },
	{ "action/metric/set", read_number },
	{ "action/metric/add", read_number },
	{ "action/metric/subtract", read_number },
	{ "action/metric-type", read_type_number },
	{ "action/tag", read_number },
	{ "action/forwarding-address", read_ipv6 },
	{},
};

static const enum policy_place places[] = { POLICY_PLACE_OSPF6_REDISTRIBUTE };

int main(int argc, char **argv)
{
	static const struct render_program program = {
		.daemon = &ospf6_policy_daemon,
		.readers = readers,
		.places = places,
		.count = array_size(places),
		.runs = metric_is_number,
	};

	return render_cases_main(&program);
}
