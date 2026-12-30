// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in zebra: every row of the daemon, from the tree.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_policy_clauses.h"

#include "tests/lib/policy_render_cases.h"

DEFINE_MGROUP(ZEBRA, "zebra");

static const struct row_reader readers[] = {
	{ "from/prefix-list", read_prefix_list },
	{ "from/next-hop/address", read_address },
	{ "from/next-hop/prefix-list", read_prefix_list },
	{ "from/next-hop/type", NULL, "blackhole" },
	{ "from/next-hop/interface", read_text },
	{ "from/ipv4-prefix-length", read_number },
	{ "from/ipv6-prefix-length", read_number },
	{ "from/protocol", read_protocol },
	{ "from/protocol-instance", read_number },
	{ "from/tag", read_number },
	{ "action/source-address", read_address },
	{},
};

static const enum policy_place places[] = { POLICY_PLACE_INSTALL_FILTER,
					    POLICY_PLACE_NEXT_HOP_FILTER,
					    POLICY_PLACE_KERNEL_IMPORT };

int main(int argc, char **argv)
{
	static const struct render_program program = {
		.daemon = &zebra_policy_daemon,
		.readers = readers,
		.places = places,
		.count = array_size(places),
	};

	return render_cases_main(&program);
}
