// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in pimd and pim6d: every row of the daemon, from the tree.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "pimd/pim_policy_clauses.h"

#include "tests/lib/policy_render_cases.h"

static const struct row_reader readers[] = {
	{ "from/multicast/source-address", read_address },
	{ "from/multicast/group-address", read_address },
	{ "from/multicast/source-prefix-list", read_prefix_list },
	{ "from/multicast/group-prefix-list", read_prefix_list },
	{ "from/multicast/interface", read_text },
	{ "from/multicast/source-interface", read_text },
	{},
};

static const enum policy_place places[] = { POLICY_PLACE_MULTICAST_FILTER };

int main(int argc, char **argv)
{
	static const struct render_program program = {
		.daemon = &pim_policy_daemon,
		.readers = readers,
		.places = places,
		.count = array_size(places),
	};

	return render_cases_main(&program);
}
