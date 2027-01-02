// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in isisd: every row of the daemon, from the tree.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "isisd/isis_policy_clauses.h"

#include "tests/lib/policy_render_cases.h"

DEFINE_MGROUP(ISISD, "isisd");

static const struct row_reader readers[] = {
	{ "from/prefix-list", read_prefix_list },
	{ "from/tag", read_number },
	{ "action/metric/set", read_number },
	{},
};

static const enum policy_place places[] = { POLICY_PLACE_ISIS_REDISTRIBUTE };

int main(int argc, char **argv)
{
	static const struct render_program program = {
		.daemon = &isis_policy_daemon,
		.readers = readers,
		.places = places,
		.count = array_size(places),
		.runs = metric_is_number,
	};

	return render_cases_main(&program);
}
