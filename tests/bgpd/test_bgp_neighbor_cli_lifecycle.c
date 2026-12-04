// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for making and removing
 * neighbors and groups, and listening. None yet.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_lifecycle.h"

void neighbor_cli_cases_lifecycle(struct bgp *bgp, struct bgp *red)
{
}
