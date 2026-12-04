// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the neighbor commands (test_bgp_neighbor_cli.c,
 * whose frame test_bgp_neighbor_cli.h describes) for graceful restart,
 * graceful shutdown, the role, the path attributes and the BGP-LS link ids of
 * a neighbor. None yet.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_neighbor_cli.h"
#include "tests/bgpd/test_bgp_neighbor_cli_graceful.h"

void neighbor_cli_cases_graceful(struct bgp *bgp, struct bgp *red)
{
}
