// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Cases of the call probe of the address-family commands (test_bgp_af_cli.c,
 * whose frame test_bgp_af_cli.h describes) for policies of a
 * neighbor in an address family: filters, route-maps, default-originate,
 * weight, soo, allowas-in (parts fp1, fp2). None yet: the lane adds its cases
 * here, with their names in test_bgp_af_cli_filters.py in the order the program
 * prints them. A case gives its command with af_probe_command() (or
 * probe_session() for several lines), compares what the frame and its own
 * stand-ins recorded, and leaves the fixture as it found it.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_af_cli.h"
#include "tests/bgpd/test_bgp_af_cli_filters.h"

void af_cli_cases_filters(struct bgp *bgp, struct bgp *red)
{
}
