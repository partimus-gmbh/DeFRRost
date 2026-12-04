// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the neighbor area: graceful restart, graceful shutdown, the
 * role, the path attributes and the BGP-LS link ids of a neighbor. None yet.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

void cfg_stored_cases_neighbor_graceful(void)
{
}
