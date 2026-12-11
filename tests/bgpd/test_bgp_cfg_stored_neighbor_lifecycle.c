// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the neighbor area: making and removing neighbors and groups,
 * and listening. None here: the setters of making a neighbor or a group
 * need a live instance (its lists, its hash of sessions), which this
 * program does not have. Their direct cases, the STORED_REFUSED of the
 * interface forms among them, are in the probe program
 * (test_bgp_neighbor_cli_lifecycle.c, the cases named "direct"). So is the
 * STORED_REFUSED of the password setter: the refusal of bgp_md5_set() is
 * forced by the stand-in of that program.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

void cfg_stored_cases_neighbor_lifecycle(void)
{
}
