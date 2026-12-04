// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Direct cases of setters that store and then report a refusal or a failed
 * later step (test_bgp_cfg_stored.c, whose frame test_bgp_cfg_stored.h
 * describes) for the redistribution, maximum-paths, prefer-global
 * and upa of an address family (bgp_af_cfg.h). None yet: the lane adds the
 * direct case of each such setter here, in the commit that adds the setter,
 * with the names of the cases in test_bgp_cfg_stored_af_redistribute.py and its stand-ins
 * in the list test_bgp_cfg_stored_wraps_fd.
 */

#include <zebra.h>

#include "bgpd/bgpd.h"

#include "tests/bgpd/test_bgp_cfg_stored.h"

void cfg_stored_cases_af_redistribute(void)
{
}
