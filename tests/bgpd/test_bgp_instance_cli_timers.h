// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_instance_cli_timers.c (see test_bgp_instance_cli.h
 * for the frame and for what --wrap does): the announcement to the clients
 * of a route reflector. A stand-in has its two prototypes here,
 * __wrap_NAME and __real_NAME, and its option in the list
 * test_bgp_instance_cli_wraps_timers of tests/bgpd/subdir.am.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_TIMERS_H
#define _FRR_TEST_BGP_INSTANCE_CLI_TIMERS_H

#include "bgpd/bgpd.h"

extern void __wrap_update_group_announce_rrclients(struct bgp *bgp);
extern void __real_update_group_announce_rrclients(struct bgp *bgp);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_TIMERS_H */
