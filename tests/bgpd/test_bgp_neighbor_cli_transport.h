// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_neighbor_cli_transport.c (see test_bgp_neighbor_cli.h
 * for the frame and for what --wrap does). A stand-in has its two prototypes
 * here, __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_neighbor_cli_wraps_transport of tests/bgpd/subdir.am. None: the cases
 * of the program see what they need through the frame's stand-ins.
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CLI_TRANSPORT_H
#define _FRR_TEST_BGP_NEIGHBOR_CLI_TRANSPORT_H

#include "bgpd/bgpd.h"

#endif /* _FRR_TEST_BGP_NEIGHBOR_CLI_TRANSPORT_H */
