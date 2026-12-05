// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_af_cli_flags.c (see test_bgp_af_cli.h for the frame
 * and for what --wrap does). A stand-in has its two prototypes here,
 * __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_af_cli_wraps_flags of tests/bgpd/subdir.am.
 *
 * - bgp_clear_adj_in(peer, afi, safi), bgp_route.c: while a command under
 *   test runs, recorded in the frame's log (probe_note_call_args(), the
 *   instance of peer, then peer, afi and safi) and nothing cleared. Outside
 *   of a command the function itself runs. peer_af_flag_modify() (bgpd.c)
 *   calls it for the removal of soft-reconfiguration on an Established
 *   session.
 */

#ifndef _FRR_TEST_BGP_AF_CLI_FLAGS_H
#define _FRR_TEST_BGP_AF_CLI_FLAGS_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_clear_adj_in(struct peer *peer, afi_t afi, safi_t safi);
extern void __real_bgp_clear_adj_in(struct peer *peer, afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_AF_CLI_FLAGS_H */
