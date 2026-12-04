// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_af_cli_activation.c (see test_bgp_af_cli.h for the frame
 * and for what --wrap does). A stand-in has its two prototypes here,
 * __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_af_cli_wraps_activation of tests/bgpd/subdir.am.
 *
 * While a command under test runs, each records its call in the frame's log
 * (probe_note_call_args()) with the instance named below and counts it:
 * - bgp_ls_register(bgp), bgp_ls.c: recorded with bgp, and answers what the
 *   case chose (ls_register_answer of
 *   test_bgp_af_cli_activation.c). The function itself does not run.
 * - bgp_zebra_init_tm_connect(bgp), bgp_zebra.c: recorded with bgp, then the
 *   function itself runs (it finds the timer of the table manager queued by
 *   the fixture and does nothing).
 * - bgp_timer_set(connection), bgp_fsm.c: recorded with the instance of the
 *   connection's peer and the connection. The function itself does not run
 *   (it cancels and arms the timers of the session, which the frame's
 *   stand-in of event_cancel() would count).
 * - bgp_peer_damp_enable(peer, afi, safi, half, reuse, suppress, max) and
 *   bgp_peer_damp_disable(peer, afi, safi), bgp_damp.c: recorded with the
 *   instance of the peer, with a typed record of their own
 *   (damp_calls[], by the
 *   index of the call in the log), then the function itself runs. A call inside
 *   bgp_damp.c (enable calls disable when the values differ) is not seen;
 *   what disable cancels is (event_cancel(), the frame's stand-in).
 * Outside of a command the function itself runs.
 */

#ifndef _FRR_TEST_BGP_AF_CLI_ACTIVATION_H
#define _FRR_TEST_BGP_AF_CLI_ACTIVATION_H

#include "bgpd/bgpd.h"

extern bool __wrap_bgp_ls_register(struct bgp *bgp);
extern bool __real_bgp_ls_register(struct bgp *bgp);
extern void __wrap_bgp_zebra_init_tm_connect(struct bgp *bgp);
extern void __real_bgp_zebra_init_tm_connect(struct bgp *bgp);
extern void __wrap_bgp_timer_set(struct peer_connection *connection);
extern void __real_bgp_timer_set(struct peer_connection *connection);
extern void __wrap_bgp_peer_damp_enable(struct peer *peer, afi_t afi, safi_t safi, time_t half,
					unsigned int reuse, unsigned int suppress, time_t max);
extern void __real_bgp_peer_damp_enable(struct peer *peer, afi_t afi, safi_t safi, time_t half,
					unsigned int reuse, unsigned int suppress, time_t max);
extern void __wrap_bgp_peer_damp_disable(struct peer *peer, afi_t afi, safi_t safi);
extern void __real_bgp_peer_damp_disable(struct peer *peer, afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_AF_CLI_ACTIVATION_H */
