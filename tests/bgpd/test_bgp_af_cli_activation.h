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
 * - ls_register(zclient, server), lib/link_state.c: recorded with no
 *   instance (the zclient is the process's), the zclient and server, and
 *   answers 0 or -1 as the case chose (ls_register_answer of
 *   test_bgp_af_cli_activation.c). The function itself does not run. Its caller
 *   is bgp_ls_register(), which bgp_ls_registration_update() calls inside
 *   bgp_ls.c: a call inside one object is not wrapped, so the stand-in is
 *   one level down, at the call to zebra.
 * - zclient_opaque_request_notify(zclient, msgtype), lib/zclient.c: the
 *   call of bgp_ls_register() behind a registration that ls_register()
 *   took. Recorded with no instance, the zclient and msgtype, answers
 *   ZCLIENT_SEND_SUCCESS. The function itself does not run.
 * - bgp_zebra_init_tm_connect(), bgp_zebra.c: recorded with no instance (it
 *   takes none: the table manager is the process's), then the function
 *   itself runs (it finds the timer of the table manager queued by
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
 * - bgp_maximum_prefix_overflow(peer, afi, safi, always), bgp_route.c:
 *   recorded with the instance of the peer, the peer, afi, safi, always and
 *   the maximum the peer holds in the family at the call. The function
 *   itself does not run, the stand-in answers false (its one caller,
 *   peer_maximum_prefix_set() in bgpd.c, does not look at it).
 * - bgp_addpath_set_peer_type(peer, afi, safi, addpath_type, paths),
 *   bgp_addpath.c: recorded with the instance of the peer and the five
 *   arguments, then the function itself runs. Its own calls for the
 *   members of a group are inside bgp_addpath.c and not seen.
 * Outside of a command the function itself runs.
 */

#ifndef _FRR_TEST_BGP_AF_CLI_ACTIVATION_H
#define _FRR_TEST_BGP_AF_CLI_ACTIVATION_H

#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_addpath_types.h"

extern int __wrap_ls_register(struct zclient *zclient, bool server);
extern int __real_ls_register(struct zclient *zclient, bool server);
extern enum zclient_send_status __wrap_zclient_opaque_request_notify(struct zclient *zclient,
								     uint32_t msgtype);
extern enum zclient_send_status __real_zclient_opaque_request_notify(struct zclient *zclient,
								     uint32_t msgtype);
extern void __wrap_bgp_zebra_init_tm_connect(void);
extern void __real_bgp_zebra_init_tm_connect(void);
extern void __wrap_bgp_timer_set(struct peer_connection *connection);
extern void __real_bgp_timer_set(struct peer_connection *connection);
extern void __wrap_bgp_peer_damp_enable(struct peer *peer, afi_t afi, safi_t safi, time_t half,
					unsigned int reuse, unsigned int suppress, time_t max);
extern void __real_bgp_peer_damp_enable(struct peer *peer, afi_t afi, safi_t safi, time_t half,
					unsigned int reuse, unsigned int suppress, time_t max);
extern void __wrap_bgp_peer_damp_disable(struct peer *peer, afi_t afi, safi_t safi);
extern void __real_bgp_peer_damp_disable(struct peer *peer, afi_t afi, safi_t safi);
extern bool __wrap_bgp_maximum_prefix_overflow(struct peer *peer, afi_t afi, safi_t safi,
					       int always);
extern bool __real_bgp_maximum_prefix_overflow(struct peer *peer, afi_t afi, safi_t safi,
					       int always);
extern void __wrap_bgp_addpath_set_peer_type(struct peer *peer, afi_t afi, safi_t safi,
					     enum bgp_addpath_strat addpath_type, uint16_t paths);
extern void __real_bgp_addpath_set_peer_type(struct peer *peer, afi_t afi, safi_t safi,
					     enum bgp_addpath_strat addpath_type, uint16_t paths);

#endif /* _FRR_TEST_BGP_AF_CLI_ACTIVATION_H */
