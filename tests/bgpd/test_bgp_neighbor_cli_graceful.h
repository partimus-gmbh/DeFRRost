// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_neighbor_cli_graceful.c (see test_bgp_neighbor_cli.h
 * for the frame and for what --wrap does). A stand-in has its two prototypes
 * here, __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_neighbor_cli_wraps_graceful of tests/bgpd/subdir.am.
 *
 * - bgp_ls_withdraw_bgp_link(bgp, peer) and bgp_ls_originate_bgp_link(bgp,
 *   peer), bgp_ls.c: while a command under test runs, recorded with the
 *   instance and the peer, and answer what the case chose (0 at the start,
 *   a case that changes it sets it back); the function itself does not
 *   run. Outside of a command the function itself runs. Besides the link
 *   id commands, peer_delete() (bgpd.c) and bgp_fsm.c call them for an
 *   instance that distributes BGP-LS: no instance of the program does
 *   outside the link id cases, which turn it on and off around their
 *   command.
 * - bgp_peer_in_replay(peer, afi, safi, refill), bgpd.c: while a command
 *   under test runs, recorded with the peer, the family and refill, and
 *   answers BGP_IN_REPLAY_NONE; the function itself does not run. Outside
 *   of a command the function itself runs. Of the other object files of
 *   the program only the setters of the path attributes
 *   (bgp_neighbor_cfg.c) call it; bgp_session_hold.c calls it at a
 *   release for a family act recorded, which needs an Established
 *   session: no neighbor of the program has one while a command runs.
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CLI_GRACEFUL_H
#define _FRR_TEST_BGP_NEIGHBOR_CLI_GRACEFUL_H

#include "bgpd/bgpd.h"

extern int __wrap_bgp_ls_withdraw_bgp_link(struct bgp *bgp, struct peer *peer);
extern int __real_bgp_ls_withdraw_bgp_link(struct bgp *bgp, struct peer *peer);
extern int __wrap_bgp_ls_originate_bgp_link(struct bgp *bgp, struct peer *peer);
extern int __real_bgp_ls_originate_bgp_link(struct bgp *bgp, struct peer *peer);
extern enum bgp_in_replay __wrap_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
						    bool refill);
extern enum bgp_in_replay __real_bgp_peer_in_replay(struct peer *peer, afi_t afi, safi_t safi,
						    bool refill);

#endif /* _FRR_TEST_BGP_NEIGHBOR_CLI_GRACEFUL_H */
