// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli_graceful.c (see test_bgp_instance_cli.h
 * for the frame and for what --wrap does). A stand-in has its two
 * prototypes here, __wrap_NAME and __real_NAME, and its option in the list
 * test_bgp_instance_cli_wraps_graceful of tests/bgpd/subdir.am.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_GRACEFUL_H
#define _FRR_TEST_BGP_INSTANCE_CLI_GRACEFUL_H

#include "bgpd/bgpd.h"

extern void __wrap_bgp_session_reset_safe(struct peer *peer, struct listnode **nnode);
extern void __real_bgp_session_reset_safe(struct peer *peer, struct listnode **nnode);
extern void __wrap_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __real_bgp_notify_send(struct peer_connection *connection, uint8_t code,
				   uint8_t sub_code);
extern void __wrap_bgp_redistribute_redo(struct bgp *bgp);
extern void __real_bgp_redistribute_redo(struct bgp *bgp);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_GRACEFUL_H */
