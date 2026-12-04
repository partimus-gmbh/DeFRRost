// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_neighbor_cli_lifecycle.c (see test_bgp_neighbor_cli.h
 * for the frame and for what --wrap does). A stand-in has its two prototypes
 * here, __wrap_NAME and __real_NAME, its option in the list
 * test_bgp_neighbor_cli_wraps_lifecycle of tests/bgpd/subdir.am.
 *
 * - bgp_handle_socket(bgp, vrf, old_vrf_id, create), bgpd.c: while a
 *   command under test runs, recorded with the instance and the arguments
 *   vrf, old_vrf_id and create, then the function itself runs (the program
 *   sets BGP_OPT_NO_LISTEN: it returns 0 at once). bgp_need_listening()
 *   (bgp_global_cfg.c) calls it for an instance without a listening socket,
 *   and no instance of the program has one: every call of
 *   bgp_need_listening() from a command shows as one call here. A call
 *   inside bgpd.c (the making and the deletion of an instance) is not seen.
 * - bgp_md5_set(connection), bgp_network.c: while a command under test
 *   runs, recorded with the instance of the connection's peer and the
 *   connection, then it answers what the case chose (lifecycle_md5_answer in
 *   test_bgp_neighbor_cli_lifecycle.c, 0 at the start), or, when that is 0, the
 *   function itself runs (no listening socket in the program: it answers
 *   0). Seen from bgpd.c: peer_password_set() for a neighbor and for each
 *   member of a group, and peer_group2peer_config_copy() for a neighbor
 *   with an address that is bound to a group (every new member by its
 *   address).
 */

#ifndef _FRR_TEST_BGP_NEIGHBOR_CLI_LIFECYCLE_H
#define _FRR_TEST_BGP_NEIGHBOR_CLI_LIFECYCLE_H

#include "vrf.h"

#include "bgpd/bgpd.h"

extern int __wrap_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id,
				    bool create);
extern int __real_bgp_handle_socket(struct bgp *bgp, struct vrf *vrf, vrf_id_t old_vrf_id,
				    bool create);
extern int __wrap_bgp_md5_set(struct peer_connection *connection);
extern int __real_bgp_md5_set(struct peer_connection *connection);

#endif /* _FRR_TEST_BGP_NEIGHBOR_CLI_LIFECYCLE_H */
