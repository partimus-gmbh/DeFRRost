// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_nht_neighbor.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am).
 * zclient_send_rnh_id() keeps the registrations as zebra would.
 * bgp_zebra_num_connects() is 1: a next hop is valid by its answer only.
 * bgp_fsm_nht_update() records what a connection is told and runs.
 * bgp_connect() counts the attempt and reports it refused.
 * bgp_getsockname() finds no address of the socket and reports no error.
 * bgp_zebra_request_label_range() grants the label of the VPN export.
 * if_get_vrf_loopback() gives the VRF of the program a device that is up,
 * else it runs as it is.
 */

#ifndef _FRR_TEST_BGP_NHT_NEIGHBOR_H
#define _FRR_TEST_BGP_NHT_NEIGHBOR_H

#include <zebra.h>

#include "if.h"
#include "prefix.h"
#include "sockunion.h"
#include "zclient.h"

struct peer;
struct peer_connection;

extern enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
							   const struct prefix *p, safi_t safi,
							   bool connected, bool resolve_via_default,
							   vrf_id_t vrf_id, uint64_t id);
extern int __wrap_bgp_zebra_num_connects(void);
extern void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
				      bool has_valid_nexthops, bool was_up);
extern void __real_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
				      bool has_valid_nexthops, bool was_up);
extern enum connect_result __wrap_bgp_connect(struct peer_connection *connection);
extern int __real_bgp_set_socket_ttl(struct peer_connection *connection);
extern int __wrap_bgp_set_socket_ttl(struct peer_connection *connection);
extern int __wrap_bgp_getsockname(struct peer_connection *connection);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);

#endif /* _FRR_TEST_BGP_NHT_NEIGHBOR_H */
