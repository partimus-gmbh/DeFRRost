// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_nht_device.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): what bgpd sees of zebra, and what its neighbors
 * and zebra are told.
 * bgp_zebra_num_connects() is 1: a next hop is valid by its answer only.
 * bgp_fsm_nht_update() keeps what the neighbor was told last.
 * zclient_send_interface_radv_req() counts the advertisements asked for.
 */

#ifndef _FRR_TEST_BGP_NHT_DEVICE_H
#define _FRR_TEST_BGP_NHT_DEVICE_H

#include <zebra.h>

#include "if.h"
#include "zclient.h"

struct peer;
struct peer_connection;

extern int __wrap_bgp_zebra_num_connects(void);
extern void __wrap_bgp_fsm_nht_update(struct peer_connection *connection, struct peer *peer,
				      bool has_valid_nexthops, bool was_up);
extern enum zclient_send_status
__wrap_zclient_send_interface_radv_req(struct zclient *zclient, vrf_id_t vrf_id,
				       struct interface *ifp, int enable, uint32_t ra_interval);

#endif /* _FRR_TEST_BGP_NHT_DEVICE_H */
