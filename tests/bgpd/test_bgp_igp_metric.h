// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_igp_metric.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): what bgpd sees of zebra.
 * bgp_zebra_num_connects() is 1: a next hop is valid by its answer only.
 * bgp_zebra_evpn_connected() is true, a replay is not asked for.
 * zclient_send_message() takes every message.
 * bgp_zebra_request_label_range() grants the label of the tenant.
 * bgp_dest_select() counts the winners of one destination and runs, and
 * bgp_zebra_route_install() how often zebra gets one of them.
 * group_announce_dest() counts the announcements of the tenant and runs.
 * if_get_vrf_loopback() answers for the tenant with a device that is up,
 * else it runs as it is.
 */

#ifndef _FRR_TEST_BGP_IGP_METRIC_H
#define _FRR_TEST_BGP_IGP_METRIC_H

#include <zebra.h>

#include "if.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"

extern int __wrap_bgp_zebra_num_connects(void);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);
extern void __real_bgp_dest_select(struct bgp_dest *dest, struct bgp_path_info *new_select);
extern void __wrap_bgp_dest_select(struct bgp_dest *dest, struct bgp_path_info *new_select);
extern void __real_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *path,
					   struct bgp *bgp, bool install, struct evpn_bd *vpn,
					   bool is_sync);
extern void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *path,
					   struct bgp *bgp, bool install, struct evpn_bd *vpn,
					   bool is_sync);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern void __real_group_announce_dest(struct bgp *bgp, afi_t afi, safi_t safi,
				       struct bgp_dest *dest, struct bgp_path_info *pi);
extern void __wrap_group_announce_dest(struct bgp *bgp, afi_t afi, safi_t safi,
				       struct bgp_dest *dest, struct bgp_path_info *pi);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);

#endif /* _FRR_TEST_BGP_IGP_METRIC_H */
