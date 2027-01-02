// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_withdraw_ahead.c, linked with --wrap: every
 * next hop is reachable, and what bgpd tells zebra about a host is written down.
 */

#ifndef _FRR_TEST_BGP_EVPN_WITHDRAW_AHEAD_H
#define _FRR_TEST_BGP_EVPN_WITHDRAW_AHEAD_H

#include "prefix.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"

extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern enum zclient_send_status __wrap_evpn_zebra_install(struct bgp *of, struct evpn_bd *vpn,
							  const struct prefix_evpn *p,
							  struct bgp_path_info *pi);
extern enum zclient_send_status __wrap_evpn_zebra_uninstall(struct bgp *of, struct evpn_bd *vpn,
							    const struct prefix_evpn *p,
							    struct bgp_path_info *pi, bool is_sync);
extern enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);

#endif /* _FRR_TEST_BGP_EVPN_WITHDRAW_AHEAD_H */
