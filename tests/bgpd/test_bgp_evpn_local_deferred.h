// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_local_deferred.c, linked with --wrap:
 * every next hop is reachable, and what bgpd tells zebra about a route is
 * kept as the row zebra would hold.
 */

#ifndef _FRR_TEST_BGP_EVPN_LOCAL_DEFERRED_H
#define _FRR_TEST_BGP_EVPN_LOCAL_DEFERRED_H

#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"

extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
					   struct bgp *of, bool install, struct evpn_bd *vpn,
					   bool is_sync);

#endif /* _FRR_TEST_BGP_EVPN_LOCAL_DEFERRED_H */
