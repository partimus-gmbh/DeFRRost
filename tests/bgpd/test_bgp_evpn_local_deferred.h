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
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern enum zclient_send_status __wrap_evpn_zebra_install(struct bgp *of, struct evpn_bd *vpn,
							  const struct prefix_evpn *p,
							  struct bgp_path_info *pi);
extern enum zclient_send_status __wrap_evpn_zebra_uninstall(struct bgp *of, struct evpn_bd *vpn,
							    const struct prefix_evpn *p,
							    struct bgp_path_info *pi, bool is_sync);

/* wrapped in test_bgp_evpn_local_kept.c alone */
extern void __real_bgp_process(struct bgp *of, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);
extern void __wrap_bgp_process(struct bgp *of, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_EVPN_LOCAL_DEFERRED_H */
