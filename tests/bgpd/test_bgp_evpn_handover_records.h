// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_handover_records.c, linked with --wrap: the
 * first routes of the neighbors are in, and the own routes are counted on their
 * way to the neighbors.
 */

#ifndef _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H
#define _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn_first_routes.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

extern enum evpn_first_routes __wrap_bgp_evpn_first_routes(void);
extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern void __real_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);
extern void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_EVPN_HANDOVER_RECORDS_H */
