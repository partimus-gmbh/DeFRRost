// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_immutable.c, linked with --wrap: every next
 * hop is reachable, and the messages to zebra about an address are read.
 */

#ifndef _FRR_TEST_BGP_EVPN_IMMUTABLE_H
#define _FRR_TEST_BGP_EVPN_IMMUTABLE_H

#include "prefix.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"

extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);

#endif /* _FRR_TEST_BGP_EVPN_IMMUTABLE_H */
