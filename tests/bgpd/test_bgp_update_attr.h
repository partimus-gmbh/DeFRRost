// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_update_attr.c: every next hop is reachable, and
 * a NOTIFICATION with data is counted, not sent.
 */

#ifndef _FRR_TEST_BGP_UPDATE_ATTR_H
#define _FRR_TEST_BGP_UPDATE_ATTR_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"

extern int __wrap_bgp_find_or_add_nexthop(struct bgp *bgp_route, struct bgp *bgp_nexthop, afi_t a,
					  safi_t safi, struct bgp_path_info *p, struct peer *peer,
					  int connected, const struct prefix *orig_prefix,
					  struct bgp_path_info *source_bpi);
extern void __wrap_bgp_notify_send_with_data(struct peer_connection *connection, uint8_t code,
					     uint8_t sub_code, uint8_t *data, size_t datalen);

#endif /* _FRR_TEST_BGP_UPDATE_ATTR_H */
