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
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);

#endif /* _FRR_TEST_BGP_EVPN_IMMUTABLE_H */
