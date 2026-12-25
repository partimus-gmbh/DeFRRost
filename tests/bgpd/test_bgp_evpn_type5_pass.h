// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_type5_pass.c that no other program has: every
 * next hop is reachable, and the attributes that are made are counted. Those of the EVPN session with zebra are declared in
 * test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_EVPN_TYPE5_PASS_H
#define _FRR_TEST_BGP_EVPN_TYPE5_PASS_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern struct attr *__real_bgp_attr_intern(struct attr *attr);
extern struct attr *__wrap_bgp_attr_intern(struct attr *attr);

#endif /* _FRR_TEST_BGP_EVPN_TYPE5_PASS_H */
