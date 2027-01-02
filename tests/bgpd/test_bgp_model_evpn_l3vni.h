// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_model_evpn_l3vni.c that count the lookups of an
 * instance and run their function, and the one to which every next hop is
 * reachable (--wrap, tests/bgpd/subdir.am). The connection to zebra has
 * the ones of test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H
#define _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H

#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern struct bgp *__real_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *__wrap_bgp_lookup_vrf_instance(const char *name, bool filter_auto);
extern struct bgp *__real_bgp_get_default(void);
extern struct bgp *__wrap_bgp_get_default(void);
extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_L3VNI_H */
