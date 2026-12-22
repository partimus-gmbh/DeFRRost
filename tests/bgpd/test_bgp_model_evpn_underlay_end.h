// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_model_evpn_underlay_end.c that notes which
 * instance is given the settings of the EVPN domain and runs its function
 * (--wrap, tests/bgpd/subdir.am). The connection to zebra has the ones of
 * test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_UNDERLAY_END_H
#define _FRR_TEST_BGP_MODEL_EVPN_UNDERLAY_END_H

struct bgp;
struct bgp_evpn_domain_want;

extern void __real_bgp_evpn_domain_apply(struct bgp *bgp, const struct bgp_evpn_domain_want *want);
extern void __wrap_bgp_evpn_domain_apply(struct bgp *bgp, const struct bgp_evpn_domain_want *want);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_UNDERLAY_END_H */
