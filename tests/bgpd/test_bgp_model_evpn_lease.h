// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_model_evpn_lease.c that looks at the sign of the
 * lease with each route that is withdrawn, and runs its function (--wrap,
 * tests/bgpd/subdir.am). The connection to zebra has the ones of
 * test_bgp_model_evpn_zebra.h.
 */

#ifndef _FRR_TEST_BGP_MODEL_EVPN_LEASE_H
#define _FRR_TEST_BGP_MODEL_EVPN_LEASE_H

#include "bgpd/bgp_route.h"

extern void __real_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);
extern void __wrap_bgp_process(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
			       afi_t afi, safi_t safi);

#endif /* _FRR_TEST_BGP_MODEL_EVPN_LEASE_H */
