// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_gr_evpn_wait.c, linked with --wrap: the selection
 * of a destination of bgpd's tables, and what bgpd tells zebra about a table.
 */

#ifndef _FRR_TEST_BGP_GR_EVPN_WAIT_H
#define _FRR_TEST_BGP_GR_EVPN_WAIT_H

#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"

extern void __real_bgp_process_main_one(struct bgp *bgp, struct bgp_dest *dest, afi_t afi,
					safi_t safi);
extern void __wrap_bgp_process_main_one(struct bgp *bgp, struct bgp_dest *dest, afi_t afi,
					safi_t safi);
extern int __wrap_bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
				   enum zserv_client_capabilities type);

#endif /* _FRR_TEST_BGP_GR_EVPN_WAIT_H */
