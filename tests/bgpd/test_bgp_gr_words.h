// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The functions test_bgp_gr_words.c stands in for with ld --wrap.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_TEST_BGP_GR_WORDS_H
#define _FRR_TEST_BGP_GR_WORDS_H

#include "zclient.h"

#include "bgpd/bgp_route.h"

extern enum zclient_send_status
__wrap_zclient_capabilities_send(uint32_t cmd, struct zclient *zclient, struct zapi_cap *api);
extern enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);
extern void __wrap_bgp_send_delayed_eor(struct bgp *bgp);
extern bool __wrap_bgp_evpn_df_route_held(void);
extern uint8_t __wrap_bgp_distance_apply(const struct prefix *p, struct bgp_path_info *path,
					 afi_t afi, safi_t safi, struct bgp *bgp);

#endif /* _FRR_TEST_BGP_GR_WORDS_H */
