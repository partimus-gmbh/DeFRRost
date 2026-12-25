// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_nht_vrf_link.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): the zebra connection of the model bgpd.
 * zclient_send_rnh_id() records each register and unregister (command,
 * prefix, VRF id, lifetime id), sends nothing and reports success.
 * bgp_zebra_num_connects() says one connection was made.
 */

#ifndef _FRR_TEST_BGP_NHT_VRF_LINK_H
#define _FRR_TEST_BGP_NHT_VRF_LINK_H

#include <zebra.h>

#include "zclient.h"

extern enum zclient_send_status __wrap_zclient_send_rnh_id(struct zclient *zclient, int command,
							   const struct prefix *p, safi_t safi,
							   bool connected, bool resolve_via_default,
							   vrf_id_t vrf_id, uint64_t id);
extern int __wrap_bgp_zebra_num_connects(void);

#endif /* _FRR_TEST_BGP_NHT_VRF_LINK_H */
