// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_igp_metric.c (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am): what bgpd sees of zebra.
 * bgp_zebra_num_connects() is 1: a next hop is valid by its answer only.
 * bgp_zebra_evpn_connected() is true, a replay is not asked for.
 * zclient_send_message() takes every message.
 * bgp_zebra_request_label_range() grants the label of the tenant.
 * if_get_vrf_loopback() answers for the tenant with a device that is up,
 * else it runs as it is.
 */

#ifndef _FRR_TEST_BGP_IGP_METRIC_H
#define _FRR_TEST_BGP_IGP_METRIC_H

#include <zebra.h>

#include "if.h"
#include "lib/zclient.h"

extern int __wrap_bgp_zebra_num_connects(void);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);
extern bool __wrap_bgp_zebra_request_label_range(uint32_t base, uint32_t chunk_size,
						 bool label_auto);
extern struct interface *__wrap_if_get_vrf_loopback(vrf_id_t vrf_id);
extern struct interface *__real_if_get_vrf_loopback(vrf_id_t vrf_id);

#endif /* _FRR_TEST_BGP_IGP_METRIC_H */
