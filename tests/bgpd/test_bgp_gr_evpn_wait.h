// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_gr_evpn_wait.c, linked with --wrap: the selection
 * of a destination of bgpd's tables, and what bgpd tells zebra about a table and
 * of its routes.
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
extern bool __wrap_bgp_zebra_gr_can_tell(const struct bgp *bgp);
extern void __real_bgp_send_delayed_eor(struct bgp *bgp);
extern void __wrap_bgp_send_delayed_eor(struct bgp *bgp);
extern void __wrap_bgp_process_mark(struct bgp *bgp, struct bgp_dest *mark);
extern enum zclient_send_status __wrap_bgp_zebra_update(struct bgp *bgp, afi_t afi, safi_t safi,
							enum zserv_client_capabilities type);
extern enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);
extern uint8_t __wrap_bgp_distance_apply(const struct prefix *p, struct bgp_path_info *path,
					 afi_t afi, safi_t safi, struct bgp *bgp);
extern int __wrap_bgp_zebra_num_connects(void);
extern bool __wrap_bgp_config_inprocess(void);
extern bool __wrap_bgp_commit_held(void);

#endif /* _FRR_TEST_BGP_GR_EVPN_WAIT_H */
