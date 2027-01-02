// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_evpn_rt2_receive.c, linked with --wrap: every
 * next hop is reachable while the program says so, and one MAC is a local
 * one while it says so. The withdrawals from a tenant and the imports of
 * paths with an identifier are counted. The messages to zebra are read while
 * a case asks for it.
 */

#ifndef _FRR_TEST_BGP_EVPN_RT2_RECEIVE_H
#define _FRR_TEST_BGP_EVPN_RT2_RECEIVE_H

#include "prefix.h"
#include "lib/zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_route.h"

extern bool __wrap_bgp_nht_peer_ask(struct peer *asking);
extern struct bgp_path_nht_result __wrap_bgp_path_nht_sync(struct bgp_path_info *pi);
extern bool __wrap_bgp_mac_exist(const struct ethaddr *mac);
extern void __real_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
					      struct bgp_path_info *path_vrf);
extern void __wrap_bgp_aggregate_increment(struct bgp *bgp, const struct prefix *p,
					   struct bgp_path_info *pi, afi_t afi, safi_t safi);
extern void __real_bgp_aggregate_increment(struct bgp *bgp, const struct prefix *p,
					   struct bgp_path_info *pi, afi_t afi, safi_t safi);
extern void __wrap_vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
					      struct bgp_path_info *path_vrf);
extern bool __real_bgp_evpn_path_es_link(struct bgp_path_info *pi, vni_t vni, const esi_t *esi);
extern bool __wrap_bgp_evpn_path_es_link(struct bgp_path_info *pi, vni_t vni, const esi_t *esi);
extern void __wrap_bgp_evpn_mh_zebra_replay_vrf(struct bgp *bgp_vrf);
extern void __wrap_bgp_zebra_announce_table(struct bgp *bgp, afi_t a, safi_t safi);
extern void __wrap_bgp_zebra_route_install(struct bgp_dest *dest, struct bgp_path_info *info,
					   struct bgp *bgp, bool install, struct evpn_bd *vpn,
					   bool is_sync);
extern enum zclient_send_status __real_zclient_send_message(struct zclient *zclient);
extern enum zclient_send_status __wrap_zclient_send_message(struct zclient *zclient);
extern enum zclient_send_status __wrap_zclient_nhg_send(struct zclient *zclient, int cmd,
							struct zapi_nhg *api_nhg);
extern enum zclient_send_status __real_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);
extern enum zclient_send_status __wrap_zclient_route_send(uint8_t cmd, struct zclient *zclient,
							  struct zapi_route *api);

#endif /* _FRR_TEST_BGP_EVPN_RT2_RECEIVE_H */
