// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of the outer hold of a transaction
 * and the EVPN hold (test_bgp_commit_hold.c). Each is linked
 * in place of the function of its name (--wrap=NAME, the list is in
 * tests/bgpd/subdir.am) and writes one line into the log of the case.
 *
 * Never run: bgp_session_hold, bgp_session_release, vpn_leak_hold_take,
 * vpn_leak_hold_release (the phases are seen by their order in the log),
 * bgp_evpn_export_type5_route (the export of one source path; the
 * route-map of the advertise command is evaluated in there and a deny
 * withdraws the source's route, a call inside bgp_evpn.c this program
 * cannot see).
 *
 * While the EVPN hold is open the real function runs, so that its gate in
 * bgp_evpn.c records the object (the gate comes before the function reads
 * anything but the VNI's live flag); with the hold closed (the release)
 * only the line is written: update_routes_for_vni,
 * update_advertise_vrf_routes, bgp_evpn_install_routes,
 * bgp_evpn_vni_advertise_global, bgp_evpn_vrf_install_routes,
 * bgp_evpn_vrf_rt2_receive_apply,
 * bgp_evpn_handle_router_id_update, bgp_evpn_advertise_type5_route,
 * bgp_evpn_flood_control_change.
 *
 * Always run behind the line: bgp_evpn_withdraw_type5_route (it finds
 * nothing of RED in the EVPN table of the fixture, where a case may have
 * put a route of another VRF, and, held, records the prefix).
 *
 * Answers what the case chose, writes no line: evpn_bd_lookup,
 * bgp_model_evpn_ipvrf_has_subnet.
 */

#ifndef _TEST_BGP_COMMIT_HOLD_H
#define _TEST_BGP_COMMIT_HOLD_H

#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn_private.h"

extern void __wrap_bgp_session_hold(void);
extern void __wrap_bgp_session_release(void);
extern void __wrap_vpn_leak_hold_take(void);
extern void __wrap_vpn_leak_hold_release(void);

extern int __wrap_update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn);
extern int __real_update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn);
extern void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern void __real_update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern int __real_bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_vni_advertise_global(struct bgp *bgp, struct evpn_bd *vpn);
extern void __real_bgp_evpn_vni_advertise_global(struct bgp *bgp, struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __real_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __wrap_bgp_evpn_vrf_install_routes(struct bgp *bgp_vrf);
extern void __real_bgp_evpn_vrf_install_routes(struct bgp *bgp_vrf);
extern void __wrap_bgp_evpn_vrf_rt2_receive_apply(struct bgp *bgp_vrf);
extern void __real_bgp_evpn_vrf_rt2_receive_apply(struct bgp *bgp_vrf);
extern void __wrap_bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw);
extern void __real_bgp_evpn_handle_router_id_update(struct bgp *bgp, int withdraw);
extern struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni);
extern bool __wrap_bgp_model_evpn_ipvrf_has_subnet(const struct bgp *bgp_vrf,
						   const struct prefix *p);

extern void __wrap_bgp_evpn_export_type5_route(struct bgp *bgp, struct bgp_dest *dest,
					       struct bgp_path_info *pi, afi_t afi, safi_t safi);
extern void __wrap_bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf,
						  struct bgp_path_info *originator,
						  const struct prefix *p, struct attr *src_attr,
						  afi_t afi, safi_t safi, uint32_t addpath_id);
extern void __real_bgp_evpn_advertise_type5_route(struct bgp *bgp_vrf,
						  struct bgp_path_info *originator,
						  const struct prefix *p, struct attr *src_attr,
						  afi_t afi, safi_t safi, uint32_t addpath_id);
extern void __wrap_bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf,
						 const struct bgp_path_info *originator,
						 const struct prefix *p, afi_t afi, safi_t safi);
extern void __real_bgp_evpn_withdraw_type5_route(struct bgp *bgp_vrf,
						 const struct bgp_path_info *originator,
						 const struct prefix *p, afi_t afi, safi_t safi);

#endif /* _TEST_BGP_COMMIT_HOLD_H */
