// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of the EVPN primitives
 * (test_bgp_evpn_policy.c). Each is linked in place of the
 * function of its name (--wrap=NAME, the list is in tests/bgpd/subdir.am):
 * while a command under test runs it counts its call and tells the frame
 * (probe_note_call()).
 *
 * Never run, so no route is withdrawn, advertised, installed or
 * uninstalled and nothing is sent to zebra:
 *   bgp_evpn_handle_rd_change (counted apart for withdraw and advertise),
 *   bgp_evpn_install_routes, bgp_evpn_uninstall_routes,
 *   bgp_evpn_handle_export_rt_change, bgp_evpn_flood_control_change,
 *   bgp_zebra_advertise_subnet, bgp_evpn_handle_vrf_rd_change (withdraw
 *   and advertise apart), update_advertise_vrf_routes,
 *   update_routes_for_vni, bgp_zebra_dup_addr_detection,
 *   bgp_evpn_switch_ead_evi_rx, bgp_evpn_switch_ead_evi_tx,
 *   bgp_zebra_advertise_all_vni, bgp_evpn_cleanup_on_disable,
 *   bgp_evpn_handle_global_macvrf_soo_change.
 * The real function runs behind the count (it writes the setting):
 *   bgp_evpn_mh_use_l3nhg_change, bgp_evpn_mh_evi_per_es_frag_change.
 *
 * Not seen: a call inside the file of the function (bgp_evpn.c calling a
 * function of bgp_evpn.c is not redirected).
 */

#ifndef _FRR_TEST_BGP_EVPN_POLICY_H
#define _FRR_TEST_BGP_EVPN_POLICY_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"

struct ecommunity;

extern void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct bgpevpn *vpn, int withdraw);
extern int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_evpn_uninstall_routes(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp);
extern int __wrap_bgp_zebra_advertise_subnet(struct bgp *bgp, int advertise, vni_t vni);
extern void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw);
extern void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern int __wrap_update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_zebra_dup_addr_detection(struct bgp *bgp);
extern void __wrap_bgp_evpn_switch_ead_evi_rx(void);
extern void __wrap_bgp_evpn_switch_ead_evi_tx(void);
extern int __wrap_bgp_zebra_advertise_all_vni(struct bgp *bgp, int advertise);
extern void __wrap_bgp_evpn_cleanup_on_disable(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
							    struct ecommunity *new_soo);
extern void __wrap_bgp_evpn_mh_use_l3nhg_change(bool use);
extern void __real_bgp_evpn_mh_use_l3nhg_change(bool use);
extern void __wrap_bgp_evpn_mh_evi_per_es_frag_change(uint32_t limit);
extern void __real_bgp_evpn_mh_evi_per_es_frag_change(uint32_t limit);

/*
 * Counted apart, not told to the frame (the totals of the cases above stay
 * as they are), the real function runs behind the count:
 *   bgp_evpn_lookup_vni.
 */
extern struct bgpevpn *__wrap_bgp_evpn_lookup_vni(struct bgp *bgp, vni_t vni);
extern struct bgpevpn *__real_bgp_evpn_lookup_vni(struct bgp *bgp, vni_t vni);

#endif /* _FRR_TEST_BGP_EVPN_POLICY_H */
