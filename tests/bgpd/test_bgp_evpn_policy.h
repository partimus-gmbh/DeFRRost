// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the unit program of the EVPN primitives
 * (test_bgp_evpn_policy.c). Each is linked in place of the
 * function of its name (--wrap=NAME, the list is in tests/bgpd/subdir.am):
 * while a commit or a command under test runs it counts its call and tells the frame
 * (probe_note_call()).
 *
 * Never run, so no route is withdrawn, advertised, installed or
 * uninstalled:
 *   bgp_evpn_handle_rd_change (counted apart for withdraw and advertise),
 *   bgp_evpn_install_routes,
 *   bgp_evpn_handle_export_rt_change, bgp_evpn_flood_control_change,
 *   bgp_evpn_handle_vrf_rd_change (withdraw and advertise apart),
 *   bgp_evpn_type5_vrf_pass, update_routes_for_vni,
 *   bgp_evpn_switch_ead_evi_rx, bgp_evpn_switch_ead_evi_tx,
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

extern void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct evpn_bd *vpn, int withdraw);
extern int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct evpn_bd *vpn);
extern int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw);
extern void __wrap_bgp_evpn_type5_vrf_pass(struct bgp *bgp_vrf);
extern int __wrap_update_routes_for_vni(struct bgp *bgp, struct evpn_bd *vpn);
extern void __wrap_bgp_evpn_switch_ead_evi_rx(struct bgp *bgp);
extern void __wrap_bgp_evpn_switch_ead_evi_tx(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
							    struct ecommunity *new_soo);
extern void __wrap_bgp_evpn_mh_use_l3nhg_change(struct bgp_evpn_attachment *att, bool use);
extern void __real_bgp_evpn_mh_use_l3nhg_change(struct bgp_evpn_attachment *att, bool use);
extern void __wrap_bgp_evpn_mh_evi_per_es_frag_change(struct bgp_evpn_attachment *att,
						      uint32_t limit);
extern void __real_bgp_evpn_mh_evi_per_es_frag_change(struct bgp_evpn_attachment *att,
						      uint32_t limit);

/* Neither counted nor told to the frame, the real function runs: evpn_bd_lookup. */
extern struct evpn_bd *__wrap_evpn_bd_lookup(struct bgp *bgp, vni_t vni);
extern struct evpn_bd *__real_evpn_bd_lookup(struct bgp *bgp, vni_t vni);

#endif /* _FRR_TEST_BGP_EVPN_POLICY_H */
