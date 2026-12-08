// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the call probe of the l2vpn evpn node of an instance
 * (test_bgp_evpn_cli_instance.c). Each is linked in place of the
 * function of its name (--wrap=NAME, the list is in tests/bgpd/subdir.am).
 * While a command under test runs it tells the frame its call
 * (probe_note_call_args()). Outside of a command the function itself runs
 * (__real_NAME), so the fixture's commands and the end of the process are
 * those of bgpd.
 *
 * What each stand-in does while a command runs, and what it hands the
 * frame (the instance bgp and the arguments a0, a1, a2, a3 of the log, see
 * probe_logged()). The function itself does NOT run, except where named:
 *   bgp_evpn_flood_control_change(bgp)          bgp
 *   bgp_evpn_handle_autort_change(bgp)          bgp
 *   bgp_evpn_install_uninstall_default_route(bgp_vrf, afi, safi, originator, add)
 *                                               bgp_vrf, a0 afi, a1 safi,
 *                                               a2 originator, a3 add
 *   bgp_evpn_type5_unsourced_withdraw(bgp_vrf, p)
 *                                               bgp_vrf, a0 the afi of p's
 *                                               family, a1 p's length
 *   bgp_zebra_dup_addr_detection(bgp)           bgp, answers 0
 *   bgp_evpn_handle_global_macvrf_soo_change(bgp, soo)
 *                                               bgp, a0 whether soo is not
 *                                               NULL. The program keeps a
 *                                               copy of soo and frees soo,
 *                                               which the function owns
 *   bgp_evpn_withdraw_type5_routes(bgp, afi, safi)   bgp, a0 afi, a1 safi
 *   bgp_evpn_advertise_type5_routes(bgp, afi, safi)  bgp, a0 afi, a1 safi
 *   bgp_evpn_withdraw_imported_type5_leaked_routes(bgp, afi)  bgp, a0 afi
 *   bgp_addpath_type_changed(bgp)               bgp
 *   bgp_evpn_switch_ead_evi_rx(), _tx()         no instance (NULL)
 *   bgp_evpn_handle_resolve_overlay_index_set(bucket, arg), _unset()
 *                                               no instance, a0 the VNI of
 *                                               the bucket (struct bgpevpn *)
 *   bgp_evpn_derive_pip(bgp_vrf)                bgp_vrf, then derives
 *   update_advertise_vrf_routes(bgp_vrf)        bgp_vrf
 *   update_routes_for_vni(bgp, vpn)             bgp, a0 vpn, answers 0
 *   bgp_evpn_mh_config_ead_export_rt(bgp, ecom, del)
 *                                               bgp, a0 del, a1 the number of
 *                                               export route-targets of the
 *                                               process at the call; the
 *                                               function itself runs behind
 *                                               the record
 *
 * Not seen: a call of a function that has no stand-in (the route-map
 * counters of advertise, route_map_lookup_by_name()), and anything inside
 * the functions above.
 */

#ifndef _FRR_TEST_BGP_EVPN_CLI_INSTANCE_H
#define _FRR_TEST_BGP_EVPN_CLI_INSTANCE_H

#include "bgpd/bgpd.h"

struct bgp_path_info;
struct ecommunity;
struct hash_bucket;
struct bgpevpn;
struct prefix;

extern void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __real_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_autort_change(struct bgp *bgp);
extern void __real_bgp_evpn_handle_autort_change(struct bgp *bgp);
extern void __wrap_bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi,
							    safi_t safi,
							    struct bgp_path_info *originator,
							    bool add);
extern void __real_bgp_evpn_install_uninstall_default_route(struct bgp *bgp_vrf, afi_t afi,
							    safi_t safi,
							    struct bgp_path_info *originator,
							    bool add);
extern void __wrap_bgp_evpn_type5_unsourced_withdraw(struct bgp *bgp_vrf, const struct prefix *p);
extern void __real_bgp_evpn_type5_unsourced_withdraw(struct bgp *bgp_vrf, const struct prefix *p);
extern int __wrap_bgp_zebra_dup_addr_detection(struct bgp *bgp);
extern int __real_bgp_zebra_dup_addr_detection(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
							    struct ecommunity *new_soo);
extern void __real_bgp_evpn_handle_global_macvrf_soo_change(struct bgp *bgp,
							    struct ecommunity *new_soo);
extern void __wrap_bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi);
extern void __real_bgp_evpn_withdraw_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi);
extern void __wrap_bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi);
extern void __real_bgp_evpn_advertise_type5_routes(struct bgp *bgp_vrf, afi_t afi, safi_t safi);
extern void __wrap_bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi);
extern void __real_bgp_evpn_withdraw_imported_type5_leaked_routes(struct bgp *bgp_vrf, afi_t afi);
extern void __wrap_bgp_addpath_type_changed(struct bgp *bgp);
extern void __real_bgp_addpath_type_changed(struct bgp *bgp);
extern void __wrap_bgp_evpn_switch_ead_evi_rx(void);
extern void __real_bgp_evpn_switch_ead_evi_rx(void);
extern void __wrap_bgp_evpn_switch_ead_evi_tx(void);
extern void __real_bgp_evpn_switch_ead_evi_tx(void);
extern void __wrap_bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket, void *arg);
extern void __real_bgp_evpn_handle_resolve_overlay_index_set(struct hash_bucket *bucket, void *arg);
extern void __wrap_bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket,
							       void *arg);
extern void __real_bgp_evpn_handle_resolve_overlay_index_unset(struct hash_bucket *bucket,
							       void *arg);
extern bool __wrap_bgp_evpn_derive_pip(struct bgp *bgp_vrf);
extern bool __real_bgp_evpn_derive_pip(struct bgp *bgp_vrf);
extern void __wrap_update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern void __real_update_advertise_vrf_routes(struct bgp *bgp_vrf);
extern int __wrap_update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn);
extern int __real_update_routes_for_vni(struct bgp *bgp, struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_mh_config_ead_export_rt(struct bgp *bgp, struct ecommunity *ecomcfg,
						    bool del);
extern void __real_bgp_evpn_mh_config_ead_export_rt(struct bgp *bgp, struct ecommunity *ecomcfg,
						    bool del);

#endif /* _FRR_TEST_BGP_EVPN_CLI_INSTANCE_H */
