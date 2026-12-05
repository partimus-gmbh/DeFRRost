// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the call probe of the VNI node (test_bgp_evpn_cli_vni.c).
 * Each is linked in place of the function of its name
 * (--wrap=NAME, the list is in tests/bgpd/subdir.am): while a command under
 * test runs it tells the frame its call (probe_note_call_args()).
 *
 * Never run, also not outside a command, so no route is withdrawn,
 * advertised, installed or uninstalled and nothing is sent to zebra:
 *   bgp_evpn_flood_control_change(bgp)              bgp
 *   bgp_evpn_handle_rd_change(bgp, vpn, withdraw)   bgp, a0 vpn, a1 withdraw
 *   bgp_evpn_install_routes(bgp, vpn)               bgp, a0 vpn (answers 0)
 *   bgp_evpn_uninstall_routes(bgp, vpn)             bgp, a0 vpn (answers 0)
 *   bgp_evpn_handle_export_rt_change(bgp, vpn)      bgp, a0 vpn (answers 0)
 *   bgp_zebra_advertise_subnet(bgp, advertise, vni) bgp, a0 advertise, a1 vni
 *                                                   (answers 0)
 * The real function runs behind the record, because it keeps the state of
 * the VNI and its tables sound:
 *   bgp_evpn_unmap_vni_from_its_rts(bgp, vpn)                  bgp, a0 vpn
 *   bgp_evpn_map_vni_to_its_rts(bgp, vpn)                      bgp, a0 vpn
 *   bgp_evpn_l2vni_regenerate_effective_import_rts(bgp, vpn)   bgp, a0 vpn
 *   bgp_evpn_l2vni_regenerate_effective_export_rts(bgp, vpn)   bgp, a0 vpn
 *   bgp_evpn_derive_auto_rd(bgp, vpn)                          bgp, a0 vpn
 *   bgp_evpn_new(bgp, vni, originator, tenant_vrf_id, mcast, svi)
 *                                bgp, a0 vni, a1 tenant_vrf_id, a2 svi
 *   bgp_evpn_free(bgp, vpn)                                    bgp, a0 vpn
 *
 * Not seen: a call inside bgp_evpn.c (a function of that file calling
 * another one of it is not redirected), and a call of a function that has
 * no stand-in.
 */

#ifndef _FRR_TEST_BGP_EVPN_CLI_VNI_H
#define _FRR_TEST_BGP_EVPN_CLI_VNI_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_private.h"

extern void __wrap_bgp_evpn_flood_control_change(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_rd_change(struct bgp *bgp, struct bgpevpn *vpn, int withdraw);
extern int __wrap_bgp_evpn_install_routes(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_evpn_uninstall_routes(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_evpn_handle_export_rt_change(struct bgp *bgp, struct bgpevpn *vpn);
extern int __wrap_bgp_zebra_advertise_subnet(struct bgp *bgp, int advertise, vni_t vni);

extern void __wrap_bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct bgpevpn *vpn);
extern void __real_bgp_evpn_unmap_vni_from_its_rts(struct bgp *bgp, struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct bgpevpn *vpn);
extern void __real_bgp_evpn_map_vni_to_its_rts(struct bgp *bgp, struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp,
								  struct bgpevpn *vpn);
extern void __real_bgp_evpn_l2vni_regenerate_effective_import_rts(struct bgp *bgp,
								  struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp,
								  struct bgpevpn *vpn);
extern void __real_bgp_evpn_l2vni_regenerate_effective_export_rts(struct bgp *bgp,
								  struct bgpevpn *vpn);
extern void __wrap_bgp_evpn_derive_auto_rd(struct bgp *bgp, struct bgpevpn *vpn);
extern void __real_bgp_evpn_derive_auto_rd(struct bgp *bgp, struct bgpevpn *vpn);
extern struct bgpevpn *__wrap_bgp_evpn_new(struct bgp *bgp, vni_t vni,
					   struct ipaddr *originator_ip, vrf_id_t tenant_vrf_id,
					   struct in_addr mcast_grp, ifindex_t svi_ifindex);
extern struct bgpevpn *__real_bgp_evpn_new(struct bgp *bgp, vni_t vni,
					   struct ipaddr *originator_ip, vrf_id_t tenant_vrf_id,
					   struct in_addr mcast_grp, ifindex_t svi_ifindex);
extern void __wrap_bgp_evpn_free(struct bgp *bgp, struct bgpevpn *vpn);
extern void __real_bgp_evpn_free(struct bgp *bgp, struct bgpevpn *vpn);

#endif /* _FRR_TEST_BGP_EVPN_CLI_VNI_H */
