// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of the call probe of the EVPN area
 * (test_bgp_evpn_cli_ipvrf.c). Each is linked in place of the function of its
 * name (--wrap=NAME, the list is in tests/bgpd/subdir.am). While a command
 * under test runs it tells the frame its call (probe_note_call_args()).
 *
 * What each hands the frame: the instance (bgp) and the arguments a0, a1,
 * a2 of the log, see probe_logged(), and whether the function itself runs
 * behind the record (always, also outside a command) or never:
 *   bgp_set_evpn(bgp)                               bgp; runs
 *   bgp_zebra_advertise_all_vni(bgp, advertise)     bgp, a0 advertise; never
 *   bgp_evpn_cleanup_on_disable(bgp)                bgp; never
 *   bgp_evpn_handle_vrf_rd_change(bgp, withdraw)    bgp, a0 withdraw; never
 *   bgp_evpn_derive_auto_rd_for_vrf(bgp)            bgp; runs
 *   bgp_evpn_configure_import_rts_for_vrf_batch(bgp, list),
 *   bgp_evpn_configure_export_rts_for_vrf_batch(bgp, list),
 *   bgp_evpn_unconfigure_import_rts_for_vrf_batch(bgp, list),
 *   bgp_evpn_unconfigure_export_rts_for_vrf_batch(bgp, list)
 *                                                   bgp, a0 the number of
 *                                                   route-targets of list;
 *                                                   runs
 *   bgp_evpn_configure_import_auto_rt_for_vrf(bgp, autort),
 *   bgp_evpn_configure_export_auto_rt_for_vrf(bgp, autort)
 *                                                   bgp, a0 autort; runs
 *   bgp_evpn_unconfigure_import_auto_rt_for_vrf(bgp),
 *   bgp_evpn_unconfigure_export_auto_rt_for_vrf(bgp) bgp; runs
 *   bgp_evpn_handle_autort_change(bgp)              bgp; never
 *   bgp_evpn_local_es_add(bgp, esi, ip, oper_up, df_pref, bypass)
 *                                                   bgp, a0 oper_up, a1
 *                                                   df_pref, a2 bypass; the
 *                                                   program keeps a copy of
 *                                                   esi and ip; never
 *   bgp_evpn_local_es_del(bgp, esi)                 bgp; copy of esi; never
 *   bgp_evpn_local_es_evi_add(bgp, esi, vni),
 *   bgp_evpn_local_es_evi_del(bgp, esi, vni)        bgp, a0 vni; copy of
 *                                                   esi; never
 * The four functions of an ES answer what the case chose
 * (ipvrf_es_answers(), 0 or -1).
 *
 * Not seen: a call of a function without a stand-in, a call inside
 * bgp_evpn.c, bgp_evpn_mh.c, bgpd.c or bgp_zebra.c of a function of the
 * same file, and what the functions that do not run would have done.
 */

#ifndef _FRR_TEST_BGP_EVPN_CLI_IPVRF_H
#define _FRR_TEST_BGP_EVPN_CLI_IPVRF_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"

extern void __wrap_bgp_set_evpn(struct bgp *bgp);
extern void __real_bgp_set_evpn(struct bgp *bgp);
extern int __wrap_bgp_zebra_advertise_all_vni(struct bgp *bgp, int advertise);
extern void __wrap_bgp_evpn_cleanup_on_disable(struct bgp *bgp);
extern void __wrap_bgp_evpn_handle_vrf_rd_change(struct bgp *bgp_vrf, int withdraw);
extern void __wrap_bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp);
extern void __real_bgp_evpn_derive_auto_rd_for_vrf(struct bgp *bgp);
extern void
__wrap_bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__real_bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__real_bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__real_bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__real_bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void __wrap_bgp_evpn_configure_import_auto_rt_for_vrf(struct bgp *bgp_vrf,
							     enum bgp_evpn_autort_cfgd autort);
extern void __real_bgp_evpn_configure_import_auto_rt_for_vrf(struct bgp *bgp_vrf,
							     enum bgp_evpn_autort_cfgd autort);
extern void __wrap_bgp_evpn_configure_export_auto_rt_for_vrf(struct bgp *bgp_vrf,
							     enum bgp_evpn_autort_cfgd autort);
extern void __real_bgp_evpn_configure_export_auto_rt_for_vrf(struct bgp *bgp_vrf,
							     enum bgp_evpn_autort_cfgd autort);
extern void __wrap_bgp_evpn_unconfigure_import_auto_rt_for_vrf(struct bgp *bgp_vrf);
extern void __real_bgp_evpn_unconfigure_import_auto_rt_for_vrf(struct bgp *bgp_vrf);
extern void __wrap_bgp_evpn_unconfigure_export_auto_rt_for_vrf(struct bgp *bgp_vrf);
extern void __real_bgp_evpn_unconfigure_export_auto_rt_for_vrf(struct bgp *bgp_vrf);
extern void __wrap_bgp_evpn_handle_autort_change(struct bgp *bgp);
extern int __wrap_bgp_evpn_local_es_add(struct bgp *bgp, esi_t *esi, struct ipaddr originator_ip,
					bool oper_up, uint16_t df_pref, bool bypass);
extern int __wrap_bgp_evpn_local_es_del(struct bgp *bgp, esi_t *esi);
extern int __wrap_bgp_evpn_local_es_evi_add(struct bgp *bgp, esi_t *esi, vni_t vni);
extern int __wrap_bgp_evpn_local_es_evi_del(struct bgp *bgp, esi_t *esi, vni_t vni);

#endif /* _FRR_TEST_BGP_EVPN_CLI_IPVRF_H */
