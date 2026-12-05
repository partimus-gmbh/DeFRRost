// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-in of test_bgp_cfg_stored.c. The linker option --wrap=NAME
 * sends every call of NAME from another object file to __wrap_NAME.
 */

#ifndef _FRR_TEST_BGP_CFG_STORED_H
#define _FRR_TEST_BGP_CFG_STORED_H

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

extern int __wrap_bgp_zebra_stale_timer_update(struct bgp *bgp);

/*
 * The frame for the cases of further groups of setters, each in a file of
 * its own (test_bgp_cfg_stored_<group>.c): a setter that stores and then
 * reports a refusal or a failed later step gets its direct case there, in
 * the commit that adds the setter.
 *
 * stored_begin() starts a case and gives it an instance that is nothing
 * but a zeroed structure: the case sets the fields it needs by hand.
 * stored_due() compares a value, stored_text_due() the one text of an
 * output (NULL: none), stored_end() prints "<name>: OK" or the lines of
 * what was not as due. A stand-in that a group needs has its option in the
 * list of that group in tests/bgpd/subdir.am
 * (test_bgp_cfg_stored_wraps_<group>).
 */
extern struct bgp *stored_begin(const char *name);
extern void stored_due(const char *what, uint64_t got, uint64_t want);
extern void stored_text_due(const struct bgp_cfg_out *out, const char *want);
extern void stored_end(void);

extern void cfg_stored_cases_instance_graceful(void);
extern void cfg_stored_cases_instance_timers(void);
extern void cfg_stored_cases_instance_process(void);
extern void cfg_stored_cases_instance_lifecycle(void);
/* the groups of the neighbor area */
extern void cfg_stored_cases_neighbor_flags(void);
extern void cfg_stored_cases_neighbor_transport(void);
extern void cfg_stored_cases_neighbor_lifecycle(void);
extern void cfg_stored_cases_neighbor_graceful(void);
/* the groups of the address-family commands */
extern void cfg_stored_cases_af_flags(void);
extern void cfg_stored_cases_af_filters(void);
extern void cfg_stored_cases_af_activation(void);
extern void cfg_stored_cases_af_networks(void);
extern void cfg_stored_cases_af_redistribute(void);
extern void cfg_stored_cases_evpn_ipvrf(void);
/* the stand-ins of test_bgp_cfg_stored_evpn_ipvrf.c */
struct bgp_evpn_cfgd_rt_slu_head;
extern void
__wrap_bgp_evpn_configure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_configure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						   struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_unconfigure_import_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);
extern void
__wrap_bgp_evpn_unconfigure_export_rts_for_vrf_batch(struct bgp *bgp_vrf,
						     struct bgp_evpn_cfgd_rt_slu_head *cfgd_rts);

#endif /* _FRR_TEST_BGP_CFG_STORED_H */
