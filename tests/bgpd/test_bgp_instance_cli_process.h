// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The stand-ins of test_bgp_instance_cli_process.c (see test_bgp_instance_cli.h
 * for the frame and for what --wrap does). A stand-in has its two
 * prototypes here, __wrap_NAME and __real_NAME, and its option in the list
 * test_bgp_instance_cli_wraps_process of tests/bgpd/subdir.am.
 */

#ifndef _FRR_TEST_BGP_INSTANCE_CLI_PROCESS_H
#define _FRR_TEST_BGP_INSTANCE_CLI_PROCESS_H

#include "if.h"
#include "ipaddr.h"
#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"

extern int __wrap_bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
					   struct ipaddr *ip, uint8_t flags, uint8_t arp_nd,
					   uint32_t seq, esi_t *esi);
extern int __real_bgp_evpn_local_macip_add(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
					   struct ipaddr *ip, uint8_t flags, uint8_t arp_nd,
					   uint32_t seq, esi_t *esi);
extern int __wrap_bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
					   struct ipaddr *ip, int state);
extern int __real_bgp_evpn_local_macip_del(struct bgp *bgp, vni_t vni, struct ethaddr *mac,
					   struct ipaddr *ip, int state);
extern void __wrap_bgp_option_norib_set_runtime(void);
extern void __real_bgp_option_norib_set_runtime(void);
extern void __wrap_bgp_option_norib_unset_runtime(void);
extern void __real_bgp_option_norib_unset_runtime(void);
extern void __wrap_bgp_nht_ifp_up(struct interface *ifp);
extern void __real_bgp_nht_ifp_up(struct interface *ifp);

#endif /* _FRR_TEST_BGP_INSTANCE_CLI_PROCESS_H */
