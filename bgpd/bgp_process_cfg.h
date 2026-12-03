// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of what is not of one BGP instance: the options of
 * the process (`bm`), the commands that are given outside `router bgp` and
 * act on every instance, and the BGP knobs of an interface. No function
 * here knows a vty.
 *
 * A setter does the state change and every side effect of its command, in
 * the order of the classic CLI handler, and returns BGP_CFG_OK unless its
 * comment says otherwise. A setter that walks the instances says in which
 * order and what it does for each. The comment above each group is the
 * command string of its handler in bgp_vty.c.
 */

#ifndef _FRR_BGP_PROCESS_CFG_H
#define _FRR_BGP_PROCESS_CFG_H

#include "prefix.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_cfg.h"

/*
 * Options of the process and the BGP knobs of an interface.
 */

/* CLI: "bgp local-mac vni " CMD_VNI_RANGE " mac WORD seq (0-4294967295)" */
/* CLI: "no bgp local-mac vni " CMD_VNI_RANGE " mac WORD" */
/*
 * Both commands work on the default instance of the process, which their
 * caller looks up (bgp_get_default()).
 *
 * usable: the process has a default instance and it is not hidden.
 */
extern enum bgp_cfg_result bgp_default_instance_rule(bool usable, struct bgp_cfg_out *out);
/* bgp: the default instance of the process, NULL: it has none. */
extern enum bgp_cfg_result bgp_process_local_mac_check(const struct bgp *bgp,
						       struct bgp_cfg_out *out);
/*
 * bgp: the default instance, for which the check answered BGP_CFG_OK.
 *
 * The setter calls bgp_evpn_local_macip_add() for the instance with the
 * VNI, the MAC address, no IP address, no flags, the sequence number and
 * the ESI of all zero. A negative answer of that call adds a text and is
 * BGP_CFG_WARNED. The setter stores nothing of its own, on no path.
 */
extern enum bgp_cfg_result bgp_process_local_mac_set(struct bgp *bgp, vni_t vni, struct ethaddr mac,
						     uint32_t seq, struct bgp_cfg_out *out);
/*
 * The same with bgp_evpn_local_macip_del(), for the VNI, the MAC address,
 * no IP address and the state ZEBRA_NEIGH_ACTIVE.
 */
extern enum bgp_cfg_result bgp_process_local_mac_unset(struct bgp *bgp, vni_t vni,
						       struct ethaddr mac, struct bgp_cfg_out *out);

/*
 * Graceful restart and graceful shutdown as given outside an instance:
 * they write the state of the process and then walk every instance. The
 * forms of one instance are in bgp_instance_cfg.h.
 */

/*
 * Update delay and the router advertisements for IPv6 as given outside an
 * instance: they write the state of the process and then walk every
 * instance. The forms of one instance are in bgp_instance_cfg.h.
 */

/* CLI: bgp update-delay (0-3600)$delay [(1-3600)$wait] */
/*
 * Everywhere below establish_wait is the wait that is stored: a caller
 * whose command names none passes the update delay itself.
 */
/*
 * Rule about one instance: the process takes its first update delay only
 * while no instance has one of its own.
 * global_update_delay: the update delay of the process, 0 for none.
 * instance_update_delay: the one of the instance, 0 for none.
 * vrf_name: how the text names the instance.
 * BGP_CFG_WARNED with a line about the instance, else BGP_CFG_OK.
 */
extern enum bgp_cfg_result bgp_global_update_delay_instance_rule(uint16_t global_update_delay,
								 uint16_t instance_update_delay,
								 const char *vrf_name,
								 struct bgp_cfg_out *out);
/*
 * Rule: the command is not taken when the rule above warned about an
 * instance (instance_conflict), and that is asked before the establish
 * wait (bgp_update_delay_wait_rule() of bgp_instance_cfg.h).
 */
extern enum bgp_cfg_result bgp_global_update_delay_set_rule(bool instance_conflict,
							    uint16_t update_delay,
							    uint16_t establish_wait,
							    struct bgp_cfg_out *out);
/*
 * The check of the classic command. Only while the process has no update
 * delay it walks the instances in the order of their list and asks the
 * first rule for each, whatever the rule said for the one before, so out
 * gets a line for every instance with an update delay of its own. Then it
 * asks the second rule. A view is named by its name, as a VRF is.
 */
extern enum bgp_cfg_result bgp_global_update_delay_set_check(uint16_t update_delay,
							     uint16_t establish_wait,
							     struct bgp_cfg_out *out);
/*
 * Stores both values in the process and then in every instance, in the
 * order of the list of instances. Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_update_delay_set(uint16_t update_delay,
						       uint16_t establish_wait);

/* CLI: no bgp update-delay [(0-3600) [(1-3600)]] */
/*
 * Stores BGP_UPDATE_DELAY_DEFAULT for both values in the process and then
 * in every instance, also in an instance that has an update delay of its
 * own. The numbers of the command are not looked at. Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_update_delay_unset(void);

/* CLI: [no] bgp ipv6-auto-ra */
/*
 * The router advertisements for IPv6 as given outside an instance: the
 * removal sets BM_FLAG_IPV6_NO_AUTO_RA of the process and then
 * BGP_FLAG_IPV6_NO_AUTO_RA of every instance, the set form clears them,
 * also in an instance that got its flag from the form of one instance
 * (bgp_instance_cfg.h). Nothing is called.
 */
extern enum bgp_cfg_result bgp_global_ipv6_auto_ra_set(void);
extern enum bgp_cfg_result bgp_global_ipv6_auto_ra_unset(void);

#endif /* _FRR_BGP_PROCESS_CFG_H */
