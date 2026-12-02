// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area: route leaking between a VRF and the
 * VPN table, VRF to VRF import, SRv6 SIDs and the SRv6 locator.
 *
 * Each command has a set and an unset entry point, and each entry point
 * that can be refused has a check of the same name with _check appended.
 * A check changes nothing. The caller runs the check first and calls the
 * setter only after BGP_CFG_OK. The "CLI:" line above a group is the
 * classic command string, search for it to get from a command to its
 * functions.
 */

#ifndef _FRR_BGP_VPN_CFG_H
#define _FRR_BGP_VPN_CFG_H

#include "prefix.h"
#include "mpls.h"

#include "bgpd/bgp_cfg.h"
#include "bgpd/bgpd.h"

struct ecommunity;

/* How an SRv6 SID is chosen: "auto", an index, or an explicit address. */
enum bgp_sid_alloc_mode {
	BGP_SID_ALLOC_AUTO,
	BGP_SID_ALLOC_INDEX,
	BGP_SID_ALLOC_EXPLICIT,
};

struct bgp_sid_alloc {
	enum bgp_sid_alloc_mode mode;
	/* BGP_SID_ALLOC_INDEX, never 0 */
	uint32_t index;
	/* BGP_SID_ALLOC_EXPLICIT */
	struct in6_addr addr;
};

/*
 * The two families of leak commands exclude each other in one address
 * family of an instance: the commands between a VRF and the VPN table
 * ("rd vpn export", ...) and the VRF to VRF import ("import vrf ...").
 * Every check below starts with one of these two.
 */
extern enum bgp_cfg_result bgp_vpn_leak_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
						  size_t msg_len);
extern enum bgp_cfg_result bgp_vrf_import_cfg_check(const struct bgp *bgp, afi_t afi, char *msg,
						    size_t msg_len);

/* CLI: [no] rd vpn export ASN:NN_OR_IP-ADDRESS:NN */
extern enum bgp_cfg_result bgp_vpn_rd_export_set_check(const struct bgp *bgp, afi_t afi, char *msg,
						       size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_rd_export_set(struct bgp *bgp, afi_t afi, const char *rd_str,
						 const struct prefix_rd *prd);
extern enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi,
							 char *msg, size_t msg_len);
/* rd_given: the command named an RD (which one is not looked at). */
extern enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi, bool rd_given);

#endif /* _FRR_BGP_VPN_CFG_H */
