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

/* CLI: [no$no] label vpn export allocation-mode <per-vrf$label_per_vrf|per-nexthop$label_per_nh> */
extern enum bgp_cfg_result bgp_vpn_label_export_mode_set_check(const struct bgp *bgp, afi_t afi,
							       char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_label_export_mode_set(struct bgp *bgp, afi_t afi,
							 bool per_nexthop);
/* per_nexthop: the mode the command named, it must be the current one. */
extern enum bgp_cfg_result bgp_vpn_label_export_mode_unset_check(const struct bgp *bgp, afi_t afi,
								 bool per_nexthop, char *msg,
								 size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_label_export_mode_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] label vpn export <(0-1048575)$label_val|auto$label_auto> */
extern enum bgp_cfg_result bgp_vpn_label_export_set_check(const struct bgp *bgp, afi_t afi,
							  char *msg, size_t msg_len);
/* label_auto: allocate the label, label is not looked at then. */
extern enum bgp_cfg_result bgp_vpn_label_export_set(struct bgp *bgp, afi_t afi, bool label_auto,
						    mpls_label_t label);
/*
 * label_auto and label: what the command named, to be compared with what
 * is configured. A label of 0 stands for "no label named" as well.
 */
extern enum bgp_cfg_result bgp_vpn_label_export_unset_check(const struct bgp *bgp, afi_t afi,
							    bool label_auto, mpls_label_t label,
							    char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_label_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] sid vpn export <(1-4294967295)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> */
extern enum bgp_cfg_result bgp_vpn_sid_export_set_check(const struct bgp *bgp, afi_t afi,
							const struct bgp_sid_alloc *sid, char *msg,
							size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_sid_export_set(struct bgp *bgp, afi_t afi,
						  const struct bgp_sid_alloc *sid);
extern enum bgp_cfg_result bgp_vpn_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
							  char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_sid_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] sid vpn per-vrf export <(1-4294967295)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> */
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_check(const struct bgp *bgp,
								const struct bgp_sid_alloc *sid,
								char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set(struct bgp *bgp,
							  const struct bgp_sid_alloc *sid);
/* No check: the refusals of the unset come after its state change. */
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_unset(struct bgp *bgp, char *msg,
							    size_t msg_len);

/* CLI: [no] sid export <(1-1048575)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> [behavior dt46$behavior_dt46] [route-map RMAP$rmap_str] */
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_check(const struct bgp *bgp, afi_t afi,
								 const struct bgp_sid_alloc *sid,
								 bool dt46, char *msg,
								 size_t msg_len);
/* rmap: NULL for none. */
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_set(struct bgp *bgp, afi_t afi,
							   const struct bgp_sid_alloc *sid,
							   bool dt46, const char *rmap);
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
								   char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] nexthop vpn export [<A.B.C.D|X:X::X:X>$nexthop_su] */
extern enum bgp_cfg_result bgp_vpn_nexthop_export_set_check(const struct bgp *bgp, afi_t afi,
							    char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_set(struct bgp *bgp, afi_t afi,
						      const struct prefix *nexthop);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_unset_check(const struct bgp *bgp, afi_t afi,
							      char *msg, size_t msg_len);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_unset(struct bgp *bgp, afi_t afi);

#endif /* _FRR_BGP_VPN_CFG_H */
