// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area: route leaking between a VRF and the
 * VPN table, VRF to VRF import, SRv6 SIDs and the SRv6 locator.
 *
 * Three kinds of functions, none knows a vty:
 *
 * A rule (_rule) decides over the few typed facts it is given. It gets no
 * instance, so it serves the running state and a candidate configuration
 * alike. A rule about a change gets the previous value as an argument of
 * its own.
 *
 * A classic adapter (_check) is the check of one classic command: it
 * reads the facts from the running state and asks the rules in the order
 * the classic handler refused in.
 *
 * A setter (_set, _unset) changes the state and does the side effects.
 * The caller runs the check first and calls the setter only after
 * BGP_CFG_OK.
 *
 * A rule and an adapter may modify only the output of the caller
 * (struct bgp_cfg_out) and its backing storage.
 *
 * The "CLI:" line above a group is the command string of the DEFPY with
 * its $name bindings, search for it to get from a command to its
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
 * The SID allocation an object has configured, a fact for the rules. A
 * sound state holds at most one of the three. The rules look at each on
 * its own, as the classic handlers do.
 */
struct bgp_sid_state {
	bool sid_auto;
	/* 0: no index */
	uint32_t index;
	bool has_explicit;
	/* the explicit SID, when the state holds its value */
	struct in6_addr addr;
};

/* The SID of SRv6 unicast in one address family, a fact for the rules. */
struct bgp_srv6_unicast_sid_state {
	struct bgp_sid_state sid;
	/* behavior dt46 */
	bool dt46;
};

/*
 * Rules.
 *
 * The two families of leak commands exclude each other in one address
 * family of an instance: the commands between a VRF and the VPN table
 * ("rd vpn export", ...) are refused while the address family imports
 * from or exports to a VRF, and the VRF to VRF import ("import vrf ...")
 * is refused while it exports to or imports from the VPN table.
 */
extern enum bgp_cfg_result bgp_vpn_leak_rule(bool vrf_to_vrf_import, bool vrf_to_vrf_export,
					     struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_rule(bool vrf_to_vpn_export, bool vpn_to_vrf_import,
					       struct bgp_cfg_out *out);

/* The mode a removal names must be the configured one, old_per_nexthop. */
extern enum bgp_cfg_result bgp_vpn_label_export_mode_unset_rule(bool old_per_nexthop,
								bool per_nexthop,
								struct bgp_cfg_out *out);
/*
 * The label a removal names must be the configured one, old_label_auto or
 * old_label. A named label of 0 stands for "no label named".
 */
extern enum bgp_cfg_result bgp_vpn_label_export_unset_rule(bool old_label_auto,
							   mpls_label_t old_label, bool label_auto,
							   mpls_label_t label,
							   struct bgp_cfg_out *out);

/* A SID is not changed from the mode of old into another mode. */
extern enum bgp_cfg_result bgp_sid_alloc_mode_rule(const struct bgp_sid_alloc *sid,
						   const struct bgp_sid_state *old,
						   struct bgp_cfg_out *out);

/*
 * The three kinds of SID exclude each other. per_vrf_sid: the instance
 * has a per-VRF SID. per_af_sid and unicast_sid: a SID of that kind in
 * the address families named at the adapter. old: the SID of the kind and
 * place that is set. A SID that is set in the mode asked for is accepted
 * whatever its value, before the mode rule.
 */
extern enum bgp_cfg_result bgp_vpn_sid_export_set_rule(bool per_vrf_sid, bool unicast_sid,
						       const struct bgp_sid_alloc *sid,
						       const struct bgp_sid_state *old,
						       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_exclusion_rule(bool per_af_sid, bool unicast_sid,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_rule(bool per_af_sid, bool unicast_sid,
							       const struct bgp_sid_alloc *sid,
							       const struct bgp_sid_state *old,
							       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_srv6_unicast_sid_exclusion_rule(bool default_instance,
							       bool per_af_sid, bool per_vrf_sid,
							       struct bgp_cfg_out *out);
/*
 * old: the SID of the address family that is set. other: the SID of the
 * other address family, other_afi, which a DT46 SID must agree with.
 */
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_rule(
	bool default_instance, bool per_af_sid, bool per_vrf_sid, const struct bgp_sid_alloc *sid,
	bool dt46, const struct bgp_srv6_unicast_sid_state *old, afi_t other_afi,
	const struct bgp_srv6_unicast_sid_state *other, struct bgp_cfg_out *out);

/*
 * Classic adapters and setters.
 *
 * The leak rules over one address family of the running state. Every
 * adapter of a "vpn" command starts with the first one.
 */
extern enum bgp_cfg_result bgp_vpn_leak_cfg_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_cfg_check(const struct bgp *bgp, afi_t afi,
						    struct bgp_cfg_out *out);

/* CLI: [no] rd vpn export ASN:NN_OR_IP-ADDRESS:NN$rd_str */
extern enum bgp_cfg_result bgp_vpn_rd_export_set_check(const struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_rd_export_set(struct bgp *bgp, afi_t afi, const char *rd_str,
						 const struct prefix_rd *prd);
extern enum bgp_cfg_result bgp_vpn_rd_export_unset_check(const struct bgp *bgp, afi_t afi,
							 struct bgp_cfg_out *out);
/* rd_given: the command named an RD (which one is not looked at). */
extern enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi, bool rd_given);

/* CLI: [no$no] label vpn export allocation-mode <per-vrf$label_per_vrf|per-nexthop$label_per_nh> */
extern enum bgp_cfg_result bgp_vpn_label_export_mode_set_check(const struct bgp *bgp, afi_t afi,
							       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_label_export_mode_set(struct bgp *bgp, afi_t afi,
							 bool per_nexthop);
/* per_nexthop: the mode the command named, it must be the current one. */
extern enum bgp_cfg_result bgp_vpn_label_export_mode_unset_check(const struct bgp *bgp, afi_t afi,
								 bool per_nexthop,
								 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_label_export_mode_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] label vpn export <(0-1048575)$label_val|auto$label_auto> */
extern enum bgp_cfg_result bgp_vpn_label_export_set_check(const struct bgp *bgp, afi_t afi,
							  struct bgp_cfg_out *out);
/* label_auto: allocate the label, label is not looked at then. */
extern enum bgp_cfg_result bgp_vpn_label_export_set(struct bgp *bgp, afi_t afi, bool label_auto,
						    mpls_label_t label);
/*
 * label_auto and label: what the command named, to be compared with what
 * is configured. A label of 0 stands for "no label named" as well.
 */
extern enum bgp_cfg_result bgp_vpn_label_export_unset_check(const struct bgp *bgp, afi_t afi,
							    bool label_auto, mpls_label_t label,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_label_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] sid vpn export <(1-4294967295)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> */
extern enum bgp_cfg_result bgp_vpn_sid_export_set_check(const struct bgp *bgp, afi_t afi,
							const struct bgp_sid_alloc *sid,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_sid_export_set(struct bgp *bgp, afi_t afi,
						  const struct bgp_sid_alloc *sid);
extern enum bgp_cfg_result bgp_vpn_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
							  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_sid_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] sid vpn per-vrf export <(1-4294967295)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> */
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set_check(const struct bgp *bgp,
								const struct bgp_sid_alloc *sid,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_set(struct bgp *bgp,
							  const struct bgp_sid_alloc *sid);
/*
 * No adapter: the unset asks its rule after its state change and returns
 * BGP_CFG_STORED_REFUSED, with the rule's text, when the rule refuses. The
 * index and the two mode flags of the per-VRF SID are clear by then. The
 * routes are not taken back and exported again, and a second call finds no
 * SID to remove and returns BGP_CFG_OK without doing that either.
 */
extern enum bgp_cfg_result bgp_vpn_sid_per_vrf_export_unset(struct bgp *bgp,
							    struct bgp_cfg_out *out);

/* CLI: [no] sid export <(1-1048575)$sid_idx|auto$sid_auto|explicit$sid_explicit X:X::X:X$sid_value> [behavior dt46$behavior_dt46] [route-map RMAP$rmap_str] */
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_set_check(const struct bgp *bgp, afi_t afi,
								 const struct bgp_sid_alloc *sid,
								 bool dt46,
								 struct bgp_cfg_out *out);
/* rmap: NULL for none. */
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_set(struct bgp *bgp, afi_t afi,
							   const struct bgp_sid_alloc *sid,
							   bool dt46, const char *rmap);
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset_check(const struct bgp *bgp, afi_t afi,
								   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_srv6_unicast_sid_export_unset(struct bgp *bgp, afi_t afi);

/* CLI: [no] nexthop vpn export [<A.B.C.D|X:X::X:X>$nexthop_su] */
extern enum bgp_cfg_result bgp_vpn_nexthop_export_set_check(const struct bgp *bgp, afi_t afi,
							    struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_set(struct bgp *bgp, afi_t afi,
						      const struct prefix *nexthop);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_unset_check(const struct bgp *bgp, afi_t afi,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_nexthop_export_unset(struct bgp *bgp, afi_t afi);

#endif /* _FRR_BGP_VPN_CFG_H */
