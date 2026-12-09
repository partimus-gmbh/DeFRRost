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

/*
 * Only a VRF instance and the default instance import from and export to
 * the VPN table: vrf_or_default is false for a view.
 */
extern enum bgp_cfg_result bgp_vpn_imexport_instance_rule(bool vrf_or_default,
							  struct bgp_cfg_out *out);

/*
 * An instance imports no VRF into itself. self: the name names the
 * instance (the default instance and the name of the default VRF, or the
 * instance's own name). remove: the command takes an import away (the
 * text says "unimport"). name: the name the command gave, for the text.
 * The refusal is CMD_WARNING in the classic CLI: BGP_CFG_WARNED.
 */
extern enum bgp_cfg_result bgp_vrf_import_self_rule(bool self, bool remove, const char *name,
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
 * The leak transition of one address family (unicast) of an instance, for
 * both modes: a classic setter reads the policy (bgp_vpn_policy_get()),
 * changes one field and applies it; the model applies the policy its tree
 * describes.
 *
 * The policy as a value. The pointers are borrowed: from the instance
 * after bgp_vpn_policy_get() (valid until the next write of the policy),
 * else the caller's. The apply copies what it keeps.
 *
 * TOVPN (to the VPN table): export_vpn (`export vpn`), rd_pretty and rd
 * (NULL: no configured RD; a VRF-to-VRF source's automatic RD has none
 * and is left as it is), rt[TOVPN], label_auto or label (MPLS_LABEL_NONE:
 * none), label_per_nexthop, nexthop_set and nexthop, rmap_name[TOVPN].
 * FROMVPN: import_vpn (`import vpn`), vrf_import (the import from VRFs,
 * BGP_CONFIG_VRF_TO_VRF_IMPORT), rt[FROMVPN], rmap_name[FROMVPN]. The
 * lists of VRF-to-VRF leaking (import_vrf, export_vrf) are not part of
 * it: vrf_import_from_vrf() and vrf_unimport_from_vrf() keep them.
 */
struct bgp_vpn_policy_want {
	bool export_vpn;
	const char *rd_pretty;
	struct prefix_rd rd;
	const struct ecommunity *rt[BGP_VPN_POLICY_DIR_MAX];
	bool label_auto;
	mpls_label_t label;
	bool label_per_nexthop;
	bool nexthop_set;
	struct prefix nexthop;
	const char *rmap_name[BGP_VPN_POLICY_DIR_MAX];
	bool import_vpn;
	bool vrf_import;
};

extern void bgp_vpn_policy_get(const struct bgp *bgp, afi_t afi, struct bgp_vpn_policy_want *want);
/*
 * The transition to want. Equality is decided first, field by field (an
 * RD by its eight bytes: another spelling of the same RD only
 * replaces the text the configuration prints; route-targets as sets in
 * order, a label by its mode and, when manual, its number, a route-map by
 * its name): an equal policy changes and calls nothing, and 0 is
 * returned. A changed RD has the accept-own paths of the old and the new
 * RD decided again in every importer, bgp included (vpn_leak_rd_changed():
 * the import decision excludes an accept-own route carrying the
 * importer's own RD), not the whole import of bgp or of another importer. Else, inside a leak hold
 * of its own (bgp_leak_hold.h, nested in the caller's when the caller holds):
 * vpn_leak_prechange() for each changed direction (FROMVPN, then TOVPN),
 * the changed fields written (an RD between the two calls of the hook
 * bgp_route_distinguisher_update; the label that goes released, the manual
 * or the automatic one; a route-map looked up, and when there is none and
 * note_missing, "The route-map 'NAME' does not exist." to out), a manual
 * label reserved (bgp_vpn_label_reserve(), bgp_vpn_label.h), then
 * vpn_leak_postchange() for each changed direction that is not switched
 * off by this transition. The prune of the release is noted by the
 * withdrawal of an active import (vpn_leak_prechange()). An RD removed
 * leaves no bytes behind. The routes are published at
 * the release, of this hold or of the caller's. Returns the changed
 * directions, bit (1 << dir). An import off before and after
 * is written and nothing else: no hold, no withdrawal, no install, no
 * peer asked. Last, after the release of its own hold, the SNMP statistics
 * follow (bgp_vpn_snmp_follow()); inside a caller's hold at its release,
 * once for the families of the instance (vpn_leak_hold_note_snmp()).
 */
extern unsigned int bgp_vpn_policy_apply(struct bgp *bgp, afi_t afi,
					 const struct bgp_vpn_policy_want *want, bool note_missing,
					 struct bgp_cfg_out *out);
/*
 * The SNMP statistics of a VRF exist while it leaks to or from the VPN
 * (is_bgp_vrf_mplsvpn()): the hook bgp_snmp_init_stats makes or frees them
 * when the import or the export of VPN routes was switched
 * (flags_changed), else the hook bgp_snmp_update_last_changed notes a new
 * label or label mode (label_changed).
 */
extern void bgp_vpn_snmp_follow(struct bgp *bgp, bool flags_changed, bool label_changed);
/*
 * The source of `import vrf NAME` neither leaks to nor from the VPN table
 * in the family nor has an export label or a label mode staged:
 * source_vpn is true when it does. The import would write the source's
 * label and its VRF-to-VRF mark over those.
 */
extern enum bgp_cfg_result bgp_vrf_import_source_rule(bool source_vpn, const char *name,
						      struct bgp_cfg_out *out);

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
/* An RD the command names is not looked at. */
extern enum bgp_cfg_result bgp_vpn_rd_export_unset(struct bgp *bgp, afi_t afi);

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

/*
 * The eight commands of the VPN leaking. Every setter of a
 * leak field (RD, label, label mode, next hop, route-targets, route-maps,
 * import and export vpn, and the route-map of the import from VRFs) reads
 * the policy, changes its one field and hands it to
 * bgp_vpn_policy_apply(): a value the field has already changes and calls
 * nothing, and the routes are published at the release of the leak hold.
 * The texts below say what each writes; the calls are the apply's.
 */

/*
 * CLI: [no] <rt|route-target> vpn <import|export|both>$direction_str RTLIST...
 * CLI: no <rt|route-target> vpn <import|export|both>$direction_str
 *
 * One direction, dir: the handler of `both` calls the setter for import
 * and then for export, inside one leak hold. The set replaces the
 * route-target list of dir by a copy of ecom (ecom stays the caller's)
 * and sets for export the mark that the list is configured
 * (BGP_VPN_POLICY_TOVPN_RT_CLI_SET). The removal removes the list and
 * clears the mark.
 */
extern enum bgp_cfg_result bgp_vpn_rt_set_check(const struct bgp *bgp, afi_t afi,
						struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_rt_set(struct bgp *bgp, afi_t afi,
					  enum vpn_policy_direction dir, struct ecommunity *ecom);
extern enum bgp_cfg_result bgp_vpn_rt_unset_check(const struct bgp *bgp, afi_t afi,
						  struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_rt_unset(struct bgp *bgp, afi_t afi,
					    enum vpn_policy_direction dir);

/*
 * CLI: [no] route-map vpn <import|export>$direction_str RMAP$rmap_str
 * CLI: no route-map vpn <import|export>$direction_str
 *
 * The set stores a copy of name and the route-map of that name
 * (route_map_lookup_by_name()). Without such a route-map, out gets "The
 * route-map 'NAME' does not exist." when note_missing is true, and the
 * transition completes all the same: a named route-map that
 * does not exist leaks nothing in dir (vpn_leak_to_vpn_active(),
 * vpn_leak_from_vpn_active()), and its definition later leaks again
 * (vpn_policy_routemap_event()). note_missing: the classic handler
 * prints the note to a shell session only
 * (route_map_lookup_warn_noexist()). The removal: no name and no
 * route-map.
 */
extern enum bgp_cfg_result bgp_vpn_route_map_set_check(const struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_route_map_set(struct bgp *bgp, afi_t afi,
						 enum vpn_policy_direction dir, const char *name,
						 bool note_missing, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_route_map_unset_check(const struct bgp *bgp, afi_t afi,
							 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_route_map_unset(struct bgp *bgp, afi_t afi,
						   enum vpn_policy_direction dir);

/*
 * CLI: import vrf route-map RMAP$rmap_str
 * CLI: no import vrf route-map [RMAP$rmap_str]
 *
 * The route-map of the import from other VRFs (direction import). The
 * classic handler of the set makes a hidden default instance when there
 * is none, between the check and the setter: that stays in the handler.
 *
 * The set stores a copy of name and the route-map of that name (the note
 * of note_missing as in bgp_vpn_route_map_set()) and sets
 * BGP_CONFIG_VRF_TO_VRF_IMPORT. The removal (the name the command gave is
 * not looked at) removes the name and the route-map and clears
 * BGP_CONFIG_VRF_TO_VRF_IMPORT when the instance imports no VRF.
 */
extern enum bgp_cfg_result bgp_vrf_import_route_map_set_check(const struct bgp *bgp, afi_t afi,
							      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_route_map_set(struct bgp *bgp, afi_t afi,
							const char *name, bool note_missing,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_route_map_unset_check(const struct bgp *bgp, afi_t afi,
								struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_route_map_unset(struct bgp *bgp, afi_t afi);

/*
 * CLI: [no] import vrf VIEWVRFNAME$import_name
 *
 * The check of the set refuses, after the rules of the classic handler,
 * a source that leaks to or from the VPN table or has a label staged
 * (bgp_vrf_import_source_rule()). name: the VRF to import from, "default"
 * for the default instance. The
 * handler keeps its two parse refusals in front of the check and makes a
 * hidden default instance when there is none, between the check and the
 * setter. The setters look the instance of name up at their call
 * (bgp_get_default() for the name of the default VRF, else
 * bgp_lookup_by_name_filter() without the filter of EVPN's instances), and
 * NULL is passed on when there is none. The address family is unicast.
 *
 * The set refuses with BGP_CFG_WARNED and no text when the instance
 * imports from name already, and then calls nothing. Else it calls
 * vrf_import_from_vrf(). The removal calls vrf_unimport_from_vrf().
 */
extern enum bgp_cfg_result bgp_vrf_import_set_check(const struct bgp *bgp, afi_t afi,
						    const char *name, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_set(struct bgp *bgp, afi_t afi, const char *name);
extern enum bgp_cfg_result bgp_vrf_import_unset_check(const struct bgp *bgp, afi_t afi,
						      const char *name, struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vrf_import_unset(struct bgp *bgp, afi_t afi, const char *name);

/*
 * CLI: [no] <import|export>$direction_str vpn
 *
 * The check of the set asks the leak rule of the address family and then
 * the instance rule, the check of the removal only the instance rule (the
 * classic removal asks no leak rule). The address family is unicast.
 *
 * The set of import (export) sets BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT
 * (BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT), the removal clears it; the prune of
 * the VPN table (vpn_leak_no_retain()) after an import ended is the
 * release's. The transition (bgp_vpn_policy_apply()) calls the hook
 * bgp_snmp_init_stats when the flag changes.
 */
extern enum bgp_cfg_result bgp_vpn_imexport_set_check(const struct bgp *bgp, afi_t afi,
						      struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_imexport_unset_check(const struct bgp *bgp,
							struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_import_set(struct bgp *bgp, afi_t afi);
extern enum bgp_cfg_result bgp_vpn_import_unset(struct bgp *bgp, afi_t afi);
extern enum bgp_cfg_result bgp_vpn_export_set(struct bgp *bgp, afi_t afi);
extern enum bgp_cfg_result bgp_vpn_export_unset(struct bgp *bgp, afi_t afi);

/*
 * CLI: [no] <rt|route-target|route-target6|rt6> redirect import RTLIST...
 *
 * The route-targets of flowspec redirect that the address family imports:
 * the set stores a copy of ecom (ecom stays the caller's), the removal
 * removes the list. Nothing is called with the new list (kept).
 */
extern enum bgp_cfg_result bgp_vpn_redirect_rt_set_check(const struct bgp *bgp, afi_t afi,
							 struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_redirect_rt_set(struct bgp *bgp, afi_t afi,
						   struct ecommunity *ecom);
extern enum bgp_cfg_result bgp_vpn_redirect_rt_unset_check(const struct bgp *bgp, afi_t afi,
							   struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_redirect_rt_unset(struct bgp *bgp, afi_t afi);

/*
 * CLI: [no$no] bgp retain route-target all
 *
 * afi: of the VPN family (SAFI_MPLS_VPN) of the node. No check: the
 * classic command refuses nothing. When BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL
 * changes, the setter writes it and calls bgp_clear_afi_soft_in() for bgp
 * in that family, which hands its texts to out. When it is in place,
 * nothing. Switched off, it also notes that the
 * interest in VPN routes shrank (vpn_leak_interest_shrinks()): the prune
 * of the VPN table follows, at the release of a leak hold. Under a session
 * hold (the model's apply) the clear is one inbound replay per peer and
 * family at its release, and says nothing. The clear
 * is the switch on's only: switched off, the prune removes locally what
 * receipt refuses now, and no peer is asked (nor reset, nor told).
 */
extern enum bgp_cfg_result bgp_vpn_retain_rt_all_set(struct bgp *bgp, afi_t afi,
						     struct bgp_cfg_out *out);
extern enum bgp_cfg_result bgp_vpn_retain_rt_all_unset(struct bgp *bgp, afi_t afi,
						       struct bgp_cfg_out *out);

/*
 * Functions without a vty that live in bgp_vty.c, declared here until the
 * maintainer moves them (bgp_vty.h, bgp_clear.h).
 *
 * bgp_snmp_init_stats_call(): calls the hook bgp_snmp_init_stats, which is
 * defined in bgp_vty.c.
 *
 * bgp_clear_afi_soft_in(): the inbound soft clear of every peer of bgp
 * itself (no lookup of the instance) in one address family, as
 * bgp_clear_soft_in() (bgp_clear.h), but what the clear says about a peer
 * goes to out (required) as the bytes the classic CLI printed, when it is
 * found, and the walk goes on: the clear of `bgp retain route-target all`.
 */
extern void bgp_snmp_init_stats_call(struct bgp *bgp);
extern void bgp_clear_afi_soft_in(struct bgp *bgp, afi_t afi, safi_t safi, struct bgp_cfg_out *out);

#endif /* _FRR_BGP_VPN_CFG_H */
