// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Configuration API of the VPN area: route leaking between a VRF and the
 * VPN table, VRF to VRF import, SRv6 SIDs and the SRv6 locator.
 *
 * None of the functions knows a vty. A setter (_set, _unset) changes the
 * state and does the side effects.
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
 * FROMVPN: import_vpn (`import vpn`), rt[FROMVPN], rmap_name[FROMVPN]. The
 * lists of VRF-to-VRF leaking (import_vrf, export_vrf) are not part of
 * it: vrf_import_from_vrf() and vrf_unimport_from_vrf() keep them, and
 * with them the import route targets of an instance that imports by name
 * (vrf_import_named(), bgp_mplsvpn.h). The import of a family is on
 * where import_vpn is or the instance imports by name.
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
 * CLI: [no] import vrf VIEWVRFNAME$import_name
 *
 * name: the VRF to import from, "default" for the default instance. The
 * setters look the instance of name up at their call (bgp_get_default()
 * for the name of the default VRF, else bgp_lookup_by_name_filter()
 * without the filter of EVPN's instances), and NULL is passed on when
 * there is none. The address family is unicast.
 *
 * The set refuses with BGP_CFG_WARNED and no text when the instance
 * imports from name already, and then calls nothing. Else it calls
 * vrf_import_from_vrf(). The removal calls vrf_unimport_from_vrf().
 */
extern enum bgp_cfg_result bgp_vrf_import_set(struct bgp *bgp, afi_t afi, const char *name);
extern enum bgp_cfg_result bgp_vrf_import_unset(struct bgp *bgp, afi_t afi, const char *name);

/*
 * Model: vpn-leaking/import-from-instance[instance]/evpn-route-next-hop,
 * resolved against the family's (bgp_model_vpn_evpn_nh()).
 *
 * Whether bgp leaks the EVPN routes of the VRF name (as for
 * bgp_vrf_import_set()) in afi by their own EVPN forwarding (direct, true)
 * or through the VRF device of name (false, the default; also for a name
 * bgp does not import). A change imports the routes of bgp's family
 * again (vpn_leak_to_vrf_update_all(), at the release of a leak hold
 * when one is held): only the copies whose forwarding changes are sent
 * again, other importers are not touched, no session is reset. An equal
 * value changes and calls nothing. Returns whether the value changed.
 */
extern bool bgp_vrf_import_evpn_direct_set(struct bgp *bgp, afi_t afi, const char *name,
					   bool direct);

/*
 * Model: vpn-leaking/evpn-route-next-hop of the family
 * (bgp_model_vpn_family_evpn_nh()).
 *
 * Whether bgp leaks the EVPN routes it imports from the VPN by route
 * target (import vpn) in afi, where another instance of this router
 * exported them, by their own EVPN forwarding (direct, true) or through
 * the source's VRF device (false, the default). A named import does not
 * read it: its model resolves each entry against the family's value
 * (bgp_vrf_import_evpn_direct_set()). A change imports the routes of
 * bgp's family again as there. An equal value changes and calls nothing.
 * Returns whether the value changed.
 */
extern bool bgp_vpn_import_evpn_direct_set(struct bgp *bgp, afi_t afi, bool direct);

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
