// SPDX-License-Identifier: GPL-2.0-or-later
/* MPLS-VPN
 * Copyright (C) 2000 Kunihiro Ishiguro <kunihiro@zebra.org>
 *
 * This file is part of GxNU Zebra.
 */

#ifndef _QUAGGA_BGP_MPLSVPN_H
#define _QUAGGA_BGP_MPLSVPN_H

#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_vty.h"
#include "bgpd/bgp_clear.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_vpn_label.h"

#define MPLS_LABEL_IS_SPECIAL(label) ((label) <= MPLS_LABEL_EXTENSION)
#define MPLS_LABEL_IS_NULL(label)                                              \
	((label) == MPLS_LABEL_IPV4_EXPLICIT_NULL                              \
	 || (label) == MPLS_LABEL_IPV6_EXPLICIT_NULL                           \
	 || (label) == MPLS_LABEL_IMPLICIT_NULL)

#define BGP_VPNVX_HELP_STR BGP_AF_STR BGP_AF_STR

#define V4_HEADER                                                              \
	"   Network          Next Hop            Metric LocPrf Weight Path\n"
#define V4_HEADER_TAG "   Network          Next Hop      In tag/Out tag\n"
#define V4_HEADER_OVERLAY                                                      \
	"   Network          Next Hop      EthTag    Overlay Index   RouterMac\n"

#define BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_LABEL 20
#define BGP_PREFIX_SID_SRV6_MAX_FUNCTION_LENGTH_FOR_BGP	  32

extern void bgp_mplsvpn_init(void);
extern void bgp_mplsvpn_path_nh_label_unlink(struct bgp_path_info *pi);
extern int bgp_nlri_parse_vpn(struct peer *peer, struct attr *attr, struct bgp_nlri *packet);

extern int argv_find_and_parse_vpnvx(struct cmd_token **argv, int argc,
				     int *index, afi_t *afi);
extern int bgp_show_mpls_vpn(struct vty *vty, afi_t afi, struct prefix_rd *prd,
			     enum bgp_show_type type, void *output_arg,
			     int tags, bool use_json);

extern void vpn_leak_from_vrf_update(struct bgp *to_bgp, struct bgp *from_bgp,
				     struct bgp_path_info *path_vrf);

extern void vpn_leak_from_vrf_withdraw(struct bgp *to_bgp, struct bgp *from_bgp,
				       struct bgp_path_info *path_vrf);
/*
 * The reap of pi from dest, while dest is held: a source of VPN export (a
 * VPN export copy on its record, a per-next-hop label, a wait) is
 * withdrawn, unless its instance is being deleted (whose deletion withdrew
 * its exports and flushed its waits first).
 */
extern void vpn_leak_from_vrf_reap(struct bgp_dest *dest, struct bgp_path_info *pi);

extern void vpn_leak_from_vrf_withdraw_all(struct bgp *to_bgp,
					   struct bgp *from_bgp, afi_t afi);

extern void vpn_leak_from_vrf_update_all(struct bgp *to_bgp,
					 struct bgp *from_bgp, afi_t afi);

extern void vpn_leak_to_vrf_withdraw_all(struct bgp *to_bgp, afi_t afi);

extern void vpn_leak_no_retain(struct bgp *to_bgp, struct bgp *vpn_from,
			       afi_t afi);
/* what an export reads of the next hop of its source, see bgp_mplsvpn.c */
extern bool bgp_mplsvpn_nh_metric_source(struct bgp_path_info *path);
extern bool bgp_mplsvpn_nh_label_source_exports(struct bgp_path_info *pi);
/* the sessions to zebra went: see bgp_mplsvpn.c */
extern void bgp_mplsvpn_nh_labels_zebra_lost(void);
extern bool vpn_leak_retain_unwanted(struct bgp *bgp, struct attr *attr, afi_t afi, safi_t safi);
/*
 * What a path of the VPN table is, by its own evidence: the subtype tells
 * neither from the other, both are stored as BGP_ROUTE_IMPORTED.
 */
extern bool vpn_path_is_evpn_projection(const struct bgp_path_info *pi);
extern bool vpn_path_is_accept_own_admission(const struct bgp_path_info *pi);
extern void vpn_leak_accept_own_recheck(struct bgp *bgp_vpn, afi_t afi);

extern void vpn_leak_to_vrf_update_all(struct bgp *to_bgp, struct bgp *from_bgp,
				       afi_t afi);

extern bool vpn_leak_to_vrf_no_retain_filter_check(struct bgp *from_bgp,
						   struct attr *attr,
						   afi_t afi);

/*
 * A path of the VPN table is new or changed: each instance has one import of
 * it where it wants it and none elsewhere. In a leak hold the release does
 * it, except for a path that is no route any more (removed, kept as
 * history), whose imports go at once. Where the path is and who sent it is
 * read from the path: from_bgp, prd and peer are not read.
 */
extern void vpn_leak_to_vrf_update(struct bgp *from_bgp, struct bgp_path_info *path_vpn,
				   struct prefix_rd *prd, struct peer *peer);

/*
 * path_vpn is offered no more: every import it has, by its record, goes at
 * once, whatever the import policies say and also in a leak hold.
 */
extern void vpn_leak_to_vrf_withdraw(struct bgp_path_info *path_vpn);
/*
 * The reap of path_vpn, before it leaves its destination: the imports it
 * still has go, those that no withdrawal before it took. Read from its
 * record alone.
 */
extern void vpn_leak_to_vrf_reap(struct bgp_path_info *path_vpn);

extern void vpn_leak_zebra_vrf_label_update(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_label_withdraw(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_sid_update(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_sid_update_per_af(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_sid_update_per_vrf(struct bgp *bgp);
extern void vpn_leak_zebra_vrf_sid_withdraw(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_sid_withdraw_per_af(struct bgp *bgp, afi_t afi);
extern void vpn_leak_zebra_vrf_sid_withdraw_per_vrf(struct bgp *bgp);
extern int vpn_leak_label_callback(mpls_label_t label, void *lblid, bool alloc);
extern void ensure_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void delete_vrf_tovpn_sid(struct bgp *vpn, struct bgp *vrf, afi_t afi);
extern void delete_vrf_tovpn_sid_per_af(struct bgp *vpn, struct bgp *vrf,
					afi_t afi);
extern void delete_vrf_tovpn_sid_per_vrf(struct bgp *vpn, struct bgp *vrf);
extern void vpn_leak_zebra_vrf_sids_forget(struct bgp *bgp_vrf);
extern void ensure_vrf_tovpn_sid_per_af(struct bgp *vpn, struct bgp *vrf,
					afi_t afi);
extern void ensure_vrf_tovpn_sid_per_vrf(struct bgp *vpn, struct bgp *vrf);
extern void transpose_sid(struct in6_addr *sid, uint32_t label, uint8_t offset, uint8_t size,
			  uint8_t size_max);
extern void vrf_import_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *import_name,
				afi_t afi);
void vrf_unimport_from_vrf(struct bgp *to_bgp, struct bgp *from_bgp, const char *import_name,
			   afi_t afi);
/*
 * Both modes. What an importer took from
 * another instance follows that instance, it is no copy kept:
 * - vrf_import_source_changed(): the export route targets of from_bgp, a
 *   source of `import vrf` in afi, changed: every instance that imports it
 *   has its import route targets computed whole again and its imports
 *   decided again.
 * - vpn_leak_rd_changed(): the RD of an instance in afi (vpn_policy_rd())
 *   was old_rd and is new_rd (NULL: none). An RD decides the import of an
 *   accept-own route only: its source is the instance of the RD the route
 *   carries (bgp_lookup_by_rd()), kept in the imported path, and it is not
 *   imported into the instance of that RD. So the accept-own paths of the
 *   VPN table under old_rd and under new_rd are decided again, in every
 *   importer, the instance of the RD included; no other path is read
 *   again and no import is replayed whole. Equal RDs, or none before and
 *   after: nothing.
 * Each inside a leak hold of its own (nested in the caller's): withdrawn
 * at once, imported again at the release.
 */
extern void vrf_import_source_changed(struct bgp *from_bgp, afi_t afi);
/*
 * Both modes. The forwarding to_bgp gives the copies it imports from
 * other instances in afi changed (bgp_vrf_import_evpn_direct_set(),
 * bgp_vpn_import_evpn_direct_set()):
 * every VPN path is imported into to_bgp again at the release of a leak
 * hold of its own (nested in the caller's), nothing is withdrawn first,
 * so a copy whose forwarding stays is not sent again.
 */
extern void vrf_import_forwarding_changed(struct bgp *to_bgp, afi_t afi);
/*
 * Whether to_bgp leaks the EVPN routes of the instance of src_name in afi
 * by their own EVPN forwarding (evpn-route-next-hop direct), else through
 * the VRF device of that instance; and the value as the model spells it.
 * A named import (import vrf) takes the value of its entry for src_name
 * (a name of its import_vrf list), an import by route target (import vpn)
 * the family's for every source (bgp_vpn_import_evpn_next_hop_str()).
 */
extern bool vrf_import_evpn_direct(const struct bgp *to_bgp, afi_t afi, const char *src_name);
extern const char *bgp_vrf_import_evpn_next_hop_str(const struct bgp *to_bgp, afi_t afi,
						    const char *src_name);
extern const char *bgp_vpn_import_evpn_next_hop_str(const struct bgp *to_bgp, afi_t afi);
extern void vpn_leak_rd_changed(afi_t afi, const struct prefix_rd *old_rd,
				const struct prefix_rd *new_rd);
/* The instance of a name of an import_vrf or export_vrf list */
extern struct bgp *vrf_import_instance(const char *name);

/*
 * The import between instances (`import vrf`, import-from-instance) is its
 * two lists, nothing else: vrf_import_from_vrf() and vrf_unimport_from_vrf()
 * write them in pairs, bgp_vpn_leak_unimport() keeps the name of a source
 * that ends on its importers' lists.
 * - vrf_import_named(): bgp imports in afi from the instances it names, a
 *   name that waits for its instance included (its import_vrf list has a
 *   name). The import route-map is no part of it.
 * - vrf_export_named(): instances import bgp by name in afi (its export_vrf
 *   list has a name).
 * An address family without the lists (AFI_UNSPEC: bgp_create() makes them
 * from AFI_IP on) has neither.
 */
static inline bool vrf_import_named(const struct bgp *bgp, afi_t afi)
{
	const struct list *names = bgp->vpn_policy[afi].import_vrf;

	return names && listcount(names) != 0;
}

static inline bool vrf_export_named(const struct bgp *bgp, afi_t afi)
{
	const struct list *names = bgp->vpn_policy[afi].export_vrf;

	return names && listcount(names) != 0;
}

/*
 * bgp, an instance of a VRF, leaks through the VPN tables of the default
 * instance in IPv4 or IPv6 unicast: it imports from the VPN or exports to
 * it, imports from instances by name or is imported by name (VRF-to-VRF
 * leaking goes through the VPN tables too). The one answer to whether the
 * default instance has a dependent of its VPN leaking.
 */
static inline bool vpn_leak_uses_default(const struct bgp *bgp)
{
	afi_t afi;

	for (afi = AFI_IP; afi <= AFI_IP6; afi++)
		if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
			       BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT |
				       BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) ||
		    vrf_import_named(bgp, afi) || vrf_export_named(bgp, afi))
			return true;
	return false;
}
bool srv6_sid_compose(struct in6_addr *sid_value, struct srv6_locator *locator, uint32_t sid_func);

/*
 * The RD bgp exports with in afi, configured
 * or derived (BGP_VPN_POLICY_TOVPN_RD_SET): NULL where it has none. The
 * bytes of tovpn_rd mean nothing without the flag. Every decision that
 * asks "the RD of this VRF" reads it here.
 */
static inline const struct prefix_rd *vpn_policy_rd(const struct bgp *bgp, afi_t afi)
{
	if (!CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_RD_SET))
		return NULL;
	return &bgp->vpn_policy[afi].tovpn_rd;
}

/* bgp exports with the RD rd in afi: the eight bytes are equal. */
static inline bool vpn_policy_rd_is(const struct bgp *bgp, afi_t afi, const struct prefix_rd *rd)
{
	const struct prefix_rd *own = vpn_policy_rd(bgp, afi);

	return own && rd && memcmp(own->val, rd->val, sizeof(own->val)) == 0;
}

static inline bool is_bgp_vrf_mplsvpn(struct bgp *bgp)
{
	afi_t afi;

	if (bgp->inst_type == BGP_INSTANCE_TYPE_VRF)
		for (afi = 0; afi < AFI_MAX; ++afi) {
			if (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
				       BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT)
			    || CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST],
					  BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT))
				return true;
		}
	return false;
}

static inline int vpn_leak_to_vpn_active(struct bgp *bgp_vrf, afi_t afi,
					 const char **pmsg,
					 bool ignore_export_rt_list)
{
	if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF
		&& bgp_vrf->inst_type != BGP_INSTANCE_TYPE_DEFAULT) {

		if (pmsg)
			*pmsg = "source bgp instance neither vrf nor default";
		return 0;
	}

	/* Is vrf configured to export to vpn, or imported by name? */
	if (!CHECK_FLAG(bgp_vrf->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT) &&
	    !vrf_export_named(bgp_vrf, afi)) {
		if (pmsg)
			*pmsg = "export not set";
		return 0;
	}

	/* Before performing withdrawal, VPN activation is checked; however,
	 * when the route-map modifies the export route-target (RT) list, it
	 * becomes challenging to determine if VPN prefixes were previously
	 * present, or not. The 'ignore_export_rt_list' parameter will be
	 * used to force the withdraw operation by not checking the possible
	 * route-map changes.
	 * Of the 'ignore_export_rt_list' is set to false, check the following:
	 * - Is there an RT list set?
	 * - Is there a route-map that sets RT communities
	 */
	if (!ignore_export_rt_list && !bgp_vrf->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN] &&
	    (!bgp_rmap_map(&bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN]) ||
	     !bgp_route_map_has_extcommunity_rt(
		     bgp_rmap_map(&bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN])))) {
		if (pmsg)
			*pmsg = "rtlist tovpn not defined";
		return 0;
	}

	/* Is there an RD set? */
	if (!CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
			BGP_VPN_POLICY_TOVPN_RD_SET)) {
		if (pmsg)
			*pmsg = "rd not defined";
		return 0;
	}

	/* Is a route-map specified, but not defined? */
	if (bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN].name &&
	    !bgp_rmap_map(&bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN])) {
		if (pmsg)
			*pmsg = "route-map tovpn named but not defined";
		return 0;
	}

	/*
	 * Is there a "manual" export label that
	 * is not registered with zebra's label manager? The predicate only
	 * reads: the registration is the label's owner's (bgp_vpn_label.c).
	 */
	if (!CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
			BGP_VPN_POLICY_TOVPN_LABEL_AUTO) &&
	    bgp_vrf->vpn_policy[afi].tovpn_label != BGP_PREVENT_VRF_2_VRF_LEAK &&
	    bgp_vrf->vpn_policy[afi].tovpn_label != MPLS_LABEL_NONE &&
	    (bgp_vrf->vpn_policy[afi].tovpn_label >= MPLS_LABEL_UNRESERVED_MIN &&
	     !CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags,
			 BGP_VPN_POLICY_TOVPN_LABEL_MANUAL_REG))) {
		if (pmsg)
			*pmsg = "manual label not registered";
		return 0;
	}

	/* Is there an export SID that isn't allocated yet? */
	if ((CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO) ||
	     CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT) ||
	     bgp_vrf->vpn_policy[afi].tovpn_sid_index) &&
	    !bgp_vrf->vpn_policy[afi].tovpn_sid) {
		if (pmsg)
			*pmsg = "SID could not be allocated";
		return 0;
	}
	return 1;
}

/* bgp_vrf imports from the VPN, but for a route-map that it names and nothing defines. */
static inline int vpn_leak_from_vpn_wanted(struct bgp *bgp_vrf, afi_t afi, const char **pmsg)
{
	/* first: no policy written into an instance that ends starts an import */
	if (CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_FROMVPN_ENDED)) {
		if (pmsg)
			*pmsg = "destination bgp instance ends";
		return 0;
	}

	if (bgp_vrf->inst_type != BGP_INSTANCE_TYPE_VRF
		&& bgp_vrf->inst_type != BGP_INSTANCE_TYPE_DEFAULT) {

		if (pmsg)
			*pmsg = "destination bgp instance neither vrf nor default";
		return 0;
	}

	if (bgp_vrf->vrf_id == VRF_UNKNOWN) {
		if (pmsg)
			*pmsg = "destination bgp instance vrf is VRF_UNKNOWN";
		return 0;
	}

	/* Is vrf configured to import from vpn, or from instances by name? */
	if (!CHECK_FLAG(bgp_vrf->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) &&
	    !vrf_import_named(bgp_vrf, afi)) {
		if (pmsg)
			*pmsg = "import not set";
		return 0;
	}

	/* Is there an RT list set? */
	if (!bgp_vrf->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_FROMVPN]) {
		if (pmsg)
			*pmsg = "rtlist fromvpn not defined";
		return 0;
	}
	return 1;
}

static inline int vpn_leak_from_vpn_active(struct bgp *bgp_vrf, afi_t afi, const char **pmsg)
{
	if (!vpn_leak_from_vpn_wanted(bgp_vrf, afi, pmsg))
		return 0;

	/* Is a route-map specified, but not defined? */
	if (bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN].name &&
	    !bgp_rmap_map(&bgp_vrf->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN])) {
		if (pmsg)
			*pmsg = "route-map fromvpn named but not defined";
		return 0;
	}
	return 1;
}

static inline void vpn_leak_prechange(enum vpn_policy_direction direction,
				      afi_t afi, struct bgp *bgp_vpn,
				      struct bgp *bgp_vrf)
{
	/* withdrawn at once, recorded for the release */
	if (vpn_leak_held())
		vpn_leak_hold_note(bgp_vrf, afi, direction, false, false);

	/* Detect when default bgp instance is not (yet) defined by config */
	if (!bgp_vpn)
		return;

	/* whether the route-map was there when the imports were made is not known here */
	if ((direction == BGP_VPN_POLICY_DIR_FROMVPN) &&
	    vpn_leak_from_vpn_wanted(bgp_vrf, afi, NULL)) {
		vpn_leak_to_vrf_withdraw_all(bgp_vrf, afi);
		/*
		 * an import that was active goes: the
		 * interest in VPN routes may shrink, the prune follows the change
		 */
		vpn_leak_interest_shrinks(afi);
	}
	/*
	 * also by what was published, not only by
	 * whether it could be published now: a manual label that lost its
	 * reservation, a VRF that lost its ID left the exports made before in
	 * place
	 */
	if (direction == BGP_VPN_POLICY_DIR_TOVPN &&
	    (CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_LEAKED) ||
	     vpn_leak_to_vpn_active(bgp_vrf, afi, NULL, true)))
		vpn_leak_from_vrf_withdraw_all(bgp_vpn, bgp_vrf, afi);
}

static inline void vpn_leak_postchange(enum vpn_policy_direction direction,
				       afi_t afi, struct bgp *bgp_vpn,
				       struct bgp *bgp_vrf)
{
	if (direction == BGP_VPN_POLICY_DIR_FROMVPN)
		vpn_leak_import_begins(bgp_vrf, afi);

	/* held, installed at the release */
	if (vpn_leak_held()) {
		vpn_leak_hold_note(bgp_vrf, afi, direction, true, false);
		return;
	}

	/* Detect when default bgp instance is not (yet) defined by config */
	if (!bgp_vpn)
		return;

	if (direction == BGP_VPN_POLICY_DIR_FROMVPN) {
		/* trigger a flush to re-sync with ADJ-RIB-in */
		if (!CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN],
				BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
			bgp_clear_soft_in(bgp_vpn, afi, SAFI_MPLS_VPN);
		vpn_leak_to_vrf_update_all(bgp_vrf, bgp_vpn, afi);
	}
	if (direction == BGP_VPN_POLICY_DIR_TOVPN) {
		/*
		 * What zebra holds against what it should
		 * hold, eligibility included: a label kept while the export
		 * stops is taken out of zebra.
		 */
		bgp_vpn_label_zebra_reconcile(bgp_vrf, afi);

		if (bgp_vrf->vpn_policy[afi].tovpn_sid_index == 0 &&
		    !CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO) &&
		    !CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT) &&
		    bgp_vrf->tovpn_sid_index == 0 &&
		    !CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_AUTO) &&
		    !CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT))
			delete_vrf_tovpn_sid(bgp_vpn, bgp_vrf, afi);

		if (CHECK_FLAG(bgp_vrf->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT) ||
		    (!bgp_vrf->vpn_policy[afi].tovpn_sid && !bgp_vrf->tovpn_sid) ||
		    CHECK_FLAG(bgp_vrf->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT))
			ensure_vrf_tovpn_sid(bgp_vpn, bgp_vrf, afi);

		if ((!bgp_vrf->vpn_policy[afi].tovpn_sid &&
		     bgp_vrf->vpn_policy[afi].tovpn_zebra_vrf_sid_last_sent) ||
		    (!bgp_vrf->tovpn_sid &&
		     bgp_vrf->tovpn_zebra_vrf_sid_last_sent))
			vpn_leak_zebra_vrf_sid_withdraw(bgp_vrf, afi);

		if (bgp_vrf->vpn_policy[afi].tovpn_sid) {
			if (sid_diff(bgp_vrf->vpn_policy[afi].tovpn_sid,
				     bgp_vrf->vpn_policy[afi]
					     .tovpn_zebra_vrf_sid_last_sent)) {
				vpn_leak_zebra_vrf_sid_update(bgp_vrf, afi);
			}
		} else if (bgp_vrf->tovpn_sid) {
			if (sid_diff(bgp_vrf->tovpn_sid,
				     bgp_vrf->tovpn_zebra_vrf_sid_last_sent)) {
				vpn_leak_zebra_vrf_sid_update(bgp_vrf, afi);
			}
		}

		vpn_leak_from_vrf_update_all(bgp_vpn, bgp_vrf, afi);
	}
}

/*
 * Whether the next hop of pi, a path leaked from another instance, is the
 * interface attr->nh_ifindex of that instance's VRF alone, without an
 * address: what bgpd installs as an interface next hop (the VRF device of
 * the source, or a connected route's interface).
 */
static inline bool vpn_leak_nexthop_is_interface(const struct bgp_path_info *pi)
{
	const struct attr *attr = pi->attr;

	if (!pi->extra || !pi->extra->vrfleak || !pi->extra->vrfleak->bgp_orig || !attr->nh_ifindex)
		return false;
	if (BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))
		return IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global);
	return attr->nexthop.s_addr == INADDR_ANY;
}

/*
 * Whether the route may be exported into the VPN: not a UPA path, and
 * either a non-imported route or a non-VPN imported route. A UPA path is
 * announced to UPA neighbors only (bgp_path_is_upa() at the outbound
 * filter), which no VPN family has: its copy would go out as a reachable
 * route.
 */
static inline bool is_route_injectable_into_vpn(struct bgp_path_info *pi)
{
	struct bgp_path_info *parent_pi;
	struct bgp_table *table;
	struct bgp_dest *dest;

	if (bgp_path_is_upa(pi))
		return false;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !pi->extra ||
	    !pi->extra->vrfleak || !pi->extra->vrfleak->parent)
		return true;

	parent_pi = (struct bgp_path_info *)pi->extra->vrfleak->parent;
	dest = parent_pi->net;
	if (!dest)
		return true;
	table = bgp_dest_table(dest);
	if (table &&
	    (table->afi == AFI_IP || table->afi == AFI_IP6) &&
	    table->safi == SAFI_MPLS_VPN)
		return false;
	return true;
}

/*
 * Whether the labels of the path are those of an L3VPN, which its next hop
 * must carry (bgp_mplsvpn.c).
 */
extern bool bgp_path_has_l3vpn_labels(const struct bgp_path_info *path);

/* Flag if the route path's family is VPN. */
static inline bool is_pi_family_vpn(const struct bgp_path_info *pi)
{
	return (is_pi_family_matching(pi, AFI_IP, SAFI_MPLS_VPN) ||
		is_pi_family_matching(pi, AFI_IP6, SAFI_MPLS_VPN));
}

/*
 * If you are using SRv6 VPN instead of MPLS, it need to check
 * the SID allocation. If the sid is not allocated, the rib
 * will be invalid.
 * If the SID per VRF is not available, also consider the rib as
 * invalid.
 */
static inline bool is_pi_srv6_valid(struct bgp_path_info *pi, struct bgp *bgp_nexthop, afi_t afi,
				    safi_t safi)
{
	if (!bgp_attr_get_srv6_l3service(pi->attr) && !bgp_attr_get_srv6_vpn(pi->attr))
		return !bgp_nexthop->srv6_only;

	/* imported paths from VPN: srv6 enabled and nht reachability
	 * are enough to know if that path is valid
	 */
	if (safi == SAFI_UNICAST)
		return true;

	if (bgp_nexthop->vpn_policy[afi].tovpn_sid == NULL && bgp_nexthop->tovpn_sid == NULL)
		return false;

	if (bgp_nexthop->tovpn_sid_index == 0 &&
	    !CHECK_FLAG(bgp_nexthop->vrf_flags, BGP_VRF_TOVPN_SID_AUTO) &&
	    !CHECK_FLAG(bgp_nexthop->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT) &&
	    bgp_nexthop->vpn_policy[afi].tovpn_sid_index == 0 &&
	    !CHECK_FLAG(bgp_nexthop->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO) &&
	    !CHECK_FLAG(bgp_nexthop->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT))
		return false;

	return true;
}

static inline bool is_srv6_vpn_afi_enabled(const struct bgp *bgp, afi_t afi)
{
	if (CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_AUTO) ||
	    CHECK_FLAG(bgp->vpn_policy[afi].flags, BGP_VPN_POLICY_TOVPN_SID_EXPLICIT) ||
	    bgp->vpn_policy[afi].tovpn_sid_index)
		return true;

	return false;
}

static inline bool is_srv6_vpn_vrf_enabled(const struct bgp *bgp)
{
	if (CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_AUTO) ||
	    CHECK_FLAG(bgp->vrf_flags, BGP_VRF_TOVPN_SID_EXPLICIT) || bgp->tovpn_sid_index)
		return true;

	return false;
}

static inline bool is_srv6_vpn_enabled(struct bgp *bgp)
{
	if (is_srv6_vpn_vrf_enabled(bgp))
		return true;

	if (is_srv6_vpn_afi_enabled(bgp, AFI_IP) || is_srv6_vpn_afi_enabled(bgp, AFI_IP6))
		return true;

	return false;
}

/* The map of the VPN import or export of bgp changed: its routes are leaked again. */
extern void vpn_leak_policy_changed(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir);

/*
 * The peer the import policy sees of a path of the VPN table: of a local
 * export the peer of its source, else the path's own.
 */
extern struct peer *vpn_leak_policy_peer(const struct bgp_path_info *path_vpn);

/*
 * What a route-map of a VPN policy can read beside the route and the objects
 * its clauses name: inputs that change without the route or the map. Who
 * changes one asks the policies whose map reads it again.
 */
enum bgp_vpn_map_input {
	/* the group of the policy's peer, by name */
	BGP_VPN_MAP_PEER_GROUP,
	/* the default local preference of that peer's instance */
	BGP_VPN_MAP_LOCAL_PREF,
	/* the answers of that instance's RPKI validator */
	BGP_VPN_MAP_RPKI,
	/* the IGP metric of the route's next hop */
	BGP_VPN_MAP_IGP_METRIC,
};

/*
 * Whether map reads input. It can say yes where the clause does not come to
 * it, never no where a clause reads it: a map that calls another reads
 * everything. No map (NULL) reads nothing. A new clause that reads an input
 * gets its line here and in tests/bgpd/test_bgp_routemap_clauses.c.
 */
extern bool bgp_vpn_map_reads(const struct route_map *map, enum bgp_vpn_map_input input);
/* Whether bgp imports from the VPN table of afi by a map that reads input. */
extern bool vpn_leak_import_reads(struct bgp *bgp, afi_t afi, enum bgp_vpn_map_input input);
/* Whether any instance does, of any family. */
extern bool vpn_leak_any_import_reads(enum bgp_vpn_map_input input);
/* path_vpn, a path of the VPN table, was sent by a neighbor and is not removed. */
extern bool vpn_leak_path_received(const struct bgp *bgp_vpn, const struct bgp_path_info *path_vpn);
/*
 * input changed, for whom is not said: every export and every import of
 * every instance whose map reads it is decided again, the exports first, at
 * the release of a leak hold of its own (nested in the caller's). Nothing is
 * withdrawn first and no peer is asked to send again. The caller has written
 * the input.
 */
extern void vpn_leak_map_input_changed(enum bgp_vpn_map_input input);
/*
 * allow-own-as of peer has another value or route-map in this family, written
 * already: the release of the leak hold asks the VRFs again for its stored
 * routes, those it sent by VPN, those an instance exports and those by EVPN.
 */
extern void vpn_leak_allowance_changed(struct peer *peer, afi_t afi, safi_t safi);
/*
 * received, a path of a unicast, a VPN or an EVPN table, came again after the
 * VRFs may have been kept from it: they are asked for it by each way it has into
 * the VPN table.
 */
extern void vpn_leak_received_ask(struct bgp_path_info *received);
/*
 * That release: one walk over the VPN table for all neighbors whose setting has
 * a version from first on. A route that receipt would refuse now leaves every
 * VRF. For the others it asks the VRFs that a change can concern.
 */
extern void vpn_leak_allowance_walk(afi_t afi, uint32_t first);
/*
 * input changed for path_vpn, a path of the VPN table: its import is decided
 * again in each instance whose import map reads the input. In a leak hold
 * the path is noted for the release, which decides it everywhere.
 */
extern void vpn_leak_path_ask_readers(struct bgp_path_info *path_vpn, enum bgp_vpn_map_input input);

extern vrf_id_t get_first_vrf_for_redirect_with_rt(struct ecommunity *eckey);

extern void vpn_leak_postchange_all(void);
/*
 * The device of bgp's VRF, for vrf default the loopback, is there, went up or
 * went down. What bgp's exports are announced with (its labels and SIDs in
 * zebra) follows it, then the copies of the routes whose source is bgp are decided
 * again: a copy is valid only while its source forwards. For the default instance
 * every export and import is.
 */
extern void vpn_leak_vrf_device_changed(struct bgp *bgp);
/*
 * What bgp's routes forward through elsewhere changed, its VRF device or its SID: its
 * exports are decided again and offered to every importer, and so are the paths that
 * came back with accept-own under its RD. The imports of bgp are not concerned.
 */
extern void vpn_leak_source_changed(struct bgp *bgp);
/*
 * The SVI of from_bgp's L3VNI is another one, or zebra is new: a route that
 * another instance imports of from_bgp's in afi and forwards by EVPN
 * (bgp_path_forwards_by_evpn()) names that SVI, and goes to zebra again. No
 * path changed, so no import and no best path selection sends it. The imports
 * are found by the record of the copies (bgp_copy.h) of from_bgp's own table:
 * the table of no other instance is walked.
 */
extern void vpn_leak_evpn_forwarding_announce(struct bgp *from_bgp, afi_t afi);
/*
 * Whether what the copy forwards through is there: the VRF of its source,
 * the device of that VRF where the copy needs it, and the SID of an SRv6
 * export. The one rule for whoever sets BGP_PATH_VALID on a copy that the VPN
 * leaking made: the leaking itself and an answer about the next hop. True
 * for every other path.
 */
extern bool vpn_leak_copy_forwards(struct bgp_path_info *copy);
/*
 * Every VPN copy carries the router ID of bgp_default, the default
 * instance, as its originator ID: after a change of it every exporting
 * family is passed, those of bgp_default that vpn_handle_router_id_update()
 * passed with is_config already left out.
 */
extern void vpn_leak_to_vpn_router_id_follow(struct bgp *bgp_default, bool is_config);
extern void vpn_handle_router_id_update(struct bgp *bgp, bool withdraw,
					bool is_config);
extern void bgp_vpn_leak_unimport(struct bgp *from_bgp);
/*
 * bgp ends: its imports are withdrawn under the policy that made them, and
 * from then on it imports nothing, whatever is written into its policy.
 * Before anything of the instance is taken apart.
 */
extern void vpn_leak_import_end(struct bgp *bgp);

extern bool bgp_mplsvpn_path_uses_valid_mpls_label(struct bgp_path_info *pi);
extern int
bgp_mplsvpn_nh_label_bind_cmp(const struct bgp_mplsvpn_nh_label_bind_cache *a,
			      const struct bgp_mplsvpn_nh_label_bind_cache *b);
extern void bgp_mplsvpn_path_nh_label_bind_unlink(struct bgp_path_info *pi);
extern void bgp_mplsvpn_nh_label_bind_register_local_label(
	struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi);
mpls_label_t bgp_mplsvpn_nh_label_bind_get_label(struct bgp_path_info *pi);

/*
 * What names a swap: the label received in the BGP Update, and everything
 * the resolution of the path's next hop depends on, copied from the next hop
 * cache entry of the path. A swap forwards to one resolution. Two entries of
 * one address (of two colors, or one that needs a connected route) can have
 * two, so their paths have two swaps, also with the same received label.
 */
struct bgp_mplsvpn_nh_label_bind_key {
	struct prefix nexthop;
	uint32_t srte_color;
	/* the interface of a link-local next hop, IFINDEX_INTERNAL for none */
	ifindex_t ifindex;
	/* only a connected route resolves the next hop */
	bool connected;
	mpls_label_t orig_label;
};

/* used to bind a local label to the (label, nexthop) values
 * from an incoming BGP mplsvpn update
 */
struct bgp_mplsvpn_nh_label_bind_cache {

	/* RB-tree entry. */
	struct bgp_mplsvpn_nh_label_bind_cache_item entry;

	/* Only received BGP MPLSVPN updates may use that structure. */
	struct bgp_mplsvpn_nh_label_bind_key key;

	/* resolved interface for the paths */
	struct nexthop *nh;

	/* number of mplsvpn path */
	unsigned int path_count;

	/* back pointer to bgp instance */
	struct bgp *bgp_vpn;

	/* MPLS label allocated value.
	 * When the next-hop is changed because of 'next-hop-self' or
	 * because it is an eBGP peer, the redistributed orig_label value
	 * is unmodified, unless the 'l3vpn-multi-domain-switching'
	 * is enabled: a new_label value is allocated:
	 * - The new_label value is sent in the advertised BGP update,
	 * instead of the label value.
	 * - An MPLS entry is set to swap <new_label> with <key.orig_label>.
	 */
	mpls_label_t new_label;

	/*
	 * The in-label of the swap zebra holds, MPLS_INVALID_LABEL while none:
	 * set when the message went out, forgotten with the session to zebra.
	 */
	mpls_label_t zebra_label;

	/* list of path_vrfs using it */
	LIST_HEAD(mplsvpn_nh_label_bind_path_lists, bgp_path_info) paths;

	time_t last_update;

	bool allocation_in_progress;
};

DECLARE_RBTREE_UNIQ(bgp_mplsvpn_nh_label_bind_cache,
		    struct bgp_mplsvpn_nh_label_bind_cache, entry,
		    bgp_mplsvpn_nh_label_bind_cmp);

void bgp_mplsvpn_nh_label_bind_free(
	struct bgp_mplsvpn_nh_label_bind_cache *bmnc);

struct bgp_mplsvpn_nh_label_bind_cache *
bgp_mplsvpn_nh_label_bind_new(struct bgp_mplsvpn_nh_label_bind_cache_head *tree,
			      const struct bgp_mplsvpn_nh_label_bind_key *key);
struct bgp_mplsvpn_nh_label_bind_cache *
bgp_mplsvpn_nh_label_bind_find(struct bgp_mplsvpn_nh_label_bind_cache_head *tree,
			       const struct bgp_mplsvpn_nh_label_bind_key *key);
void bgp_mplsvpn_nexthop_init(void);
extern void sid_register(struct bgp *bgp, const struct in6_addr *sid,
			 const char *locator_name);
extern void sid_unregister(struct bgp *bgp, const struct in6_addr *sid);

#endif /* _QUAGGA_BGP_MPLSVPN_H */
