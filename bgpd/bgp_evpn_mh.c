// SPDX-License-Identifier: GPL-2.0-or-later
/* EVPN Multihoming procedures
 *
 * Copyright (C) 2019 Cumulus Networks, Inc.
 * Anuradha Karuppiah
 *
 */

#include <zebra.h>

#include "command.h"
#include "filter.h"
#include "prefix.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "hash.h"
#include "jhash.h"
#include "zclient.h"
#include "darr.h"

#include "lib/printfrr.h"

#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_df.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_es_answer.h"
#include "bgpd/bgp_evpn_es_told.h"
#include "bgpd/bgp_evpn_es_want.h"
#include "bgpd/bgp_evpn_farewell.h"
#include "bgpd/bgp_evpn_handover.h"
#include "bgpd/bgp_evpn_import_pass.h"
#include "bgpd/bgp_evpn_nhg_member.h"
#include "bgpd/bgp_model_evpn.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_errors.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_zebra.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_nhg.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_rd_index.h"

static void bgp_evpn_mh_get_vtep_ip(const struct attr *attr, struct ipaddr *vtep_ip)
{
	uint8_t nhfamily;

	if (!attr || !vtep_ip)
		return;

	nhfamily = NEXTHOP_FAMILY(attr->mp_nexthop_len);

	if (nhfamily == AF_INET) {
		if (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
		    attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4)
			ipaddr_set_v4(vtep_ip, attr->mp_nexthop_global_in);
		else
			ipaddr_set_v4(vtep_ip, attr->nexthop);
	} else if (nhfamily == AF_INET6) {
		ipaddr_set_v6(vtep_ip, &attr->mp_nexthop_global);
	} else {
		ipaddr_set_v4(vtep_ip, attr->nexthop);
	}
}

static inline void
bgp_evpn_mh_fill_vtep_ip_from_pi(const struct bgp_path_info *pi,
				 struct ipaddr *vtep_ip)
{
	if (!pi || !pi->attr || !vtep_ip)
		return;

	/* Extract VTEP IP from BGP path attributes, not from prefix
	 * (prefix in global table has IP zeroed out)
	 */
	if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
	    pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4) {
		ipaddr_set_v4(vtep_ip, pi->attr->mp_nexthop_global_in);
	} else if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL ||
		   pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		   pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL ||
		   pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) {
		ipaddr_set_v6(vtep_ip, &pi->attr->mp_nexthop_global);
	}
}

void bgp_evpn_vtep_ip_to_attr_nh(const struct ipaddr *vtep_ip, struct attr *attr)
{
	if (!vtep_ip || !attr)
		return;

	/* v4 vtep use v4 attr.nexthop, v6 vtep use mp_nexthop_global */
	if (IS_IPADDR_V4(vtep_ip)) {
		attr->nexthop = vtep_ip->ipaddr_v4;
		attr->mp_nexthop_global_in = vtep_ip->ipaddr_v4;
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
	} else if (IS_IPADDR_V6(vtep_ip)) {
		IPV6_ADDR_COPY(&attr->mp_nexthop_global, &vtep_ip->ipaddr_v6);
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
}

static void bgp_evpn_local_es_end(struct bgp_evpn_es *es);
static struct bgp_evpn_es_vtep *bgp_evpn_es_vtep_add(struct bgp *bgp, struct bgp_evpn_es *es,
						     struct ipaddr vtep_ip, bool esr, int *zret);
static void bgp_evpn_es_cons_checks_pend_add(struct bgp_evpn_es *es);
static void bgp_evpn_es_cons_checks_pend_del(struct bgp_evpn_es *es);
static struct bgp_evpn_es_evi *bgp_evpn_local_es_evi_do_del(struct bgp_evpn_es_evi *es_evi,
							    bool closed);
static void bgp_evpn_l3nhg_update_on_vtep_chg(const struct bgp_evpn_es_vtep *es_vtep);
static void bgp_evpn_l3nhg_update_on_member_chg(const struct bgp_evpn_es *es);
static void bgp_evpn_es_mode_ask(struct bgp_evpn_es *es);
static enum zclient_send_status bgp_evpn_es_mode_tell(struct bgp *bgp, struct bgp_evpn_es *es);
static void bgp_evpn_path_fwd_set(struct bgp_path_evpn_nh_info *nh_info,
				  struct bgp_evpn_es_fwd *fwd);

DEFINE_MTYPE_STATIC(BGPD, BGP_EVPN_ES_FWD, "BGP EVPN ES forwarder in a VRF");
static void bgp_evpn_l3nhg_update(struct bgp_evpn_es_vrf *es_vrf, bool v6, bool changed);
static struct bgp_evpn_es *bgp_evpn_es_new(struct bgp *bgp, const esi_t *esi);
static void bgp_evpn_es_free(struct bgp_evpn_es *es, const char *caller);
static void bgp_evpn_path_es_unlink(struct bgp_path_es_info *es_info);

esi_t zero_esi_buf, *zero_esi = &zero_esi_buf;
static void bgp_evpn_run_consistency_checks(struct event *t);
static void bgp_evpn_path_nh_info_free(struct bgp_path_evpn_nh_info *nh_info);
static void bgp_evpn_path_nh_unlink(struct bgp_path_evpn_nh_info *nh_info);
static void bgp_evpn_path_nh_link(struct bgp *bgp_vrf, struct bgp_path_info *pi);
static struct bgp_evpn_nh *bgp_evpn_nh_find(struct bgp *bgp_vrf, struct ipaddr *ip);
static void bgp_evpn_es_vrf_delete(struct bgp_evpn_es_vrf *es_vrf);
static void bgp_evpn_es_ask(const struct bgp *bgp, const esi_t *esi);
static struct bgp_evpn_es_evi *bgp_evpn_es_evi_free(struct bgp_evpn_es_evi *es_evi);
static struct ipaddr bgp_evpn_es_peer_named(const struct bgp_dest *dest);
static void bgp_evpn_es_peer_settle(struct bgp *bgp, struct bgp_evpn_es *es,
				    const struct ipaddr *vtep_ip);
static void bgp_evpn_es_peers_settle(struct bgp *bgp, struct bgp_evpn_es *es);

/******************************************************************************
 * per-ES (Ethernet Segment) routing table
 *
 * Following routes are added to the ES's routing table -
 * 1. Local and remote ESR (Type-4)
 * 2. Local EAD-per-ES (Type-1).
 *
 * Key for these routes is {ESI, originator IP}. The VTEP is the next hop of
 * the selected path: mostly that same address, but two paths can differ in it
 * and two originators can share it. So behind each selection the whole table
 * says of the VTEP that was named before and of the one that is named now
 * whether it is a peer of the ES (bgp_evpn_es_peer_settle()).
 *
 * Note the following routes go into the VNI routing table (instead of the
 * ES routing table) -
 * 1. Remote EAD-per-ES
 * 2. Local and remote EAD-per-EVI
 */

/* Calculate the best path for a multi-homing (Type-1 or Type-4) route
 * installed in the ES's routing table.
 */
static int bgp_evpn_es_route_select_install_now(struct bgp *bgp, struct bgp_evpn_es *es,
						struct bgp_dest *dest, struct bgp_path_info *pi)
{
	int ret = 0;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_path_info *old_select; /* old best */
	struct bgp_path_info *new_select; /* new best */
	struct bgp_path_info *own;
	struct bgp_path_info_pair old_and_new;
	struct bgp_maxpaths_cfg one_path = bgp->maxpaths[afi][safi];

	bgp_path_info_unsorted(dest, pi);

	/*
	 * Compute the best path. The row names one node by it: there is no
	 * multipath here, and nobody takes a change of it.
	 */
	one_path.maxpaths_ebgp = 1;
	one_path.maxpaths_ibgp = 1;
	bgp_best_selection(bgp, dest, &one_path, &old_and_new, afi, safi);
	old_select = old_and_new.old;
	new_select = old_and_new.new;
	if (new_select)
		bgp_path_select_flags_unset(new_select,
					    BGP_PATH_MULTIPATH_CHG | BGP_PATH_LINK_BW_CHG);

	/*
	 * The row of this node's own address names this node while its route is
	 * there, whatever a policy gave the route of another with that address.
	 */
	own = bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_es(es));
	if (own && !CHECK_FLAG(own->flags, BGP_PATH_REMOVED))
		new_select = own;

	/*
	 * If the best path hasn't changed - see if something needs to be
	 * updated
	 */
	if (old_select && old_select == new_select && old_select->type == ZEBRA_ROUTE_BGP &&
	    old_select->sub_type == BGP_ROUTE_IMPORTED &&
	    !CHECK_FLAG(dest->flags, BGP_NODE_USER_CLEAR) &&
	    !CHECK_FLAG(old_select->flags, BGP_PATH_ATTR_CHANGED) &&
	    !bgp_addpath_is_addpath_used(&bgp->tx_addpath, afi, safi)) {
		bgp_zebra_clear_route_change_flags(dest);
		return ret;
	}

	/* If the user did a "clear" this flag will be set */
	UNSET_FLAG(dest->flags, BGP_NODE_USER_CLEAR);

	/* bestpath has changed; update relevant fields and install or uninstall
	 * into the zebra RIB.
	 */
	if (old_select || new_select)
		bgp_bump_version(dest);

	bgp_dest_select(dest, new_select);
	if (new_select)
		bgp_path_select_flags_unset(new_select, BGP_PATH_ATTR_CHANGED);

	/* Clear any route change flags. */
	bgp_zebra_clear_route_change_flags(dest);

	/* Reap old select bgp_path_info, if it has been removed */
	if (old_select && CHECK_FLAG(old_select->flags, BGP_PATH_REMOVED))
		bgp_path_info_reap(dest, old_select);

	return ret;
}

/*
 * The selection of dest: it takes every change of a path of dest made before it
 * ends. was: the VTEP dest named before the first of them. What comes goes
 * first, so an ES whose peer has another address is not without one for a moment.
 */
static int bgp_evpn_es_route_select_install_from(struct bgp *bgp, struct bgp_evpn_es *es,
						 struct bgp_dest *dest, struct bgp_path_info *pi,
						 const struct ipaddr *was)
{
	int ret = bgp_evpn_es_route_select_install_now(bgp, es, dest, pi);
	struct ipaddr named = bgp_evpn_es_peer_named(dest);

	bgp_evpn_es_peer_settle(bgp, es, &named);
	if (!ipaddr_is_same(&named, was))
		bgp_evpn_es_peer_settle(bgp, es, was);
	if (((const struct prefix_evpn *)bgp_dest_get_prefix(dest))->prefix.route_type ==
	    BGP_EVPN_ES_ROUTE)
		bgp_evpn_df_mark(es);
	bgp_path_dest_selection_taken(dest);
	return ret;
}

/* The same where the selected path has the attribute it was selected with. */
static int bgp_evpn_es_route_select_install(struct bgp *bgp, struct bgp_evpn_es *es,
					    struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct ipaddr was = bgp_evpn_es_peer_named(dest);

	return bgp_evpn_es_route_select_install_from(bgp, es, dest, pi, &was);
}

/*
 * other, a path of a peer, is in the row of the segment's table that holds this
 * node's own ES route: two nodes have one originator address, which only a
 * change of the configuration of one of them ends.
 */
static void bgp_evpn_es_same_originator_warn(const struct bgp_evpn_es *es,
					     const struct bgp_path_info *other)
{
	zlog_warn("ES %s: %pBP sends an ES route with the originator address %pIA of this node",
		  es->esi_str, other->peer, &es->originator_ip);
}

/* Install Type-1/Type-4 route entry in the per-ES routing table */
void bgp_evpn_es_copy_write(struct bgp_evpn_es *es, const struct prefix_evpn *p,
			    struct bgp_path_info *parent_pi)
{
	struct bgp *bgp = es->route_table->bgp;
	struct bgp_dest *dest BGP_DEST_AUTOUNLOCK = NULL;
	struct bgp_path_info *pi = NULL;
	struct attr *attr_new = NULL;
	struct ipaddr was;

	/* Create (or fetch) route within the VNI.
	 * NOTE: There is no RD here.
	 */
	dest = bgp_node_get(es->route_table, (struct prefix *)p);
	was = bgp_evpn_es_peer_named(dest);

	/* Check if route entry is already present. */
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (pi->extra && pi->extra->vrfleak &&
		    (struct bgp_path_info *)pi->extra->vrfleak->parent ==
			    parent_pi)
			break;

	if (!pi) {
		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(parent_pi->attr);

		/* Create new route with its attribute. */
		pi = info_make(parent_pi->type, BGP_ROUTE_IMPORTED, 0,
			       parent_pi->peer, attr_new, dest);
		bgp_path_info_flags_init(pi, BGP_PATH_VALID);
		bgp_path_info_extra_get(pi);
		if (!pi->extra->vrfleak)
			pi->extra->vrfleak =
				XCALLOC(MTYPE_BGP_ROUTE_EXTRA_VRFLEAK,
					sizeof(struct bgp_path_info_extra_vrfleak));
		bgp_path_info_leak_parent_set(pi, parent_pi, BGP_COPY_ES_IMPORT, 0);
		bgp_path_info_add(dest, pi);
		if (bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_es(es)))
			bgp_evpn_es_same_originator_warn(es, pi);
	} else {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    attrhash_cmp(pi->attr, parent_pi->attr))
			return;

		/* The attribute has changed. */
		/* Add (or update) attribute to hash. */
		attr_new = bgp_attr_intern(parent_pi->attr);

		/* Restore route, if needed. */
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			bgp_path_info_restore(dest, pi);

		/* Mark if nexthop has changed. */
		if (!IPV4_ADDR_SAME(&pi->attr->nexthop, &attr_new->nexthop))
			bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);

		/* Unintern existing, set to new. */
		bgp_path_attr_set(dest, pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
	}

	/* Perform route selection and update zebra, if required. */
	if (bgp_evpn_es_route_select_install_from(bgp, es, dest, pi, &was))
		flog_err(EC_BGP_EVPN_FAIL, "%u: Failed to install EVPN ES route in ESI %s",
			 bgp->vrf_id, es->esi_str);
}

/*
 * The live copy pi of an ES route in the table of the ES ends. The caller holds
 * its destination: the selection, which is never deferred here, reaps the copy,
 * and what zebra is told of the peers reads the destination behind it.
 */
void bgp_evpn_es_copy_end(struct bgp_evpn_es *es, struct bgp_path_info *pi)
{
	struct bgp *bgp = es->route_table->bgp;
	struct bgp_dest *dest = pi->net;

	bgp_path_info_mark_for_delete(dest, pi);
	if (bgp_evpn_es_route_select_install(bgp, es, dest, pi))
		flog_err(EC_BGP_EVPN_FAIL, "%u: Failed to uninstall EVPN ES route in ESI %s",
			 bgp->vrf_id, es->esi_str);
}

/* Whether attr has a route target, the one of an Ethernet segment included. */
bool evpn_attr_has_route_target(const struct attr *attr)
{
	const struct ecommunity *ecom = bgp_attr_exists(attr, BGP_ATTR_EXT_COMMUNITIES)
						? bgp_attr_get_ecommunity(attr)
						: NULL;

	for (uint32_t i = 0; ecom && i < ecom->size; i++)
		if (ecom->val[i * ecom->unit_size + 1] == ECOMMUNITY_ROUTE_TARGET)
			return true;
	return false;
}

/* Delete (and withdraw) local routes for specified ES from global and ES table.
 * Also remove all remote routes from the per ES table. Invoked when ES
 * is deleted.
 */
static void bgp_evpn_es_route_del_all(struct bgp *bgp, struct bgp_evpn_es *es)
{
	struct bgp_dest *dest;
	struct bgp_path_info *pi, *nextpi;

	if (bgp_evpn_is_es_local(es))
		bgp_evpn_local_es_end(es);

	/* Walk this ES's routing table and delete all routes. */
	for (dest = bgp_table_top(es->route_table); dest;
	     dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest);
		     (pi != NULL) && (nextpi = pi->next, 1); pi = nextpi) {
			bgp_path_info_mark_for_delete(dest, pi);
			dest = bgp_path_info_reap(dest, pi);

			assert(dest);
		}
	}

	/* The imported Type-4 routes were reaped, not uninstalled */
	bgp_evpn_es_peers_settle(bgp, es);
}

/*****************************************************************************
 * Base APIs for creating MH routes (Type-1 or Type-4) on local ethernet
 * segment updates.
 */

/* create or update local EVPN type1/type4 route entry.
 *
 * This could be in -
 *     the ES table if ESR/EAD-ES (or)
 *     the VNI table if EAD-EVI (or)
 *     the global table if ESR/EAD-ES/EAD-EVI
 *
 * Note: vpn is applicable only to EAD-EVI routes (NULL for EAD-ES and
 * ESR).
 *
 * A path of a peer under the same key (another node with this originator
 * address) stays beside it.
 */
void bgp_evpn_mh_route_update(struct bgp *bgp, struct bgp_evpn_es *es, struct evpn_bd *vpn,
			      afi_t afi, safi_t safi, struct bgp_dest *dest, struct attr *attr,
			      struct bgp_path_info **ri, int *route_changed)
{
	struct bgp_path_info *tmp_pi = NULL, *other;
	struct bgp_path_info *local_pi = NULL; /* local route entry if any */
	struct bgp_labels bgp_labels = {};
	struct attr *attr_new = NULL;
	struct prefix_evpn *evp;
	/* an EAD per EVI route is its VNI's, an ES or EAD per ES route its ES's */
	struct bgp_evpn_publisher publisher = vpn ? bgp_evpn_publisher_bd(vpn)
						  : bgp_evpn_publisher_es(es);

	*ri = NULL;
	evp = (struct prefix_evpn *)bgp_dest_get_prefix(dest);
	*route_changed = 1;

	local_pi = bgp_evpn_published_path(bgp, dest, publisher);

	/* create or update the entry */
	if (!local_pi) {

		/* Add or update attribute to hash */
		attr_new = bgp_attr_intern(attr);

		/* Create new route with its attribute. */
		tmp_pi = info_make(ZEBRA_ROUTE_BGP, BGP_ROUTE_STATIC, 0,
				   bgp->peer_self, attr_new, dest);
		bgp_path_info_flags_init(tmp_pi, BGP_PATH_VALID);
		bgp_evpn_path_publisher_set(tmp_pi, publisher);

		if (!vpn)
			for (other = bgp_dest_get_bgp_path_info(dest); other; other = other->next)
				if (other->sub_type == BGP_ROUTE_IMPORTED &&
				    !CHECK_FLAG(other->flags, BGP_PATH_REMOVED))
					bgp_evpn_es_same_originator_warn(es, other);

		/* add the newly created path to the route-node */
		bgp_path_info_add(dest, tmp_pi);
	} else {
		tmp_pi = local_pi;
		if (!CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED) && attrhash_cmp(tmp_pi->attr, attr))
			*route_changed = 0;
		else {
			/* The attribute has changed.
			 * Add (or update) attribute to hash.
			 */
			attr_new = bgp_attr_intern(attr);
			/* Restore route, if needed. */
			if (CHECK_FLAG(tmp_pi->flags, BGP_PATH_REMOVED))
				bgp_path_info_restore(dest, tmp_pi);

			bgp_path_attr_set(dest, tmp_pi, attr_new, BGP_PATH_ATTR_SET_ROUTE);
		}
	}

	/*
	 * An EAD route carries the label of its VNI (none for an EAD per ES
	 * route), written on every path this returns: a new one, and one that
	 * is updated or restored from a withdrawal not yet processed.
	 */
	if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE) {
		bgp_labels.num_labels = 1;
		if (vpn)
			vni2label(vpn->vni, &bgp_labels.label[0]);
		if (bgp_path_labels_set(dest, tmp_pi, &bgp_labels))
			*route_changed = 1;
	}

	if (*route_changed) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
			zlog_debug(
				"local ES %s vni %u route-type %s nexthop %pI4 updated",
				es ? es->esi_str : "Null", vpn ? vpn->vni : 0,
				evp->prefix.route_type == BGP_EVPN_ES_ROUTE
					? "esr"
					: (vpn ? "ead-evi" : "ead-es"),
				&attr->mp_nexthop_global_in);

		if (es) {
			struct ipaddr vtep_ip = {};

			if (IS_IPADDR_V4(&es->originator_ip))
				ipaddr_set_v4(&vtep_ip, attr->mp_nexthop_global_in);
			else if (IS_IPADDR_V6(&es->originator_ip))
				ipaddr_set_v6(&vtep_ip, &attr->mp_nexthop_global);

			frrtrace(4, frr_bgp, evpn_mh_local_ead_es_evi_route_upd, &es->esi,
				 (vpn ? vpn->vni : 0), evp->prefix.route_type, &vtep_ip);
		}
	}

	/* Return back th*e route entry. */
	*ri = tmp_pi;
}

/* Delete local EVPN ESR (type-4) and EAD (type-1) route
 *
 * Note: vpn is applicable only to EAD-EVI routes (NULL for EAD-ES and
 * ESR).
 *
 * The publication in the global table is found by its publisher under the
 * global key, and withdrawn also where the ES or VNI table holds no entry
 * under p: an EAD key there holds the originator, which can have changed
 * since the route went out, the global key does not.
 */
static int bgp_evpn_mh_route_delete(struct bgp *bgp, struct bgp_evpn_es *es, struct evpn_bd *vpn,
				    struct bgp_evpn_es_frag *es_frag, struct prefix_evpn *p)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct bgp_path_info *pi;
	struct bgp_dest *dest = NULL;	     /* dest in esi table */
	struct bgp_dest *global_dest = NULL; /* dest in global table */
	struct bgp_table *rt_table;
	struct prefix_rd *prd;
	/* the publisher bgp_evpn_mh_route_update() marks the route with */
	struct bgp_evpn_publisher publisher;

	if (vpn) {
		rt_table = vpn->ip_table;
		prd = &vpn->evi->prd;
		publisher = bgp_evpn_publisher_bd(vpn);
	} else {
		rt_table = es->route_table;
		prd = &es_frag->prd;
		publisher = bgp_evpn_publisher_es(es);
	}

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug(
			"local ES %s vni %u route-type %s nexthop %pIA delete",
			es->esi_str, vpn ? vpn->vni : 0,
			p->prefix.route_type == BGP_EVPN_ES_ROUTE
				? "esr"
				: (vpn ? "ead-evi" : "ead-es"),
			&es->originator_ip);

	frrtrace(4, frr_bgp, evpn_mh_local_ead_es_evi_route_del, &es->esi,
		 (vpn ? vpn->vni : 0), p->prefix.route_type, &es->originator_ip);
	/* Next, locate route node in the global EVPN routing table.
	 * Note that this table is a 2-level tree (RD-level + Prefix-level)
	 */
	global_dest = bgp_evpn_global_node_lookup(bgp->rib[afi][safi], safi, p,
						  prd, NULL);
	if (global_dest) {

		/* Delete route entry in the global EVPN table. */
		pi = delete_evpn_route_entry(bgp, afi, safi, global_dest, publisher);

		/* Schedule for processing - withdraws to peers happen from
		 * this table.
		 */
		if (pi)
			bgp_process(bgp, global_dest, pi, afi, safi);
		bgp_dest_unlock_node(global_dest);
	}

	/* the route node within the ESI or VNI, if any (there is no RD here) */
	dest = bgp_node_lookup(rt_table, (struct prefix *)p);
	if (!dest)
		return 0;

	/*
	 * Delete route entry in the ESI or VNI routing table by the selection
	 * of its owner, which reaps the local path: a route received with the
	 * same key (another router's route of this ES and originator) stays
	 * and is selected.
	 */
	pi = delete_evpn_route_entry(bgp, afi, safi, dest, publisher);
	if (pi) {
		if (vpn)
			evpn_route_select_install(bgp, vpn, dest, pi);
		else
			bgp_evpn_es_route_select_install(bgp, es, dest, pi);
	}

	assert(dest);
	bgp_dest_unlock_node(dest);

	return 0;
}

/*
 * vpn's table holds an EAD per EVI path vpn published. It can outlive the
 * VNI's last local ES-EVI: the path is keyed by the originator of the ES,
 * and an ES-EVI that goes after the originator changed looks it up under
 * the new one.
 */
static bool bgp_evpn_vni_has_local_ead_evi(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_dest *dest;
	const struct prefix_evpn *evp;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);
		if (evp->prefix.route_type == BGP_EVPN_AD_ROUTE &&
		    bgp_evpn_published_path(bgp, dest, bgp_evpn_publisher_bd(vpn))) {
			bgp_dest_unlock_node(dest);
			return true;
		}
	}
	return false;
}

/*
 * Delete all EAD/EVI local routes for this VNI from the global routing table,
 * when the VNI RD changes and when the VNI's local routes go
 * (delete_routes_for_vni()): the ones vpn published, none of another holder
 * of the RD (an EAD per ES route of a fragment, another VNI's EAD per EVI
 * route). These routes are scheduled for withdraw from peers. A VNI whose
 * table holds no EAD per EVI path of its own published none, so the RD's
 * table is not walked. Its goodbyes go with them: they are out under the same
 * RD, and nobody could withdraw them behind it.
 */
int delete_global_ead_evi_routes(struct bgp *bgp, struct evpn_bd *vpn)
{
	afi_t afi;
	safi_t safi;
	struct bgp_dest *bd;
	struct bgp_table *table;
	struct bgp_path_info *pi;

	bgp_evpn_farewells_vni_end(bgp, vpn->vni);
	if (!bgp_evpn_vni_has_local_ead_evi(bgp, vpn))
		return 0;

	afi = AFI_L2VPN;
	safi = SAFI_EVPN;

	/* Find the table of the VNI's RD in the global table */
	table = bgp_rd_table_lookup(bgp->rib[afi][safi], &vpn->evi->prd);
	if (table) {
		/*
		 * Iterate over all the routes in this table and delete EAD/EVI
		 * routes
		 */
		for (bd = bgp_table_top(table); bd; bd = bgp_route_next(bd)) {
			struct prefix_evpn *evp = (struct prefix_evpn *)&bd->rn->p;

			if (evp->prefix.route_type != BGP_EVPN_AD_ROUTE)
				continue;

			pi = delete_evpn_route_entry(bgp, afi, safi, bd,
						     bgp_evpn_publisher_bd(vpn));
			if (pi)
				bgp_process(bgp, bd, pi, afi, safi);
		}
	}

	return 0;
}

/*****************************************************************************
 * Ethernet Segment (Type-4) Routes
 * ESRs are used for DF election. Currently service-carving described in
 * RFC 7432 is NOT supported. Instead preference based DF election is
 * used by default.
 * Reference: draft-ietf-bess-evpn-pref-df
 */

/*
 * The RD the ES and EAD per ES routes of es_frag go under, NULL while the
 * fragment does not hold one, whatever its number: no route of the fragment
 * is originated then. One that went out between the withdrawal under the old
 * RD and the pass that writes the new one would have nobody to withdraw it.
 */
static struct prefix_rd *bgp_evpn_es_frag_rd(struct bgp_evpn_es_frag *es_frag)
{
	return es_frag->rd_held ? &es_frag->prd : NULL;
}

/* Build extended community for EVPN ES (type-4) route */
static void bgp_evpn_type4_route_extcomm_build(struct bgp_evpn_es *es, struct attr *attr)
{
	const struct evpn_df_say say = es->df_said;
	struct ecommunity_val eval_tmp;
	bgp_encap_types tnl_type;
	struct ethaddr mac;
	struct ecommunity *ecom;

	ecom = ecommunity_new();

	/* Encap. This is the first community; the ones below extend it. */
	tnl_type = BGP_ENCAP_TYPE_VXLAN;
	encode_encap_extcomm(tnl_type, &eval_tmp);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* ES import RT */
	memset(&mac, 0, sizeof(mac));
	es_get_system_mac(&es->esi, &mac);
	encode_es_rt_extcomm(&eval_tmp, &mac);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* DF election extended community */
	evpn_df_say_encode(&say, (uint8_t *)eval_tmp.val);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/* Create or update local type-4 route, under the RD the base fragment holds */
static void bgp_evpn_type4_route_update(struct bgp *bgp, struct bgp_evpn_es *es,
					struct prefix_evpn *p)
{
	int route_changed = 0;
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct attr attr;
	struct attr *attr_new = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi = NULL;

	memset(&attr, 0, sizeof(attr));

	/* Build path-attribute for this route. */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	/* v4 vtep use v4 attr.nexthop, v6 vtep use mp_nexthop_global */
	bgp_evpn_vtep_ip_to_attr_nh(&es->originator_ip, &attr);

	/* Set up extended community. */
	bgp_evpn_type4_route_extcomm_build(es, &attr);

	/* First, create (or fetch) route node within the ESI. */
	/* NOTE: There is no RD here. */
	dest = bgp_node_get(es->route_table, (struct prefix *)p);

	/* Create or update route entry. */
	bgp_evpn_mh_route_update(bgp, es, NULL, afi, safi, dest, &attr, &pi, &route_changed);
	attr_new = pi->attr;

	/* Perform route selection;
	 * this is just to set the flags correctly
	 * as local route in the ES always wins.
	 */
	bgp_evpn_es_route_select_install(bgp, es, dest, pi);
	bgp_dest_unlock_node(dest);

	/* If this is a new route or some attribute has changed, export the
	 * route to the global table. The route will be advertised to peers
	 * from there. Note that this table is a 2-level tree (RD-level +
	 * Prefix-level) similar to L3VPN routes.
	 */
	if (route_changed) {
		struct bgp_path_info *global_pi;

		dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi, p,
						&es->es_base_frag->prd, NULL);
		bgp_evpn_mh_route_update(bgp, es, NULL, afi, safi, dest,
					 attr_new, &global_pi, &route_changed);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, dest, global_pi, afi, safi);
		bgp_dest_unlock_node(dest);
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);
}

/* Process remote/received EVPN type-4 route (advertise or withdraw)  */
int bgp_evpn_type4_route_process(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
				 uint8_t *pfx, int psize, uint32_t addpath_id,
				 enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	esi_t esi;
	uint8_t ipaddr_len;
	struct ipaddr vtep_ip = {};
	struct prefix_rd prd;
	struct prefix_evpn p = {};

	/* Type-4 route should be either 23 or 35 bytes
	 *  RD (8), ESI (10), ip-len (1), ip (4 or 16)
	 */
	if (psize < EVPN_TYPE4_KEY_SIZE) {
		snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		return EVPN_NLRI_MALFORMED;
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, RD_BYTES);
	pfx += RD_BYTES;

	/* get the ESI */
	memcpy(&esi, pfx, ESI_BYTES);
	pfx += ESI_BYTES;

	/* Get the IP. */
	ipaddr_len = *pfx++;

	/* Validate */
	if (ipaddr_len != IPV4_MAX_BITLEN && ipaddr_len != IPV6_MAX_BITLEN) {
		snprintfrr(err->text, sizeof(err->text), "IP address length %u", ipaddr_len);
		return EVPN_NLRI_MALFORMED;
	}
	if (psize < EVPN_TYPE4_KEY_SIZE + (ipaddr_len / 8)) {
		snprintfrr(err->text, sizeof(err->text),
			   "IP address length %u in an NLRI of %d octets", ipaddr_len, psize);
		return EVPN_NLRI_MALFORMED;
	}

	if (ipaddr_len == IPV4_MAX_BITLEN) {
		SET_IPADDR_V4(&vtep_ip);
		memcpy(&vtep_ip.ipaddr_v4, pfx, IPV4_MAX_BYTELEN);
	} else if (ipaddr_len == IPV6_MAX_BITLEN) {
		SET_IPADDR_V6(&vtep_ip);
		IPV6_ADDR_COPY(&vtep_ip.ipaddr_v6, pfx);
	}

	build_evpn_type4_prefix(&p, &esi, vtep_ip);
	if (psize != EVPN_TYPE4_KEY_SIZE + (ipaddr_len / 8))
		return bgp_evpn_nlri_keyed_malformed(peer, afi, safi, &p, &prd, addpath_id, psize,
						     pass, err);
	/* Process the route. */
	if (pass == EVPN_NLRI_VALIDATE)
		return 0;
	if (attr) {
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi,
			   safi, ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL,
			   0, 0, NULL, NULL);
	} else {
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi,
			     ZEBRA_ROUTE_BGP, BGP_ROUTE_NORMAL, &prd, NULL, 0);
	}
	return 0;
}

/*****************************************************************************
 * Ethernet Auto Discovery (EAD/Type-1) route handling
 * There are two types of EAD routes -
 * 1. EAD-per-ES - Key: {ESI, ET=0xffffffff}
 * 2. EAD-per-EVI - Key: {ESI, ET=0}
 */

/* Extended communities associated with EAD-per-ES */
const struct bgp_evpn_settings *bgp_evpn_es_settings(const struct bgp_evpn_es *es)
{
	return bgp_evpn_settings_of(es->route_table->bgp);
}

static void bgp_evpn_type1_es_route_extcomm_build(struct bgp_evpn_es_frag *es_frag,
						  struct attr *attr)
{
	const struct list *export_rtl = bgp_evpn_es_settings(es_frag->es)->ead_es_export_rtl;
	struct ecommunity_val eval_tmp;
	bgp_encap_types tnl_type;
	struct listnode *evi_node, *rt_node;
	struct ecommunity *ecom;
	struct ecommunity *export_rt;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	struct bgp_evpn_es_evi *es_evi;

	ecom = ecommunity_new();

	/* Encap. This is the first community; the ones below extend it. */
	tnl_type = BGP_ENCAP_TYPE_VXLAN;
	encode_encap_extcomm(tnl_type, &eval_tmp);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* ESI label */
	encode_esi_label_extcomm(&eval_tmp, es_frag->es->out.single_active);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* Add export RTs for all L2-VNIs associated with this ES */
	/* XXX - suppress EAD-ES advertisement if there are no EVIs associated
	 * with it.
	 */
	if (listcount(export_rtl)) {
		/* TODO: convert to ecommunity_append_val_unchecked() once
		 * uniqueness and ordering are guaranteed here, too.
		 */
		for (ALL_LIST_ELEMENTS_RO(export_rtl, rt_node, export_rt))
			ecommunity_merge(ecom, export_rt);
	} else {
		for (ALL_LIST_ELEMENTS_RO(es_frag->es_evi_frag_list, evi_node, es_evi)) {
			if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
				continue;
			frr_each (bgp_evpn_effective_fq_rt_slu,
				  &es_evi->vpn->evi->effective_fq_export_rts, fq_rt)
				ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);
		}
	}

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/* Extended communities associated with EAD-per-EVI */
static void bgp_evpn_type1_evi_route_extcomm_build(struct bgp_evpn_es *es, struct evpn_bd *vpn,
						   struct attr *attr)
{
	struct ecommunity_val eval_tmp;
	bgp_encap_types tnl_type;
	struct ecommunity *ecom;
	struct bgp_evpn_effective_fq_rt *fq_rt;
	const struct bgp_evpn_es_evi *es_evi = bgp_evpn_es_evi_find(es, vpn);
	uint8_t said[EVPN_HO_WIRE_OCTETS];
	size_t octets;

	ecom = ecommunity_new();

	/* Encap. This is the first community; the export RTs below extend it. */
	tnl_type = BGP_ENCAP_TYPE_VXLAN;
	encode_encap_extcomm(tnl_type, &eval_tmp);
	ecommunity_append_val_unchecked(ecom, &eval_tmp);

	/* Add export RTs for the L2-VNI. */
	frr_each (bgp_evpn_effective_fq_rt_slu, &vpn->evi->effective_fq_export_rts, fq_rt)
		ecommunity_append_val_unchecked(ecom, &fq_rt->ecom_val);

	/* What this node says of the EVI, on a single-active segment alone. */
	octets = es_evi ? bgp_evpn_handover_said(es_evi, said) : 0;
	for (size_t i = 0; i < octets; i += ECOMMUNITY_SIZE) {
		memcpy(eval_tmp.val, said + i, ECOMMUNITY_SIZE);
		ecommunity_append_val_unchecked(ecom, &eval_tmp);
	}

	/* Attach the extended community last: bgp_attr_set_ecommunity()
	 * derives the EXT_COMMUNITIES attribute flag from the community size,
	 * so it must see the fully built (non-empty) community.
	 */
	bgp_attr_set_ecommunity(attr, ecom);
}

/* Update EVPN EAD (type-1) route -
 * vpn - valid for EAD-EVI routes and NULL for EAD-ES routes
 */
static void bgp_evpn_type1_route_update(struct bgp *bgp, struct bgp_evpn_es *es,
					struct evpn_bd *vpn, struct bgp_evpn_es_frag *es_frag,
					struct prefix_evpn *p)
{
	afi_t afi = AFI_L2VPN;
	safi_t safi = SAFI_EVPN;
	struct attr attr;
	struct attr *attr_new = NULL;
	struct bgp_dest *dest = NULL;
	struct bgp_path_info *pi = NULL;
	int route_changed = 0;
	struct prefix_rd *global_rd;

	/*
	 * An EAD per ES route goes under the RD its fragment holds, and its key
	 * has the fragment's number. An EAD per EVI route stays in the VNI's
	 * table while the VNI has no RD (evpn_bd_held_rd()): it goes out when
	 * the VNI gets one.
	 */
	global_rd = vpn ? evpn_bd_held_rd(vpn) : &es_frag->prd;

	memset(&attr, 0, sizeof(attr));

	/* Build path-attribute for this route. */
	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);
	bgp_evpn_vtep_ip_to_attr_nh(&es->originator_ip, &attr);


	if (vpn) {
		/* EAD-EVI route update */
		/* MPLS label */
		vni2label(vpn->vni, &(attr.label));

		/* Set up extended community */
		bgp_evpn_type1_evi_route_extcomm_build(es, vpn, &attr);

		/* First, create (or fetch) route node within the VNI. */
		dest = bgp_node_get(vpn->ip_table, (struct prefix *)p);

		/* Create or update route entry. */
		bgp_evpn_mh_route_update(bgp, es, vpn, afi, safi, dest, &attr, &pi, &route_changed);
	} else {
		/* EAD-ES route update */
		/* MPLS label is 0 for EAD-ES route */

		/* Set up extended community */
		bgp_evpn_type1_es_route_extcomm_build(es_frag, &attr);

		/* First, create (or fetch) route node within the ES. */
		/* NOTE: There is no RD here. */
		/* XXX: fragment ID must be included as a part of the prefix. */
		dest = bgp_node_get(es->route_table, (struct prefix *)p);

		/* Create or update route entry. */
		bgp_evpn_mh_route_update(bgp, es, vpn, afi, safi, dest, &attr, &pi, &route_changed);
	}

	attr_new = pi->attr;

	/* Perform route selection;
	 * this is just to set the flags correctly as local route in
	 * the ES always wins.
	 */
	evpn_route_select_install(bgp, vpn, dest, pi);
	bgp_dest_unlock_node(dest);

	/* If this is a new route or some attribute has changed, export the
	 * route to the global table. The route will be advertised to peers
	 * from there. Note that this table is a 2-level tree (RD-level +
	 * Prefix-level) similar to L3VPN routes.
	 */
	if (route_changed && global_rd) {
		struct bgp_path_info *global_pi;

		dest = bgp_evpn_global_node_get(bgp->rib[afi][safi], afi, safi,
						p, global_rd, NULL);
		bgp_evpn_mh_route_update(bgp, es, vpn, afi, safi, dest,
					 attr_new, &global_pi, &route_changed);

		/* Schedule for processing and unlock node. */
		bgp_process(bgp, dest, global_pi, afi, safi);
		bgp_dest_unlock_node(dest);
	}

	/* Unintern temporary. */
	aspath_unintern(&attr.aspath);
}

/*****************************************************************************
 * The routes this node has out for a local segment: the ES route, the EAD per
 * ES routes and the EAD per EVI routes. The three functions below alone
 * originate and withdraw them, by what bgp_evpn_es_want.h makes of the facts
 * of the moment. An event writes its fact and settles what the fact touches:
 * the segment, one fragment or one ES-EVI.
 *
 * The key of a route is in the object it belongs to: es->originator_ip, the RD
 * and its number in the fragment. Such a value is written, and the object
 * freed, only behind a settle that wants nothing.
 */

static const struct bgp_evpn_es_want bgp_evpn_es_want_nothing;

static struct bgp_evpn_es_want bgp_evpn_es_wants(const struct bgp_evpn_es *es)
{
	/*
	 * Without an entry the ES route has nothing to say. The commit that
	 * takes the entry away is here before or after zebra's word that the
	 * segment ends.
	 */
	const enum evpn_es_entry entry = bgp_evpn_df_entry(&es->esi);
	const struct bgp_evpn_es_facts facts = {
		.local = CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) &&
			 !CHECK_FLAG(es->flags, BGP_EVPNES_ENDS) && bgp_evpn_df_conf_find(&es->esi),
		.out = es->out.out,
		.waits = CHECK_FLAG(es->flags, BGP_EVPNES_WAITS),
		.single_active = es->out.out ? es->out.single_active
					     : entry == EVPN_ES_ENTRY_SINGLE_ACTIVE,
		.disabled = entry == EVPN_ES_ENTRY_DISABLED,
		.evi_tx = bgp_evpn_es_settings(es)->enable_ead_evi_tx,
		.evi_down_links = bgp_mh_info->ead_evi_adv_for_down_links,
		.say_waits = !es->df_says,
	};

	return bgp_evpn_es_want(&facts);
}

/* What to do for the route p of publisher in table, the segment's or a VNI's. */
static enum bgp_evpn_es_act bgp_evpn_es_route_act(struct bgp *bgp, struct bgp_table *table,
						  const struct prefix_evpn *p,
						  struct bgp_evpn_publisher publisher, bool wanted)
{
	const struct bgp_path_info *pi = NULL;
	struct bgp_dest *dest;

	dest = bgp_node_lookup(table, (const struct prefix *)p);
	if (dest) {
		pi = bgp_evpn_published_path(bgp, dest, publisher);
		bgp_dest_unlock_node(dest);
	}
	return bgp_evpn_es_act(wanted, pi && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED));
}

/*
 * This node is one of the nodes of es from here on, or is none any more. The way of
 * a host of a single-active segment stands on it.
 */
static void bgp_evpn_es_member_set(struct bgp *bgp, struct bgp_evpn_es *es, bool member)
{
	const bool moved = member != es->member;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;
	bool other_mode;

	es->member = member;
	other_mode = bgp_evpn_es_own_mode_set(es, member && bgp_evpn_df_entry(&es->esi) ==
								    EVPN_ES_ENTRY_SINGLE_ACTIVE);
	/*
	 * Bridge domains and tenants are there with the domain alone. At the
	 * end of bgpd the segments go last: no instance is left then.
	 */
	if (bm->terminating || !bgp->evpn_attachment)
		return;
	/* a handover begins with the settings, and ends when no route says the mode any more */
	if (bgp_evpn_handover_mode_moved(es))
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
			bgp_evpn_es_evi_say(es_evi);
	if (other_mode)
		bgp_evpn_es_mode_tell(bgp, es);
	if (moved)
		bgp_evpn_l3nhg_update_on_member_chg(es);
	if (other_mode)
		bgp_evpn_es_mode_ask(es);
}

/* The routes under the RD of a fragment: of the base one the ES route too. */
static void bgp_evpn_es_frag_settle(struct bgp_evpn_es_frag *es_frag,
				    const struct bgp_evpn_es_want *want)
{
	struct bgp_evpn_es *es = es_frag->es;
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	struct bgp_evpn_publisher publisher = bgp_evpn_publisher_es(es);
	enum bgp_evpn_es_act act;
	struct prefix_evpn p;

	if (es_frag == es->es_base_frag) {
		build_evpn_type4_prefix(&p, &es->esi, es->originator_ip);
		act = bgp_evpn_es_route_act(bgp, es->route_table, &p, publisher,
					    bgp_evpn_es_want_es(want, es_frag->rd_held));
		if (!bgp_evpn_es_may_have_es(want, es_frag->rd_held))
			bgp_evpn_df_own_away(es);
		else if (want->say_waits)
			bgp_evpn_df_own_ask(es);
		else
			bgp_evpn_df_own_out(es);
		if (act == BGP_EVPN_ES_ACT_ORIGINATE)
			bgp_evpn_type4_route_update(bgp, es, &p);
		else if (act == BGP_EVPN_ES_ACT_WITHDRAW)
			bgp_evpn_mh_route_delete(bgp, es, NULL, es_frag, &p);
		bgp_evpn_es_member_set(bgp, es, bgp_evpn_es_want_es(want, es_frag->rd_held));
	}

	build_evpn_type1_prefix(&p, BGP_EVPN_AD_ES_ETH_TAG, &es->esi, es->originator_ip);
	p.prefix.ead_addr.frag_id = es_frag->rd_id;
	act = bgp_evpn_es_route_act(bgp, es->route_table, &p, publisher,
				    bgp_evpn_es_want_ead_es(want, es_frag->rd_held,
							    listcount(es_frag->es_evi_frag_list)));
	if (act == BGP_EVPN_ES_ACT_ORIGINATE)
		bgp_evpn_type1_route_update(bgp, es, NULL, es_frag, &p);
	else if (act == BGP_EVPN_ES_ACT_WITHDRAW)
		bgp_evpn_mh_route_delete(bgp, es, NULL, es_frag, &p);
}

/* In the VNI's table: whether the VNI holds an RD for it is another matter. */
bool bgp_evpn_es_evi_is_out(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_es *es = es_evi->es;
	enum bgp_evpn_es_act act;
	struct prefix_evpn p;

	build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &es->esi, es->originator_ip);
	act = bgp_evpn_es_route_act(bgp_evpn_local_es_bgp(es), es_evi->vpn->ip_table, &p,
				    bgp_evpn_publisher_bd(es_evi->vpn), false);
	return act == BGP_EVPN_ES_ACT_WITHDRAW;
}

/*
 * A route of es_evi that is not out may come. It waits for what this node can say of itself.
 * While the other routes of a single-active segment are out it comes for an EVI that is known to
 * be at an open port alone. BGP_EVPNES_ADV_EVI follows behind the step of the segment: in between
 * nothing comes for one whose routes go.
 */
static bool es_evi_may_come(const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_es *es = es_evi->es;

	if (bgp_evpn_handover_first_waits(es_evi))
		return false;
	if (!es->out.out)
		return bgp_evpn_es_wants(es).evis;
	return !es->out.single_active || bgp_evpn_df_es_use(es, es_evi) == EVPN_HO_USE_KEPT;
}

bool bgp_evpn_es_evi_misses(const struct bgp_evpn_es_evi *es_evi)
{
	return CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_HELD_BACK) && es_evi_may_come(es_evi);
}

/*
 * The EAD per EVI route of es_evi. stays: its local half does not end. closed:
 * nobody can have a frame for it here, and zebra saw that. A remote
 * PE's attachment of the ES to the VNI shares the VNI's ES-EVI tree and has no
 * route of this PE (RFC 7432 8.4), nor has a VNI that is not live.
 *
 * What a single-active segment gives up says goodbye first. The farewell owns the
 * route from then on, and nothing else is said until it is over.
 */
static void bgp_evpn_es_evi_settle_as(struct bgp_evpn_es_evi *es_evi, bool stays, bool closed)
{
	struct bgp_evpn_es *es = es_evi->es;
	struct bgp *bgp = bgp_evpn_local_es_bgp(es);
	struct evpn_bd *vpn = es_evi->vpn;
	const struct bgp_evpn_es_want want = {
		.evis = CHECK_FLAG(es->flags, BGP_EVPNES_ADV_EVI),
	};
	enum bgp_evpn_es_act act;
	struct prefix_evpn p;
	bool there, wanted, held;
	uint64_t last;

	stays = stays && CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL);
	build_evpn_type1_prefix(&p, BGP_EVPN_AD_EVI_ETH_TAG, &es->esi, es->originator_ip);
	there = bgp_evpn_es_evi_is_out(es_evi);
	/* while the record is there, which has the last question of this node */
	if (there && evpn_bd_held_rd(vpn) && bgp_evpn_farewell_begins(es_evi, stays, closed)) {
		last = bgp_evpn_handover_goodbye(es_evi);
		bgp_evpn_type1_route_update(bgp, es, vpn, NULL, &p);
		bgp_evpn_farewell_takes(es_evi, &p, last);
		/* the one of the VNI: the one that is out is not the VNI's any more */
		bgp_evpn_mh_route_delete(bgp, es, vpn, NULL, &p);
		there = false;
	}
	/* in front of the route, which has what the record says */
	bgp_evpn_handover_settle(es_evi, stays);
	if (bgp_evpn_farewell_owns(es_evi, stays))
		return;
	wanted = bgp_evpn_es_want_ead_evi(&want, stays, evpn_bd_is_live(vpn));
	held = wanted && !there && !es_evi_may_come(es_evi);
	COND_FLAG(es_evi->flags, BGP_EVPNES_EVI_HELD_BACK, held);
	act = bgp_evpn_es_route_act(bgp, vpn->ip_table, &p, bgp_evpn_publisher_bd(vpn),
				    wanted && !held);
	if (act == BGP_EVPN_ES_ACT_ORIGINATE)
		bgp_evpn_type1_route_update(bgp, es, vpn, NULL, &p);
	else if (act == BGP_EVPN_ES_ACT_WITHDRAW)
		bgp_evpn_mh_route_delete(bgp, es, vpn, NULL, &p);
}

static void bgp_evpn_es_evi_settle(struct bgp_evpn_es_evi *es_evi)
{
	bgp_evpn_es_evi_settle_as(es_evi, true, bgp_evpn_handover_is_closed(es_evi));
}

void bgp_evpn_es_evi_say(struct bgp_evpn_es_evi *es_evi)
{
	bgp_evpn_es_evi_settle(es_evi);
}

/*
 * All of them. The EAD per EVI routes are walked only when they come or go as a
 * set, which BGP_EVPNES_ADV_EVI says: a port that flaps has them out all the
 * while. One of them alone is bgp_evpn_es_evi_settle()'s.
 */
static void bgp_evpn_es_settle_to(struct bgp_evpn_es *es, const struct bgp_evpn_es_want *want)
{
	struct bgp_evpn_es_frag *es_frag;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, es_frag))
		bgp_evpn_es_frag_settle(es_frag, want);

	if (want->evis != !!CHECK_FLAG(es->flags, BGP_EVPNES_ADV_EVI)) {
		COND_FLAG(es->flags, BGP_EVPNES_ADV_EVI, want->evis);
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
			bgp_evpn_es_evi_settle(es_evi);
	}
	/* those of EVIs that are not here any more too, and where the set stays as it is */
	bgp_evpn_farewells_follow(es);
}

/* The routes by what the last step of es came to. */
static void bgp_evpn_es_settle_behind(struct bgp_evpn_es *es, enum evpn_ho_es_does does)
{
	const struct bgp_evpn_es_want want = bgp_evpn_es_wants(es);
	const bool were_out = CHECK_FLAG(es->flags, BGP_EVPNES_ADV_EVI);
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	bgp_evpn_es_settle_to(es, &want);
	/* another mode: those that stay out say something else now */
	if (does != EVPN_HO_ES_ANNOUNCES || !were_out || !want.evis)
		return;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		bgp_evpn_es_evi_settle(es_evi);
}

void bgp_evpn_es_settle(struct bgp_evpn_es *es)
{
	const enum evpn_ho_es_does does = bgp_evpn_df_es_step(es);

	bgp_evpn_es_settle_behind(es, does);
}

void bgp_evpn_es_follow(struct bgp_evpn_es *es)
{
	const enum evpn_ho_es_does does = bgp_evpn_df_es_step(es);

	if (does != EVPN_HO_ES_KEEPS)
		bgp_evpn_es_settle_behind(es, does);
}

/* A setting of the domain over bgp changed that every local segment asks. */
static void bgp_evpn_local_es_settle_all(struct bgp *bgp)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (!bgp->evpn_attachment)
		return;
	for (ALL_LIST_ELEMENTS_RO(bgp->evpn_attachment->local_es_list, node, es))
		bgp_evpn_es_settle(es);
}

/* The export route targets of vpn changed. */
void update_type1_routes_for_evi(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_evpn_es_want want;
	struct bgp_evpn_es_evi *es_evi;

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree) {
		if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
			continue;
		want = bgp_evpn_es_wants(es_evi->es);
		if (es_evi->es_frag)
			bgp_evpn_es_frag_settle(es_evi->es_frag, &want);
		bgp_evpn_es_evi_settle(es_evi);
	}
}

/*
 * Process received EVPN type-1 route (advertise or withdraw).
 */
int bgp_evpn_type1_route_process(struct peer *peer, afi_t afi, safi_t safi, struct attr *attr,
				 uint8_t *pfx, int psize, uint32_t addpath_id,
				 enum evpn_nlri_pass pass, struct evpn_nlri_error *err)
{
	struct prefix_rd prd;
	esi_t esi;
	uint32_t eth_tag;
	mpls_label_t label[BGP_MAX_LABELS] = {};
	struct ipaddr vtep_ip = {};
	struct prefix_evpn p;

	if (psize < EVPN_TYPE1_KEY_SIZE) {
		snprintfrr(err->text, sizeof(err->text), "NLRI length %d", psize);
		return EVPN_NLRI_MALFORMED;
	}

	/* Make prefix_rd */
	prd.family = AF_UNSPEC;
	prd.prefixlen = 64;
	memcpy(&prd.val, pfx, RD_BYTES);
	pfx += RD_BYTES;

	/* get the ESI */
	memcpy(&esi, pfx, ESI_BYTES);
	pfx += ESI_BYTES;

	/* Copy Ethernet Tag */
	memcpy(&eth_tag, pfx, EVPN_ETH_TAG_BYTES);
	eth_tag = ntohl(eth_tag);
	pfx += EVPN_ETH_TAG_BYTES;

	/* EAD route prefix doesn't include the nexthop in the global
	 * table
	 */
	vtep_ip.ipa_type = IPADDR_V4;
	vtep_ip.ipaddr_v4.s_addr = INADDR_ANY;
	build_evpn_type1_prefix(&p, eth_tag, &esi, vtep_ip);
	if (psize != BGP_EVPN_TYPE1_PSIZE)
		return bgp_evpn_nlri_keyed_malformed(peer, afi, safi, &p, &prd, addpath_id, psize,
						     pass, err);

	/* The label stands behind the key */
	memcpy(&label[0], pfx, BGP_LABEL_BYTES);

	/* Process the route. */
	if (pass == EVPN_NLRI_VALIDATE)
		return 0;
	if (attr) {
		bgp_update(peer, (struct prefix *)&p, addpath_id, attr, afi, safi, ZEBRA_ROUTE_BGP,
			   BGP_ROUTE_NORMAL, &prd, &label[0], 1, 0, NULL, NULL);
	} else {
		bgp_withdraw(peer, (struct prefix *)&p, addpath_id, afi, safi, ZEBRA_ROUTE_BGP,
			     BGP_ROUTE_NORMAL, &prd, &label[0], 1);
	}
	return 0;
}

void bgp_evpn_mh_config_ead_export_rt(struct bgp *bgp,
				      struct ecommunity *ecomcfg, bool del)
{
	struct list *export_rtl = bgp->evpn_attachment->settings.ead_es_export_rtl;
	struct listnode *node, *nnode, *node_to_del;
	struct ecommunity *ecom;

	if (del) {
		if (ecomcfg == NULL) {
			/* Reset to default and process all routes. */
			for (ALL_LIST_ELEMENTS(export_rtl, node, nnode, ecom)) {
				ecommunity_free(&ecom);
				list_delete_node(export_rtl, node);
			}
		}

		/* Delete a specific export RT */
		else {
			node_to_del = NULL;

			for (ALL_LIST_ELEMENTS(export_rtl, node, nnode, ecom)) {
				if (ecommunity_match(ecom, ecomcfg)) {
					ecommunity_free(&ecom);
					node_to_del = node;
					break;
				}
			}

			assert(node_to_del);
			list_delete_node(export_rtl, node_to_del);
		}
	} else {
		listnode_add_sort(export_rtl, ecomcfg);
	}

	bgp_evpn_local_es_settle_all(bgp);
}

/*****************************************************************************/
/* Ethernet Segment Management
 * 1. Ethernet Segment is a collection of links attached to the same
 *    server (MHD) or switch (MHN)
 * 2. An Ethernet Segment can span multiple PEs and is identified by the
 *    10-byte ES-ID.
 * 3. Local ESs are configured in zebra and sent to BGP
 * 4. Remote ESs are created by BGP when one or more ES-EVIs reference it i.e.
 *    created on first reference and release on last de-reference
 * 5. An ES can be both local and remote. In fact most local ESs are expected
 *    to have an ES peer.
 */

/* A list of remote VTEPs is maintained for each ES. This list includes -
 * 1. VTEPs for which we have imported the ESR i.e. ES-peers
 * 2. VTEPs that have an "active" ES-EVI VTEP i.e. EAD-per-ES and EAD-per-EVI
 *    have been imported into one or more VNIs
 */
static int bgp_evpn_es_vtep_cmp(void *p1, void *p2)
{
	const struct bgp_evpn_es_vtep *es_vtep1 = p1;
	const struct bgp_evpn_es_vtep *es_vtep2 = p2;

	return ipaddr_cmp(&es_vtep1->vtep_ip, &es_vtep2->vtep_ip);
}

static struct bgp_evpn_es_vtep *bgp_evpn_es_vtep_new(struct bgp_evpn_es *es, struct ipaddr vtep_ip)
{
	struct bgp_evpn_es_vtep *es_vtep;

	es_vtep = XCALLOC(MTYPE_BGP_EVPN_ES_VTEP, sizeof(*es_vtep));

	es_vtep->es = es;
	es_vtep->vtep_ip = vtep_ip;
	ipaddr2str(&es_vtep->vtep_ip, es_vtep->vtep_str, sizeof(es_vtep->vtep_str));
	listnode_init(&es_vtep->es_listnode, es_vtep);
	listnode_add_sort(es->es_vtep_list, &es_vtep->es_listnode);
	/* another node, also where no ES route of it is here */
	bgp_evpn_df_mark(es);

	return es_vtep;
}

static void bgp_evpn_es_vtep_free(struct bgp_evpn_es_vtep *es_vtep)
{
	struct bgp_evpn_es *es = es_vtep->es;

	if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR) ||
			es_vtep->evi_cnt)
		/* as long as there is some reference we can't free it */
		return;

	list_delete_node(es->es_vtep_list, &es_vtep->es_listnode);
	XFREE(MTYPE_BGP_EVPN_ES_VTEP, es_vtep);
	bgp_evpn_df_mark(es);
}

/* check if VTEP is already part of the list */
static struct bgp_evpn_es_vtep *bgp_evpn_es_vtep_find(struct bgp_evpn_es *es,
		struct ipaddr vtep_ip)
{
	struct listnode *node = NULL;
	struct bgp_evpn_es_vtep *es_vtep;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (ipaddr_is_same(&es_vtep->vtep_ip, &vtep_ip))
			return es_vtep;
	}
	return NULL;
}

static bool bgp_evpn_es_is_single_active(const struct bgp_evpn_es *es)
{
	return evpn_es_mode(es->single_active_cnt) == EVPN_ES_SINGLE_ACTIVE;
}

/* How many EAD-per-ES routes of the other nodes say so. */
static unsigned int bgp_evpn_es_peers_single_active(const struct bgp_evpn_es *es)
{
	return es->single_active_cnt - es->says_single_active;
}

/* The EAD-per-ES routes of the ES do not say the same, which is a wrong configuration. */
bool bgp_evpn_es_mode_mismatch(const struct bgp_evpn_es *es)
{
	const unsigned int says = bgp_evpn_es_peers_single_active(es);

	return says && says != es->ead_es_cnt;
}

static struct evpn_es_vtep_told es_vtep_to_tell_as(const struct bgp_evpn_es_vtep *es_vtep,
						   bool active)
{
	const struct evpn_es_vtep_known known = {
		.es_route = CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR),
		.active = active,
		.single_active = bgp_evpn_es_is_single_active(es_vtep->es),
	};

	return evpn_es_vtep_to_tell(&known);
}

/* What zebra is to hold of es_vtep. */
static struct evpn_es_vtep_told bgp_evpn_es_vtep_to_tell(const struct bgp_evpn_es_vtep *es_vtep)
{
	return es_vtep_to_tell_as(es_vtep, es_vtep->active);
}

/* Whether es_vtep is active by a VNI that this zebra has named. */
static bool es_vtep_active_in_named(const struct bgp_evpn_es_vtep *es_vtep)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	const struct bgp_evpn_es_evi *es_evi;
	const struct listnode *node, *vtep_node;

	for (ALL_LIST_ELEMENTS_RO(es_vtep->es->es_evi_list, node, es_evi)) {
		if (bgp_model_evpn_vni_stale(es_evi->vpn->vni))
			continue;
		for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, vtep_node, evi_vtep))
			if (evi_vtep->es_vtep == es_vtep && evi_vtep->active)
				return true;
	}
	return false;
}

/* Tell zebra of a VTEP of a segment what es_vtep->told says, also that it is none any more */
static enum zclient_send_status bgp_zebra_send_remote_es_vtep(struct bgp *bgp,
							      struct bgp_evpn_es_vtep *es_vtep)
{
	struct bgp_evpn_es *es = es_vtep->es;
	const struct evpn_es_vtep_told *told = &es_vtep->told;
	bool add = told->there;
	struct stream *s;

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("%s: No zclient or zclient->sock exists",
				   __func__);
		return ZCLIENT_SEND_SUCCESS;
	}

	/* Don't try to register if Zebra doesn't know of this instance. */
	if (!IS_BGP_INST_KNOWN_TO_ZEBRA(bgp)) {
		if (BGP_DEBUG(zebra, ZEBRA))
			zlog_debug("No zebra instance, not installing remote es %s",
					es->esi_str);
		return ZCLIENT_SEND_SUCCESS;
	}

	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s,
		add ? ZEBRA_REMOTE_ES_VTEP_ADD : ZEBRA_REMOTE_ES_VTEP_DEL,
		bgp->vrf_id);
	stream_put(s, &es->esi, sizeof(esi_t));
	stream_put_ipaddr(s, &es_vtep->vtep_ip);
	if (add)
		stream_putl(s, told->flags);

	stream_putw_at(s, 0, stream_get_endp(s));

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Tx %s Remote ESI %s VTEP %pIA", add ? "ADD" : "DEL", es->esi_str,
			   &es_vtep->vtep_ip);

	frrtrace(3, frr_bgp, evpn_mh_vtep_zsend, add, es, es_vtep);

	return zclient_send_message(bgp_zclient);
}

void bgp_evpn_es_peers_say(struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->told.there)
			bgp_zebra_send_remote_es_vtep(bgp_evpn_local_es_bgp(es), es_vtep);
}

/* es_vtep or the mode of its ES changed: whether it is a next hop now, and what
 * zebra is told.
 */
static enum zclient_send_status bgp_evpn_es_vtep_re_eval_active(struct bgp *bgp,
								struct bgp_evpn_es_vtep *es_vtep)
{
	bool was_active = es_vtep->active, active = es_vtep->evi_cnt;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct evpn_es_vtep_told now;

	/* currently we need an active EVI reference to use the VTEP as
	 * a nexthop. this may change...
	 */
	bgp_evpn_es_vtep_active_set(es_vtep, active);
	now = bgp_evpn_es_vtep_to_tell(es_vtep);

	/*
	 * Behind the end of a replay that is less than the VTEP is, until the
	 * echo: bgp_evpn_mh_zebra_replay_es() writes what it left out into told.
	 */
	if (evpn_es_vtep_news(&es_vtep->told, &now) != EVPN_ES_VTEP_NO_NEWS) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("es %s vtep %pIA %s flags 0x%x", es_vtep->es->esi_str,
				   &es_vtep->vtep_ip, active ? "active" : "inactive", now.flags);

		es_vtep->told = now;
		ret = bgp_zebra_send_remote_es_vtep(bgp, es_vtep);
	}

	if (was_active != active) {
		/* The NHG is updated first for efficient failover handling.
		 * Note the NHG can be de-activated while there are bgp
		 * routes referencing it. Zebra is capable of handling that
		 * elegantly by holding the NHG till all routes using it are
		 * removed.
		 */
		bgp_evpn_l3nhg_update_on_vtep_chg(es_vtep);
		/* queue up the es for background consistency checks */
		bgp_evpn_es_cons_checks_pend_add(es_vtep->es);
	}

	return ret;
}

/* The mode of es changed: news of each VTEP that zebra has. */
static enum zclient_send_status bgp_evpn_es_mode_tell(struct bgp *bgp, struct bgp_evpn_es *es)
{
	enum zclient_send_status one, ret = ZCLIENT_SEND_SUCCESS;
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		one = bgp_evpn_es_vtep_re_eval_active(bgp, es_vtep);
		if (one != ZCLIENT_SEND_SUCCESS)
			ret = one;
	}
	return ret;
}

static struct bgp_evpn_es_vtep *bgp_evpn_es_vtep_add(struct bgp *bgp, struct bgp_evpn_es *es,
						     struct ipaddr vtep_ip, bool esr, int *zret)
{
	struct bgp_evpn_es_vtep *es_vtep;

	es_vtep = bgp_evpn_es_vtep_find(es, vtep_ip);

	if (!es_vtep)
		es_vtep = bgp_evpn_es_vtep_new(es, vtep_ip);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vtep %pIA add %s", es_vtep->es->esi_str, &es_vtep->vtep_ip,
			   esr ? "esr" : "ead");

	if (esr)
		SET_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR);
	else
		++es_vtep->evi_cnt;

	*zret = bgp_evpn_es_vtep_re_eval_active(bgp, es_vtep);

	return es_vtep;
}

static enum zclient_send_status
bgp_evpn_es_vtep_do_del(struct bgp *bgp, struct bgp_evpn_es_vtep *es_vtep,
			bool esr)
{
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vtep %pIA del %s", es_vtep->es->esi_str, &es_vtep->vtep_ip,
			   esr ? "esr" : "ead");
	if (esr) {
		UNSET_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR);
	} else {
		if (es_vtep->evi_cnt)
			--es_vtep->evi_cnt;
	}

	ret = bgp_evpn_es_vtep_re_eval_active(bgp, es_vtep);
	bgp_evpn_es_vtep_free(es_vtep);

	return ret;
}

/* The selected Type-4 route at dest of the ES table, if another node originated it */
static struct bgp_path_info *bgp_evpn_es_peer_route(const struct bgp_dest *dest)
{
	struct bgp_path_info *pi = bgp_dest_selected(dest);

	return pi && pi->type == ZEBRA_ROUTE_BGP && pi->sub_type == BGP_ROUTE_IMPORTED ? pi : NULL;
}

/* The VTEP that dest of the ES table names as a peer of the ES, IPADDR_NONE without one */
static struct ipaddr bgp_evpn_es_peer_named(const struct bgp_dest *dest)
{
	const struct bgp_path_info *pi = bgp_evpn_es_peer_route(dest);
	struct ipaddr vtep_ip = {};

	if (pi)
		bgp_evpn_mh_get_vtep_ip(pi->attr, &vtep_ip);
	return vtep_ip;
}

/* The route that makes vtep_ip a peer of the ES: the first in the table that names it */
static struct bgp_path_info *bgp_evpn_es_peer_route_of(struct bgp_evpn_es *es,
						       const struct ipaddr *vtep_ip)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct ipaddr named;

	if (!es->route_table)
		return NULL;

	for (dest = bgp_table_top(es->route_table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_evpn_es_peer_route(dest);
		if (!pi)
			continue;
		named = bgp_evpn_es_peer_named(dest);
		if (!ipaddr_is_same(&named, vtep_ip))
			continue;
		bgp_dest_unlock_node(dest);
		return pi;
	}
	return NULL;
}

/* A selected route of the ES table names vtep_ip now, or does not any more. */
static void bgp_evpn_es_peer_settle(struct bgp *bgp, struct bgp_evpn_es *es,
				    const struct ipaddr *vtep_ip)
{
	const struct bgp_path_info *pi;
	struct bgp_evpn_es_vtep *es_vtep;
	bool peer;
	int zret = 0;

	if (IS_IPADDR_NONE(vtep_ip))
		return;

	pi = bgp_evpn_es_peer_route_of(es, vtep_ip);
	es_vtep = bgp_evpn_es_vtep_find(es, *vtep_ip);
	peer = es_vtep && CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR);
	if (!pi) {
		if (peer)
			bgp_evpn_es_vtep_do_del(bgp, es_vtep, true);
		return;
	}
	if (!peer)
		bgp_evpn_es_vtep_add(bgp, es, *vtep_ip, true /*esr*/, &zret);
}

/* The ES table was emptied without a selection: its peers go. */
static void bgp_evpn_es_peers_settle(struct bgp *bgp, struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node, *next;

	for (ALL_LIST_ELEMENTS(es->es_vtep_list, node, next, es_vtep)) {
		const struct ipaddr vtep_ip = es_vtep->vtep_ip;

		bgp_evpn_es_peer_settle(bgp, es, &vtep_ip);
	}
	bgp_evpn_df_mark(es);
}

/********************** ES MAC-IP paths *************************************
 * 1. Local MAC-IP routes in the VNI routing table are linked to the
 * destination ES (macip_evi_path_list) for efficient updates on ES oper
 * state changes.
 * 2. Non-local MAC-IP routes in the global routing table are linked to
 * the destination for efficient updates on -
 * a. VTEP add/del - this results in a L3NHG update.
 * b. ES-VRF add/del - this may result in the host route being migrated to
 *    L3NHG or vice versa (flat multipath list).
 ****************************************************************************/
static void bgp_evpn_path_es_info_free(struct bgp_path_es_info *es_info)
{
	bgp_evpn_path_es_unlink(es_info);
	XFREE(MTYPE_BGP_EVPN_PATH_ES_INFO, es_info);
}

void bgp_evpn_path_mh_info_free(struct bgp_path_mh_info *mh_info)
{
	if (mh_info->es_info)
		bgp_evpn_path_es_info_free(mh_info->es_info);
	if (mh_info->nh_info)
		bgp_evpn_path_nh_info_free(mh_info->nh_info);
	XFREE(MTYPE_BGP_EVPN_PATH_MH_INFO, mh_info);
}

static struct bgp_path_es_info *
bgp_evpn_path_es_info_new(struct bgp_path_info *pi, vni_t vni)
{
	struct bgp_path_info_extra *e;
	struct bgp_path_mh_info *mh_info;
	struct bgp_path_es_info *es_info;

	e = bgp_path_info_extra_get(pi);

	/* If mh_info doesn't exist allocate it */
	mh_info = e->evpn->mh_info;
	if (!mh_info)
		e->evpn->mh_info = mh_info =
			XCALLOC(MTYPE_BGP_EVPN_PATH_MH_INFO,
				sizeof(struct bgp_path_mh_info));

	/* If es_info doesn't exist allocate it */
	es_info = mh_info->es_info;
	if (!es_info) {
		mh_info->es_info = es_info =
			XCALLOC(MTYPE_BGP_EVPN_PATH_ES_INFO,
				sizeof(struct bgp_path_es_info));
		es_info->vni = vni;
		es_info->pi = pi;
	}

	return es_info;
}

static void bgp_evpn_path_es_unlink(struct bgp_path_es_info *es_info)
{
	struct bgp_evpn_es *es = es_info->es;
	struct bgp_path_info *pi;

	if (!es)
		return;

	pi = es_info->pi;
	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("vni %u path %pFX unlinked from es %s", es_info->vni,
			   bgp_dest_get_prefix(pi->net), es->esi_str);

	if (es_info->vni)
		list_delete_node(es->macip_evi_path_list,
				 &es_info->es_listnode);
	else
		list_delete_node(es->macip_global_path_list,
				 &es_info->es_listnode);

	es_info->es = NULL;

	/* if there are no other references against the ES it
	 * needs to be freed
	 */
	bgp_evpn_es_free(es, __func__);

	/* Note we don't free the path es_info on unlink; it will be freed up
	 * along with the path.
	 */
}

static struct bgp_path_es_info *bgp_evpn_path_es_info(const struct bgp_path_info *pi)
{
	return pi->extra && pi->extra->evpn && pi->extra->evpn->mh_info
		       ? pi->extra->evpn->mh_info->es_info
		       : NULL;
}

bool bgp_evpn_path_es_link(struct bgp_path_info *pi, vni_t vni, const esi_t *esi)
{
	struct bgp_path_es_info *es_info = bgp_evpn_path_es_info(pi);
	struct bgp_evpn_es *es;

	/* if the esi is zero just unlink the path from the old es */
	if (!esi || !memcmp(esi, zero_esi, sizeof(*esi))) {
		if (es_info)
			bgp_evpn_path_es_unlink(es_info);
		return false;
	}

	/* setup es_info against the path if it doesn't already exist */
	if (!es_info)
		es_info = bgp_evpn_path_es_info_new(pi, vni);

	/* find-create ES */
	es = bgp_evpn_es_find(bgp_dest_bgp(pi->net), esi);
	if (!es)
		es = bgp_evpn_es_new(bgp_dest_bgp(pi->net), esi);

	/* dup check */
	if (es_info->es == es)
		return false;

	/* unlink old ES if any */
	bgp_evpn_path_es_unlink(es_info);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("vni %u path %pFX linked to es %s", vni, bgp_dest_get_prefix(pi->net),
			   es->esi_str);

	/* link mac-ip path to the new destination ES */
	es_info->es = es;
	listnode_init(&es_info->es_listnode, es_info);
	if (es_info->vni)
		listnode_add(es->macip_evi_path_list, &es_info->es_listnode);
	else
		listnode_add(es->macip_global_path_list, &es_info->es_listnode);
	return true;
}

void bgp_evpn_path_es_look(struct bgp_path_info *route)
{
	const esi_t *esi = bgp_evpn_attr_get_esi(route->attr);
	struct bgp_path_es_info *es_info = bgp_evpn_path_es_info(route);
	const struct bgp_evpn_es *es = es_info ? es_info->es : NULL;
	const struct bgp_evpn_es_host_facts facts = {
		.runs = bgp_evpn_runs_over(bgp_dest_bgp(route->net)),
		.removed = CHECK_FLAG(route->flags, BGP_PATH_REMOVED),
		.names = bgp_evpn_is_esi_valid(esi),
		.linked = es != NULL,
		.linked_there = es && !memcmp(&es->esi, esi, sizeof(*esi)),
	};

	switch (bgp_evpn_es_host_fate_decide(&facts)) {
	case BGP_EVPN_ES_HOST_STAYS:
		return;
	case BGP_EVPN_ES_HOST_LEAVES:
		bgp_evpn_path_es_unlink(es_info);
		return;
	case BGP_EVPN_ES_HOST_JOINS:
		bgp_evpn_path_es_link(route, 0, esi);
		return;
	}
}

/* The routes of the fragment, withdrawn under the RD it holds, which it holds no more. */
static void bgp_evpn_es_frag_rd_leave(struct bgp_evpn_es_frag *es_frag)
{
	if (!es_frag->rd_held)
		return;
	bgp_evpn_es_frag_settle(es_frag, &bgp_evpn_es_want_nothing);
	es_frag->rd_held = false;
	bgp_evpn_df_mark(es_frag->es);
}

static void bgp_evpn_es_frag_free(struct bgp_evpn_es_frag *es_frag)
{
	struct bgp_evpn_es *es = es_frag->es;

	/* its RD and its number are the key of its routes */
	bgp_evpn_es_frag_rd_leave(es_frag);
	if (es->es_base_frag == es_frag)
		es->es_base_frag = NULL;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s frag %u free", es->esi_str, es_frag->place);
	list_delete_node(es->es_frag_list, &es_frag->es_listnode);

	/* EVIs that are advertised using the info in this fragment */
	list_delete(&es_frag->es_evi_frag_list);

	XFREE(MTYPE_BGP_EVPN_ES_FRAG, es_frag);
	/* its number is free for one that found none */
	bgp_model_evpn_rd_pass_ask();
}

static void bgp_evpn_es_frag_free_unused(struct bgp_evpn_es_frag *es_frag)
{
	if ((es_frag->es->es_base_frag == es_frag) ||
	    listcount(es_frag->es_evi_frag_list))
		return;

	bgp_evpn_es_frag_free(es_frag);
}

static void bgp_evpn_es_frag_free_all(struct bgp_evpn_es *es)
{
	struct listnode *node;
	struct listnode *nnode;
	struct bgp_evpn_es_frag *es_frag;

	for (ALL_LIST_ELEMENTS(es->es_frag_list, node, nnode, es_frag))
		bgp_evpn_es_frag_free(es_frag);
}

/*
 * The instance a local segment is in: the one zebra named, whose table it has.
 * The end of the domain in it is that of its segments.
 */
struct bgp *bgp_evpn_local_es_bgp(const struct bgp_evpn_es *es)
{
	return es->route_table->bgp;
}

/* The number where a fragment begins: the same after a restart, on every machine. */
static uint16_t bgp_evpn_es_frag_rd_start(const struct bgp_evpn_es_frag *es_frag)
{
	return 1 + jhash(es_frag->es->esi.val, ESI_BYTES, es_frag->place) % BGP_RD_INDEX_MAX;
}

/* The fragment holds the RD written in it. */
static void bgp_evpn_es_frag_rd_enter(struct bgp_evpn_es_frag *es_frag)
{
	const struct bgp_evpn_es_want want = bgp_evpn_es_wants(es_frag->es);

	es_frag->rd_held = true;
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s frag %u has the RD %pRDP", es_frag->es->esi_str, es_frag->place,
			   &es_frag->prd);
	/* the ES route has a new key with that of the base one: what it says is decided first */
	if (es_frag == es_frag->es->es_base_frag)
		bgp_evpn_es_settle(es_frag->es);
	else
		bgp_evpn_es_frag_settle(es_frag, &want);
	bgp_evpn_df_mark(es_frag->es);
}

struct bgp_evpn_es_frag **bgp_evpn_es_frags_rd_want(bool evpn_on, const struct bgp *evpn,
						    struct bgp_rd_want **wants)
{
	struct bgp_evpn_es_frag **frags = NULL, *es_frag;
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (!evpn || !evpn->evpn_attachment)
		return NULL;

	RB_FOREACH (es, bgp_es_rb_head, &evpn->evpn_attachment->es_rb_tree)
		for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, es_frag)) {
			if (bgp_rd_frag_entitled(bgp_evpn_is_es_local(es), evpn_on,
						 bgp_evpn_local_es_bgp(es), evpn)) {
				*darr_append(frags) = es_frag;
				*darr_append(*wants) = (struct bgp_rd_want){
					.kind = BGP_RD_WANT_FRAGMENT,
					.number = es_frag->rd_id,
					.start = bgp_evpn_es_frag_rd_start(es_frag),
				};
				continue;
			}
			bgp_evpn_es_frag_rd_leave(es_frag);
			es_frag->rd_id = 0;
			es_frag->rd_none = "EVPN does not run in the instance of its segment";
		}
	return frags;
}

void bgp_evpn_es_frags_rd_follow(struct bgp_evpn_es_frag *const *frags,
				 const struct bgp_rd_answer *answers)
{
	struct bgp_evpn_es_frag *es_frag;
	enum bgp_rd_act act;
	struct prefix_rd now;
	const char *none;
	bool holds;

	for (unsigned int i = 0; i < darr_len(frags); i++) {
		es_frag = frags[i];
		holds = answers[i].status == BGP_RD_GIVEN;
		form_auto_rd(bgp_evpn_local_es_bgp(es_frag->es)->router_id, answers[i].number,
			     &now);
		act = bgp_rd_step(es_frag->rd_held, &es_frag->prd, holds, &now);
		if (act == BGP_RD_ACT_MOVE)
			zlog_info("ES %s: its routes under the RD %pRDP move to %pRDP",
				  es_frag->es->esi_str, &es_frag->prd, &now);
		none = bgp_rd_none_text(answers[i].status);
		if (answers[i].status == BGP_RD_NONE_FREE && es_frag->rd_none != none)
			zlog_warn("ES %s: a fragment has no RD, every number is taken",
				  es_frag->es->esi_str);
		if (act == BGP_RD_ACT_LEAVE || act == BGP_RD_ACT_MOVE)
			bgp_evpn_es_frag_rd_leave(es_frag);
		es_frag->rd_id = answers[i].number;
		es_frag->prd = now;
		es_frag->rd_none = none;
	}
	for (unsigned int i = 0; i < darr_len(frags); i++)
		if (frags[i]->rd_id && !frags[i]->rd_held)
			bgp_evpn_es_frag_rd_enter(frags[i]);
}

/* the order of the fragments of an ES: their places */
static int bgp_evpn_es_frag_cmp(void *p1, void *p2)
{
	const struct bgp_evpn_es_frag *a = p1, *b = p2;

	return numcmp(a->place, b->place);
}

/* A fragment without an RD: the pass it asks for gives it one, and originates its routes. */
static struct bgp_evpn_es_frag *bgp_evpn_es_frag_new(struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_frag *es_frag, *other;
	struct listnode *node;

	es_frag = XCALLOC(MTYPE_BGP_EVPN_ES_FRAG, sizeof(*es_frag));
	es_frag->es = es;
	es_frag->rd_none = "its number is not assigned yet";
	/* the list has them by their places: the first gap */
	for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, other)) {
		if (other->place != es_frag->place)
			break;
		es_frag->place++;
	}

	/* EVIs that are advertised using the info in this fragment */
	es_frag->es_evi_frag_list = list_new();
	listset_app_node_mem(es_frag->es_evi_frag_list);

	/* Link the fragment to the parent ES */
	listnode_init(&es_frag->es_listnode, es_frag);
	listnode_add_sort(es->es_frag_list, &es_frag->es_listnode);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s frag %u new", es->esi_str, es_frag->place);
	bgp_model_evpn_rd_pass_ask();
	return es_frag;
}

static struct bgp_evpn_es_frag *
bgp_evpn_es_find_frag_with_space(struct bgp_evpn_es *es)
{
	struct listnode *node;
	struct bgp_evpn_es_frag *es_frag;

	for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, es_frag)) {
		if (listcount(es_frag->es_evi_frag_list) <
		    bgp_evpn_es_settings(es)->evi_per_es_frag)
			return es_frag;
	}

	/* No frags where found with space; allocate a new one */
	return bgp_evpn_es_frag_new(es);
}

/* Link the ES-EVI to one of the ES fragments */
static void bgp_evpn_es_frag_evi_add(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_frag *es_frag;
	struct bgp_evpn_es *es = es_evi->es;

	if (es_evi->es_frag ||
	    !(CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL)))
		return;

	es_frag = bgp_evpn_es_find_frag_with_space(es);

	es_evi->es_frag = es_frag;
	listnode_init(&es_evi->es_frag_listnode, es_evi);
	listnode_add(es_frag->es_evi_frag_list, &es_evi->es_frag_listnode);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vni %d linked to frag %u", es->esi_str, es_evi->vpn->vni,
			   es_frag->place);
}

/*
 * UnLink the ES-EVI from the ES fragment, which is returned: the caller settles
 * it, once behind all it changes, or frees it (bgp_evpn_es_frag_free_unused()).
 */
static struct bgp_evpn_es_frag *bgp_evpn_es_frag_evi_unlink(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_frag *es_frag = es_evi->es_frag;

	if (!es_frag)
		return NULL;

	es_evi->es_frag = NULL;
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vni %d unlinked from frag %u", es_frag->es->esi_str,
			   es_evi->vpn->vni, es_frag->place);

	list_delete_node(es_frag->es_evi_frag_list, &es_evi->es_frag_listnode);
	return es_frag;
}

/*
 * The same, and the fragment goes with its last EVI. We don't attempt to
 * coalesce frags that may not be full.
 */
static void bgp_evpn_es_frag_evi_del(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_frag *es_frag = bgp_evpn_es_frag_evi_unlink(es_evi);

	if (es_frag)
		bgp_evpn_es_frag_free_unused(es_frag);
}

/* Link the ES-EVIs to one of the ES fragments */
static void bgp_evpn_es_frag_evi_update_all(struct bgp_evpn_es *es, bool add)
{
	struct listnode *node;
	struct bgp_evpn_es_evi *es_evi;

	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi)) {
		if (add)
			bgp_evpn_es_frag_evi_add(es_evi);
		else
			bgp_evpn_es_frag_evi_del(es_evi);
	}
}

/* compare ES-IDs for the global ES RB tree */
static int bgp_es_rb_cmp(const struct bgp_evpn_es *es1,
		const struct bgp_evpn_es *es2)
{
	return memcmp(&es1->esi, &es2->esi, ESI_BYTES);
}
RB_GENERATE(bgp_es_rb_head, bgp_evpn_es, rb_node, bgp_es_rb_cmp);

struct bgp_evpn_es *bgp_evpn_es_find(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es tmp;

	if (!bgp->evpn_attachment)
		return NULL;
	memcpy(&tmp.esi, esi, sizeof(esi_t));
	return RB_FIND(bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree, &tmp);
}

/*
 * The segment of the domain over bgp behind esi in the order of the ESIs, whether esi
 * has one or not, the first one for NULL. What a walk does to one can end any other.
 */
static struct bgp_evpn_es *bgp_evpn_es_behind(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es tmp, *es;

	if (!bgp->evpn_attachment)
		return NULL;
	if (!esi)
		return RB_MIN(bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree);
	memcpy(&tmp.esi, esi, sizeof(esi_t));
	es = RB_NFIND(bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree, &tmp);
	return es && !memcmp(&es->esi, esi, sizeof(esi_t)) ? RB_NEXT(bgp_es_rb_head, es) : es;
}

/* The attachment of the domain that es is a segment of. */
static struct bgp_evpn_attachment *bgp_evpn_es_attachment(const struct bgp_evpn_es *es)
{
	return es->route_table->bgp->evpn_attachment;
}

struct bgp_evpn_es *bgp_evpn_es_next(struct bgp_evpn_es *es)
{
	struct bgp_evpn_attachment *att = es ? bgp_evpn_es_attachment(es) : NULL;
	struct bgp_evpn_es *next = es ? RB_NEXT(bgp_es_rb_head, es) : NULL;

	while (!next && (att = bgp_evpn_attachment_next(att)))
		next = RB_MIN(bgp_es_rb_head, &att->es_rb_tree);
	return next;
}

struct bgp_evpn_es *bgp_evpn_local_es_next(const struct bgp_evpn_es *es)
{
	struct bgp_evpn_attachment *att = es ? bgp_evpn_es_attachment(es) : NULL;
	struct listnode *node = es ? listnextnode(&es->es_listnode) : NULL;

	while (!node && (att = bgp_evpn_attachment_next(att)))
		node = listhead(att->local_es_list);
	return node ? listgetdata(node) : NULL;
}

static struct bgp_evpn_es *bgp_evpn_es_new(struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es *es;

	es = XCALLOC(MTYPE_BGP_EVPN_ES, sizeof(struct bgp_evpn_es));
	es->incarnation = bgp_evpn_incarnation_next();

	/* set the ESI */
	memcpy(&es->esi, esi, sizeof(esi_t));

	/* Initialise the VTEP list */
	es->es_vtep_list = list_new();
	listset_app_node_mem(es->es_vtep_list);
	es->es_vtep_list->cmp = bgp_evpn_es_vtep_cmp;

	esi_to_str(&es->esi, es->esi_str, sizeof(es->esi_str));

	/* Initialize the ES routing table */
	es->route_table = bgp_table_init(bgp, AFI_L2VPN, SAFI_EVPN);
	es->route_table->owner_selects = true;
	es->route_table->never_defers = true;

	/* Add to rb_tree */
	RB_INSERT(bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree, es);

	/* Initialise the ES-EVI list */
	es->es_evi_list = list_new();
	listset_app_node_mem(es->es_evi_list);
	bgp_evpn_df_es_new(es);

	/* Initialise the ES-VRF list used for L3NHG management */
	es->es_vrf_list = list_new();
	listset_app_node_mem(es->es_vrf_list);

	/* Initialise the route list used for efficient event handling */
	es->macip_evi_path_list = list_new();
	listset_app_node_mem(es->macip_evi_path_list);
	es->macip_global_path_list = list_new();
	listset_app_node_mem(es->macip_global_path_list);
	es->es_frag_list = list_new();
	es->es_frag_list->cmp = bgp_evpn_es_frag_cmp;
	listset_app_node_mem(es->es_frag_list);

	QOBJ_REG(es, bgp_evpn_es);

	return es;
}

/* Free a given ES -
 * This just frees appropriate memory, caller should have taken other
 * needed actions.
 */
static void bgp_evpn_es_free(struct bgp_evpn_es *es, const char *caller)
{
	if (CHECK_FLAG(es->flags, (BGP_EVPNES_LOCAL | BGP_EVPNES_REMOTE)) ||
	    listcount(es->macip_evi_path_list) ||
	    listcount(es->macip_global_path_list))
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("%s: es %s free", caller, es->esi_str);

	/* Clean up any remaining ES-VRFs */
	if (es->es_vrf_list) {
		struct listnode *node, *next;
		struct bgp_evpn_es_vrf *es_vrf;

		for (ALL_LIST_ELEMENTS(es->es_vrf_list, node, next, es_vrf)) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
				zlog_debug("es %s vrf %u cleanup with evi ref_cnt %d", es->esi_str,
					   es_vrf->bgp_vrf->vrf_id, es_vrf->ref_cnt);
			bgp_evpn_es_vrf_delete(es_vrf);
		}
		list_delete(&es->es_vrf_list);
	}

	/* Clean up any remaining ES-EVIs */
	if (es->es_evi_list) {
		struct listnode *node, *next;
		struct bgp_evpn_es_evi *es_evi;

		for (ALL_LIST_ELEMENTS(es->es_evi_list, node, next, es_evi)) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
				zlog_debug("es %s cleanup ES-EVI VNI %u flags 0x%x", es->esi_str,
					   es_evi->vpn->vni, es_evi->flags);
			bgp_evpn_es_evi_free(es_evi);
		}
		list_delete(&es->es_evi_list);
	}
	bgp_evpn_df_es_free(es);

	/* The VTEPs are members of the list (node memory by app): dropping
	 * the list frees none of them. None is due here once the ES table and
	 * the ES-EVIs dropped their references; one a teardown left (its
	 * references were the ES's own) is freed with the list, not leaked.
	 */
	{
		struct listnode *node, *next;
		struct bgp_evpn_es_vtep *es_vtep;

		for (ALL_LIST_ELEMENTS(es->es_vtep_list, node, next, es_vtep)) {
			if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
				zlog_debug("es %s vtep %pIA freed with the ES, flags 0x%x evi_cnt %u",
					   es->esi_str, &es_vtep->vtep_ip, es_vtep->flags,
					   es_vtep->evi_cnt);
			list_delete_node(es->es_vtep_list, &es_vtep->es_listnode);
			XFREE(MTYPE_BGP_EVPN_ES_VTEP, es_vtep);
		}
	}
	list_delete(&es->es_vtep_list);
	list_delete(&es->macip_evi_path_list);
	list_delete(&es->macip_global_path_list);
	list_delete(&es->es_frag_list);

	/* remove the entry from various databases */
	bgp_evpn_es_word_segment_ends(es);
	RB_REMOVE(bgp_es_rb_head, &bgp_evpn_es_attachment(es)->es_rb_tree, es);
	bgp_evpn_es_cons_checks_pend_del(es);
	/* it says whose segment es is */
	bgp_table_unlock(es->route_table);

	QOBJ_UNREG(es);
	XFREE(MTYPE_BGP_EVPN_ES, es);
}

/*
 * init local info associated with the ES
 *
 * An ES that becomes local in LACP bypass counts as remote. Whether it is
 * local is asked from here on, so both flags are set at once.
 */
static void bgp_evpn_es_local_info_set(struct bgp *bgp, struct bgp_evpn_es *es, bool bypass)
{
	if (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
		return;

	SET_FLAG(es->flags, BGP_EVPNES_LOCAL);
	if (bypass)
		SET_FLAG(es->flags, BGP_EVPNES_BYPASS);
	else
		UNSET_FLAG(es->flags, BGP_EVPNES_BYPASS);

	listnode_init(&es->es_listnode, es);
	listnode_add(bgp->evpn_attachment->local_es_list, &es->es_listnode);

	/* setup the first ES fragment; more fragments may be allocated based
	 * on the the number of EVI entries
	 */
	es->es_base_frag = bgp_evpn_es_frag_new(es);
	/* distribute ES-EVIs to one or more ES fragments */
	bgp_evpn_es_frag_evi_update_all(es, true);
}

/* clear any local info associated with the ES */
static void bgp_evpn_es_local_info_clear(struct bgp_evpn_es *es, bool finish)
{
	struct bgp *bgp = es->route_table->bgp;
	const esi_t esi = es->esi;

	if (!CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
		return;

	/* clear the es frag references and free them up */
	bgp_evpn_es_frag_evi_update_all(es, false);
	bgp_evpn_es_frag_free_all(es);

	UNSET_FLAG(es->flags, BGP_EVPNES_LOCAL | BGP_EVPNES_ENDS);
	bgp_evpn_df_es_end(es);

	/* remove from the ES local list */
	list_delete_node(bgp->evpn_attachment->local_es_list, &es->es_listnode);

	if (!finish)
		bgp_evpn_es_hosts_look(bgp, &esi);

	/* with the last host on it the segment has ended in between */
	es = bgp_evpn_es_find(bgp, &esi);
	if (es)
		bgp_evpn_es_free(es, __func__);
}

/* eval remote info associated with the ES */
static void bgp_evpn_es_remote_info_re_eval(struct bgp_evpn_es *es)
{
	if (es->remote_es_evi_cnt) {
		SET_FLAG(es->flags, BGP_EVPNES_REMOTE);
	} else {
		if (CHECK_FLAG(es->flags, BGP_EVPNES_REMOTE)) {
			UNSET_FLAG(es->flags, BGP_EVPNES_REMOTE);
			bgp_evpn_es_free(es, __func__);
		}
	}
}

/* If ES is present and local it needs to be active/oper-up for
 * including L3 EC
 */
bool bgp_evpn_es_add_l3_attrs_ok(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es *es;

	if (!esi || !bgp_mh_info->suppress_l3_ecomm_on_inactive_es)
		return true;

	es = bgp_evpn_es_find(bgp, esi);

	return (!es || !CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) ||
		bgp_evpn_local_es_is_active(es));
}

/* The bridge domain whose table holds pi, NULL for a path of another table or of none. */
static struct evpn_bd *bgp_evpn_path_bd(const struct bgp_path_info *pi)
{
	return pi->net ? bgp_dest_table(pi->net)->evpn_bd : NULL;
}

/* A host of this node in a bridge domain, not one that is about to go. */
static bool bgp_evpn_is_bd_local_path(const struct bgp_path_info *pi)
{
	return bgp_evpn_path_bd(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
	       pi->type == ZEBRA_ROUTE_BGP && pi->sub_type == BGP_ROUTE_STATIC;
}

/*
 * The routes of this node's hosts on the segment esi, those of a MAC address
 * alone too, are built again, each with the selection of its destination. That
 * can free a withdrawn path, and the segment goes with the last one. So a turn leaves
 * nothing to the next: the first host goes to the end of the list and has its
 * turn, as often as there were hosts. The instance of a host is that of its
 * bridge domain's table. The segment does not say it: that of a peer has no
 * bridge domain.
 */
static void bgp_evpn_es_local_hosts_update(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);
	unsigned int turns = es ? listcount(es->macip_evi_path_list) : 0;
	struct bgp_path_es_info *es_info;
	struct bgp_path_info *pi;

	for (; turns; turns--) {
		es = bgp_evpn_es_find(bgp, esi);
		if (!es || list_isempty(es->macip_evi_path_list))
			return;
		es_info = listgetdata(listhead(es->macip_evi_path_list));
		list_delete_node(es->macip_evi_path_list, &es_info->es_listnode);
		listnode_add(es->macip_evi_path_list, &es_info->es_listnode);

		/* the same ones that bgp_evpn_es_hosts_mark() marks */
		pi = es_info->pi;
		if (!bgp_evpn_is_bd_local_path(pi))
			continue;

		if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
			zlog_debug("update path %d %pFX linked to es %s", es_info->vni,
				   bgp_dest_get_prefix(pi->net), es->esi_str);

		bgp_evpn_update_type2_route_entry(bgp_dest_bgp(pi->net), bgp_evpn_path_bd(pi),
						  pi->net, pi, __func__);
	}
}

/* Update all local MAC-IP routes in the VNI routing table associated
 * with the ES. When the ES is down the routes are advertised without
 * the L3 extcomm
 */
static void bgp_evpn_mac_update_on_es_oper_chg(struct bgp_evpn_es *es)
{
	const esi_t esi = es->esi;

	if (!bgp_mh_info->suppress_l3_ecomm_on_inactive_es)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("update paths linked to es %s on oper chg",
			   es->esi_str);

	bgp_evpn_es_local_hosts_update(es->route_table->bgp, &esi);
}

/* A received path in a table (a path without a destination is no route) */
static bool bgp_evpn_is_valid_bgp_path(struct bgp_path_info *pi)
{
	return (pi->net && CHECK_FLAG(pi->flags, BGP_PATH_VALID) && pi->type == ZEBRA_ROUTE_BGP &&
		pi->sub_type == BGP_ROUTE_NORMAL);
}

/* A copy of a received path in a bridge domain, not one that is about to go. */
static bool bgp_evpn_is_bd_copy(const struct bgp_path_info *pi)
{
	return bgp_evpn_path_bd(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED);
}

/*
 * Every destination with a host of es waits for its selection. The routes are
 * the same: BGP_PATH_IGP_CHANGED has a winner that stays told to zebra again.
 */
static void bgp_evpn_es_hosts_mark(struct bgp_evpn_es *es)
{
	struct bgp_path_es_info *es_info;
	struct bgp_copy_link *link;
	struct bgp_path_info *pi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->macip_global_path_list, node, es_info)) {
		pi = es_info->pi;
		if (!pi->net || CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
			continue;
		bgp_path_dest_mark(pi->net, pi);
		if (!pi->copies)
			continue;
		frr_each (bgp_copy_links, &pi->copies->links, link) {
			if (bgp_evpn_is_bd_copy(link->copy))
				bgp_path_info_igp_changed(link->copy);
		}
	}
	for (ALL_LIST_ELEMENTS_RO(es->macip_evi_path_list, node, es_info))
		if (bgp_evpn_is_bd_local_path(es_info->pi))
			bgp_path_info_set_flag(es_info->pi->net, es_info->pi, BGP_PATH_IGP_CHANGED);
}

/* The segment whose table has pi, a copy of an ES route, or NULL */
static struct bgp_evpn_es *bgp_evpn_path_segment(const struct bgp_path_info *pi)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(pi->net);

	return pi->extra->vrfleak->link.kind == BGP_COPY_ES_IMPORT
		       ? bgp_evpn_es_find(bgp_dest_bgp(pi->net), &evp->prefix.es_addr.esi)
		       : NULL;
}

static struct bgp_path_info *bgp_evpn_waiting_copy(const struct bgp_path_info *route)
{
	struct bgp_copy_link *link;

	if (route->copies)
		frr_each (bgp_copy_links, &route->copies->links, link)
			if (CHECK_FLAG(link->copy->net->flags, BGP_NODE_SELECT_PENDING) &&
			    (bgp_evpn_path_bd(link->copy) || bgp_evpn_path_segment(link->copy)))
				return link->copy;
	return NULL;
}

/*
 * A selection can take paths of its destination away, so the copies are looked
 * at anew behind each: it clears one wait, also when graceful restart defers it.
 */
void bgp_evpn_waiting_copies_select(const struct bgp_path_info *route)
{
	struct bgp_path_info *copy;
	struct evpn_bd *bd;

	while ((copy = bgp_evpn_waiting_copy(route))) {
		bd = bgp_evpn_path_bd(copy);
		if (bd)
			evpn_route_select_install(bgp_dest_bgp(copy->net), bd, copy->net, copy);
		else
			bgp_evpn_es_route_select_install(bgp_dest_bgp(copy->net),
							 bgp_evpn_path_segment(copy), copy->net,
							 copy);
	}
}

/*
 * The hosts of the peers on es, in the bridge domains. es has a received path
 * all the while and stays.
 */
static void bgp_evpn_es_peer_hosts_select(struct bgp_evpn_es *es)
{
	struct bgp_path_es_info *es_info;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->macip_global_path_list, node, es_info))
		bgp_evpn_waiting_copies_select(es_info->pi);
}

/* What es says to its own hosts, those in the table of its instance. NULL: there is none. */
static bool bgp_evpn_es_says_local(const struct bgp_evpn_es *es)
{
	const struct evpn_port_lock lock = { .locked = es && es->port_locked };

	/* zebra can have it while EVPN does not run: then it is no host's */
	return bgp_evpn_es_answer_local(es,
					es && CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) &&
						bgp_evpn_runs_over(bgp_evpn_local_es_bgp(es)),
					es && CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS),
					es && evpn_port_closed(&lock, bgp_evpn_df_entry(&es->esi)));
}

bool bgp_evpn_es_answers_local(const struct bgp *bgp, const esi_t *esi)
{
	const struct bgp_evpn_es *es;

	if (!bgp_evpn_is_esi_valid(esi))
		return false;
	es = bgp_evpn_es_find(bgp, esi);
	return bgp_evpn_es_says_local(es);
}

/*
 * Whether the segment esi is local has another answer: each of its hosts is
 * asked again. No route holds the answer and none is changed here. All are
 * marked before the first one is selected, so each destination is selected
 * once, on the answer of now. The last step of an event, behind its flags.
 */
static void bgp_evpn_es_ask(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_path_es_info *es_info;
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);
	struct listnode *node;

	if (!es)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s is %s now, asking its hosts", es->esi_str,
			   bgp_evpn_es_says_local(es) ? "local" : "not local");

	bgp_evpn_es_hosts_mark(es);
	bgp_evpn_es_local_hosts_update(bgp, esi);
	es = bgp_evpn_es_find(bgp, esi);
	if (es) {
		bgp_evpn_es_peer_hosts_select(es);
		/* whether a tenant has the route of a host depends on it */
		for (ALL_LIST_ELEMENTS_RO(es->macip_global_path_list, node, es_info))
			if (bgp_evpn_is_valid_bgp_path(es_info->pi))
				bgp_evpn_import_pass(es_info->pi, EVPN_IMPORT_UPDATE,
						     (struct evpn_import_scope){
							     .kind = EVPN_IMPORT_TENANTS });
	}
	bgp_path_dest_selections_check();
}

void bgp_evpn_es_hosts_look(const struct bgp *bgp, const esi_t *esi)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);
	const bool local = bgp_evpn_es_says_local(es);

	if (!es || !bgp_evpn_es_ask_local(es->hosts_local, local))
		return;
	es->hosts_local = local;
	bgp_evpn_es_ask(bgp, esi);
}

/* The received routes of hosts in the table of bgp, over which EVPN runs now. */
static void bgp_evpn_es_hosts_join(struct bgp *bgp)
{
	struct bgp_path_info *pi;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	for (dest = bgp_rib_first(&it, bgp->rib[AFI_L2VPN][SAFI_EVPN]); dest;
	     dest = bgp_rib_next(&it)) {
		const struct prefix_evpn *evp =
			(const struct prefix_evpn *)bgp_dest_get_prefix(dest);

		if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (pi->type == ZEBRA_ROUTE_BGP && pi->sub_type == BGP_ROUTE_NORMAL)
				bgp_evpn_path_es_look(pi);
	}
}

void bgp_evpn_es_hosts_leave(struct bgp *bgp)
{
	struct listnode *node, *next;
	struct bgp_path_es_info *es_info;
	struct bgp_evpn_es *es;
	esi_t esi;

	for (es = bgp_evpn_es_behind(bgp, NULL); es; es = bgp_evpn_es_behind(bgp, &esi)) {
		esi = es->esi;
		/* the last one can take the segment with it */
		for (ALL_LIST_ELEMENTS(es->macip_global_path_list, node, next, es_info))
			bgp_evpn_path_es_unlink(es_info);
	}
}

void bgp_evpn_es_evpn_changed(struct bgp *bgp)
{
	const bool runs = bgp_evpn_runs_over(bgp);
	struct bgp_evpn_es *es;
	esi_t esi;

	if (runs)
		bgp_evpn_es_hosts_join(bgp);
	/* the hosts are asked while they are on their segments */
	for (es = bgp_evpn_es_behind(bgp, NULL); es; es = bgp_evpn_es_behind(bgp, &esi)) {
		esi = es->esi;
		bgp_evpn_es_hosts_look(bgp, &esi);
	}
	if (!runs)
		bgp_evpn_es_hosts_leave(bgp);
}

/*
 * What zebra says of the port of a local segment. In LACP bypass a node cannot
 * advertise reachability to the segment, as with the port down.
 */
static void bgp_evpn_local_es_port_set(struct bgp_evpn_es *es, enum zapi_evpn_es_link link,
				       bool bypass)
{
	const bool was_active = bgp_evpn_local_es_is_active(es);
	const bool up = link != ZAPI_EVPN_ES_DOWN, waits = link == ZAPI_EVPN_ES_WAITS;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES)) {
		if (up != !!CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP))
			zlog_debug("local es %s %s", es->esi_str, up ? "up" : "down");
		if (waits != !!CHECK_FLAG(es->flags, BGP_EVPNES_WAITS))
			zlog_debug("local es %s %s for LACP", es->esi_str,
				   waits ? "waits" : "no longer waits");
		if (bypass != !!CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
			zlog_debug("local es %s bypass %s", es->esi_str, bypass ? "set" : "clear");
	}
	COND_FLAG(es->flags, BGP_EVPNES_OPER_UP, up);
	COND_FLAG(es->flags, BGP_EVPNES_WAITS, waits);
	COND_FLAG(es->flags, BGP_EVPNES_BYPASS, bypass);

	bgp_evpn_es_settle(es);
	if (bgp_evpn_local_es_is_active(es) != was_active)
		bgp_evpn_mac_update_on_es_oper_chg(es);
}

/* The local half of es ends: from here on it has no routes, whatever is settled. */
static void bgp_evpn_local_es_end(struct bgp_evpn_es *es)
{
	SET_FLAG(es->flags, BGP_EVPNES_ENDS);
	bgp_evpn_local_es_port_set(es, ZAPI_EVPN_ES_DOWN, CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS));
}

/*
 * The originator address of a local segment is in all its routes and in the keys
 * of the ES and VNI tables: they go under the old one, and the settle behind
 * this has them under the new one.
 */
static void bgp_evpn_local_es_address_set(struct bgp_evpn_es *es,
					  const struct ipaddr *originator_ip)
{
	if (ipaddr_is_same(&es->originator_ip, originator_ip))
		return;
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("local es %s tunnel-ip changed from %pIA to %pIA", es->esi_str,
			   &es->originator_ip, originator_ip);
	bgp_evpn_es_settle_to(es, &bgp_evpn_es_want_nothing);
	/* a goodbye has the old one as its next hop, and there is no such node any more */
	bgp_evpn_farewells_es_end(es);
	es->originator_ip = *originator_ip;
	bgp_evpn_handover_address_changed(es);
}

static void bgp_evpn_local_es_do_del(struct bgp *bgp, struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *evi_node, *evi_next_node;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("del local es %s", es->esi_str);

	/* Delete all local EVPN ES routes from ESI table
	 * and schedule for processing (to withdraw from peers))
	 */
	bgp_evpn_es_route_del_all(bgp, es);
	bgp_evpn_farewells_es_end(es);

	/* release all local ES EVIs associated with the ES */
	for (ALL_LIST_ELEMENTS(es->es_evi_list, evi_node,
				evi_next_node, es_evi)) {
		bgp_evpn_local_es_evi_do_del(es_evi, false);
	}

	/* Clear local info associated with the ES and free it up if there is
	 * no remote reference
	 */
	bgp_evpn_es_local_info_clear(es, false);
}

void bgp_evpn_local_es_leave(struct bgp *bgp)
{
	struct bgp_evpn_es *es, *next;
	esi_t esi;

	for (es = bgp_evpn_es_behind(bgp, NULL); es; es = next) {
		esi = es->esi;
		if (bgp_evpn_is_es_local(es))
			bgp_evpn_local_es_do_del(bgp, es);
		next = bgp_evpn_es_behind(bgp, &esi);
	}
}

int bgp_evpn_local_es_del(struct bgp *bgp, esi_t *esi)
{
	struct bgp_evpn_es *es = NULL;

	/* Lookup ESI hash - should exist. */
	es = bgp_evpn_es_find(bgp, esi);
	if (!es || !bgp_evpn_is_es_local(es)) {
		flog_warn(EC_BGP_EVPN_ESI, "%u: ES missing at local ES DEL",
			  bgp->vrf_id);
		return -1;
	}

	bgp_evpn_local_es_do_del(bgp, es);
	return 0;
}

/* Handle device to ES id association. Results in the creation of a local
 * ES.
 */
int bgp_evpn_local_es_add(struct bgp *bgp, esi_t *esi, struct ipaddr originator_ip,
			  enum zapi_evpn_es_link link, uint64_t number, bool bypass, bool locked,
			  uint64_t newest)
{
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);
	struct ipaddr endpoint;
	bool new_es = true;
	bool known;

	/* create the new es */
	if (es) {
		if (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
			new_es = false;
	} else
		es = bgp_evpn_es_new(bgp, esi);
	known = !new_es && !CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE);
	UNSET_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("add local es %s orig-ip %pIA number %" PRIu64 " %s", es->esi_str,
			   &originator_ip, number, bypass ? "bypass" : "");

	/* in front of all that can ask for the segment's hosts */
	es->port_locked = locked;
	endpoint = bgp_model_evpn_endpoint(&originator_ip, &es->endpoint_follows);
	bgp_evpn_local_es_address_set(es, &endpoint);
	bgp_evpn_es_local_info_set(bgp, es, bypass);
	bgp_evpn_df_es_add(es, number, newest, known);

	/* import all remote Type-4 routes in the ES table */
	if (new_es)
		bgp_evpn_import_walk(bgp, EVPN_IMPORT_UPDATE,
				     (struct evpn_import_scope){ .kind = EVPN_IMPORT_ONE,
								 .target = es },
				     &(struct evpn_import_routes){
					     .types = EVPN_IMPORT_TYPE(BGP_EVPN_ES_ROUTE) });

	bgp_evpn_local_es_port_set(es, link, bypass);

	/* last: the routes of a host say what the segment and its port are now */
	bgp_evpn_es_hosts_look(bgp, esi);

	return 0;
}

void bgp_evpn_es_endpoint_follow(struct bgp *bgp, const struct ipaddr *endpoint)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (!bgp->evpn_attachment)
		return;

	for (ALL_LIST_ELEMENTS_RO(bgp->evpn_attachment->local_es_list, node, es)) {
		if (!es->endpoint_follows)
			continue;
		bgp_evpn_local_es_address_set(es, endpoint);
		bgp_evpn_es_settle(es);
	}
}

void bgp_evpn_es_router_id_withdraw(struct bgp *bgp)
{
	struct bgp_evpn_es_frag *es_frag;
	struct listnode *node, *frag_node;
	struct bgp_evpn_es *es;

	if (!bgp->evpn_attachment)
		return;

	for (ALL_LIST_ELEMENTS_RO(bgp->evpn_attachment->local_es_list, node, es)) {
		for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, frag_node, es_frag))
			bgp_evpn_es_frag_rd_leave(es_frag);
	}
}

static void bgp_evpn_es_json_frag_fill(json_object *json_frags,
				       struct bgp_evpn_es *es)
{
	json_object *json_frag;
	struct listnode *node;
	struct bgp_evpn_es_frag *es_frag;

	for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, es_frag)) {
		json_frag = json_object_new_object();

		/* a fragment without an RD: why */
		bgp_evpn_rd_json(json_frag, "rd", "rdNone", bgp_evpn_es_frag_rd(es_frag),
				 ASNOTATION_PLAIN, es_frag->rd_none);
		/* its RD has another number where this one was not free */
		json_object_int_add(json_frag, "rdNumberStart", bgp_evpn_es_frag_rd_start(es_frag));
		json_object_int_add(json_frag, "eviCount",
				    listcount(es_frag->es_evi_frag_list));

		json_object_array_add(json_frags, json_frag);
	}
}

static void bgp_evpn_es_frag_show_detail(struct vty *vty,
					 struct bgp_evpn_es *es)
{
	struct listnode *node;
	struct bgp_evpn_es_frag *es_frag;
	char rd[RD_ADDRSTRLEN + 64];

	for (ALL_LIST_ELEMENTS_RO(es->es_frag_list, node, es_frag)) {
		vty_out(vty, "  %s EVIs: %d\n",
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_es_frag_rd(es_frag),
					 ASNOTATION_PLAIN, es_frag->rd_none),
			listcount(es_frag->es_evi_frag_list));
	}
}

static char *bgp_evpn_es_vteps_str(char *vtep_str, struct bgp_evpn_es *es,
				   size_t vtep_str_size)
{
	char vtep_flag_str[BGP_EVPN_FLAG_STR_SZ];
	struct listnode *node;
	struct bgp_evpn_es_vtep *es_vtep;
	bool first = true;
	char ip_buf[INET6_ADDRSTRLEN];

	vtep_str[0] = '\0';
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		vtep_flag_str[0] = '\0';

		if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR))
			strlcat(vtep_flag_str, "E", sizeof(vtep_flag_str));
		if (es_vtep->active)
			strlcat(vtep_flag_str, "A", sizeof(vtep_flag_str));

		if (!strlen(vtep_flag_str))
			strlcat(vtep_flag_str, "-", sizeof(vtep_flag_str));
		if (first)
			first = false;
		else
			strlcat(vtep_str, ",", vtep_str_size);
		ipaddr2str(&es_vtep->vtep_ip, ip_buf, sizeof(ip_buf));
		strlcat(vtep_str, ip_buf, vtep_str_size);
		strlcat(vtep_str, "(", vtep_str_size);
		strlcat(vtep_str, vtep_flag_str, vtep_str_size);
		strlcat(vtep_str, ")", vtep_str_size);
	}

	return vtep_str;
}

/* An EAD-per-ES route of the VTEP says that the ES is single-active. */
static bool bgp_evpn_es_vtep_says_single_active(const struct bgp_evpn_es_vtep *es_vtep)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es_vtep->es->es_evi_list, node, es_evi)) {
		evi_vtep = bgp_evpn_es_evi_vtep_find(es_evi, es_vtep->vtep_ip);
		if (evi_vtep && evi_vtep->single_active)
			return true;
	}
	return false;
}

/* What the ES route that makes es_vtep a peer says for the election. False: none does. */
static bool bgp_evpn_es_vtep_say(const struct bgp_evpn_es_vtep *es_vtep, struct evpn_df_say *say)
{
	const struct bgp_path_info *pi = NULL;

	if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR))
		pi = bgp_evpn_es_peer_route_of(es_vtep->es, &es_vtep->vtep_ip);
	if (pi)
		*say = bgp_evpn_df_attr_say(pi->attr);
	return !!pi;
}

static void bgp_evpn_es_json_vtep_fill(json_object *json_vteps,
		struct bgp_evpn_es_vtep *es_vtep)
{
	json_object *json_vtep_entry;
	json_object *json_flags;
	char alg[BGP_EVPN_DF_NAME_LEN];
	struct evpn_df_say say;

	json_vtep_entry = json_object_new_object();

	json_object_string_addf(json_vtep_entry, "vtep_ip", "%pIA", &es_vtep->vtep_ip);
	if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR) || es_vtep->active) {
		json_flags = json_object_new_array();
		if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR))
			json_array_string_add(json_flags, "esr");
		if (es_vtep->active)
			json_array_string_add(json_flags, "active");
		json_object_object_add(json_vtep_entry, "flags", json_flags);
		if (bgp_evpn_es_vtep_say(es_vtep, &say)) {
			json_object_int_add(json_vtep_entry, "dfPreference", say.pref);
			json_object_string_add(json_vtep_entry, "dfAlgorithm",
					       bgp_evpn_df_alg_name(say.alg, alg));
		}
	}
	json_object_boolean_add(json_vtep_entry, "singleActive",
				bgp_evpn_es_vtep_says_single_active(es_vtep));

	json_object_array_add(json_vteps,
			json_vtep_entry);
}

static void bgp_evpn_es_vteps_show_detail(struct vty *vty,
					  struct bgp_evpn_es *es)
{
	char vtep_flag_str[BGP_EVPN_FLAG_STR_SZ];
	struct listnode *node;
	struct bgp_evpn_es_vtep *es_vtep;
	char alg[BGP_EVPN_DF_NAME_LEN];
	struct evpn_df_say say;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		vtep_flag_str[0] = '\0';
		if (CHECK_FLAG(es_vtep->flags, BGP_EVPNES_VTEP_ESR))
			strlcat(vtep_flag_str, "E", sizeof(vtep_flag_str));
		if (es_vtep->active)
			strlcat(vtep_flag_str, "A", sizeof(vtep_flag_str));

		if (!strlen(vtep_flag_str))
			strlcat(vtep_flag_str, "-", sizeof(vtep_flag_str));

		vty_out(vty, "  %pIA flags: %s", &es_vtep->vtep_ip, vtep_flag_str);
		if (bgp_evpn_es_vtep_says_single_active(es_vtep))
			vty_out(vty, " single-active");

		if (bgp_evpn_es_vtep_say(es_vtep, &say))
			vty_out(vty, " df_alg: %s df_pref: %u\n",
				bgp_evpn_df_alg_name(say.alg, alg), say.pref);
		else
			vty_out(vty, "\n");
	}
}

static void bgp_evpn_es_show_entry(struct vty *vty,
		struct bgp_evpn_es *es, json_object *json)
{
	struct listnode *node;
	struct bgp_evpn_es_vtep *es_vtep;
	char rd[RD_ADDRSTRLEN + 64];

	if (json) {
		json_object *json_vteps;
		json_object *json_types;

		json_object_string_add(json, "esi", es->esi_str);
		/* an ES of this node, with a fragment: its RD, or none and why */
		if (es->es_base_frag)
			bgp_evpn_rd_json(json, "rd", "rdNone",
					 bgp_evpn_es_frag_rd(es->es_base_frag), ASNOTATION_PLAIN,
					 es->es_base_frag->rd_none);

		if (CHECK_FLAG(es->flags,
			       (BGP_EVPNES_LOCAL | BGP_EVPNES_REMOTE))) {
			json_types = json_object_new_array();
			if (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
				json_array_string_add(json_types, "local");
			if (CHECK_FLAG(es->flags, BGP_EVPNES_REMOTE))
				json_array_string_add(json_types, "remote");
			json_object_object_add(json, "type", json_types);
		}

		if (listcount(es->es_vtep_list)) {
			json_vteps = json_object_new_array();
			for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list,
						node, es_vtep)) {
				bgp_evpn_es_json_vtep_fill(json_vteps, es_vtep);
			}
			json_object_object_add(json, "vteps", json_vteps);
		}
		json_object_int_add(json, "vniCount",
				listcount(es->es_evi_list));
		bgp_evpn_df_mismatch_json(es, json);
	} else {
		char type_str[8];
		char vtep_str[ES_VTEP_LIST_STR_SZ + BGP_EVPN_VTEPS_FLAG_STR_SZ];

		type_str[0] = '\0';
		if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
			strlcat(type_str, "B", sizeof(type_str));
		if (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
			strlcat(type_str, "L", sizeof(type_str));
		if (CHECK_FLAG(es->flags, BGP_EVPNES_REMOTE))
			strlcat(type_str, "R", sizeof(type_str));
		if (es->inconsistencies)
			strlcat(type_str, "I", sizeof(type_str));
		if (bgp_evpn_df_mismatched(es))
			strlcat(type_str, "M", sizeof(type_str));

		bgp_evpn_es_vteps_str(vtep_str, es, sizeof(vtep_str));

		/* no fragment (a remote ES): no RD of this node */
		if (es->es_base_frag)
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_es_frag_rd(es->es_base_frag),
					 ASNOTATION_PLAIN, es->es_base_frag->rd_none);
		else
			strlcpy(rd, "-", sizeof(rd));
		vty_out(vty, "%-30s %-5s %-21s %-8d %s\n", es->esi_str, type_str, rd,
			listcount(es->es_evi_list), vtep_str);
	}
}

static void bgp_evpn_es_show_entry_detail(struct vty *vty,
		struct bgp_evpn_es *es, json_object *json)
{
	char rd[RD_ADDRSTRLEN + 64];

	if (json) {
		const struct bgp_evpn_df_conf *conf = bgp_evpn_is_es_local(es)
							      ? bgp_evpn_df_conf_find(&es->esi)
							      : NULL;
		json_object *json_flags;
		json_object *json_incons;
		json_object *json_vteps;
		json_object *json_frags;
		struct listnode *node;
		struct bgp_evpn_es_vtep *es_vtep;

		/* Add the "brief" info first */
		bgp_evpn_es_show_entry(vty, es, json);
		json_object_int_add(json, "incarnation", es->incarnation);
		if (CHECK_FLAG(es->flags,
			       (BGP_EVPNES_OPER_UP | BGP_EVPNES_ADV_EVI |
				BGP_EVPNES_BYPASS))) {
			json_flags = json_object_new_array();
			if (CHECK_FLAG(es->flags, BGP_EVPNES_OPER_UP))
				json_array_string_add(json_flags, "up");
			if (CHECK_FLAG(es->flags, BGP_EVPNES_ADV_EVI))
				json_array_string_add(json_flags,
						"advertiseEVI");
			if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
				json_array_string_add(json_flags, "bypass");
			json_object_object_add(json, "flags", json_flags);
		}
		json_object_string_addf(json, "originator_ip", "%pIA", &es->originator_ip);
		json_object_string_add(json, "redundancyMode",
				       bgp_evpn_es_peers_single_active(es) ? "single-active"
									   : "all-active");
		json_object_int_add(json, "remoteVniCount",
				es->remote_es_evi_cnt);
		json_object_int_add(json, "vrfCount",
				    listcount(es->es_vrf_list));
		json_object_int_add(json, "macipPathCount",
				    listcount(es->macip_evi_path_list));
		json_object_int_add(json, "macipGlobalPathCount",
				    listcount(es->macip_global_path_list));
		json_object_int_add(json, "inconsistentVniVtepCount",
				es->incons_evi_vtep_cnt);
		if (conf)
			json_object_int_add(json, "localEsDfPreference", conf->pref);
		bgp_evpn_df_es_json(es, json);
		bgp_evpn_handover_es_show(vty, es, json);
		if (listcount(es->es_vtep_list)) {
			json_vteps = json_object_new_array();
			for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node,
						  es_vtep)) {
				bgp_evpn_es_json_vtep_fill(json_vteps, es_vtep);
			}
			json_object_object_add(json, "vteps", json_vteps);
		}
		if (listcount(es->es_frag_list)) {
			json_frags = json_object_new_array();
			bgp_evpn_es_json_frag_fill(json_frags, es);
			json_object_object_add(json, "fragments", json_frags);
		}
		if (es->inconsistencies) {
			json_incons = json_object_new_array();
			if (CHECK_FLAG(es->inconsistencies,
				       BGP_EVPNES_INCONS_VTEP_LIST))
				json_array_string_add(json_incons,
						"vni-vtep-mismatch");
			json_object_object_add(json, "inconsistencies",
					json_incons);
		}
	} else {
		char incons_str[BGP_EVPNES_INCONS_STR_SZ];
		char type_str[4];

		type_str[0] = '\0';
		if (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
			strlcat(type_str, "L", sizeof(type_str));
		if (CHECK_FLAG(es->flags, BGP_EVPNES_REMOTE))
			strlcat(type_str, "R", sizeof(type_str));

		vty_out(vty, "ESI: %s\n", es->esi_str);
		vty_out(vty, " Type: %s\n", type_str);
		if (es->es_base_frag)
			bgp_evpn_rd_text(rd, sizeof(rd), bgp_evpn_es_frag_rd(es->es_base_frag),
					 ASNOTATION_PLAIN, es->es_base_frag->rd_none);
		else
			strlcpy(rd, "-", sizeof(rd));
		vty_out(vty, " RD: %s\n", rd);
		vty_out(vty, " Originator-IP: %pIA\n", &es->originator_ip);
		bgp_evpn_df_es_show(vty, es);
		bgp_evpn_handover_es_show(vty, es, NULL);
		if (CHECK_FLAG(es->flags, BGP_EVPNES_BYPASS))
			vty_out(vty, " LACP bypass: on\n");
		vty_out(vty, " Redundancy mode of the peers: %s%s\n",
			bgp_evpn_es_peers_single_active(es) ? "single-active" : "all-active",
			bgp_evpn_es_mode_mismatch(es) ? ", not all say so" : "");
		vty_out(vty, " VNI Count: %d\n", listcount(es->es_evi_list));
		vty_out(vty, " Remote VNI Count: %d\n",
				es->remote_es_evi_cnt);
		vty_out(vty, " VRF Count: %d\n", listcount(es->es_vrf_list));
		vty_out(vty, " MACIP EVI Path Count: %d\n",
			listcount(es->macip_evi_path_list));
		vty_out(vty, " MACIP Global Path Count: %d\n",
			listcount(es->macip_global_path_list));
		vty_out(vty, " Inconsistent VNI VTEP Count: %d\n",
				es->incons_evi_vtep_cnt);
		if (es->inconsistencies) {
			incons_str[0] = '\0';
			if (CHECK_FLAG(es->inconsistencies,
				       BGP_EVPNES_INCONS_VTEP_LIST))
				strlcat(incons_str, "vni-vtep-mismatch",
					sizeof(incons_str));
		} else {
			strlcpy(incons_str, "-", sizeof(incons_str));
		}
		vty_out(vty, " Inconsistencies: %s\n",
				incons_str);
		if (listcount(es->es_frag_list)) {
			vty_out(vty, " Fragments:\n");
			bgp_evpn_es_frag_show_detail(vty, es);
		}
		if (listcount(es->es_vtep_list)) {
			vty_out(vty, " VTEPs:\n");
			bgp_evpn_es_vteps_show_detail(vty, es);
		}
		vty_out(vty, "\n");
	}
}

/* Display all ESs */
void bgp_evpn_es_show(struct vty *vty, bool uj, bool detail)
{
	struct bgp_evpn_es *es;
	json_object *json_array = NULL;
	json_object *json = NULL;

	if (uj) {
		/* create an array of ESs */
		json_array = json_object_new_array();
	} else {
		if (!detail) {
			vty_out(vty,
				"ES Flags: B - bypass, L local, R remote, I inconsistent, M mismatch in the election\n");
			vty_out(vty,
				"VTEP Flags: E ESR/Type-4, A active nexthop\n");
			vty_out(vty,
				"%-30s %-5s %-21s %-8s %s\n",
				"ESI", "Flags", "RD", "#VNIs", "VTEPs");
		}
	}

	for (es = bgp_evpn_es_next(NULL); es; es = bgp_evpn_es_next(es)) {
		if (uj)
			/* create a separate json object for each ES */
			json = json_object_new_object();
		if (detail)
			bgp_evpn_es_show_entry_detail(vty, es, json);
		else
			bgp_evpn_es_show_entry(vty, es, json);
		/* add ES to the json array */
		if (uj)
			json_object_array_add(json_array, json);
	}

	/* print the array of json-ESs */
	if (uj)
		vty_json(vty, json_array);
}

/* The segment esi, the first one by the names of the domains, or NULL. */
static struct bgp_evpn_es *bgp_evpn_es_named(const esi_t *esi)
{
	struct bgp_evpn_attachment *att = NULL;
	struct bgp_evpn_es *es = NULL;

	while (!es && (att = bgp_evpn_attachment_next(att)))
		es = bgp_evpn_es_find(att->transport, esi);
	return es;
}

/* Display specific ES */
void bgp_evpn_es_show_esi(struct vty *vty, esi_t *esi, bool uj)
{
	struct bgp_evpn_es *es;
	json_object *json = NULL;

	if (uj)
		json = json_object_new_object();

	es = bgp_evpn_es_named(esi);
	if (es) {
		bgp_evpn_es_show_entry_detail(vty, es, json);
	} else {
		if (!uj)
			vty_out(vty, "ESI not found\n");
	}

	if (uj)
		vty_json(vty, json);
}

/*****************************************************************************/
/* Ethernet Segment to VRF association -
 * 1. Each ES-EVI entry is associated with a tenant VRF. This associaton
 * triggers the creation of an ES-VRF entry.
 * 2. The ES-VRF entry is maintained for the purpose of L3-NHG creation
 * 3. Type-2/MAC-IP routes are imported into a tenant VRF and programmed as
 * a /32 or host route entry in the dataplane. If the destination of
 * the host route is a remote-ES the route is programmed with the
 * corresponding (keyed in by {vrf,ES-id}) L3-NHG.
 * 4. The reason for this indirection (route->L3-NHG, L3-NHG->list-of-VTEPs)
 * is to avoid route updates to the dplane when a remote-ES link flaps i.e.
 * instead of updating all the dependent routes the NHG's contents are updated.
 * This reduces the amount of datplane updates (nhg updates vs. route updates)
 * allowing for a faster failover.
 */
/******************************** L3 NHG management *************************/
/*
 * Whether es_vtep is a member of the group of es_vrf for IPv4 or for IPv6
 * hosts if it is active or not, and with which address (bgp_evpn_nhg_member.h).
 */
static bool bgp_evpn_l3nhg_member_if(const struct bgp_evpn_es_vrf *es_vrf,
				     const struct bgp_evpn_es_vtep *es_vtep, bool v6, bool active,
				     struct ipaddr *gateway)
{
	struct bgp_evpn_nh *nh;

	if (!es_vrf->bgp_vrf->evpn_nh_table || !evpn_nhg_gateway(&es_vtep->vtep_ip, v6, gateway))
		return false;
	nh = bgp_evpn_nh_find(es_vrf->bgp_vrf, gateway);
	return evpn_nhg_is_member(active, nh && !is_zero_mac(&nh->rmac));
}

static bool bgp_evpn_l3nhg_member(struct bgp_evpn_es_vrf *es_vrf, struct bgp_evpn_es_vtep *es_vtep,
				  bool v6, struct ipaddr *gateway)
{
	return bgp_evpn_l3nhg_member_if(es_vrf, es_vtep, v6, es_vtep->active, gateway);
}

/*
 * The next hop to gateway in a group of the VRF: all but the gateway is the same for
 * each. It names the VRF's L3VNI. zebra finds from that by which interface it goes and
 * whether it can be used.
 */
static void bgp_evpn_l3nhg_nexthop(const struct bgp *bgp_vrf, const struct ipaddr *gateway,
				   struct zapi_nexthop *api_nh)
{
	struct nexthop nh = {
		.vrf_id = bgp_vrf->vrf_id,
		.flags = NEXTHOP_FLAG_ONLINK,
		.weight = 1,
	};

	if (IS_IPADDR_V6(gateway)) {
		nh.type = NEXTHOP_TYPE_IPV6_IFINDEX;
		nh.gate.ipv6 = gateway->ipaddr_v6;
	} else {
		nh.type = NEXTHOP_TYPE_IPV4_IFINDEX;
		nh.gate.ipv4 = gateway->ipaddr_v4;
	}
	zapi_nexthop_from_nexthop(api_nh, &nh);
	api_nh->evpn = (struct zapi_evpn_hop){ .own = evpn_wire_id_vni(bgp_vrf->l3vni) };
	SET_FLAG(api_nh->flags, ZAPI_NEXTHOP_FLAG_EVPN_NAMED);
}

/* Whether zebra has the groups of es_vrf, or of its forwarder fwd, when they have a member. */
static bool bgp_evpn_es_vrf_grouped(const struct bgp_evpn_es_vrf *es_vrf)
{
	return es_vrf->nhg_id && bgp_evpn_es_settings(es_vrf->es)->host_routes_use_l3nhg;
}

static bool bgp_evpn_es_fwd_grouped(const struct bgp_evpn_es_fwd *fwd)
{
	return fwd->nhg_id && bgp_evpn_es_settings(fwd->es_vrf->es)->host_routes_use_l3nhg;
}

static void bgp_evpn_l3nhg_zebra_add_v4_or_v6(struct bgp_evpn_es_vrf *es_vrf,
					      bool v4_nhg)
{
	uint32_t nhg_id = v4_nhg ? es_vrf->nhg_id : es_vrf->v6_nhg_id;
	struct bgp_evpn_es *es = es_vrf->es;
	struct listnode *node;
	struct bgp_evpn_es_vtep *es_vtep;
	struct zapi_nhg api_nhg = {};
	struct ipaddr gateway;

	if (!bgp_evpn_es_vrf_grouped(es_vrf))
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u %s nhg %u to zebra", es->esi_str,
			   es_vrf->bgp_vrf->vrf_id,
			   v4_nhg ? "v4_nhg" : "v6_nhg", nhg_id);

	frrtrace(4, frr_bgp, evpn_mh_nhg_zsend, true, v4_nhg, nhg_id, es_vrf);

	api_nhg.id = nhg_id;
	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (!bgp_evpn_l3nhg_member(es_vrf, es_vtep, !v4_nhg, &gateway))
			continue;

		/* Don't overrun the zapi buffer. */
		if (api_nhg.nexthop_num == MULTIPATH_NUM)
			break;

		bgp_evpn_l3nhg_nexthop(es_vrf->bgp_vrf, &gateway,
				       &api_nhg.nexthops[api_nhg.nexthop_num++]);
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("nhg %u gateway %pIA vtep %pIA l3vni %u", api_nhg.id, &gateway,
				   &es_vtep->vtep_ip, es_vrf->bgp_vrf->l3vni);

		frrtrace(3, frr_bgp, evpn_mh_nh_zsend, nhg_id, es_vtep, es_vrf);
	}

	if (!api_nhg.nexthop_num)
		return;

	zclient_nhg_send(bgp_zclient, ZEBRA_NHG_ADD, &api_nhg);
}

static bool bgp_evpn_l3nhg_zebra_ok(void)
{
	return bgp_zclient && bgp_zclient->sock >= 0;
}

static void bgp_evpn_es_fwd_zebra_send(const struct bgp_evpn_es_fwd *fwd, bool v6, int cmd)
{
	const struct ipaddr *member = v6 ? &fwd->v6_member : &fwd->member;
	struct zapi_nhg api_nhg = { .id = v6 ? fwd->v6_nhg_id : fwd->nhg_id };

	if (!bgp_evpn_es_fwd_grouped(fwd) || !bgp_evpn_l3nhg_zebra_ok())
		return;
	if (cmd == ZEBRA_NHG_ADD)
		bgp_evpn_l3nhg_nexthop(fwd->es_vrf->bgp_vrf, member,
				       &api_nhg.nexthops[api_nhg.nexthop_num++]);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u reporter %pIA nhg %u %s %pIA", fwd->es_vrf->es->esi_str,
			   fwd->es_vrf->bgp_vrf->vrf_id, &fwd->way.to, api_nhg.id,
			   cmd == ZEBRA_NHG_ADD ? "by" : "without a member, was by", member);
	zclient_nhg_send(bgp_zclient, cmd, &api_nhg);
}

/* The groups of es_vrf that have a member, to a zebra that has not heard of them. */
static void bgp_evpn_l3nhg_zebra_send(struct bgp_evpn_es_vrf *es_vrf)
{
	const struct bgp_evpn_es_fwd *fwd;
	struct listnode *node;

	if (!bgp_evpn_l3nhg_zebra_ok())
		return;
	if (CHECK_FLAG(es_vrf->flags, BGP_EVPNES_VRF_NHG_ACTIVE))
		bgp_evpn_l3nhg_zebra_add_v4_or_v6(es_vrf, true);
	if (CHECK_FLAG(es_vrf->flags, BGP_EVPNES_VRF_V6_NHG_ACTIVE))
		bgp_evpn_l3nhg_zebra_add_v4_or_v6(es_vrf, false);
	for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd)) {
		if (!IS_IPADDR_NONE(&fwd->member))
			bgp_evpn_es_fwd_zebra_send(fwd, false, ZEBRA_NHG_ADD);
		if (!IS_IPADDR_NONE(&fwd->v6_member))
			bgp_evpn_es_fwd_zebra_send(fwd, true, ZEBRA_NHG_ADD);
	}
}

static void bgp_evpn_l3nhg_zebra_del_v4_or_v6(struct bgp_evpn_es_vrf *es_vrf,
					      bool v4_nhg)
{
	struct zapi_nhg api_nhg = {};

	if (!bgp_evpn_es_vrf_grouped(es_vrf))
		return;

	api_nhg.id = v4_nhg ? es_vrf->nhg_id : es_vrf->v6_nhg_id;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u %s nhg %u to zebra",
			   es_vrf->es->esi_str, es_vrf->bgp_vrf->vrf_id,
			   v4_nhg ? "v4_nhg" : "v6_nhg", api_nhg.id);


	frrtrace(4, frr_bgp, evpn_mh_nhg_zsend, false, v4_nhg, api_nhg.id,
		 es_vrf);

	zclient_nhg_send(bgp_zclient, ZEBRA_NHG_DEL, &api_nhg);
}

/* zebra is to forget the groups of es_vrf, which keep their members. */
static void bgp_evpn_l3nhg_zebra_end(struct bgp_evpn_es_vrf *es_vrf)
{
	const struct bgp_evpn_es_fwd *fwd;
	struct listnode *node;

	if (!bgp_evpn_l3nhg_zebra_ok())
		return;
	if (CHECK_FLAG(es_vrf->flags, BGP_EVPNES_VRF_NHG_ACTIVE))
		bgp_evpn_l3nhg_zebra_del_v4_or_v6(es_vrf, true);
	if (CHECK_FLAG(es_vrf->flags, BGP_EVPNES_VRF_V6_NHG_ACTIVE))
		bgp_evpn_l3nhg_zebra_del_v4_or_v6(es_vrf, false);
	for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd)) {
		if (!IS_IPADDR_NONE(&fwd->member))
			bgp_evpn_es_fwd_zebra_send(fwd, false, ZEBRA_NHG_DEL);
		if (!IS_IPADDR_NONE(&fwd->v6_member))
			bgp_evpn_es_fwd_zebra_send(fwd, true, ZEBRA_NHG_DEL);
	}
}

static bool bgp_evpn_l3nhg_any_member(struct bgp_evpn_es_vrf *es_vrf, bool v6)
{
	struct bgp_evpn_es_vtep *es_vtep;
	struct ipaddr gateway;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es_vrf->es->es_vtep_list, node, es_vtep))
		if (bgp_evpn_l3nhg_member(es_vrf, es_vtep, v6, &gateway))
			return true;
	return false;
}

/* What a tenant has two of for a segment: a group for IPv4 hosts and one for IPv6 hosts. */
enum bgp_evpn_es_vrf_groups {
	BGP_EVPN_ES_VRF_GROUP_V4 = 1 << 0,
	BGP_EVPN_ES_VRF_GROUP_V6 = 1 << 1,
	BGP_EVPN_ES_VRF_GROUPS = BGP_EVPN_ES_VRF_GROUP_V4 | BGP_EVPN_ES_VRF_GROUP_V6,
};

/* What a host route in a tenant does about its group there. es_vrf: NULL for none. */
static enum bgp_evpn_es_group bgp_evpn_es_vrf_group(const struct bgp_evpn_es_vrf *es_vrf,
						    bool macip, bool v6)
{
	uint32_t active = v6 ? BGP_EVPNES_VRF_V6_NHG_ACTIVE : BGP_EVPNES_VRF_NHG_ACTIVE;
	enum bgp_evpn_es_tenant tenant = BGP_EVPN_ES_TENANT_NONE;

	if (es_vrf)
		tenant = CHECK_FLAG(es_vrf->flags, active) ? BGP_EVPN_ES_TENANT_ACTIVE
							   : BGP_EVPN_ES_TENANT_WAITING;
	return bgp_evpn_es_answer_group(es_vrf && bgp_evpn_es_settings(es_vrf->es)
							  ->host_routes_use_l3nhg,
					macip, tenant, es_vrf && es_vrf->nhg_id);
}

/* Which group a tenant's copy of a host route uses: the one for IPv6 also behind an IPv6 VTEP. */
static bool bgp_evpn_copy_v6_group(const struct bgp_path_info *copy)
{
	return copy->net->rn->p.family == AF_INET6 ||
	       NEXTHOP_FAMILY(copy->attr->mp_nexthop_len) == AF_INET6;
}

/*
 * What the hosts on es do about their group in bgp_vrf has another answer, or
 * they name its members and these are others: each copy there that uses one of
 * groups is asked again. No route holds the
 * answer. The router MAC entry of the copy follows it, and the copy is told to
 * zebra again as the same route. Whether a tenant has the route of a host does
 * not depend on its group, so nothing is imported.
 *
 * Nothing is selected in a bridge domain either, and no destination there waits
 * for it: a VTEP of the group comes and goes in the turn of the queue to zebra,
 * behind the selections. Only the end of a bridge domain or of the instance is
 * here within a selection, and the segment has left the tenant before it.
 */
static void bgp_evpn_es_vrf_ask(struct bgp_evpn_es *es, struct bgp *bgp_vrf, unsigned int groups)
{
	struct bgp_path_es_info *es_info;
	struct bgp_path_info *copy;
	struct bgp_copy_link *link;
	struct listnode *node;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("es %s vrf %s: asking the hosts of its groups 0x%x", es->esi_str,
			   bgp_vrf->name_pretty, groups);

	for (ALL_LIST_ELEMENTS_RO(es->macip_global_path_list, node, es_info)) {
		if (!es_info->pi->net || !es_info->pi->copies)
			continue;
		frr_each (bgp_copy_links, &es_info->pi->copies->links, link) {
			copy = link->copy;
			/* a tenant can be the EVPN instance, whose bridge domains have copies too */
			if (!copy->net || CHECK_FLAG(copy->flags, BGP_PATH_REMOVED) ||
			    bgp_dest_table(copy->net)->bgp != bgp_vrf || bgp_evpn_path_bd(copy) ||
			    !CHECK_FLAG(groups, bgp_evpn_copy_v6_group(copy)
							? BGP_EVPN_ES_VRF_GROUP_V6
							: BGP_EVPN_ES_VRF_GROUP_V4))
				continue;
			bgp_evpn_path_nh_link(bgp_vrf, copy);
			bgp_path_info_set_flag(copy->net, copy, BGP_PATH_IGP_CHANGED);
		}
	}
	/* the copies are done: their router MACs can start or end groups */
	bgp_evpn_path_nh_settle();
}

/* v6: the group for IPv6 hosts. any_member: the group stays or starts, else it ends. */
static void bgp_evpn_l3nhg_step(struct bgp_evpn_es_vrf *es_vrf, bool v6, bool any_member,
				bool changed)
{
	uint32_t active = v6 ? BGP_EVPNES_VRF_V6_NHG_ACTIVE : BGP_EVPNES_VRF_NHG_ACTIVE;
	const enum bgp_evpn_es_group before = bgp_evpn_es_vrf_group(es_vrf, true, v6);
	enum evpn_nhg_step step;

	step = evpn_nhg_step(CHECK_FLAG(es_vrf->flags, active), any_member, changed);
	if (step == EVPN_NHG_NOTHING)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u nhg %u %s", es_vrf->es->esi_str, es_vrf->bgp_vrf->vrf_id,
			   v6 ? es_vrf->v6_nhg_id : es_vrf->nhg_id,
			   step == EVPN_NHG_SEND	       ? "update"
			   : step == EVPN_NHG_SEND_THEN_ROUTES ? "activate"
							       : "de-activate");

	if (step == EVPN_NHG_DELETE_THEN_ROUTES) {
		UNSET_FLAG(es_vrf->flags, active);
		if (bgp_evpn_l3nhg_zebra_ok())
			bgp_evpn_l3nhg_zebra_del_v4_or_v6(es_vrf, !v6);
	} else {
		SET_FLAG(es_vrf->flags, active);
		if (bgp_evpn_l3nhg_zebra_ok())
			bgp_evpn_l3nhg_zebra_add_v4_or_v6(es_vrf, !v6);
	}
	/*
	 * behind the group's own message: a host route is installed via an active
	 * group. On a single-active ES no host route uses this one.
	 */
	if (!bgp_evpn_es_is_single_active(es_vrf->es) &&
	    bgp_evpn_es_ask_group(before, bgp_evpn_es_vrf_group(es_vrf, true, v6), true))
		bgp_evpn_es_vrf_ask(es_vrf->es, es_vrf->bgp_vrf,
				    v6 ? BGP_EVPN_ES_VRF_GROUP_V6 : BGP_EVPN_ES_VRF_GROUP_V4);
}

/* The gateway that the group of fwd is to have, false for none. */
static bool bgp_evpn_es_fwd_gateway(const struct bgp_evpn_es_fwd *fwd, bool v6,
				    struct ipaddr *gateway)
{
	struct bgp_evpn_es *es = fwd->es_vrf->es;
	struct bgp_evpn_es_vtep *es_vtep;
	struct evpn_es_seen seen = { .member = es->member };
	const struct ipaddr *to;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->active)
			evpn_es_see(&seen, &fwd->way, &es_vtep->vtep_ip);
	to = evpn_es_forward_to(evpn_es_forward(EVPN_ES_SINGLE_ACTIVE, &seen), &fwd->way, &seen);
	/* the one that forwards is known before the tenant is asked for its router MAC */
	es_vtep = to ? bgp_evpn_es_vtep_find(es, *to) : NULL;
	return es_vtep && bgp_evpn_l3nhg_member(fwd->es_vrf, es_vtep, v6, gateway);
}

static void bgp_evpn_es_fwd_hosts_ask(const struct bgp_evpn_es_fwd *fwd, bool v6)
{
	struct bgp_path_evpn_nh_info *nh_info;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(fwd->nh_info_list, node, nh_info))
		if (nh_info->pi->net && bgp_evpn_copy_v6_group(nh_info->pi) == v6)
			bgp_path_info_set_flag(nh_info->pi->net, nh_info->pi, BGP_PATH_IGP_CHANGED);
}

/* The VTEPs of the ES or their router MACs changed, or fwd is new. */
static void bgp_evpn_es_fwd_update(struct bgp_evpn_es_fwd *fwd, bool v6)
{
	struct ipaddr *member = v6 ? &fwd->v6_member : &fwd->member;
	struct ipaddr gateway = {};
	uint8_t steps;
	bool to;

	to = bgp_evpn_es_fwd_gateway(fwd, v6, &gateway);
	steps = evpn_es_forward_step(EVPN_ES_SINGLE_ACTIVE, IS_IPADDR_NONE(member) ? NULL : member,
				     to ? &gateway : NULL);
	if (CHECK_FLAG(steps, EVPN_ES_STEP_SEND)) {
		*member = gateway;
		bgp_evpn_es_fwd_zebra_send(fwd, v6, ZEBRA_NHG_ADD);
	}
	/* another member is news for the hosts only where they name it themselves */
	if (CHECK_FLAG(steps, EVPN_ES_STEP_HOSTS) ||
	    (CHECK_FLAG(steps, EVPN_ES_STEP_SEND) && !bgp_evpn_es_fwd_grouped(fwd)))
		bgp_evpn_es_fwd_hosts_ask(fwd, v6);
	/* zebra holds the group until the last route has left it */
	if (CHECK_FLAG(steps, EVPN_ES_STEP_DELETE)) {
		bgp_evpn_es_fwd_zebra_send(fwd, v6, ZEBRA_NHG_DEL);
		*member = (struct ipaddr){};
	}
}

/* changed: the members are others than those zebra has */
static void bgp_evpn_l3nhg_update(struct bgp_evpn_es_vrf *es_vrf, bool v6, bool changed)
{
	struct bgp_evpn_es_fwd *fwd;
	struct listnode *node;

	bgp_evpn_l3nhg_step(es_vrf, v6, bgp_evpn_l3nhg_any_member(es_vrf, v6), changed);
	/* an all-active ES has none, or its hosts are about to leave them */
	if (bgp_evpn_es_is_single_active(es_vrf->es))
		for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd))
			bgp_evpn_es_fwd_update(fwd, v6);
}

/*
 * A VTEP is active now, or no longer: the groups of its ES follow. One without a
 * router MAC in a VRF is no member there, before and behind the change.
 */
static void bgp_evpn_l3nhg_update_on_vtep_chg(const struct bgp_evpn_es_vtep *es_vtep)
{
	const struct bgp_evpn_es *es = es_vtep->es;
	struct bgp_evpn_es_vrf *es_vrf;
	struct listnode *es_vrf_node;
	struct ipaddr gateway;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s nhg update on vtep chg", es->esi_str);

	for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, es_vrf_node, es_vrf))
		for (int v6 = 0; v6 < 2; v6++)
			bgp_evpn_l3nhg_update(es_vrf, v6,
					      bgp_evpn_l3nhg_member_if(es_vrf, es_vtep, v6, true,
								       &gateway));
}

/* This node is one of the ES's nodes, or no longer: no group has another member, a way can. */
static void bgp_evpn_l3nhg_update_on_member_chg(const struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_vrf *es_vrf;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, node, es_vrf))
		for (int v6 = 0; v6 < 2; v6++)
			bgp_evpn_l3nhg_update(es_vrf, v6, false);
}

/* compare ES-IDs for the ES-VRF RB tree maintained per-VRF */
static int bgp_es_vrf_rb_cmp(const struct bgp_evpn_es_vrf *es_vrf1,
			     const struct bgp_evpn_es_vrf *es_vrf2)
{
	return memcmp(&es_vrf1->es->esi, &es_vrf2->es->esi, ESI_BYTES);
}
RB_GENERATE(bgp_es_vrf_rb_head, bgp_evpn_es_vrf, rb_node, bgp_es_vrf_rb_cmp);

/* Initialize the ES tables maintained per-tenant vrf */
void bgp_evpn_vrf_es_init(struct bgp *bgp_vrf)
{
	/* Initialize the ES-VRF RB tree */
	RB_INIT(bgp_es_vrf_rb_head, &bgp_vrf->es_vrf_rb_tree);
}

/* find the ES-VRF in the per-VRF RB tree */
static struct bgp_evpn_es_vrf *bgp_evpn_es_vrf_find(struct bgp_evpn_es *es,
						    struct bgp *bgp_vrf)
{
	struct bgp_evpn_es_vrf es_vrf;

	es_vrf.es = es;

	return RB_FIND(bgp_es_vrf_rb_head, &bgp_vrf->es_vrf_rb_tree, &es_vrf);
}

/*
 * The groups of an ES-VRF and those of a forwarder need two numbers. Zebra may
 * not have said yet which are free, or all are taken: the host routes name the
 * members themselves then, until the waiter is served (bgp_nhg_wait.h).
 */
static bool bgp_evpn_es_vrf_nhg_draw(struct bgp_nhg_waiter *w)
{
	struct bgp_evpn_es_vrf *es_vrf = container_of(w, struct bgp_evpn_es_vrf, nhg_waiter);

	return bgp_nhg_ids_draw(&es_vrf->nhg_id, &es_vrf->v6_nhg_id);
}

/*
 * A group that has a member by the hosts of another segment goes first, then
 * its routes. Without one it starts with the router MACs these routes bring.
 */
static void bgp_evpn_es_vrf_nhg_drawn(struct bgp_nhg_waiter *w)
{
	struct bgp_evpn_es_vrf *es_vrf = container_of(w, struct bgp_evpn_es_vrf, nhg_waiter);

	if (!bgp_evpn_es_settings(es_vrf->es)->host_routes_use_l3nhg)
		return;
	bgp_evpn_l3nhg_zebra_send(es_vrf);
	bgp_evpn_es_vrf_ask(es_vrf->es, es_vrf->bgp_vrf, BGP_EVPN_ES_VRF_GROUPS);
}

static const struct bgp_nhg_waiter_ops bgp_evpn_es_vrf_nhg_ops = {
	.draw = bgp_evpn_es_vrf_nhg_draw,
	.drawn = bgp_evpn_es_vrf_nhg_drawn,
};

static bool bgp_evpn_es_fwd_nhg_draw(struct bgp_nhg_waiter *w)
{
	struct bgp_evpn_es_fwd *fwd = container_of(w, struct bgp_evpn_es_fwd, nhg_waiter);

	return bgp_nhg_ids_draw(&fwd->nhg_id, &fwd->v6_nhg_id);
}

/* The same for the hosts that go one way. */
static void bgp_evpn_es_fwd_nhg_drawn(struct bgp_nhg_waiter *w)
{
	struct bgp_evpn_es_fwd *fwd = container_of(w, struct bgp_evpn_es_fwd, nhg_waiter);

	if (!bgp_evpn_es_fwd_grouped(fwd))
		return;
	for (int v6 = 0; v6 < 2; v6++) {
		if (IS_IPADDR_NONE(v6 ? &fwd->v6_member : &fwd->member))
			continue;
		bgp_evpn_es_fwd_zebra_send(fwd, v6, ZEBRA_NHG_ADD);
		bgp_evpn_es_fwd_hosts_ask(fwd, v6);
	}
}

static const struct bgp_nhg_waiter_ops bgp_evpn_es_fwd_nhg_ops = {
	.draw = bgp_evpn_es_fwd_nhg_draw,
	.drawn = bgp_evpn_es_fwd_nhg_drawn,
};

static struct bgp_evpn_es_fwd *bgp_evpn_es_fwd_find(const struct bgp_evpn_es_vrf *es_vrf,
						    const struct evpn_es_way *way)
{
	struct bgp_evpn_es_fwd *fwd;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd))
		if (evpn_es_way_is_same(&fwd->way, way))
			return fwd;
	return NULL;
}

static struct bgp_evpn_es_fwd *bgp_evpn_es_fwd_new(struct bgp_evpn_es_vrf *es_vrf,
						   const struct evpn_es_way *way)
{
	struct bgp_evpn_es_fwd *fwd = XCALLOC(MTYPE_BGP_EVPN_ES_FWD, sizeof(*fwd));

	fwd->es_vrf = es_vrf;
	fwd->way = *way;
	fwd->nh_info_list = list_new();
	listset_app_node_mem(fwd->nh_info_list);
	listnode_init(&fwd->es_vrf_listnode, fwd);
	listnode_add(es_vrf->fwd_list, &fwd->es_vrf_listnode);
	fwd->nhg_waiter.ops = &bgp_evpn_es_fwd_nhg_ops;
	bgp_nhg_ask(&fwd->nhg_waiter);
	/* the groups go to zebra before the first host that names them */
	for (int v6 = 0; v6 < 2; v6++)
		bgp_evpn_es_fwd_update(fwd, v6);
	return fwd;
}

static void bgp_evpn_es_fwd_delete(struct bgp_evpn_es_fwd *fwd)
{
	if (!IS_IPADDR_NONE(&fwd->member))
		bgp_evpn_es_fwd_zebra_send(fwd, false, ZEBRA_NHG_DEL);
	if (!IS_IPADDR_NONE(&fwd->v6_member))
		bgp_evpn_es_fwd_zebra_send(fwd, true, ZEBRA_NHG_DEL);
	bgp_nhg_leave(&fwd->nhg_waiter);
	if (fwd->nhg_id) {
		bgp_nhg_id_free(fwd->nhg_id);
		bgp_nhg_id_free(fwd->v6_nhg_id);
	}
	list_delete_node(fwd->es_vrf->fwd_list, &fwd->es_vrf_listnode);
	list_delete(&fwd->nh_info_list);
	XFREE(MTYPE_BGP_EVPN_ES_FWD, fwd);
}

/* The copy of a host route goes by fwd now, NULL for none. A forwarder ends with its last one. */
static void bgp_evpn_path_fwd_set(struct bgp_path_evpn_nh_info *nh_info,
				  struct bgp_evpn_es_fwd *fwd)
{
	struct bgp_evpn_es_fwd *before = nh_info->fwd;

	if (before == fwd)
		return;
	nh_info->fwd = fwd;
	if (before) {
		list_delete_node(before->nh_info_list, &nh_info->fwd_listnode);
		if (!listcount(before->nh_info_list))
			bgp_evpn_es_fwd_delete(before);
	}
	if (fwd) {
		listnode_init(&nh_info->fwd_listnode, nh_info);
		listnode_add(fwd->nh_info_list, &nh_info->fwd_listnode);
	}
}

/* allocate a new ES-VRF and setup L3NHG for it */
static struct bgp_evpn_es_vrf *bgp_evpn_es_vrf_create(struct bgp_evpn_es *es,
						      struct bgp *bgp_vrf)
{
	struct bgp_evpn_es_vrf *es_vrf;

	es_vrf = XCALLOC(MTYPE_BGP_EVPN_ES_VRF, sizeof(*es_vrf));

	es_vrf->es = es;
	es_vrf->bgp_vrf = bgp_vrf;
	es_vrf->ref_cnt = 0;
	es_vrf->flags = 0;
	es_vrf->fwd_list = list_new();
	listset_app_node_mem(es_vrf->fwd_list);

	/* insert into the VRF-ESI rb tree */
	RB_INSERT(bgp_es_vrf_rb_head, &bgp_vrf->es_vrf_rb_tree, es_vrf);

	/* add to the ES's VRF list */
	listnode_init(&es_vrf->es_listnode, es_vrf);
	listnode_add(es->es_vrf_list, &es_vrf->es_listnode);

	/* setup the L3 NHG id for the ES */
	es_vrf->nhg_waiter.ops = &bgp_evpn_es_vrf_nhg_ops;
	bgp_nhg_ask(&es_vrf->nhg_waiter);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u nhg %u v6_nhg %d create", es->esi_str,
			   bgp_vrf->vrf_id, es_vrf->nhg_id, es_vrf->v6_nhg_id);
	for (int v6 = 0; v6 < 2; v6++)
		bgp_evpn_l3nhg_update(es_vrf, v6, false);

	/* the hosts on the segment that the VRF has already went by next hop */
	if (bgp_evpn_es_ask_group(BGP_EVPN_ES_GROUP_NONE,
				  bgp_evpn_es_vrf_group(es_vrf, true, false), false))
		bgp_evpn_es_vrf_ask(es, bgp_vrf, BGP_EVPN_ES_VRF_GROUPS);

	return es_vrf;
}

/* remove the L3-NHG associated with the ES-VRF and free it */
static void bgp_evpn_es_vrf_delete(struct bgp_evpn_es_vrf *es_vrf)
{
	struct bgp_evpn_es *es = es_vrf->es;
	struct bgp *bgp_vrf = es_vrf->bgp_vrf;
	enum bgp_evpn_es_group before;
	struct bgp_evpn_es_fwd *fwd;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s vrf %u nhg %u delete", es->esi_str,
			   bgp_vrf->vrf_id, es_vrf->nhg_id);

	/* a router MAC that is still to be chosen would start the group again */
	bgp_evpn_path_nh_settle();

	/* no host goes by a forwarder any more, and the last one ends it */
	while ((fwd = listnode_head(es_vrf->fwd_list)))
		bgp_evpn_path_fwd_set(listnode_head(fwd->nh_info_list), NULL);
	list_delete(&es_vrf->fwd_list);

	/* Remove the NHG resources */
	for (int v6 = 0; v6 < 2; v6++)
		bgp_evpn_l3nhg_step(es_vrf, v6, false, false);
	before = bgp_evpn_es_vrf_group(es_vrf, true, false);
	bgp_nhg_leave(&es_vrf->nhg_waiter);
	if (es_vrf->nhg_id)
		bgp_nhg_id_free(es_vrf->nhg_id);
	es_vrf->nhg_id = 0;
	if (es_vrf->v6_nhg_id)
		bgp_nhg_id_free(es_vrf->v6_nhg_id);
	es_vrf->v6_nhg_id = 0;

	/* remove from the ES's VRF list */
	list_delete_node(es->es_vrf_list, &es_vrf->es_listnode);

	/* remove from the VRF-ESI rb tree */
	RB_REMOVE(bgp_es_vrf_rb_head, &bgp_vrf->es_vrf_rb_tree, es_vrf);

	XFREE(MTYPE_BGP_EVPN_ES_VRF, es_vrf);

	/* the hosts on the segment that the VRF still has go by next hop */
	if (bgp_evpn_es_ask_group(before, BGP_EVPN_ES_GROUP_NONE, false))
		bgp_evpn_es_vrf_ask(es, bgp_vrf, BGP_EVPN_ES_VRF_GROUPS);
}

/* deref and delete if there are no references */
void bgp_evpn_es_vrf_deref(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_vrf *es_vrf = es_evi->es_vrf;

	if (!es_vrf)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es-evi %s vni %u vrf %u de-ref",
			   es_evi->es->esi_str, es_evi->vpn->vni,
			   es_vrf->bgp_vrf->vrf_id);

	es_evi->es_vrf = NULL;
	if (es_vrf->ref_cnt > 0)
		--es_vrf->ref_cnt;

	if (!es_vrf->ref_cnt)
		bgp_evpn_es_vrf_delete(es_vrf);
}

/* find or create and reference */
void bgp_evpn_es_vrf_ref(struct bgp_evpn_es_evi *es_evi, struct bgp *bgp_vrf)
{
	struct bgp_evpn_es *es = es_evi->es;
	struct bgp_evpn_es_vrf *es_vrf = es_evi->es_vrf;
	struct bgp *old_bgp_vrf = NULL;

	if (es_vrf)
		old_bgp_vrf = es_vrf->bgp_vrf;

	if (old_bgp_vrf == bgp_vrf)
		return;

	/* deref the old ES-VRF */
	bgp_evpn_es_vrf_deref(es_evi);

	if (!bgp_vrf)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es-evi %s vni %u vrf %u ref", es_evi->es->esi_str,
			   es_evi->vpn->vni, bgp_vrf->vrf_id);

	/* find-create the new ES-VRF */
	es_vrf = bgp_evpn_es_vrf_find(es, bgp_vrf);
	if (!es_vrf)
		es_vrf = bgp_evpn_es_vrf_create(es, bgp_vrf);

	es_evi->es_vrf = es_vrf;
	++es_vrf->ref_cnt;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es-vrf %s vrf %u evi ref_cnt incremented to %d", es_vrf->es->esi_str,
			   es_vrf->bgp_vrf->vrf_id, es_vrf->ref_cnt);
}

/* When the L2-VNI is associated with a L3-VNI/VRF update all the
 * associated ES-EVI entries
 */
void bgp_evpn_es_evi_vrf_deref(struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es-vrf de-ref for vni %u", vpn->vni);

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree)
		bgp_evpn_es_vrf_deref(es_evi);
}
void bgp_evpn_es_evi_vrf_ref(struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es-vrf ref for vni %u", vpn->vni);

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree)
		bgp_evpn_es_vrf_ref(es_evi, vpn->bgp_vrf);
}

/*
 * What the group of the tenant's route pi stands on: the ES of its host in the
 * tenant (*es_vrf, NULL for none), and the next hop of the EVPN route it is a
 * copy of. The copy's own can be mapped into IPv6 and is no VTEP of an ES then.
 * false: pi is no copy of a route with an ES, or leaked from another VRF.
 */
static bool bgp_evpn_path_es_vrf(struct bgp_path_info *pi, struct bgp_evpn_es_vrf **es_vrf,
				 bool *macip, struct ipaddr *reporter)
{
	const struct prefix_evpn *evp;
	struct bgp_path_info *parent;
	struct bgp_evpn_es *es;

	*es_vrf = NULL;
	if (!bgp_mh_info || !pi->net || bgp_evpn_path_bd(pi) ||
	    (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->bgp_orig))
		return false;
	parent = get_route_parent_evpn(pi);
	if (!parent || !parent->net || !bgp_evpn_is_esi_valid(bgp_evpn_attr_get_esi(parent->attr)))
		return false;

	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(parent->net);
	*macip = evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE;
	bgp_evpn_mh_fill_vtep_ip_from_pi(parent, reporter);
	es = bgp_evpn_es_find(bgp_dest_bgp(parent->net), bgp_evpn_attr_get_esi(parent->attr));
	if (es)
		*es_vrf = bgp_evpn_es_vrf_find(es, bgp_dest_table(pi->net)->bgp);
	return true;
}

static struct bgp_path_evpn_nh_info *bgp_evpn_path_nh_info(const struct bgp_path_info *pi)
{
	return pi->extra && pi->extra->evpn && pi->extra->evpn->mh_info
		       ? pi->extra->evpn->mh_info->nh_info
		       : NULL;
}

/*
 * What the route pi of a tenant does about its segment:
 * - BGP_EVPN_ES_GROUP_NONE: it is installed with the flat multi-path list. The
 *   tenant does not have the segment.
 * - BGP_EVPN_ES_GROUP_WAIT: the segment has no member (all the PEs attached to
 *   the VRF can be down), so the route is not installed in zebra.
 * - BGP_EVPN_ES_GROUP_USED: it is installed via the group of the members.
 * - BGP_EVPN_ES_GROUP_LISTED: it is installed with the members as next hops. The
 *   setting for the groups is off, or the group has no number.
 * *es_vrf is the segment in the tenant, *fwd the forwarder there that it goes by,
 * which can be another than it is about to get. On an all-active one it is NULL.
 * A route leaked from another VRF asks no segment yet.
 */
static enum bgp_evpn_es_group bgp_evpn_path_group(struct bgp_path_info *pi,
						  struct bgp_evpn_es_vrf **es_vrf,
						  const struct bgp_evpn_es_fwd **fwd)
{
	const struct bgp_path_evpn_nh_info *nh_info;
	struct ipaddr reporter = {};
	bool macip, member;
	bool v6;

	*fwd = NULL;
	if (!bgp_evpn_path_es_vrf(pi, es_vrf, &macip, &reporter))
		return BGP_EVPN_ES_GROUP_NONE;

	v6 = bgp_evpn_copy_v6_group(pi);
	if (!*es_vrf || !bgp_evpn_es_is_single_active((*es_vrf)->es))
		return bgp_evpn_es_vrf_group(*es_vrf, macip, v6);

	nh_info = bgp_evpn_path_nh_info(pi);
	if (nh_info && nh_info->fwd && nh_info->fwd->es_vrf == *es_vrf)
		*fwd = nh_info->fwd;
	member = *fwd && !IS_IPADDR_NONE(v6 ? &(*fwd)->v6_member : &(*fwd)->member);
	return bgp_evpn_es_answer_group(bgp_evpn_es_settings((*es_vrf)->es)->host_routes_use_l3nhg,
					macip,
					member ? BGP_EVPN_ES_TENANT_ACTIVE
					       : BGP_EVPN_ES_TENANT_WAITING,
					*fwd && (*fwd)->nhg_id);
}

/*
 * The same for who asks about the group alone, *nhg_id being its number. A route
 * that names the members itself has none, and waits for none.
 */
enum bgp_evpn_es_group bgp_evpn_path_answers_group(struct bgp_path_info *pi, uint32_t *nhg_id)
{
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vrf *es_vrf;
	enum bgp_evpn_es_group group = bgp_evpn_path_group(pi, &es_vrf, &fwd);
	bool v6;

	if (nhg_id)
		*nhg_id = 0;
	if (group == BGP_EVPN_ES_GROUP_NONE)
		return group;
	if (bgp_evpn_es_is_single_active(es_vrf->es) ? !fwd || !bgp_evpn_es_fwd_grouped(fwd)
						     : !bgp_evpn_es_vrf_grouped(es_vrf))
		return BGP_EVPN_ES_GROUP_NONE;
	if (nhg_id && group == BGP_EVPN_ES_GROUP_USED) {
		v6 = bgp_evpn_copy_v6_group(pi);
		if (fwd)
			*nhg_id = v6 ? fwd->v6_nhg_id : fwd->nhg_id;
		else
			*nhg_id = v6 ? es_vrf->v6_nhg_id : es_vrf->nhg_id;
	}
	return group;
}

/*
 * The word for the copy that bgp_vrf has of a received host route. A bridge
 * domain of the tenant that has a copy too is the EVI of the host. Of several it
 * is the one with the lowest VNI, whether it has a word or not. One of another
 * tenant does not count, however low its VNI is: what the nodes say there is
 * about another VLAN. Neither does a withdrawn copy, which can stay in its table
 * while a graceful restart defers the selection. NULL: no word.
 */
static const struct evpn_es_word *bgp_evpn_host_word(const struct bgp_path_info *source,
						     const struct bgp *bgp_vrf)
{
	const struct evpn_bd *evi = NULL, *vpn;
	const struct bgp_copy_link *link;

	if (!source->copies)
		return NULL;
	frr_each (bgp_copy_links_const, &source->copies->links, link) {
		if (link->kind != BGP_COPY_EVPN_IMPORT ||
		    CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
			continue;
		vpn = bgp_evpn_path_bd(link->copy);
		if (vpn && vpn->bgp_vrf == bgp_vrf && (!evi || vpn->vni < evi->vni))
			evi = vpn;
	}
	return evi ? bgp_evpn_es_word_kept(evi, bgp_evpn_attr_get_esi(source->attr)) : NULL;
}

/* The way that the tenant's copy pi is to go by a forwarder of *es_vrf, false for none. */
static bool bgp_evpn_path_way(struct bgp_path_info *pi, struct bgp_evpn_es_vrf **es_vrf,
			      struct evpn_es_way *way)
{
	struct ipaddr reporter = {};
	bool macip;

	if (!bgp_evpn_path_es_vrf(pi, es_vrf, &macip, &reporter) || !macip || !*es_vrf ||
	    !bgp_evpn_es_is_single_active((*es_vrf)->es))
		return false;
	*way = evpn_es_way(&reporter,
			   bgp_evpn_host_word(get_route_parent_evpn(pi), (*es_vrf)->bgp_vrf));
	return true;
}

/* The forwarder that the copy pi is to go by, NULL for none. */
static struct bgp_evpn_es_fwd *bgp_evpn_path_fwd_get(struct bgp_path_info *pi)
{
	struct bgp_evpn_es_vrf *es_vrf;
	struct bgp_evpn_es_fwd *fwd;
	struct evpn_es_way way;

	if (!bgp_evpn_path_way(pi, &es_vrf, &way))
		return NULL;
	fwd = bgp_evpn_es_fwd_find(es_vrf, &way);
	return fwd ? fwd : bgp_evpn_es_fwd_new(es_vrf, &way);
}

/*
 * The turn of the words asks (bgp_evpn_es_word.h). A copy whose way is another
 * than that of the forwarder it is linked to gets the one of now, and is told to
 * zebra again as the same route. Nothing is selected here.
 */
static void bgp_evpn_host_ask(struct bgp_path_info *source)
{
	const struct bgp_path_evpn_nh_info *nh_info;
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vrf *es_vrf;
	struct bgp_path_info *copy;
	struct bgp_copy_link *link;
	struct evpn_es_way way;

	if (!source->net || !source->copies)
		return;
	frr_each (bgp_copy_links, &source->copies->links, link) {
		copy = link->copy;
		if (link->kind != BGP_COPY_EVPN_IMPORT || !copy->net ||
		    CHECK_FLAG(copy->flags, BGP_PATH_REMOVED) || bgp_evpn_path_bd(copy))
			continue;
		nh_info = bgp_evpn_path_nh_info(copy);
		fwd = nh_info ? nh_info->fwd : NULL;
		if (bgp_evpn_path_way(copy, &es_vrf, &way)
			    ? fwd && fwd->es_vrf == es_vrf && evpn_es_way_is_same(&fwd->way, &way)
			    : !fwd)
			continue;
		bgp_evpn_path_nh_link(bgp_dest_table(copy->net)->bgp, copy);
		bgp_path_info_set_flag(copy->net, copy, BGP_PATH_IGP_CHANGED);
	}
}

static size_t bgp_evpn_bd_hosts_ask(struct evpn_bd *vpn, bool all)
{
	struct bgp_path_info *pi, *source;
	struct bgp_dest *dest;
	const esi_t *esi;
	size_t asked = 0;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest))
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			source = get_route_parent_evpn(pi);
			esi = source ? bgp_evpn_attr_get_esi(source->attr) : zero_esi;
			if (!bgp_evpn_is_esi_valid(esi) ||
			    (!all && !bgp_evpn_es_word_is_new(vpn, esi)))
				continue;
			bgp_evpn_host_ask(source);
			asked++;
		}
	return asked;
}

static_assert(ZEBRA_HEADER_SIZE + ZAPI_EVPN_NAME_MAX + sizeof(uint16_t) +
			      ZAPI_EVPN_ES_WORDS_MAX(BGP_EVPN_ES_WORDS_MESSAGE,
						     BGP_EVPN_ES_WORDS_MESSAGE_CLOSED) <=
		      ZEBRA_MAX_PACKET_SIZ,
	      "a message of words has room in the buffer to zebra");

/* add: those of words that name a node, else those that name none any more */
static enum zclient_send_status bgp_evpn_es_words_send(const struct bgp *bgp,
						       const struct zapi_evpn_name *name,
						       struct bgp_evpn_es_word *const *words,
						       size_t count, bool add)
{
	struct stream *s = bgp_zclient->obuf;
	char esi_buf[ESI_STR_LEN];
	uint16_t records = 0;
	size_t at;

	stream_reset(s);
	zclient_create_header(s, add ? ZEBRA_EVPN_ES_FORWARDERS_ADD : ZEBRA_EVPN_ES_FORWARDERS_DEL,
			      bgp->vrf_id);
	zapi_evpn_name_encode(s, name);
	at = stream_get_endp(s);
	stream_putw(s, 0);
	for (size_t i = 0; i < count; i++) {
		const struct bgp_evpn_es_word *word = words[i];

		if (evpn_es_word_is_none(&word->next) == add)
			continue;
		records++;
		if (add)
			zapi_evpn_es_word_encode(s, &word->esi, &word->next);
		else
			stream_put(s, &word->esi, sizeof(word->esi));
		if (bgp_debug_zebra(NULL))
			zlog_debug("Tx ES forwarders %s, VNI %u esi %s first %pIA second %pIA closed %u",
				   add ? "ADD" : "DEL", name->wire.vni,
				   esi_to_str(&word->esi, esi_buf, sizeof(esi_buf)),
				   &word->next.first, &word->next.second, word->next.closed_count);
	}
	if (!records)
		return ZCLIENT_SEND_SUCCESS;
	stream_putw_at(s, at, records);
	stream_putw_at(s, 0, stream_get_endp(s));
	return zclient_send_message(bgp_zclient);
}

/*
 * Without a zebra that knows the instance there is nobody to tell: the words are
 * kept, and zebra hears them with the instance (bgp_evpn_es_words_replay()).
 */
static enum zclient_send_status
bgp_evpn_es_words_tell(struct evpn_bd *vpn, struct bgp_evpn_es_word *const *words, size_t count)
{
	const struct bgp *bgp = vpn->mac_table->bgp;
	enum zclient_send_status ended, said;
	struct zapi_evpn_name name;

	if (!bgp_zebra_evpn_connected() || !IS_BGP_INST_KNOWN_TO_ZEBRA(bgp) ||
	    !bgp_model_evpn_vni_name(vpn->vni, &name))
		return ZCLIENT_SEND_SUCCESS;
	ended = bgp_evpn_es_words_send(bgp, &name, words, count, false);
	if (ended == ZCLIENT_SEND_FAILURE)
		return ended;
	/* behind one that waits in the buffer the other one waits too */
	said = bgp_evpn_es_words_send(bgp, &name, words, count, true);
	return said == ZCLIENT_SEND_SUCCESS ? ended : said;
}

static const struct bgp_evpn_es_words_ops bgp_evpn_es_words_ops = {
	.queue = bgp_zebra_announce_es_words,
	.tell = bgp_evpn_es_words_tell,
	.ask_hosts = bgp_evpn_bd_hosts_ask,
	.ask_source = bgp_evpn_host_ask,
	/* the copies are done: their router MACs can start or end groups */
	.asked = bgp_evpn_path_nh_settle,
	/* zebra's word of the table waited for it */
	.done = bgp_gr_words_ask,
};

bool bgp_evpn_path_es_single_active(struct bgp_path_info *pi)
{
	const struct prefix_evpn *evp;
	struct bgp_path_info *parent;
	const struct bgp_evpn_es *es;

	if (!bgp_mh_info || !is_route_parent_evpn(pi))
		return false;
	parent = get_route_parent_evpn(pi);
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(parent->net);
	if (evp->prefix.route_type != BGP_EVPN_MAC_IP_ROUTE ||
	    !bgp_evpn_is_esi_valid(bgp_evpn_attr_get_esi(parent->attr)))
		return false;
	es = bgp_evpn_es_find(bgp_dest_bgp(parent->net), bgp_evpn_attr_get_esi(parent->attr));
	return es && bgp_evpn_es_is_single_active(es);
}

/*
 * The mode of es changed: each route of a host on it asks again how it goes to
 * zebra, in every VRF. One without a group too, and the copies that further
 * VRFs have of it: their next hops are those of all nodes or of one. Nothing is
 * selected here, see bgp_evpn_es_vrf_ask().
 */
static void bgp_evpn_copies_mode_ask(struct bgp_path_info *pi)
{
	struct bgp_path_info *copy;
	struct bgp_copy_link *link;

	if (!pi->copies)
		return;
	frr_each (bgp_copy_links, &pi->copies->links, link) {
		copy = link->copy;
		if (!copy->net || CHECK_FLAG(copy->flags, BGP_PATH_REMOVED) ||
		    bgp_evpn_path_bd(copy))
			continue;
		if (bgp_dest_table(copy->net)->safi == SAFI_UNICAST)
			bgp_evpn_path_nh_link(bgp_dest_table(copy->net)->bgp, copy);
		bgp_path_info_set_flag(copy->net, copy, BGP_PATH_IGP_CHANGED);
		bgp_evpn_copies_mode_ask(copy);
	}
}

static void bgp_evpn_es_mode_ask(struct bgp_evpn_es *es)
{
	struct bgp_path_es_info *es_info;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->macip_global_path_list, node, es_info))
		if (es_info->pi->net)
			bgp_evpn_copies_mode_ask(es_info->pi);
	/* the copies are done: their router MACs can start or end groups */
	bgp_evpn_path_nh_settle();
}

/*
 * Returns false if the route has to be installed with the flat multi-path list.
 * Else it goes to the members of its segment: by the group *nhg_p, or without one
 * by the next hops of bgp_evpn_path_es_members().
 */
bool bgp_evpn_path_es_use_nhg(struct bgp *bgp_vrf, struct bgp_path_info *pi,
			      uint32_t *nhg_p)
{
	/* its multipaths do not count then */
	const bool alone = bgp_evpn_path_es_single_active(pi);
	const bool dvni = alone ? bgp_evpn_path_is_dvni(bgp_vrf, pi)
				: bgp_evpn_mpath_has_dvni(bgp_vrf, pi);
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vrf *es_vrf;
	const esi_t *esi;
	struct bgp_path_info *mpinfo;

	bgp_evpn_path_answers_group(pi, nhg_p);
	switch (bgp_evpn_path_group(pi, &es_vrf, &fwd)) {
	case BGP_EVPN_ES_GROUP_NONE:
		return false;
	case BGP_EVPN_ES_GROUP_WAIT:
		/* no group and no member say that the route cannot be installed yet */
		return !dvni;
	case BGP_EVPN_ES_GROUP_USED:
	case BGP_EVPN_ES_GROUP_LISTED:
		break;
	}

	/* we don't support NHG for d-vni yet */
	if (dvni) {
		*nhg_p = 0;
		return false;
	}
	if (alone)
		return true;

	esi = bgp_evpn_attr_get_esi(pi->attr);
	for (mpinfo = bgp_path_info_mpath_next(pi); mpinfo;
	     mpinfo = bgp_path_info_mpath_next(mpinfo)) {
		/* if any of the paths have a different ESI we can't use
		 * the NHG associated with the ES. fallback to legacy-exploded
		 * multipath
		 */
		if (memcmp(esi, bgp_evpn_attr_get_esi(mpinfo->attr),
			   sizeof(*esi)))
			return false;
	}

	return true;
}

/* The member of a segment as a next hop of a route, which brings its router MAC along. */
static void bgp_evpn_es_member_hop(const struct bgp_evpn_es_vrf *es_vrf,
				   const struct ipaddr *gateway, struct zapi_nexthop *hop)
{
	struct ipaddr ip = *gateway;
	const struct bgp_evpn_nh *nh = bgp_evpn_nh_find(es_vrf->bgp_vrf, &ip);

	bgp_evpn_l3nhg_nexthop(es_vrf->bgp_vrf, gateway, hop);
	hop->weight = 0;
	SET_FLAG(hop->flags, ZAPI_NEXTHOP_FLAG_EVPN);
	if (nh)
		hop->rmac = nh->rmac;
}

/*
 * The members of its segment that the route pi names itself, as max next hops at
 * most. Returns how many: none if it goes by a group, or has to wait for one.
 */
unsigned int bgp_evpn_path_es_members(struct bgp_path_info *pi, struct zapi_nexthop *hops,
				      unsigned int max)
{
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vtep *es_vtep;
	struct bgp_evpn_es_vrf *es_vrf;
	struct ipaddr gateway;
	struct listnode *node;
	unsigned int count = 0;
	bool v6;

	if (!max || bgp_evpn_path_group(pi, &es_vrf, &fwd) != BGP_EVPN_ES_GROUP_LISTED)
		return 0;

	v6 = bgp_evpn_copy_v6_group(pi);
	if (fwd) {
		bgp_evpn_es_member_hop(es_vrf, v6 ? &fwd->v6_member : &fwd->member, &hops[0]);
		return 1;
	}
	for (ALL_LIST_ELEMENTS_RO(es_vrf->es->es_vtep_list, node, es_vtep)) {
		if (!bgp_evpn_l3nhg_member(es_vrf, es_vtep, v6, &gateway))
			continue;
		if (count == max)
			break;
		bgp_evpn_es_member_hop(es_vrf, &gateway, &hops[count++]);
	}
	return count;
}

/* The VTEPs that are members of the group for IPv4 or for IPv6 hosts now. */
static void bgp_evpn_es_vrf_show_members(json_object *json, const char *key,
					 struct bgp_evpn_es_vrf *es_vrf, bool v6)
{
	json_object *json_vteps = json_object_new_array();
	struct bgp_evpn_es_vtep *es_vtep;
	char buf[INET6_ADDRSTRLEN];
	struct ipaddr gateway;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es_vrf->es->es_vtep_list, node, es_vtep))
		if (bgp_evpn_l3nhg_member(es_vrf, es_vtep, v6, &gateway))
			json_array_string_add(json_vteps,
					      ipaddr2str(&es_vtep->vtep_ip, buf, sizeof(buf)));
	json_object_object_add(json, key, json_vteps);
}

/* Of a single-active ES: the ways its hosts go, with the gateway each has now. */
static void bgp_evpn_es_vrf_show_forwarders(json_object *json, const struct bgp_evpn_es_vrf *es_vrf)
{
	json_object *json_fwds = json_object_new_array();
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vtep *es_vtep;
	struct listnode *node;
	json_object *json_fwd;

	for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd)) {
		es_vtep = bgp_evpn_es_vtep_find(es_vrf->es, fwd->way.to);
		json_fwd = json_object_new_object();
		json_object_string_addf(json_fwd, "to", "%pIA", &fwd->way.to);
		json_object_boolean_add(json_fwd, "toActive", es_vtep && es_vtep->active);
		if (!IS_IPADDR_NONE(&fwd->way.then))
			json_object_string_addf(json_fwd, "then", "%pIA", &fwd->way.then);
		if (!IS_IPADDR_NONE(&fwd->member))
			json_object_string_addf(json_fwd, "ipv4Gateway", "%pIA", &fwd->member);
		if (!IS_IPADDR_NONE(&fwd->v6_member))
			json_object_string_addf(json_fwd, "ipv6Gateway", "%pIA", &fwd->v6_member);
		json_object_int_add(json_fwd, "ipv4NHG", fwd->nhg_id);
		json_object_int_add(json_fwd, "ipv6NHG", fwd->v6_nhg_id);
		json_object_int_add(json_fwd, "hosts", listcount(fwd->nh_info_list));
		json_object_array_add(json_fwds, json_fwd);
	}
	json_object_object_add(json, "forwarders", json_fwds);
}

static void bgp_evpn_es_vrf_show_entry(struct vty *vty,
				       struct bgp_evpn_es_vrf *es_vrf,
				       json_object *json)
{
	struct bgp_evpn_es *es = es_vrf->es;
	struct bgp *bgp_vrf = es_vrf->bgp_vrf;
	struct nhg_window numbers = bgp_nhg_window();
	bool group_active = bgp_evpn_es_vrf_grouped(es_vrf) &&
			    CHECK_FLAG(es_vrf->flags,
				       BGP_EVPNES_VRF_NHG_ACTIVE | BGP_EVPNES_VRF_V6_NHG_ACTIVE);

	if (json) {
		json_object *json_types;

		json_object_string_add(json, "esi", es->esi_str);
		json_object_string_add(json, "vrf", bgp_vrf->name_pretty);

		/* active: one of the two is, each says for itself below */
		if (group_active) {
			json_types = json_object_new_array();
			json_array_string_add(json_types, "active");
			json_object_object_add(json, "flags", json_types);
		}
		bgp_evpn_es_vrf_show_members(json, "ipv4Vteps", es_vrf, false);
		bgp_evpn_es_vrf_show_members(json, "ipv6Vteps", es_vrf, true);

		bgp_evpn_es_vrf_show_forwarders(json, es_vrf);

		json_object_int_add(json, "ipv4NHG", es_vrf->nhg_id);
		json_object_int_add(json, "ipv6NHG", es_vrf->v6_nhg_id);
		if (numbers.first) {
			json_object *json_numbers = json_object_new_object();

			json_object_int_add(json_numbers, "first", numbers.first);
			json_object_int_add(json_numbers, "last", numbers.last);
			json_object_object_add(json, "nhgNumbers", json_numbers);
		}
		json_object_int_add(json, "refCount", es_vrf->ref_cnt);
	} else {
		char flags_str[4];

		flags_str[0] = '\0';
		if (group_active)
			strlcat(flags_str, "A", sizeof(flags_str));

		vty_out(vty, "%-30s %-15s %-5s %-8u %-8u %u\n", es->esi_str,
			bgp_vrf->name_pretty, flags_str, es_vrf->nhg_id,
			es_vrf->v6_nhg_id, es_vrf->ref_cnt);
	}
}

static void bgp_evpn_es_vrf_show_es(struct vty *vty, json_object *json_array,
				    struct bgp_evpn_es *es)
{
	json_object *json = NULL;
	struct listnode *es_vrf_node;
	struct bgp_evpn_es_vrf *es_vrf;

	for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, es_vrf_node, es_vrf)) {
		/* create a separate json object for each ES-VRF */
		if (json_array)
			json = json_object_new_object();
		bgp_evpn_es_vrf_show_entry(vty, es_vrf, json);
		/* add ES-VRF to the json array */
		if (json_array)
			json_object_array_add(json_array, json);
	}
}

/* Display all ES VRFs */
void bgp_evpn_es_vrf_show(struct vty *vty, bool uj, struct bgp_evpn_es *es)
{
	json_object *json_array = NULL;
	struct nhg_window numbers = bgp_nhg_window();

	if (uj) {
		/* create an array of ESs */
		json_array = json_object_new_array();
	} else {
		if (numbers.first)
			vty_out(vty, "NHG numbers: %u to %u\n", numbers.first, numbers.last);
		else
			vty_out(vty, "NHG numbers: none, zebra has not named them\n");
		vty_out(vty, "ES-VRF Flags: A Active\n");
		vty_out(vty, "%-30s %-15s %-5s %-8s %-8s %s\n", "ESI", "VRF",
			"Flags", "IPv4-NHG", "IPv6-NHG", "Ref");
	}

	if (es) {
		bgp_evpn_es_vrf_show_es(vty, json_array, es);
	} else {
		for (es = bgp_evpn_es_next(NULL); es; es = bgp_evpn_es_next(es))
			bgp_evpn_es_vrf_show_es(vty, json_array, es);
	}

	/* print the array of json-ESs */
	if (uj)
		vty_json(vty, json_array);
}

/* Display specific ES VRF */
void bgp_evpn_es_vrf_show_esi(struct vty *vty, esi_t *esi, bool uj)
{
	struct bgp_evpn_es *es;

	es = bgp_evpn_es_named(esi);
	if (es)
		bgp_evpn_es_vrf_show(vty, uj, es);
	else if (uj)
		/* an empty list, as for an ES without VRFs */
		vty_json(vty, json_object_new_array());
	else
		vty_out(vty, "ESI not found\n");
}

/*****************************************************************************/
/* Ethernet Segment to EVI association -
 * 1. The ES-EVI entry is maintained as a RB tree per L2-VNI
 * (evpn_bd->es_evi_rb_tree).
 * 2. Each local ES-EVI entry is rxed from zebra and then used by BGP to
 * advertises an EAD-EVI (Type-1 EVPN) route
 * 3. The remote ES-EVI is created when a bgp_evpn_es_evi_vtep references
 * it.
 */

/* A list of remote VTEPs is maintained for each ES-EVI. This list includes -
 * 1. VTEPs for which we have imported the EAD-per-ES Type1 route
 * 2. VTEPs for which we have imported the EAD-per-EVI Type1 route
 * VTEPs for which both routes have been rxed are activated. Activation
 * creates a NHG in the parent ES.
 */
static int bgp_evpn_es_evi_vtep_cmp(void *p1, void *p2)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep1 = p1;
	const struct bgp_evpn_es_evi_vtep *evi_vtep2 = p2;

	return ipaddr_cmp(&evi_vtep1->vtep_ip, &evi_vtep2->vtep_ip);
}

static struct bgp_evpn_es_evi_vtep *bgp_evpn_es_evi_vtep_new(
		struct bgp_evpn_es_evi *es_evi, struct ipaddr vtep_ip)
{
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	evi_vtep = XCALLOC(MTYPE_BGP_EVPN_ES_EVI_VTEP, sizeof(*evi_vtep));

	evi_vtep->es_evi = es_evi;
	evi_vtep->vtep_ip = vtep_ip;
	listnode_init(&evi_vtep->es_evi_listnode, evi_vtep);
	listnode_add_sort(es_evi->es_evi_vtep_list, &evi_vtep->es_evi_listnode);

	return evi_vtep;
}

static void bgp_evpn_es_evi_vtep_free(struct bgp_evpn_es_evi_vtep *evi_vtep)
{
	struct bgp_evpn_es_evi *es_evi = evi_vtep->es_evi;

	if (CHECK_FLAG(evi_vtep->flags, (BGP_EVPN_EVI_VTEP_EAD)))
		/* as long as there is some reference we can't free it */
		return;

	list_delete_node(es_evi->es_evi_vtep_list, &evi_vtep->es_evi_listnode);
	XFREE(MTYPE_BGP_EVPN_ES_EVI_VTEP, evi_vtep);
}

/* check if VTEP is already part of the list */
struct bgp_evpn_es_evi_vtep *bgp_evpn_es_evi_vtep_find(struct bgp_evpn_es_evi *es_evi,
						       struct ipaddr vtep_ip)
{
	struct listnode *node = NULL;
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep)) {
		if (ipaddr_is_same(&evi_vtep->vtep_ip, &vtep_ip))
			return evi_vtep;
	}
	return NULL;
}

/*
 * Whether a node needs its EAD per EVI route to count for an EVI of es. The setting
 * that says no does not hold for a single-active segment this node is on: a node
 * without that route does not serve the EVI there.
 */
static bool bgp_evpn_es_evi_routes_used(const struct bgp_evpn_es *es)
{
	return bgp_evpn_es_settings(es)->enable_ead_evi_rx ||
	       (CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL) &&
		bgp_evpn_df_entry(&es->esi) == EVPN_ES_ENTRY_SINGLE_ACTIVE);
}

/* A VTEP can be added as "active" attach to an ES if EAD-per-ES and
 * EAD-per-EVI routes are rxed from it.
 */
static enum zclient_send_status
bgp_evpn_es_evi_vtep_re_eval_active(struct bgp *bgp,
				    struct bgp_evpn_es_evi_vtep *evi_vtep)
{
	bool new_active;
	uint32_t ead_activity_flags;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;

	if (bgp_evpn_es_evi_routes_used(evi_vtep->es_evi->es))
		/* Both EAD-per-ES and EAD-per-EVI routes must be rxed from a PE
		 * before it can be activated.
		 */
		ead_activity_flags = BGP_EVPN_EVI_VTEP_EAD;
	else
		/* EAD-per-ES is sufficient to activate the PE */
		ead_activity_flags = BGP_EVPN_EVI_VTEP_EAD_PER_ES;

	new_active = CHECK_FLAG(evi_vtep->flags, ead_activity_flags) == ead_activity_flags;
	if (!bgp_evpn_es_evi_vtep_active_set(evi_vtep, new_active))
		return ret;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s evi %u vtep %pIA %s",
			   evi_vtep->es_evi->es->esi_str,
			   evi_vtep->es_evi->vpn->vni, &evi_vtep->vtep_ip,
			   new_active ? "active" : "inactive");

	/* add VTEP to parent es */
	if (new_active) {
		evi_vtep->es_vtep = bgp_evpn_es_vtep_add(bgp, evi_vtep->es_evi->es,
							 evi_vtep->vtep_ip, false /*esr*/, &ret);
	} else {
		if (evi_vtep->es_vtep) {
			ret = bgp_evpn_es_vtep_do_del(bgp, evi_vtep->es_vtep,
						      false /*esr*/);
			evi_vtep->es_vtep = NULL;
		}
	}
	/* queue up the parent es for background consistency checks */
	bgp_evpn_es_cons_checks_pend_add(evi_vtep->es_evi->es);

	return ret;
}

/*
 * The EAD routes the VNI has of the VTEP are those of ead now, with what the one
 * per ES says of the ES and the one per EVI of the VNI, and what follows from
 * it. One route that says single-active is enough, also of a VTEP that is not
 * active (RFC 7432 section 14.1.1).
 */
static enum zclient_send_status bgp_evpn_es_evi_vtep_ead_set(struct bgp *bgp,
							     struct bgp_evpn_es_evi_vtep *evi_vtep,
							     uint32_t ead, bool single_active,
							     const struct evpn_ho_said *said)
{
	struct bgp_evpn_es *es = evi_vtep->es_evi->es;
	bool mismatch = bgp_evpn_es_mode_mismatch(es);
	enum zclient_send_status ret, told;
	bool changed;

	bgp_evpn_es_evi_vtep_said_set(evi_vtep, said);
	changed = bgp_evpn_es_evi_vtep_ead_count(evi_vtep, ead, single_active);
	/* at a segment of this node the pass of the election says it (bgp_evpn_df.c) */
	if (!mismatch && bgp_evpn_es_mode_mismatch(es) && !bgp_evpn_is_es_local(es))
		zlog_warn("es %s: only some of its nodes say that it is single-active, it is used as single-active",
			  es->esi_str);

	ret = bgp_evpn_es_evi_vtep_re_eval_active(bgp, evi_vtep);
	if (changed) {
		told = bgp_evpn_es_mode_tell(bgp, es);
		if (told != ZCLIENT_SEND_SUCCESS)
			ret = told;
		bgp_evpn_es_mode_ask(es);
	}
	return ret;
}

static enum zclient_send_status bgp_evpn_es_evi_vtep_add(struct bgp *bgp,
							 struct bgp_evpn_es_evi *es_evi,
							 struct ipaddr vtep_ip, bool ead_es,
							 const struct attr *attr)
{
	struct evpn_ho_said said;
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	evi_vtep = bgp_evpn_es_evi_vtep_find(es_evi, vtep_ip);

	if (!evi_vtep)
		evi_vtep = bgp_evpn_es_evi_vtep_new(es_evi, vtep_ip);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("add es %s evi %u vtep %pIA %s",
			   evi_vtep->es_evi->es->esi_str,
			   evi_vtep->es_evi->vpn->vni, &evi_vtep->vtep_ip,
			   ead_es ? "ead_es" : "ead_evi");

	frrtrace(4, frr_bgp, evpn_mh_es_evi_vtep_add, &evi_vtep->es_evi->es->esi,
		 evi_vtep->es_evi->vpn->vni, &evi_vtep->vtep_ip, ead_es);

	/* the one per EVI says nothing of the mode, and the one per ES nothing of the VNI */
	said = ead_es ? evi_vtep->said : bgp_attr_evpn_said(attr);
	return bgp_evpn_es_evi_vtep_ead_set(bgp, evi_vtep,
					    (evi_vtep->flags & BGP_EVPN_EVI_VTEP_EAD) |
						    (ead_es ? BGP_EVPN_EVI_VTEP_EAD_PER_ES
							    : BGP_EVPN_EVI_VTEP_EAD_PER_EVI),
					    ead_es ? bgp_attr_esi_single_active(attr)
						   : evi_vtep->single_active,
					    &said);
}

static enum zclient_send_status
bgp_evpn_es_evi_vtep_del(struct bgp *bgp, struct bgp_evpn_es_evi *es_evi,
			 struct ipaddr vtep_ip, bool ead_es)
{
	struct evpn_ho_said said = {};
	struct bgp_evpn_es_evi_vtep *evi_vtep;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;

	evi_vtep = bgp_evpn_es_evi_vtep_find(es_evi, vtep_ip);
	if (!evi_vtep)
		return ret;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("del es %s evi %u vtep %pIA %s", evi_vtep->es_evi->es->esi_str,
			   evi_vtep->es_evi->vpn->vni, &evi_vtep->vtep_ip,
			   ead_es ? "ead_es" : "ead_evi");

	frrtrace(4, frr_bgp, evpn_mh_es_evi_vtep_del, &evi_vtep->es_evi->es->esi,
		 evi_vtep->es_evi->vpn->vni, &evi_vtep->vtep_ip, ead_es);

	if (ead_es)
		said = evi_vtep->said;
	ret = bgp_evpn_es_evi_vtep_ead_set(bgp, evi_vtep,
					   evi_vtep->flags &
						   (ead_es ? BGP_EVPN_EVI_VTEP_EAD_PER_EVI
							   : BGP_EVPN_EVI_VTEP_EAD_PER_ES),
					   evi_vtep->single_active, &said);
	bgp_evpn_es_evi_vtep_free(evi_vtep);

	return ret;
}

/* compare ES-IDs for the ES-EVI RB tree maintained per-VNI */
static int bgp_es_evi_rb_cmp(const struct bgp_evpn_es_evi *es_evi1,
		const struct bgp_evpn_es_evi *es_evi2)
{
	return memcmp(&es_evi1->es->esi, &es_evi2->es->esi, ESI_BYTES);
}
RB_GENERATE(bgp_es_evi_rb_head, bgp_evpn_es_evi, rb_node, bgp_es_evi_rb_cmp);

/* find the ES-EVI in the per-L2-VNI RB tree */
struct bgp_evpn_es_evi *bgp_evpn_es_evi_find(struct bgp_evpn_es *es, struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi es_evi;

	es_evi.es = es;

	return RB_FIND(bgp_es_evi_rb_head, &vpn->es_evi_rb_tree, &es_evi);
}

/* allocate a new ES-EVI and insert it into the per-L2-VNI and per-ES
 * tables.
 */
static struct bgp_evpn_es_evi *bgp_evpn_es_evi_new(struct bgp_evpn_es *es, struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi;

	es_evi = XCALLOC(MTYPE_BGP_EVPN_ES_EVI, sizeof(*es_evi));
	es_evi->es = es;
	es_evi->vpn = vpn;
	es_evi->flags = 0;

	/* Initialise the VTEP list */
	es_evi->es_evi_vtep_list = list_new();
	if (!es_evi->es_evi_vtep_list) {
		flog_err(EC_BGP_ES_CREATE, "Failed to create VTEP list for ES-EVI ES %s VNI %u",
			 es->esi_str, vpn->vni);
		XFREE(MTYPE_BGP_EVPN_ES_EVI, es_evi);
		return NULL;
	}
	listset_app_node_mem(es_evi->es_evi_vtep_list);
	es_evi->es_evi_vtep_list->cmp = bgp_evpn_es_evi_vtep_cmp;

	/* insert into the VNI-ESI rb tree */
	RB_INSERT(bgp_es_evi_rb_head, &vpn->es_evi_rb_tree, es_evi);

	/* add to the ES's VNI list */
	listnode_init(&es_evi->es_listnode, es_evi);
	listnode_add(es->es_evi_list, &es_evi->es_listnode);

	bgp_evpn_es_vrf_ref(es_evi, vpn->bgp_vrf);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Created ES-EVI for ES %s VNI %u", es->esi_str, vpn->vni);

	return es_evi;
}

/* remove the ES-EVI from the per-L2-VNI and per-ES tables and free
 * up the memory.
 */
static struct bgp_evpn_es_evi *bgp_evpn_es_evi_free(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es *es = es_evi->es;
	struct evpn_bd *vpn = es_evi->vpn;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Freeing ES-EVI for ES %s VNI %u flags 0x%x", es->esi_str, vpn->vni,
			   es_evi->flags);

	/* cannot free the element as long as there is a local or remote
	 * reference
	 */
	if (CHECK_FLAG(es_evi->flags, (BGP_EVPNES_EVI_LOCAL | BGP_EVPNES_EVI_REMOTE)))
		return es_evi;
	bgp_evpn_es_frag_evi_del(es_evi);
	bgp_evpn_es_vrf_deref(es_evi);
	bgp_evpn_es_word_evi_ends(es_evi);
	bgp_evpn_handover_evi_ends(es_evi);
	bgp_evpn_df_evi_free(es_evi);

	/* remove from the ES's VNI list */
	list_delete_node(es->es_evi_list, &es_evi->es_listnode);

	/* remove from the VNI-ESI rb tree */
	RB_REMOVE(bgp_es_evi_rb_head, &vpn->es_evi_rb_tree, es_evi);

	list_delete(&es_evi->es_evi_vtep_list);

	/* Set flags max value */
	es_evi->flags = 0xFFFF;

	/* remove from the VNI-ESI rb tree */
	XFREE(MTYPE_BGP_EVPN_ES_EVI, es_evi);

	return NULL;
}

/* init local info associated with the ES-EVI */
static void bgp_evpn_es_evi_local_info_set(struct bgp_evpn_es_evi *es_evi)
{
	struct evpn_bd *vpn = es_evi->vpn;

	if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("Setting local info for ES-EVI ES %s VNI %u", es_evi->es->esi_str,
			   vpn->vni);

	SET_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL);
	listnode_init(&es_evi->l2vni_listnode, es_evi);
	listnode_add(vpn->local_es_evi_list, &es_evi->l2vni_listnode);
	bgp_evpn_es_frag_evi_add(es_evi);
}

/* clear any local info associated with the ES-EVI, the marks of the local half with it */
static struct bgp_evpn_es_evi *
bgp_evpn_es_evi_local_info_clear(struct bgp_evpn_es_evi *es_evi)
{
	struct evpn_bd *vpn = es_evi->vpn;

	bgp_evpn_df_evi_end(es_evi);
	UNSET_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL | BGP_EVPNES_EVI_ZEBRA_STALE);
	list_delete_node(vpn->local_es_evi_list, &es_evi->l2vni_listnode);

	return bgp_evpn_es_evi_free(es_evi);
}

/* eval remote info associated with the ES */
static void bgp_evpn_es_evi_remote_info_re_eval(struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es *es = es_evi->es;

	/* if there are remote VTEPs the ES-EVI is classified as "remote" */
	if (listcount(es_evi->es_evi_vtep_list)) {
		if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE)) {
			SET_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE);
			++es->remote_es_evi_cnt;
			/* set remote on the parent es */
			bgp_evpn_es_remote_info_re_eval(es);
		}
	} else {
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE)) {
			UNSET_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE);
			if (es->remote_es_evi_cnt)
				--es->remote_es_evi_cnt;
			bgp_evpn_es_evi_free(es_evi);
			/* check if "remote" can be cleared from the
			 * parent es.
			 */
			bgp_evpn_es_remote_info_re_eval(es);
		}
	}
}

/* closed: zebra saw that no frame of the EVI passes the port any more. Else it can be open. */
static struct bgp_evpn_es_evi *bgp_evpn_local_es_evi_do_del(struct bgp_evpn_es_evi *es_evi,
							    bool closed)
{
	struct bgp_evpn_es *es = es_evi->es;
	const struct bgp_evpn_es_want want = bgp_evpn_es_wants(es);
	struct bgp_evpn_es_frag *es_frag;

	if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return es_evi;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("del local es %s evi %u",
				es_evi->es->esi_str,
				es_evi->vpn->vni);

	/* its fragment without it, also while the fragment goes with it */
	es_frag = bgp_evpn_es_frag_evi_unlink(es_evi);
	if (es_frag) {
		bgp_evpn_es_frag_settle(es_frag, &want);
		bgp_evpn_es_frag_free_unused(es_frag);
	}
	if (!closed)
		bgp_evpn_farewell_end(es_evi);
	bgp_evpn_es_evi_settle_as(es_evi, false, closed);

	return bgp_evpn_es_evi_local_info_clear(es_evi);
}

static int bgp_evpn_local_es_evi_ends(struct bgp *bgp, esi_t *esi, vni_t vni, bool closed)
{
	struct evpn_bd *vpn;
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	char buf[ESI_STR_LEN];

	/*
	 * An ES-EVI bgpd does not hold is no error: its add may have been
	 * refused or dropped, or bgpd just started and has not read the ES yet.
	 */
	es = bgp_evpn_es_find(bgp, esi);
	if (!es) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("%u: no VNI %u to take from ESI %s: ES not present",
				   bgp->vrf_id, vni, esi_to_str(esi, buf, sizeof(buf)));
		return -1;
	}

	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		flog_err(
				EC_BGP_ES_CREATE,
				"%u: Failed to deref VNI %d from ESI %s; VNI not present",
				bgp->vrf_id, vni, es->esi_str);
		return -1;
	}

	es_evi = bgp_evpn_es_evi_find(es, vpn);
	if (!es_evi) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("%u: no VNI %u to take from ESI %s: ES-EVI not present",
				   bgp->vrf_id, vni, es->esi_str);
		return -1;
	}

	/* its hosts ended in front of this at a closed port, those of an older zebra too */
	if (bgp_evpn_df_entry(esi) == EVPN_ES_ENTRY_SINGLE_ACTIVE)
		bgp_evpn_es_hosts_gone(bgp, vpn, esi);
	bgp_evpn_local_es_evi_do_del(es_evi, closed);
	return 0;
}

int bgp_evpn_local_es_evi_del(struct bgp *bgp, esi_t *esi, vni_t vni)
{
	return bgp_evpn_local_es_evi_ends(bgp, esi, vni, false);
}

int bgp_evpn_local_es_evi_left(struct bgp *bgp, esi_t *esi, vni_t vni)
{
	return bgp_evpn_local_es_evi_ends(bgp, esi, vni, true);
}

void bgp_evpn_local_es_evi_closed(struct bgp *bgp, const esi_t *esi,
				  const struct zapi_evpn_es_closed *closed)
{
	struct evpn_bd *vpn = evpn_bd_lookup(bgp, closed->name.wire.vni);
	struct bgp_evpn_es *es = bgp_evpn_es_find(bgp, esi);
	struct bgp_evpn_es_evi *es_evi = es && vpn ? bgp_evpn_es_evi_find(es, vpn) : NULL;

	if (!es_evi || !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
		return;
	/* the answer to another node comes in a later pass: it takes hosts as its own from then on */
	if (bgp_evpn_df_evi_closed(es_evi, closed->number, closed->count))
		bgp_evpn_es_hosts_gone(bgp, vpn, esi);
}

/*
 * Create ES-EVI and advertise the corresponding EAD routes. Only for a local
 * ES: under one that only peers made, the ES-EVI would hold on to an ES that
 * goes with the last peer. The state of the ES (bypass, oper down, stale) does
 * not matter.
 */
int bgp_evpn_local_es_evi_add(struct bgp *bgp, esi_t *esi, vni_t vni,
			      const struct zapi_evpn_es_evi *told)
{
	struct bgp_evpn_es_want want;
	struct evpn_bd *vpn;
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	char buf[ESI_STR_LEN];
	bool local, known;

	es = bgp_evpn_es_find(bgp, esi);
	if (!es || !bgp_evpn_is_es_local(es)) {
		flog_err(EC_BGP_ES_CREATE, "%u: Failed to associate VNI %d with ESI %s; ES not %s",
			 bgp->vrf_id, vni, esi_to_str(esi, buf, sizeof(buf)),
			 es ? "local" : "present");
		return -1;
	}

	vpn = evpn_bd_lookup(bgp, vni);
	if (!vpn) {
		flog_err(
				EC_BGP_ES_CREATE,
				"%u: Failed to associate VNI %d with ESI %s; VNI not present",
				bgp->vrf_id, vni, es->esi_str);
		return -1;
	}

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("add local es %s evi %u",
				es->esi_str, vni);

	es_evi = bgp_evpn_es_evi_find(es, vpn);
	if (es_evi) {
		local = CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL);
		known = local && !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
		UNSET_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
		bgp_evpn_df_evi_add(es_evi, told, known);
		if (local)
			return 0;
	} else {
		es_evi = bgp_evpn_es_evi_new(es, vpn);
		if (!es_evi) {
			flog_err(EC_BGP_ES_CREATE, "%u: Failed to create ES-EVI for ES %s VNI %u",
				 bgp->vrf_id, es->esi_str, vni);
			return -1;
		}
		bgp_evpn_df_evi_add(es_evi, told, false);
	}

	bgp_evpn_es_evi_local_info_set(es_evi);

	bgp_evpn_es_evi_settle(es_evi);
	want = bgp_evpn_es_wants(es);
	bgp_evpn_es_frag_settle(es_evi->es_frag, &want);

	return 0;
}

/* Add remote ES-EVI entry. This is actually the remote VTEP add and the
 * ES-EVI is implicitly created on first VTEP's reference.
 */
enum zclient_send_status bgp_evpn_remote_es_evi_add(struct bgp *bgp, struct evpn_bd *vpn,
						    const struct prefix_evpn *p,
						    struct bgp_path_info *pi)
{
	char buf[ESI_STR_LEN];
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	bool ead_es;
	const esi_t *esi = &p->prefix.ead_addr.esi;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct ipaddr vtep_ip = {};

	if (!vpn)
		/* local EAD-ES need not be sent back to zebra */
		return ret;

	bgp_evpn_mh_fill_vtep_ip_from_pi(pi, &vtep_ip);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("add remote %s es %s evi %u ead-ip %pIA vtep %pIA",
			   p->prefix.ead_addr.eth_tag ? "ead-es" : "ead-evi",
			   esi_to_str(esi, buf, sizeof(buf)), vpn->vni, &p->prefix.ead_addr.ip,
			   &vtep_ip);

	es = bgp_evpn_es_find(bgp, esi);
	if (!es)
		es = bgp_evpn_es_new(bgp, esi);

	es_evi = bgp_evpn_es_evi_find(es, vpn);
	if (!es_evi)
		es_evi = bgp_evpn_es_evi_new(es, vpn);

	ead_es = !!p->prefix.ead_addr.eth_tag;
	ret = bgp_evpn_es_evi_vtep_add(bgp, es_evi, vtep_ip, ead_es, pi->attr);

	bgp_evpn_es_evi_remote_info_re_eval(es_evi);
	return ret;
}

/* A remote VTEP has withdrawn. The es-evi-vtep will be deleted and the
 * parent es-evi freed up implicitly in last VTEP's deref.
 */
enum zclient_send_status bgp_evpn_remote_es_evi_del(struct bgp *bgp, struct evpn_bd *vpn,
						    const struct prefix_evpn *p,
						    struct bgp_path_info *pi)
{
	char buf[ESI_STR_LEN];
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	bool ead_es;
	enum zclient_send_status ret = ZCLIENT_SEND_SUCCESS;
	struct ipaddr vtep_ip = {};

	if (!vpn)
		/* local EAD-ES need not be sent back to zebra */
		return ret;

	/* Extract VTEP IP from BGP path attributes, not from prefix
	 * (prefix in global table has IP zeroed out)
	 */
	bgp_evpn_mh_fill_vtep_ip_from_pi(pi, &vtep_ip);
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("del remote %s es %s evi %u ead_ip %pIA vtep %pIA",
			   p->prefix.ead_addr.eth_tag ? "ead-es" : "ead-evi",
			   esi_to_str(&p->prefix.ead_addr.esi, buf, sizeof(buf)), vpn->vni,
			   &p->prefix.ead_addr.ip, &vtep_ip);

	es = bgp_evpn_es_find(bgp, &p->prefix.ead_addr.esi);
	if (!es) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("del remote %s es %s evi %u vtep %pIA, NO es",
				   p->prefix.ead_addr.eth_tag ? "ead-es" : "ead-evi",
				   esi_to_str(&p->prefix.ead_addr.esi, buf, sizeof(buf)), vpn->vni,
				   &vtep_ip);
		return ret;
	}
	es_evi = bgp_evpn_es_evi_find(es, vpn);
	if (!es_evi) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("del remote %s es %s evi %u vtep %pIA, NO es-evi",
				   p->prefix.ead_addr.eth_tag ? "ead-es" : "ead-evi",
				   esi_to_str(&p->prefix.ead_addr.esi, buf, sizeof(buf)), vpn->vni,
				   &vtep_ip);
		return ret;
	}

	ead_es = !!p->prefix.ead_addr.eth_tag;
	ret = bgp_evpn_es_evi_vtep_del(bgp, es_evi, vtep_ip, ead_es);
	bgp_evpn_es_evi_remote_info_re_eval(es_evi);

	return ret;
}

/* If a VNI is being deleted we need to force del all remote VTEPs */
static void bgp_evpn_remote_es_evi_flush(struct bgp_evpn_es_evi *es_evi)
{
	struct listnode *node = NULL;
	struct listnode *nnode = NULL;
	struct bgp *bgp = es_evi->vpn->mac_table->bgp;
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	/* delete all VTEPs */
	for (ALL_LIST_ELEMENTS(es_evi->es_evi_vtep_list, node, nnode,
			       evi_vtep)) {
		bgp_evpn_es_evi_vtep_ead_set(bgp, evi_vtep, 0, false, &(struct evpn_ho_said){});
		bgp_evpn_es_evi_vtep_free(evi_vtep);
	}
	/* delete the EVI */
	bgp_evpn_es_evi_remote_info_re_eval(es_evi);
}

/*
 * A local ES-EVI exists only while its VNI is live. It ends here, and zebra
 * sends it again behind the VNI's next add. The remote half goes with the EAD
 * routes the VNI imported. Called where the VNI stops being live
 * (bgp_evpn_vni_zebra_gone()) and where it is freed (bgp_evpn_vni_es_cleanup()).
 */
void bgp_evpn_vni_es_evi_end(struct evpn_bd *vpn)
{
	struct bgp_evpn_es_evi *es_evi, *es_evi_next;

	RB_FOREACH_SAFE (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree, es_evi_next) {
		es_evi = bgp_evpn_local_es_evi_do_del(es_evi, false);
		if (es_evi)
			bgp_evpn_remote_es_evi_flush(es_evi);
	}
}

/* Initialize the ES tables maintained per-L2_VNI */
void bgp_evpn_vni_es_init(struct evpn_bd *vpn)
{
	/* Initialize the ES-EVI RB tree */
	RB_INIT(bgp_es_evi_rb_head, &vpn->es_evi_rb_tree);

	/* Initialize the local list maintained for quick walks by type */
	vpn->local_es_evi_list = list_new();
	listset_app_node_mem(vpn->local_es_evi_list);
}

/* Cleanup the ES info maintained per-L2_VNI */
void bgp_evpn_vni_es_cleanup(struct evpn_bd *vpn)
{
	bgp_evpn_vni_es_evi_end(vpn);
	list_delete(&vpn->local_es_evi_list);
}

static char *bgp_evpn_es_evi_vteps_str(char *vtep_str,
				       struct bgp_evpn_es_evi *es_evi,
				       size_t vtep_str_size)
{
	char vtep_flag_str[BGP_EVPN_FLAG_STR_SZ];
	struct listnode *node;
	struct bgp_evpn_es_evi_vtep *evi_vtep;
	bool first = true;
	char ip_buf[INET6_ADDRSTRLEN];

	vtep_str[0] = '\0';
	for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep)) {
		vtep_flag_str[0] = '\0';
		if (CHECK_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD_PER_ES))
			strlcat(vtep_flag_str, "E", sizeof(vtep_flag_str));
		if (CHECK_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD_PER_EVI))
			strlcat(vtep_flag_str, "V", sizeof(vtep_flag_str));

		if (!strnlen(vtep_flag_str, sizeof(vtep_flag_str)))
			strlcpy(vtep_flag_str, "-", sizeof(vtep_flag_str));
		if (first)
			first = false;
		else
			strlcat(vtep_str, ",", vtep_str_size);
		strlcat(vtep_str, ipaddr2str(&evi_vtep->vtep_ip, ip_buf, sizeof(ip_buf)),
			vtep_str_size);
		strlcat(vtep_str, "(", vtep_str_size);
		strlcat(vtep_str, vtep_flag_str, vtep_str_size);
		strlcat(vtep_str, ")", vtep_str_size);
	}

	return vtep_str;
}

/* Why the word of an EVI names the nodes it names (lib/evpn_es_forward.h). */
enum es_evi_reason {
	ES_EVI_BY_REPORTER,
	ES_EVI_BY_PRIMARY,
	ES_EVI_BY_LOWEST_PRIMARY,
	ES_EVI_BY_BACKUP,
	ES_EVI_MIXED_FAMILIES,
	/* the inputs of now are not those the word was made of */
	ES_EVI_DUE,
};

static enum es_evi_reason bgp_evpn_es_evi_reason(const struct bgp_evpn_es_evi *es_evi,
						 const struct evpn_es_word *word,
						 unsigned int *primaries)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	const struct bgp_evpn_es_vtep *es_vtep;
	const struct listnode *node;
	bool v4 = false, v6 = false;

	*primaries = 0;
	if (bgp_evpn_es_word_is_due(es_evi))
		return ES_EVI_DUE;
	for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep))
		*primaries += evi_vtep->active && evi_vtep->said.p;
	for (ALL_LIST_ELEMENTS_RO(es_evi->es->es_vtep_list, node, es_vtep)) {
		v4 |= es_vtep->active && IS_IPADDR_V4(&es_vtep->vtep_ip);
		v6 |= es_vtep->active && IS_IPADDR_V6(&es_vtep->vtep_ip);
	}
	if (word && !IS_IPADDR_NONE(&word->first))
		return *primaries > 1 ? ES_EVI_BY_LOWEST_PRIMARY : ES_EVI_BY_PRIMARY;
	if (word && !IS_IPADDR_NONE(&word->second))
		return ES_EVI_BY_BACKUP;
	return v4 && v6 ? ES_EVI_MIXED_FAMILIES : ES_EVI_BY_REPORTER;
}

/* Which node the frames for the hosts of the EVI go to, in a single-active segment. */
static void bgp_evpn_es_evi_show_forwarding(struct vty *vty, const struct bgp_evpn_es_evi *es_evi,
					    json_object *json)
{
	static const char *const reasons[] = {
		[ES_EVI_BY_REPORTER] = "reporter",
		[ES_EVI_BY_PRIMARY] = "primary",
		[ES_EVI_BY_LOWEST_PRIMARY] = "lowest-primary",
		[ES_EVI_BY_BACKUP] = "backup",
		[ES_EVI_MIXED_FAMILIES] = "mixed-families",
		[ES_EVI_DUE] = "due",
	};
	const struct evpn_es_word *word = bgp_evpn_es_word_kept(es_evi->vpn, &es_evi->es->esi);
	unsigned int primaries;
	enum es_evi_reason reason = bgp_evpn_es_evi_reason(es_evi, word, &primaries);
	json_object *json_fwd;

	if (!bgp_evpn_es_is_single_active(es_evi->es))
		return;
	if (json) {
		json_fwd = json_object_new_object();
		if (word && !IS_IPADDR_NONE(&word->first))
			json_object_string_addf(json_fwd, "first", "%pIA", &word->first);
		if (word && !IS_IPADDR_NONE(&word->second))
			json_object_string_addf(json_fwd, "second", "%pIA", &word->second);
		json_object_string_add(json_fwd, "reason", reasons[reason]);
		json_object_object_add(json, "forwarding", json_fwd);
		return;
	}
	vty_out(vty, " Forwards: ");
	switch (reason) {
	case ES_EVI_BY_REPORTER:
		vty_out(vty, "the node that reports a host (nobody says it is primary)");
		break;
	case ES_EVI_BY_PRIMARY:
		vty_out(vty, "%pIA (says it is primary)", &word->first);
		break;
	case ES_EVI_BY_LOWEST_PRIMARY:
		vty_out(vty, "%pIA (lowest of %u that say they are primary)", &word->first,
			primaries);
		break;
	case ES_EVI_BY_BACKUP:
		vty_out(vty,
			"%pIA (says it is backup), but a node without L2 attributes keeps its own hosts",
			&word->second);
		break;
	case ES_EVI_MIXED_FAMILIES:
		vty_out(vty,
			"the node that reports a host (the nodes have IPv4 and IPv6 addresses)");
		break;
	case ES_EVI_DUE:
		if (word)
			vty_out(vty, "%pIA",
				IS_IPADDR_NONE(&word->first) ? &word->second : &word->first);
		else
			vty_out(vty, "no node");
		break;
	}
	if (word && !IS_IPADDR_NONE(&word->first) && !IS_IPADDR_NONE(&word->second))
		vty_out(vty, ", then %pIA%s", &word->second,
			reason == ES_EVI_DUE ? "" : " (says it is backup)");
	vty_out(vty, "%s\n",
		reason == ES_EVI_DUE ? ", as before a change that waits for its turn" : "");
}

/* What a node says in the L2 attributes of its A-D per EVI route. */
static void bgp_evpn_es_evi_show_said(struct vty *vty, const struct bgp_evpn_es_evi *es_evi)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	const struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep)) {
		vty_out(vty, "   %pIA: ", &evi_vtep->vtep_ip);
		switch (evi_vtep->said.l2) {
		case EVPN_HO_L2_NONE:
			vty_out(vty, "no L2 attributes\n");
			break;
		case EVPN_HO_L2_ONE:
			vty_out(vty, "primary %s, backup %s\n", evi_vtep->said.p ? "yes" : "no",
				evi_vtep->said.b ? "yes" : "no");
			break;
		case EVPN_HO_L2_SEVERAL:
			vty_out(vty, "several L2 attributes that differ, none counts\n");
			break;
		}
	}
}

static void bgp_evpn_es_evi_json_vtep_fill(json_object *json_vteps,
		struct bgp_evpn_es_evi_vtep *evi_vtep)
{
	static const char *const l2_names[] = {
		[EVPN_HO_L2_NONE] = "none",
		[EVPN_HO_L2_ONE] = "one",
		[EVPN_HO_L2_SEVERAL] = "several",
	};
	json_object *json_vtep_entry;
	json_object *json_flags;

	json_vtep_entry = json_object_new_object();

	json_object_string_addf(json_vtep_entry, "vtep_ip", "%pIA", &evi_vtep->vtep_ip);
	if (CHECK_FLAG(evi_vtep->flags, (BGP_EVPN_EVI_VTEP_EAD_PER_ES |
					 BGP_EVPN_EVI_VTEP_EAD_PER_EVI))) {
		json_flags = json_object_new_array();
		if (CHECK_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD_PER_ES))
			json_array_string_add(json_flags, "ead-per-es");
		if (CHECK_FLAG(evi_vtep->flags, BGP_EVPN_EVI_VTEP_EAD_PER_EVI))
			json_array_string_add(json_flags, "ead-per-evi");
		json_object_object_add(json_vtep_entry,
				"flags", json_flags);
	}
	json_object_string_add(json_vtep_entry, "layer2Attributes", l2_names[evi_vtep->said.l2]);
	json_object_boolean_add(json_vtep_entry, "primary", evi_vtep->said.p);
	json_object_boolean_add(json_vtep_entry, "backup", evi_vtep->said.b);

	json_object_array_add(json_vteps,
			json_vtep_entry);
}

static void bgp_evpn_es_evi_show_entry(struct vty *vty,
		struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	struct listnode *node;
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	if (json) {
		json_object *json_vteps;
		json_object *json_types;

		json_object_string_add(json, "esi", es_evi->es->esi_str);
		if (es_evi->vpn)
			json_object_int_add(json, "vni", es_evi->vpn->vni);

		if (CHECK_FLAG(es_evi->flags, (BGP_EVPNES_EVI_LOCAL |
					       BGP_EVPNES_EVI_REMOTE))) {
			json_types = json_object_new_array();
			if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
				json_array_string_add(json_types, "local");
			if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE))
				json_array_string_add(json_types, "remote");
			json_object_object_add(json, "type", json_types);
		}

		if (listcount(es_evi->es_evi_vtep_list)) {
			json_vteps = json_object_new_array();
			for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list,
						node, evi_vtep)) {
				bgp_evpn_es_evi_json_vtep_fill(json_vteps,
						evi_vtep);
			}
			json_object_object_add(json, "vteps", json_vteps);
		}
	} else {
		char type_str[4];
		char vtep_str[ES_VTEP_LIST_STR_SZ + BGP_EVPN_VTEPS_FLAG_STR_SZ];

		type_str[0] = '\0';
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
			strlcat(type_str, "L", sizeof(type_str));
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE))
			strlcat(type_str, "R", sizeof(type_str));
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_INCONS_VTEP_LIST))
			strlcat(type_str, "I", sizeof(type_str));

		bgp_evpn_es_evi_vteps_str(vtep_str, es_evi, sizeof(vtep_str));

		vty_out(vty, "%-8d %-30s %-5s %s\n",
				es_evi->vpn->vni, es_evi->es->esi_str,
				type_str, vtep_str);
	}
}

static void bgp_evpn_es_evi_show_entry_detail(struct vty *vty,
		struct bgp_evpn_es_evi *es_evi, json_object *json)
{
	char rd[RD_ADDRSTRLEN + 64];
	enum asnotation_mode mode;

	mode = bgp_get_asnotation(es_evi->vpn->bgp_vrf);

	if (json) {
		json_object *json_flags;

		/* Add the "brief" info first */
		bgp_evpn_es_evi_show_entry(vty, es_evi, json);
		bgp_evpn_es_evi_show_forwarding(vty, es_evi, json);
		bgp_evpn_df_evi_show(vty, es_evi, json);
		if (es_evi->es_frag)
			bgp_evpn_rd_json(json, "esFragmentRd", "esFragmentRdNone",
					 bgp_evpn_es_frag_rd(es_evi->es_frag), mode,
					 es_evi->es_frag->rd_none);
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_INCONS_VTEP_LIST)) {
			json_flags = json_object_new_array();
			json_array_string_add(json_flags, "es-vtep-mismatch");
			json_object_object_add(json, "flags", json_flags);
		}
	} else {
		char vtep_str[ES_VTEP_LIST_STR_SZ + BGP_EVPN_VTEPS_FLAG_STR_SZ];
		char type_str[4];

		type_str[0] = '\0';
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
			strlcat(type_str, "L", sizeof(type_str));
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE))
			strlcat(type_str, "R", sizeof(type_str));

		bgp_evpn_es_evi_vteps_str(vtep_str, es_evi, sizeof(vtep_str));
		if (!strlen(vtep_str))
			strlcpy(vtep_str, "-", sizeof(type_str));

		vty_out(vty, "VNI: %d ESI: %s\n",
				es_evi->vpn->vni, es_evi->es->esi_str);
		vty_out(vty, " Type: %s\n", type_str);
		if (es_evi->es_frag)
			vty_out(vty, " ES fragment RD: %s\n",
				bgp_evpn_rd_text(rd, sizeof(rd),
						 bgp_evpn_es_frag_rd(es_evi->es_frag), mode,
						 es_evi->es_frag->rd_none));
		vty_out(vty, " Inconsistencies: %s\n",
			CHECK_FLAG(es_evi->flags,
				   BGP_EVPNES_EVI_INCONS_VTEP_LIST)
				? "es-vtep-mismatch"
				: "-");
		vty_out(vty, " VTEPs: %s\n", vtep_str);
		bgp_evpn_es_evi_show_forwarding(vty, es_evi, NULL);
		bgp_evpn_es_evi_show_said(vty, es_evi);
		bgp_evpn_df_evi_show(vty, es_evi, NULL);
		vty_out(vty, "\n");
	}
}

static void bgp_evpn_es_evi_show_one_vni(struct evpn_bd *vpn, struct vty *vty,
					 json_object *json_array, bool detail)
{
	struct bgp_evpn_es_evi *es_evi;
	json_object *json = NULL;

	RB_FOREACH(es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree) {
		if (json_array)
			/* create a separate json object for each ES */
			json = json_object_new_object();
		if (detail)
			bgp_evpn_es_evi_show_entry_detail(vty, es_evi, json);
		else
			bgp_evpn_es_evi_show_entry(vty, es_evi, json);
		/* add ES to the json array */
		if (json_array)
			json_object_array_add(json_array, json);
	}
}

struct es_evi_show_ctx {
	struct vty *vty;
	json_object *json;
	int detail;
};

static void bgp_evpn_es_evi_show_one_vni_hash_cb(struct hash_bucket *bucket,
		void *ctxt)
{
	struct evpn_bd *vpn = (struct evpn_bd *)bucket->data;
	struct es_evi_show_ctx *wctx = (struct es_evi_show_ctx *)ctxt;

	bgp_evpn_es_evi_show_one_vni(vpn, wctx->vty, wctx->json, wctx->detail);
}

/* Display all ES EVIs */
void bgp_evpn_es_evi_show(struct vty *vty, bool uj, bool detail)
{
	json_object *json_array = NULL;
	struct es_evi_show_ctx wctx;
	struct bgp *bgp;

	if (uj) {
		/* create an array of ES-EVIs */
		json_array = json_object_new_array();
	}

	wctx.vty = vty;
	wctx.json = json_array;
	wctx.detail = detail;

	bgp = bgp_model_evpn_show_instance();

	if (!json_array && !detail) {
		vty_out(vty, "Flags: L local, R remote, I inconsistent\n");
		vty_out(vty, "VTEP-Flags: E EAD-per-ES, V EAD-per-EVI\n");
		vty_out(vty, "%-8s %-30s %-5s %s\n",
				"VNI", "ESI", "Flags", "VTEPs");
	}

	if (bgp)
		bgp_evpn_bds_iterate(bgp,
				     (void (*)(struct hash_bucket *,
					       void *))bgp_evpn_es_evi_show_one_vni_hash_cb,
				     &wctx);
	if (uj)
		vty_json(vty, json_array);
}

/* Display specific ES EVI */
void bgp_evpn_es_evi_show_vni(struct vty *vty, vni_t vni,
		bool uj, bool detail)
{
	struct evpn_bd *vpn = NULL;
	json_object *json_array = NULL;
	struct bgp *bgp;

	if (uj) {
		/* create an array of ES-EVIs */
		json_array = json_object_new_array();
	}

	bgp = bgp_model_evpn_show_instance();
	if (bgp)
		vpn = evpn_bd_lookup(bgp, vni);

	if (vpn) {
		if (!json_array && !detail) {
			vty_out(vty, "Flags: L local, R remote, I inconsistent\n");
			vty_out(vty, "VTEP-Flags: E EAD-per-ES, V EAD-per-EVI\n");
			vty_out(vty, "%-8s %-30s %-5s %s\n",
					"VNI", "ESI", "Flags", "VTEPs");
		}

		bgp_evpn_es_evi_show_one_vni(vpn, vty, json_array, detail);
	} else {
		if (!uj)
			vty_out(vty, "VNI not found\n");
	}

	if (uj)
		vty_json(vty, json_array);
}

/*****************************************************************************
 * Ethernet Segment Consistency checks
 *     Consistency checking is done to detect misconfig or mis-cabling. When
 * an inconsistency is detected it is simply logged (and displayed via
 * show commands) at this point. A more drastic action can be executed (based
 * on user config) in the future.
 */
static void bgp_evpn_es_cons_checks_timer_start(void)
{
	if (!bgp_mh_info->consistency_checking ||
	    event_is_scheduled(bgp_mh_info->t_cons_check))
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("periodic consistency checking started");

	event_add_timer(bm->master, bgp_evpn_run_consistency_checks, NULL,
			BGP_EVPN_CONS_CHECK_INTERVAL,
			&bgp_mh_info->t_cons_check);
}

/* queue up the es for background consistency checks */
static void bgp_evpn_es_cons_checks_pend_add(struct bgp_evpn_es *es)
{
	struct list *pend = bgp_evpn_es_attachment(es)->pend_es_list;

	if (!bgp_mh_info->consistency_checking)
		/* consistency checking is not enabled */
		return;

	if (CHECK_FLAG(es->flags, BGP_EVPNES_CONS_CHECK_PEND))
		/* already queued for consistency checking */
		return;

	/* start the periodic timer for consistency checks if it is not
	 * already running */
	bgp_evpn_es_cons_checks_timer_start();

	SET_FLAG(es->flags, BGP_EVPNES_CONS_CHECK_PEND);
	listnode_init(&es->pend_es_listnode, es);
	listnode_add_after(pend, listtail_unchecked(pend), &es->pend_es_listnode);
}

/* pull the ES from the consistency check list */
static void bgp_evpn_es_cons_checks_pend_del(struct bgp_evpn_es *es)
{
	if (!CHECK_FLAG(es->flags, BGP_EVPNES_CONS_CHECK_PEND))
		return;

	UNSET_FLAG(es->flags, BGP_EVPNES_CONS_CHECK_PEND);
	list_delete_node(bgp_evpn_es_attachment(es)->pend_es_list, &es->pend_es_listnode);
}

/* Number of active VTEPs associated with the ES-per-EVI */
static uint32_t bgp_evpn_es_evi_get_active_vtep_cnt(
		struct bgp_evpn_es_evi *es_evi)
{
	struct bgp_evpn_es_evi_vtep *evi_vtep;
	struct listnode *node;
	uint32_t vtep_cnt = 0;

	for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep)) {
		if (evi_vtep->active)
			++vtep_cnt;
	}

	return vtep_cnt;
}

/* Number of active VTEPs associated with the ES */
static uint32_t bgp_evpn_es_get_active_vtep_cnt(struct bgp_evpn_es *es)
{
	struct listnode *node;
	uint32_t vtep_cnt = 0;
	struct bgp_evpn_es_vtep *es_vtep;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
		if (es_vtep->active)
			++vtep_cnt;
	}

	return vtep_cnt;
}

static struct bgp_evpn_es_vtep *bgp_evpn_es_get_next_active_vtep(
		struct bgp_evpn_es *es, struct bgp_evpn_es_vtep *es_vtep)
{
	struct listnode *node;
	struct bgp_evpn_es_vtep *next_es_vtep;

	if (es_vtep)
		node = listnextnode_unchecked(&es_vtep->es_listnode);
	else
		node = listhead(es->es_vtep_list);

	for (; node; node = listnextnode_unchecked(node)) {
		next_es_vtep = listgetdata(node);
		if (next_es_vtep->active)
			return next_es_vtep;
	}

	return NULL;
}

static struct bgp_evpn_es_evi_vtep *bgp_evpn_es_evi_get_next_active_vtep(
	struct bgp_evpn_es_evi *es_evi,
	struct bgp_evpn_es_evi_vtep *evi_vtep)
{
	struct listnode *node;
	struct bgp_evpn_es_evi_vtep *next_evi_vtep;

	if (evi_vtep)
		node = listnextnode_unchecked(&evi_vtep->es_evi_listnode);
	else
		node = listhead(es_evi->es_evi_vtep_list);

	for (; node; node = listnextnode_unchecked(node)) {
		next_evi_vtep = listgetdata(node);
		if (next_evi_vtep->active)
			return next_evi_vtep;
	}

	return NULL;
}

static void bgp_evpn_es_evi_set_inconsistent(struct bgp_evpn_es_evi *es_evi)
{
	if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_INCONS_VTEP_LIST)) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("inconsistency detected - es %s evi %u vtep list mismatch",
					es_evi->es->esi_str,
					es_evi->vpn->vni);
		SET_FLAG(es_evi->flags, BGP_EVPNES_EVI_INCONS_VTEP_LIST);

		/* update parent ES with the inconsistency setting */
		if (!es_evi->es->incons_evi_vtep_cnt &&
				BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("inconsistency detected - es %s vtep list mismatch",
					es_evi->es->esi_str);
		++es_evi->es->incons_evi_vtep_cnt;
		SET_FLAG(es_evi->es->inconsistencies,
				BGP_EVPNES_INCONS_VTEP_LIST);
	}
}

static uint32_t bgp_evpn_es_run_consistency_checks(struct bgp_evpn_es *es)
{
	int proc_cnt = 0;
	int es_active_vtep_cnt;
	int evi_active_vtep_cnt;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *evi_node;
	struct bgp_evpn_es_vtep *es_vtep;
	struct bgp_evpn_es_evi_vtep *evi_vtep;

	/* reset the inconsistencies and re-evaluate */
	es->incons_evi_vtep_cnt = 0;
	es->inconsistencies = 0;

	es_active_vtep_cnt = bgp_evpn_es_get_active_vtep_cnt(es);
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list,
				evi_node, es_evi)) {
		++proc_cnt;

		/* reset the inconsistencies on the EVI and re-evaluate*/
		UNSET_FLAG(es_evi->flags, BGP_EVPNES_EVI_INCONS_VTEP_LIST);

		evi_active_vtep_cnt =
			bgp_evpn_es_evi_get_active_vtep_cnt(es_evi);
		if (es_active_vtep_cnt != evi_active_vtep_cnt) {
			bgp_evpn_es_evi_set_inconsistent(es_evi);
			continue;
		}

		if (!es_active_vtep_cnt)
			continue;

		es_vtep = NULL;
		evi_vtep = NULL;
		while ((es_vtep = bgp_evpn_es_get_next_active_vtep(
						es, es_vtep))) {
			evi_vtep = bgp_evpn_es_evi_get_next_active_vtep(es_evi,
					evi_vtep);
			if (!evi_vtep) {
				bgp_evpn_es_evi_set_inconsistent(es_evi);
				break;
			}
			if (!ipaddr_is_same(&es_vtep->vtep_ip, &evi_vtep->vtep_ip)) {
				/* inconsistency detected; set it and move
				 * to the next evi
				 */
				bgp_evpn_es_evi_set_inconsistent(es_evi);
				break;
			}
		}
	}

	return proc_cnt;
}

static void bgp_evpn_run_consistency_checks(struct event *t)
{
	int proc_cnt = 0;
	struct bgp_evpn_attachment *att = bgp_evpn_attachment_next(NULL);
	struct bgp_evpn_es *es;

	while (att && proc_cnt <= 500) {
		if (list_isempty(att->pend_es_list)) {
			att = bgp_evpn_attachment_next(att);
			continue;
		}
		es = listgetdata(listhead(att->pend_es_list));
		++proc_cnt;
		/* run consistency checks on the ES and remove it from the
		 * pending list
		 */
		proc_cnt += bgp_evpn_es_run_consistency_checks(es);
		bgp_evpn_es_cons_checks_pend_del(es);
	}

	/* restart the timer */
	event_add_timer(bm->master, bgp_evpn_run_consistency_checks, NULL,
			BGP_EVPN_CONS_CHECK_INTERVAL,
			&bgp_mh_info->t_cons_check);
}

/*****************************************************************************
 * EVPN-Nexthop and RMAC management: nexthops associated with Type-2 routes
 * that have an ES as destination are consolidated by BGP into a per-VRF
 * nh->rmac mapping which is sent to zebra. Zebra installs the nexthop
 * as a remote neigh/fdb entry with a dummy (type-1) prefix referencing it.
 *
 * This handling is needed because Type-2 routes with ES as dest use NHG
 * that is setup using EAD routes (i.e. such NHGs do not include the
 * RMAC info).
 ****************************************************************************/
/*
 * The message names the L3VNI, the delete the one the add named. No VRF is
 * asked for: it can be gone in zebra, or be another one than at the add. An
 * add without a connection is told by the L3VNI's add of the new zebra.
 */
static void bgp_evpn_nh_zebra_update_send(struct bgp_evpn_nh *nh, bool add)
{
	struct stream *s;

	if (add) {
		if (!bgp_model_evpn_l3vni_name(nh->bgp_vrf, &nh->told_of))
			return;
		SET_FLAG(nh->flags, BGP_EVPN_NH_TOLD);
	} else {
		if (!CHECK_FLAG(nh->flags, BGP_EVPN_NH_TOLD))
			return;
		UNSET_FLAG(nh->flags, BGP_EVPN_NH_TOLD);
	}

	/* Check socket. */
	if (!bgp_zclient || bgp_zclient->sock < 0)
		return;

	s = bgp_zclient->obuf;
	stream_reset(s);

	zclient_create_header(s, add ? ZEBRA_EVPN_REMOTE_NH_ADD : ZEBRA_EVPN_REMOTE_NH_DEL,
			      VRF_DEFAULT);
	zapi_evpn_name_encode(s, &nh->told_of);
	stream_put_ipaddr(s, &nh->ip);
	if (add)
		stream_put(s, &nh->rmac, sizeof(nh->rmac));

	stream_putw_at(s, 0, stream_get_endp(s));

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES) || bgp_debug_zebra(NULL)) {
		if (add)
			zlog_debug("evpn %s nh %s rmac %pEA add to zebra",
				   nh->bgp_vrf->name_pretty, nh->nh_str,
				   &nh->rmac);
		else
			zlog_debug("evpn %s nh %s del to zebra",
				   nh->bgp_vrf->name_pretty, nh->nh_str);
	}

	frrtrace(2, frr_bgp, evpn_mh_nh_rmac_zsend, add, nh);

	zclient_send_message(bgp_zclient);
}

static void bgp_evpn_nh_pending_unset(struct bgp_evpn_nh *nh)
{
	if (!CHECK_FLAG(nh->flags, BGP_EVPN_NH_PENDING))
		return;
	UNSET_FLAG(nh->flags, BGP_EVPN_NH_PENDING);
	listnode_delete(bgp_mh_info->pend_nh_list, nh);
}

static void *bgp_evpn_nh_alloc(void *p)
{
	struct bgp_evpn_nh *tmp_n = p;
	struct bgp_evpn_nh *n;

	n = XCALLOC(MTYPE_BGP_EVPN_NH, sizeof(struct bgp_evpn_nh));
	*n = *tmp_n;

	return ((void *)n);
}

static struct bgp_evpn_nh *bgp_evpn_nh_find(struct bgp *bgp_vrf,
					    struct ipaddr *ip)
{
	struct bgp_evpn_nh tmp;
	struct bgp_evpn_nh *n;

	memset(&tmp, 0, sizeof(tmp));
	memcpy(&tmp.ip, ip, sizeof(struct ipaddr));
	n = hash_lookup(bgp_vrf->evpn_nh_table, &tmp);

	return n;
}

/* Add nexthop entry - implicitly created on first path reference */
static struct bgp_evpn_nh *bgp_evpn_nh_add(struct bgp *bgp_vrf, struct ipaddr *ip)
{
	struct bgp_evpn_nh tmp_n;
	struct bgp_evpn_nh *n = NULL;

	memset(&tmp_n, 0, sizeof(tmp_n));
	memcpy(&tmp_n.ip, ip, sizeof(struct ipaddr));
	n = hash_get(bgp_vrf->evpn_nh_table, &tmp_n, bgp_evpn_nh_alloc);
	ipaddr2str(ip, n->nh_str, sizeof(n->nh_str));
	n->bgp_vrf = bgp_vrf;

	n->pi_list = list_new();
	listset_app_node_mem(n->pi_list);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh %s add", n->bgp_vrf->name_pretty, n->nh_str);
	return n;
}

/* Delete nexthop entry if there are no paths referencing it */
static void bgp_evpn_nh_del(struct bgp_evpn_nh *n)
{
	struct bgp_evpn_nh *tmp_n;
	struct bgp *bgp_vrf = n->bgp_vrf;

	if (listcount(n->pi_list))
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh %s delete", bgp_vrf->name_pretty, n->nh_str);

	list_delete(&n->pi_list);
	tmp_n = hash_release(bgp_vrf->evpn_nh_table, n);
	XFREE(MTYPE_BGP_EVPN_NH, tmp_n);
}

static void hash_evpn_nh_free(struct bgp_evpn_nh *ben)
{
	XFREE(MTYPE_BGP_EVPN_NH, ben);
}

static unsigned int bgp_evpn_nh_hash_keymake(const void *p)
{
	const struct bgp_evpn_nh *n = p;
	const struct ipaddr *ip = &n->ip;

	if (IS_IPADDR_V4(ip))
		return jhash_1word(ip->ipaddr_v4.s_addr, 0);

	return jhash2(ip->ipaddr_v6.s6_addr32,
		      array_size(ip->ipaddr_v6.s6_addr32), 0);
}

static bool bgp_evpn_nh_cmp(const void *p1, const void *p2)
{
	const struct bgp_evpn_nh *n1 = p1;
	const struct bgp_evpn_nh *n2 = p2;

	if (n1 == NULL && n2 == NULL)
		return true;

	if (n1 == NULL || n2 == NULL)
		return false;

	return (ipaddr_cmp(&n1->ip, &n2->ip) == 0);
}

void bgp_evpn_nh_init(struct bgp *bgp_vrf)
{
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh init", bgp_vrf->name_pretty);
	bgp_vrf->evpn_nh_table = hash_create(
		bgp_evpn_nh_hash_keymake, bgp_evpn_nh_cmp, "BGP EVPN NH table");
}

static void bgp_evpn_nh_flush_entry(struct bgp_evpn_nh *nh)
{
	struct listnode *node;
	struct listnode *nnode;
	struct bgp_path_evpn_nh_info *nh_info;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh %s flush", nh->bgp_vrf->name_pretty,
			   nh->nh_str);

	/* force flush paths */
	for (ALL_LIST_ELEMENTS(nh->pi_list, node, nnode, nh_info))
		bgp_evpn_path_nh_del(nh->bgp_vrf, nh_info->pi);

	/* the VRF ends: its segments end their groups themselves */
	bgp_evpn_nh_pending_unset(nh);
	bgp_evpn_nh_zebra_update_send(nh, false);
	list_delete(&nh->pi_list);
}

static void bgp_evpn_nh_flush_cb(struct hash_bucket *bucket, void *ctxt)
{
	struct bgp_evpn_nh *nh = (struct bgp_evpn_nh *)bucket->data;

	bgp_evpn_nh_flush_entry(nh);
}

void bgp_evpn_nh_finish(struct bgp *bgp_vrf)
{
	/* bgp_evpn_vrf_delete() and bgp_evpn_cleanup() both end the table */
	if (!bgp_vrf->evpn_nh_table)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh finish", bgp_vrf->name_pretty);
	hash_iterate(
		bgp_vrf->evpn_nh_table,
		(void (*)(struct hash_bucket *, void *))bgp_evpn_nh_flush_cb,
		NULL);
	hash_clean_and_free(&bgp_vrf->evpn_nh_table,
			    (void (*)(void *))hash_evpn_nh_free);
}

static const void *bgp_evpn_nh_path_next(const void *arg, const void *after)
{
	const struct bgp_evpn_nh *nh = arg;
	const struct bgp_path_evpn_nh_info *nh_info = NULL;
	const struct bgp_path_info *pi = after;
	const struct listnode *node;

	if (pi) {
		nh_info = pi->extra->evpn->mh_info->nh_info;
		node = listnextnode(&nh_info->nh_listnode);
	} else {
		node = listhead(nh->pi_list);
	}
	return node ? ((const struct bgp_path_evpn_nh_info *)listgetdata(node))->pi : NULL;
}

static bool bgp_evpn_nh_path_rmac(const void *copy, struct ethaddr *rmac)
{
	const struct bgp_path_info *pi = copy;

	*rmac = *bgp_attr_get_rmac(pi->attr);
	return CHECK_FLAG(pi->flags, BGP_PATH_VALID);
}

/* Whether es has the VTEP of nh among its active ones. */
static bool bgp_evpn_nh_is_on(const struct bgp_evpn_nh *nh, const struct bgp_evpn_es *es)
{
	struct bgp_evpn_es_vtep *es_vtep;
	struct ipaddr gateway;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep))
		if (es_vtep->active &&
		    evpn_nhg_gateway(&es_vtep->vtep_ip, IS_IPADDR_V6(&nh->ip), &gateway) &&
		    ipaddr_is_same(&gateway, &nh->ip))
			return true;
	return false;
}

/* The segments of the VRF that have the VTEP of nh get it as a member, or lose it. */
static void bgp_evpn_nh_groups_update(struct bgp_evpn_nh *nh)
{
	struct bgp_evpn_es_vrf *es_vrf;

	RB_FOREACH (es_vrf, bgp_es_vrf_rb_head, &nh->bgp_vrf->es_vrf_rb_tree)
		if (bgp_evpn_nh_is_on(nh, es_vrf->es))
			bgp_evpn_l3nhg_update(es_vrf, IS_IPADDR_V6(&nh->ip), true);
}

/*
 * The member nh has another router MAC. The neighbor tells the groups, and a host
 * route that names its members brings it along.
 */
static void bgp_evpn_nh_rmac_changed(const struct bgp_evpn_nh *nh)
{
	const bool v6 = IS_IPADDR_V6(&nh->ip);
	const struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_es_vrf *es_vrf;
	enum bgp_evpn_es_group group;
	struct listnode *node;

	RB_FOREACH (es_vrf, bgp_es_vrf_rb_head, &nh->bgp_vrf->es_vrf_rb_tree) {
		if (!bgp_evpn_nh_is_on(nh, es_vrf->es))
			continue;
		if (bgp_evpn_es_is_single_active(es_vrf->es)) {
			for (ALL_LIST_ELEMENTS_RO(es_vrf->fwd_list, node, fwd))
				if (!bgp_evpn_es_fwd_grouped(fwd) &&
				    ipaddr_is_same(v6 ? &fwd->v6_member : &fwd->member, &nh->ip))
					bgp_evpn_es_fwd_hosts_ask(fwd, v6);
			continue;
		}
		group = bgp_evpn_es_vrf_group(es_vrf, true, v6);
		if (bgp_evpn_es_ask_group(group, group, true))
			bgp_evpn_es_vrf_ask(es_vrf->es, es_vrf->bgp_vrf,
					    v6 ? BGP_EVPN_ES_VRF_GROUP_V6
					       : BGP_EVPN_ES_VRF_GROUP_V4);
	}
}

/*
 * Choose the router MAC of nh again, and tell zebra what that changes. In a
 * VRF without its L3VNI there is none.
 */
static void bgp_evpn_nh_settle(struct bgp_evpn_nh *nh)
{
	const struct evpn_vtep_rmac_copies copies = {
		.arg = nh,
		.next = bgp_evpn_nh_path_next,
		.rmac = bgp_evpn_nh_path_rmac,
	};
	enum evpn_vtep_rmac_step step;
	struct ethaddr rmac = {};

	if (nh->bgp_vrf->l3vni)
		nh->ref_pi = (struct bgp_path_info *)evpn_vtep_rmac_choose(&copies, nh->ref_pi,
									   &rmac);
	else
		nh->ref_pi = NULL;
	step = evpn_vtep_rmac_step(&nh->rmac, &rmac);
	if (step == EVPN_VTEP_RMAC_NOTHING)
		return;

	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("evpn vrf %s nh %s rmac %pEA, was %pEA", nh->bgp_vrf->name_pretty,
			   nh->nh_str, &rmac, &nh->rmac);

	/* kept first: the groups ask for it, and so does the replay to a new zebra */
	nh->rmac = rmac;
	if (step == EVPN_VTEP_RMAC_GROUPS_THEN_NO_NEIGHBOR) {
		UNSET_FLAG(nh->flags, BGP_EVPN_NH_READY_FOR_ZEBRA);
		bgp_evpn_nh_groups_update(nh);
		bgp_evpn_nh_zebra_update_send(nh, false);
		return;
	}
	SET_FLAG(nh->flags, BGP_EVPN_NH_READY_FOR_ZEBRA);
	bgp_evpn_nh_zebra_update_send(nh, true);
	if (step == EVPN_VTEP_RMAC_NEIGHBOR_THEN_GROUPS)
		bgp_evpn_nh_groups_update(nh);
	else
		bgp_evpn_nh_rmac_changed(nh);
}

/*
 * Called when a step on a copy of a host route is over, never inside one: a
 * group that starts or ends brings the copies of its segment up to date, and
 * what that changes is settled by the same loop.
 */
void bgp_evpn_path_nh_settle(void)
{
	struct bgp_evpn_nh *nh;

	if (bgp_mh_info->nh_settling)
		return;

	bgp_mh_info->nh_settling = true;
	while (listcount(bgp_mh_info->pend_nh_list)) {
		nh = listgetdata(listhead(bgp_mh_info->pend_nh_list));
		bgp_evpn_nh_pending_unset(nh);
		bgp_evpn_nh_settle(nh);
		if (!CHECK_FLAG(nh->flags, BGP_EVPN_NH_PENDING))
			bgp_evpn_nh_del(nh);
	}
	bgp_mh_info->nh_settling = false;
	event_cancel(&bgp_mh_info->t_nh_settle);
}

static void bgp_evpn_nh_settle_event(struct event *t)
{
	bgp_evpn_path_nh_settle();
}

/* The event is for a path that goes without a step on it, with its table. */
static void bgp_evpn_nh_pending_set(struct bgp_evpn_nh *nh)
{
	if (CHECK_FLAG(nh->flags, BGP_EVPN_NH_PENDING))
		return;
	SET_FLAG(nh->flags, BGP_EVPN_NH_PENDING);
	listnode_add(bgp_mh_info->pend_nh_list, nh);
	event_add_event(bm->master, bgp_evpn_nh_settle_event, NULL, 0, &bgp_mh_info->t_nh_settle);
}

/* An add of the L3VNI can come again: zebra gets again what it has. */
static void bgp_evpn_nh_look(struct hash_bucket *bucket, void *arg)
{
	struct bgp_evpn_nh *nh = bucket->data;

	if (nh->bgp_vrf->l3vni && CHECK_FLAG(nh->flags, BGP_EVPN_NH_READY_FOR_ZEBRA))
		bgp_evpn_nh_zebra_update_send(nh, true);
	bgp_evpn_nh_pending_set(nh);
}

void bgp_evpn_nh_l3vni_changed(struct bgp *bgp_vrf)
{
	if (!bgp_vrf->evpn_nh_table)
		return;
	hash_iterate(bgp_vrf->evpn_nh_table, bgp_evpn_nh_look, NULL);
	bgp_evpn_path_nh_settle();
}

static void bgp_evpn_path_nh_info_free(struct bgp_path_evpn_nh_info *nh_info)
{
	bgp_evpn_path_fwd_set(nh_info, NULL);
	bgp_evpn_path_nh_unlink(nh_info);
	XFREE(MTYPE_BGP_EVPN_PATH_NH_INFO, nh_info);
}

static struct bgp_path_evpn_nh_info *
bgp_evpn_path_nh_info_new(struct bgp_path_info *pi)
{
	struct bgp_path_info_extra *e;
	struct bgp_path_mh_info *mh_info;
	struct bgp_path_evpn_nh_info *nh_info;

	e = bgp_evpn_path_info_extra_get(pi);

	/* If mh_info doesn't exist allocate it */
	mh_info = e->evpn->mh_info;
	if (!mh_info)
		e->evpn->mh_info = mh_info =
			XCALLOC(MTYPE_BGP_EVPN_PATH_MH_INFO,
				sizeof(struct bgp_path_mh_info));

	/* If nh_info doesn't exist allocate it */
	nh_info = mh_info->nh_info;
	if (!nh_info) {
		mh_info->nh_info = nh_info =
			XCALLOC(MTYPE_BGP_EVPN_PATH_NH_INFO,
				sizeof(struct bgp_path_evpn_nh_info));
		nh_info->pi = pi;
	}

	return nh_info;
}

static void bgp_evpn_path_nh_unlink(struct bgp_path_evpn_nh_info *nh_info)
{
	struct bgp_evpn_nh *nh = nh_info->nh;
	struct bgp_path_info *pi;

	if (!nh)
		return;

	pi = nh_info->pi;
	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("path %pFX unlinked from %s nh %s pathcount %u",
			   bgp_dest_get_prefix(pi->net), nh->bgp_vrf->name_pretty, nh->nh_str,
			   listcount(nh->pi_list));

	list_delete_node(nh->pi_list, &nh_info->nh_listnode);

	nh_info->nh = NULL;

	if (nh->ref_pi == pi)
		nh->ref_pi = NULL;
	/* without another path it is freed there */
	bgp_evpn_nh_pending_set(nh);

	/* Note we don't free the path nh_info on unlink; it will be freed up
	 * along with the path.
	 */
}

static void bgp_evpn_path_nh_link(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	const struct bgp_evpn_es_fwd *path_fwd;
	struct bgp_path_evpn_nh_info *nh_info;
	struct bgp_evpn_es_vrf *es_vrf;
	struct bgp_evpn_es_fwd *fwd;
	struct bgp_evpn_nh *nh;
	struct ipaddr ip;

	/* EVPN nexthop setup in bgp has been turned off */
	if (!bgp_mh_info->bgp_evpn_nh_setup)
		return;

	if (!bgp_vrf->evpn_nh_table) {
		if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
			zlog_debug("path %pFX linked to %s failed", bgp_dest_get_prefix(pi->net),
				   bgp_vrf->name_pretty);
		return;
	}

	nh_info = bgp_evpn_path_nh_info(pi);

	/* first the forwarder of a single-active ES: the group is asked for behind it */
	fwd = bgp_evpn_path_fwd_get(pi);
	if (fwd && !nh_info)
		nh_info = bgp_evpn_path_nh_info_new(pi);
	if (nh_info)
		bgp_evpn_path_fwd_set(nh_info, fwd);

	/* if the path goes by its own nexthops we don't need to manage them in
	 * bgp (they are managed by zebra instead)
	 */
	if (bgp_evpn_path_group(pi, &es_vrf, &path_fwd) == BGP_EVPN_ES_GROUP_NONE) {
		if (nh_info)
			bgp_evpn_path_nh_unlink(nh_info);
		return;
	}

	/* setup nh_info against the path if it doesn't already exist */
	if (!nh_info)
		nh_info = bgp_evpn_path_nh_info_new(pi);

	/* find-create nh */
	memset(&ip, 0, sizeof(ip));
	/* copy path attribute's ipv4 or ipv6 address as nexthop field synced to zebra */
	if (pi->net->rn->p.family == AF_INET6 || BGP_ATTR_MP_NEXTHOP_LEN_IP6(pi->attr)) {
		ipaddr_set_v6(&ip, &pi->attr->mp_nexthop_global);
	} else {
		if (pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV4 ||
		    pi->attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV4)
			ipaddr_set_v4(&ip, pi->attr->mp_nexthop_global_in);
		else
			ipaddr_set_v4(&ip, pi->attr->nexthop);
	}

	nh = bgp_evpn_nh_find(bgp_vrf, &ip);
	if (!nh)
		nh = bgp_evpn_nh_add(bgp_vrf, &ip);

	/* the path can have another router MAC now, or be valid */
	bgp_evpn_nh_pending_set(nh);

	/* dup check */
	if (nh_info->nh == nh)
		return;

	/* unlink old nh if any */
	bgp_evpn_path_nh_unlink(nh_info);

	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("path %pFX linked to %s nh %s pathcount %u",
			   bgp_dest_get_prefix(pi->net), nh->bgp_vrf->name_pretty, nh->nh_str,
			   listcount(nh->pi_list));

	/* link mac-ip path to the new nh */
	nh_info->nh = nh;
	listnode_init(&nh_info->nh_listnode, nh_info);
	listnode_add(nh->pi_list, &nh_info->nh_listnode);
}

void bgp_evpn_path_nh_del(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	struct bgp_path_evpn_nh_info *nh_info = bgp_evpn_path_nh_info(pi);

	if (!nh_info)
		return;

	bgp_evpn_path_fwd_set(nh_info, NULL);
	bgp_evpn_path_nh_unlink(nh_info);
}

void bgp_evpn_path_nh_add(struct bgp *bgp_vrf, struct bgp_path_info *pi)
{
	bgp_evpn_path_nh_link(bgp_vrf, pi);
}

static void bgp_evpn_nh_show_entry(struct bgp_evpn_nh *nh, struct vty *vty,
				   json_object *json_array)
{
	json_object *json = NULL;
	char mac_buf[ETHER_ADDR_STRLEN];
	char prefix_buf[PREFIX_STRLEN];

	if (json_array)
		/* create a separate json object for each ES */
		json = json_object_new_object();

	prefix_mac2str(&nh->rmac, mac_buf, sizeof(mac_buf));
	if (nh->ref_pi && nh->ref_pi->net)
		prefix2str(&nh->ref_pi->net->rn->p, prefix_buf, sizeof(prefix_buf));
	else
		prefix_buf[0] = '\0';
	if (json) {
		json_object_string_add(json, "vrf", nh->bgp_vrf->name_pretty);
		json_object_string_add(json, "ip", nh->nh_str);
		json_object_string_add(json, "rmac", mac_buf);
		json_object_string_add(json, "basePath", prefix_buf);
		json_object_int_add(json, "pathCount", listcount(nh->pi_list));
	} else {
		vty_out(vty, "%-15s %-39s %-17s %-10d %s\n", nh->bgp_vrf->name_pretty, nh->nh_str,
			mac_buf, listcount(nh->pi_list), prefix_buf);
	}

	/* add ES to the json array */
	if (json_array)
		json_object_array_add(json_array, json);
}

struct nh_show_ctx {
	struct vty *vty;
	json_object *json;
};

static void bgp_evpn_nh_show_hash_cb(struct hash_bucket *bucket, void *ctxt)
{
	struct bgp_evpn_nh *nh = (struct bgp_evpn_nh *)bucket->data;
	struct nh_show_ctx *wctx = (struct nh_show_ctx *)ctxt;

	bgp_evpn_nh_show_entry(nh, wctx->vty, wctx->json);
}

/* Display all evpn nexthops */
void bgp_evpn_nh_show(struct vty *vty, bool uj)
{
	json_object *json_array = NULL;
	struct bgp *bgp_vrf;
	struct listnode *node;
	struct nh_show_ctx wctx;

	if (uj) {
		/* create an array of nexthops */
		json_array = json_object_new_array();
	} else {
		vty_out(vty, "%-15s %-39s %-17s %-10s %s\n", "VRF", "IP", "RMAC", "#Paths",
			"Base Path");
	}

	wctx.vty = vty;
	wctx.json = json_array;

	/* walk through all vrfs */
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp_vrf)) {
		hash_iterate(bgp_vrf->evpn_nh_table,
			     (void (*)(struct hash_bucket *,
				       void *))bgp_evpn_nh_show_hash_cb,
			     &wctx);
	}

	/* print the array of json-ESs */
	if (uj)
		vty_json(vty, json_array);
}

void bgp_evpn_es_table_init(struct bgp_evpn_attachment *att)
{
	RB_INIT(bgp_es_rb_head, &att->es_rb_tree);
	att->local_es_list = list_new();
	listset_app_node_mem(att->local_es_list);
	att->pend_es_list = list_new();
	listset_app_node_mem(att->pend_es_list);
}

void bgp_evpn_es_table_fini(struct bgp_evpn_attachment *att)
{
	assert(RB_EMPTY(bgp_es_rb_head, &att->es_rb_tree));
	list_delete(&att->local_es_list);
	list_delete(&att->pend_es_list);
}

/*****************************************************************************/
void bgp_evpn_mh_init(void)
{
	bm->mh_info = XCALLOC(MTYPE_BGP_EVPN_MH_INFO, sizeof(*bm->mh_info));

	bgp_mh_info->pend_nh_list = list_new();

	/* config knobs - XXX add cli to control it */
	bgp_mh_info->ead_evi_adv_for_down_links = true;
	bgp_mh_info->consistency_checking = true;
	bgp_mh_info->suppress_l3_ecomm_on_inactive_es = true;
	bgp_mh_info->bgp_evpn_nh_setup = true;

	memset(&zero_esi_buf, 0, sizeof(esi_t));
	bgp_evpn_es_words_ops_set(&bgp_evpn_es_words_ops);
}

/*
 * bgpd ends, and the domain that runs over bgp with it. Its bridge domains have, and
 * the hosts have left the segments: each segment goes, with the routes it made. No
 * host is asked, and nobody is there to be told.
 */
void bgp_evpn_es_end(struct bgp *bgp)
{
	struct bgp_evpn_es *es;

	while ((es = bgp_evpn_es_behind(bgp, NULL))) {
		bgp_evpn_es_route_del_all(bgp, es);
		bgp_evpn_farewells_es_end(es);
		if (bgp_evpn_is_es_local(es))
			bgp_evpn_es_local_info_clear(es, true);
		else
			bgp_evpn_es_free(es, __func__);
	}
}

void bgp_evpn_mh_finish(void)
{
	if (BGP_DEBUG(evpn_mh, EVPN_MH_RT))
		zlog_debug("evpn mh finish");

	bgp_evpn_df_finish();
	bgp_evpn_farewells_finish();
	event_cancel(&bgp_mh_info->t_cons_check);
	event_cancel(&bgp_mh_info->t_nh_settle);
	list_delete(&bgp_mh_info->pend_nh_list);

	XFREE(MTYPE_BGP_EVPN_MH_INFO, bgp_mh_info);
}

/* This function is called when disable-ead-evi-tx knob flaps */
void bgp_evpn_switch_ead_evi_tx(struct bgp *bgp)
{
	bgp_evpn_local_es_settle_all(bgp);
}

/*
 * Whether the members of es are active by other routes than before
 * (bgp_evpn_es_evi_routes_used()): each of them is looked at again.
 */
void bgp_evpn_es_members_look(struct bgp_evpn_es *es)
{
	struct listnode *evi_node, *evi_next, *vtep_node, *vtep_next;
	struct bgp_evpn_es_evi_vtep *vtep;
	struct bgp_evpn_es_evi *es_evi;

	if (!CHECK_FLAG(es->flags, BGP_EVPNES_REMOTE))
		return;
	for (ALL_LIST_ELEMENTS(es->es_evi_list, evi_node, evi_next, es_evi)) {
		if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_REMOTE))
			continue;
		for (ALL_LIST_ELEMENTS(es_evi->es_evi_vtep_list, vtep_node, vtep_next, vtep))
			bgp_evpn_es_evi_vtep_re_eval_active(es_evi->vpn->mac_table->bgp, vtep);
	}
}

/* This function is called when disable-ead-evi-rx knob flaps */
void bgp_evpn_switch_ead_evi_rx(struct bgp *bgp)
{
	struct bgp_evpn_es *es;

	/* whether this node says AC-DF */
	bgp_evpn_local_es_settle_all(bgp);
	RB_FOREACH (es, bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree)
		bgp_evpn_es_members_look(es);
}

/*
 * A new zebra knows nothing of the multihoming state bgpd installed. The
 * remote ES VTEPs (from which zebra builds the L2 nexthop groups of ES
 * MACs) only need EVPN enabled in zebra: replay them on connect. When it has
 * named its VNIs (vnis_named) they go again, and one that was told on connect by
 * a VNI alone that went while zebra was away ends: it would be in zebra's groups
 * until the sweep.
 */
void bgp_evpn_mh_zebra_replay_es(struct bgp *bgp, bool vnis_named)
{
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_vtep *es_vtep;
	bool was;
	struct listnode *node;

	RB_FOREACH (es, bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree)
		for (ALL_LIST_ELEMENTS_RO(es->es_vtep_list, node, es_vtep)) {
			was = vnis_named && es_vtep->told.there;
			es_vtep->told = vnis_named
						? es_vtep_to_tell_as(es_vtep,
								     es_vtep_active_in_named(es_vtep))
						: bgp_evpn_es_vtep_to_tell(es_vtep);
			if (es_vtep->told.there || was)
				bgp_zebra_send_remote_es_vtep(bgp, es_vtep);
		}
}

/*
 * zebra names the VNI of vpn behind the end of its replay: the VTEPs of the
 * segments that are active by it were left out there.
 */
void bgp_evpn_mh_zebra_vni_named(struct bgp *bgp, const struct evpn_bd *vpn)
{
	const struct bgp_evpn_es_evi_vtep *evi_vtep;
	const struct bgp_evpn_es_evi *es_evi;
	const struct listnode *node;

	RB_FOREACH (es_evi, bgp_es_evi_rb_head, &vpn->es_evi_rb_tree)
		for (ALL_LIST_ELEMENTS_RO(es_evi->es_evi_vtep_list, node, evi_vtep))
			if (evi_vtep->active)
				bgp_evpn_es_vtep_re_eval_active(bgp, evi_vtep->es_vtep);
}

/*
 * zebra (re)connected: every local ES and ES-EVI came from the old zebra.
 * The new one replays those that still exist, see
 * bgp_evpn_mh_zebra_sweep_stale().
 */
void bgp_evpn_mh_zebra_mark_stale(struct bgp *bgp)
{
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	RB_FOREACH (es, bgp_es_rb_head, &bgp->evpn_attachment->es_rb_tree) {
		if (!CHECK_FLAG(es->flags, BGP_EVPNES_LOCAL))
			continue;
		SET_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE);
		bgp_evpn_df_zebra_ends(es);
		for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
			if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL))
				SET_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
	}
}

/*
 * What zebra's replay left out of one segment: its ES-EVIs, and the local ES. That an EVI was
 * left out says nothing of the port: with one forwarder its VLAN can be open there until zebra
 * has looked. looks: a report of that is still to come, and the EVIs stay until it is here.
 */
static void bgp_evpn_es_sweep_stale(struct bgp *bgp, struct bgp_evpn_es *es, bool looks)
{
	struct bgp_evpn_es_evi *es_evi;
	struct listnode *node, *nnode;

	es->evis_left_out = false;
	for (ALL_LIST_ELEMENTS(es->es_evi_list, node, nnode, es_evi)) {
		if (!CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE))
			continue;
		if (looks) {
			es->evis_left_out = true;
			continue;
		}
		UNSET_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE);
		if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
			zlog_debug("es %s evi %u gone with the old zebra", es->esi_str,
				   es_evi->vpn->vni);
		bgp_evpn_local_es_evi_del(bgp, &es->esi, es_evi->vpn->vni);
	}
	if (!CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE))
		return;
	UNSET_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE);
	if (BGP_DEBUG(evpn_mh, EVPN_MH_ES))
		zlog_debug("es %s gone with the old zebra", es->esi_str);
	bgp_evpn_local_es_del(bgp, &es->esi);
}

/* This zebra still has to look at an EVI that it named. */
static bool bgp_evpn_es_reports_come(const struct bgp_evpn_es *es)
{
	const struct bgp_evpn_es_evi *es_evi;
	struct listnode *node;

	if (CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE) || !bgp_evpn_df_one_forwarder(es))
		return false;
	for (ALL_LIST_ELEMENTS_RO(es->es_evi_list, node, es_evi))
		if (CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_LOCAL) &&
		    !CHECK_FLAG(es_evi->flags, BGP_EVPNES_EVI_ZEBRA_STALE) &&
		    bgp_evpn_handover_awaits_report(es_evi))
			return true;
	return false;
}

/*
 * Whatever ends the wait for a report asks for the pass: the report, an EVI that goes before
 * it, another mode. While yet another zebra tells what it has, the end of that sweeps.
 */
void bgp_evpn_es_left_out_look(struct bgp_evpn_es *es)
{
	if (es->evis_left_out && !bgp_model_evpn_replay_open() &&
	    !CHECK_FLAG(es->flags, BGP_EVPNES_ZEBRA_STALE) && !bgp_evpn_es_reports_come(es))
		bgp_evpn_es_sweep_stale(bgp_evpn_local_es_bgp(es), es, false);
}

/*
 * zebra's replay is complete: drop the local ESs and ES-EVIs it left out. The
 * hosts of an ES that goes are selected again, which can end any ES that only
 * a host held: the next one is looked up behind each turn.
 */
void bgp_evpn_mh_zebra_sweep_stale(struct bgp *bgp)
{
	struct bgp_evpn_es *es = bgp_evpn_es_behind(bgp, NULL);
	esi_t esi;

	while (es) {
		esi = es->esi;
		bgp_evpn_es_sweep_stale(bgp, es, bgp_evpn_es_reports_come(es));
		es = bgp_evpn_es_behind(bgp, &esi);
	}
}

/*
 * The VRF's ES L3 nexthop groups need the L3VNI in zebra, and the next hops
 * of it (bgp_evpn_nh_l3vni_changed()): replay them when zebra announces it,
 * before the VRF's routes that use the groups.
 */
void bgp_evpn_mh_zebra_replay_vrf(struct bgp *bgp_vrf)
{
	struct bgp_evpn_es_vrf *es_vrf;

	RB_FOREACH (es_vrf, bgp_es_vrf_rb_head, &bgp_vrf->es_vrf_rb_tree)
		bgp_evpn_l3nhg_zebra_send(es_vrf);
}

/*
 * A multihoming setting of a domain tells the state that reads it: the two
 * functions below write host_routes_use_l3nhg and evi_per_es_frag.
 */

/*
 * es-host-routes-use-nexthop-group (use-es-l3nhg) becomes use. Who is a member of
 * a segment does not depend on it. On, the groups go to zebra ahead of the host
 * routes that name them, off, zebra ends them once the last route has left. Equal:
 * nothing.
 */
void bgp_evpn_mh_use_l3nhg_change(struct bgp_evpn_attachment *att, bool use)
{
	struct bgp_evpn_es *es;
	struct bgp_evpn_es_vrf *es_vrf;
	struct listnode *node;

	if (att->settings.host_routes_use_l3nhg == use)
		return;

	if (!use)
		RB_FOREACH (es, bgp_es_rb_head, &att->es_rb_tree)
			for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, node, es_vrf))
				bgp_evpn_l3nhg_zebra_end(es_vrf);

	att->settings.host_routes_use_l3nhg = use;
	RB_FOREACH (es, bgp_es_rb_head, &att->es_rb_tree)
		for (ALL_LIST_ELEMENTS_RO(es->es_vrf_list, node, es_vrf)) {
			bgp_evpn_l3nhg_zebra_send(es_vrf);
			bgp_evpn_es_vrf_ask(es, es_vrf->bgp_vrf, BGP_EVPN_ES_VRF_GROUPS);
		}
}

/*
 * ead-es-frag evi-limit becomes limit. Every local ES is fragmented again:
 * the EVIs are unlinked, which frees the empty fragments and withdraws their
 * EAD-ES routes, and linked again under the new limit. The base fragment keeps
 * its RD, and its route is changed once, behind all of it. Equal: nothing.
 */
void bgp_evpn_mh_evi_per_es_frag_change(struct bgp_evpn_attachment *att, uint32_t limit)
{
	struct bgp_evpn_es *es;
	struct listnode *node;

	if (att->settings.evi_per_es_frag == limit)
		return;

	att->settings.evi_per_es_frag = limit;

	for (ALL_LIST_ELEMENTS_RO(att->local_es_list, node, es)) {
		bgp_evpn_es_frag_evi_update_all(es, false);
		bgp_evpn_es_frag_evi_update_all(es, true);
		bgp_evpn_es_settle(es);
	}
}
