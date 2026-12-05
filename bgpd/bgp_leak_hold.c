// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The leak hold, see bgp_leak_hold.h. */

#include <zebra.h>

#include "frrevent.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_label.h"

/* What the release does for one (instance, family). */
struct vpn_leak_hold_rec {
	/*
	 * The instance: its address, and its generation, which tells it from
	 * a later instance at the same address (one ended inside the hold and
	 * another was made). The address is read only after it was found in
	 * bm->bgp with that generation (vpn_leak_hold_rec_alive()).
	 */
	struct bgp *bgp;
	uint64_t generation;
	afi_t afi;
	/* the directions to install, bit (1 << dir) */
	uint8_t install;
	/* the export route-targets at the first record, a copy (NULL: none) */
	struct ecommunity *export_rt;
	/* bgp was an instance of a VRF at the first record (bgp_accept_own() reads those) */
	bool vrf;
	/*
	 * The prefixes of the unicast table whose routes are to be exported
	 * one by one (struct prefix, copies), where the family is not
	 * installed whole: a one-route edit records its route, not the family.
	 */
	struct list *routes;
};

/* A path of the VPN table whose import into the VRFs was held. */
struct vpn_leak_hold_vpn_route {
	struct prefix_rd prd;
	struct prefix p;
};

static int vpn_leak_hold_depth;
static struct list *vpn_leak_hold_recs;
/*
 * Per family: the VPN paths whose import into
 * the VRFs was held (struct vpn_leak_hold_vpn_route; NULL: none), and that
 * the interest in VPN routes may have shrunk (the prune is due).
 */
static struct list *vpn_leak_hold_vpn_routes[AFI_MAX];
static bool vpn_leak_prune_due[AFI_MAX];
static struct event *vpn_leak_prune_ev;

bool vpn_leak_held(void)
{
	return vpn_leak_hold_depth > 0;
}

void vpn_leak_hold_take(void)
{
	if (vpn_leak_hold_depth++ == 0 && !vpn_leak_hold_recs)
		vpn_leak_hold_recs = list_new();
}

static struct vpn_leak_hold_rec *vpn_leak_hold_rec_get(struct bgp *bgp, afi_t afi)
{
	struct vpn_leak_hold_rec *rec;
	struct ecommunity *ecom;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(vpn_leak_hold_recs, node, rec))
		if (rec->bgp == bgp && rec->generation == bgp->generation && rec->afi == afi)
			return rec;

	rec = XCALLOC(MTYPE_TMP, sizeof(*rec));
	rec->bgp = bgp;
	rec->generation = bgp->generation;
	rec->afi = afi;
	ecom = bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN];
	rec->export_rt = ecom ? ecommunity_dup(ecom) : NULL;
	rec->vrf = bgp->inst_type == BGP_INSTANCE_TYPE_VRF;
	listnode_add(vpn_leak_hold_recs, rec);
	return rec;
}

void vpn_leak_hold_note(struct bgp *bgp, afi_t afi, enum vpn_policy_direction dir, bool install,
			bool shrinks)
{
	struct vpn_leak_hold_rec *rec;

	if (!vpn_leak_held() || afi >= AFI_MAX)
		return;
	rec = vpn_leak_hold_rec_get(bgp, afi);
	if (install)
		rec->install |= 1 << dir;
	/* the prune is the family's, see vpn_leak_interest_shrinks() */
	if (shrinks && dir == BGP_VPN_POLICY_DIR_FROMVPN)
		vpn_leak_interest_shrinks(afi);
}

void vpn_leak_hold_note_route(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	struct vpn_leak_hold_rec *rec;
	struct prefix *copy;

	if (!vpn_leak_held() || afi >= AFI_MAX)
		return;
	rec = vpn_leak_hold_rec_get(bgp, afi);
	/* the family is installed whole at the release: that covers the route */
	if (CHECK_FLAG(rec->install, 1 << BGP_VPN_POLICY_DIR_TOVPN))
		return;
	if (!rec->routes)
		rec->routes = list_new();
	copy = XCALLOC(MTYPE_TMP, sizeof(*copy));
	prefix_copy(copy, p);
	listnode_add(rec->routes, copy);
}

void vpn_leak_hold_note_vpn_route(afi_t afi, const struct prefix_rd *prd, const struct prefix *p)
{
	struct vpn_leak_hold_vpn_route *route;

	if (!vpn_leak_held() || afi >= AFI_MAX || !prd)
		return;
	if (!vpn_leak_hold_vpn_routes[afi])
		vpn_leak_hold_vpn_routes[afi] = list_new();
	route = XCALLOC(MTYPE_TMP, sizeof(*route));
	route->prd = *prd;
	prefix_copy(&route->p, p);
	listnode_add(vpn_leak_hold_vpn_routes[afi], route);
}

/* The prune of the VPN table of afi with the interest every instance has now. */
static void vpn_leak_prune(afi_t afi)
{
	struct bgp *bgp_vpn = bgp_get_default();

	if (!bgp_vpn ||
	    CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
		return;
	vpn_leak_no_retain(bgp_vpn, bgp_vpn, afi);
}

/* The prunes that are due. */
static void vpn_leak_prune_due_run(void)
{
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (!vpn_leak_prune_due[afi])
			continue;
		vpn_leak_prune_due[afi] = false;
		vpn_leak_prune(afi);
	}
}

static void vpn_leak_prune_event(struct event *event)
{
	/* a hold taken since runs them at its release */
	if (!vpn_leak_held())
		vpn_leak_prune_due_run();
}

void vpn_leak_interest_shrinks(afi_t afi)
{
	if (afi >= AFI_MAX)
		return;
	vpn_leak_prune_due[afi] = true;
	if (!vpn_leak_held() && bm->master)
		event_add_event(bm->master, vpn_leak_prune_event, NULL, 0, &vpn_leak_prune_ev);
}

/* The held exports of single routes of rec: every path of each prefix. */
static void vpn_leak_hold_install_routes(const struct vpn_leak_hold_rec *rec, struct bgp *bgp_vpn)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct listnode *node;
	struct prefix *p;

	if (!rec->routes || CHECK_FLAG(rec->install, 1 << BGP_VPN_POLICY_DIR_TOVPN))
		return;
	for (ALL_LIST_ELEMENTS_RO(rec->routes, node, p)) {
		dest = bgp_node_lookup(rec->bgp->rib[rec->afi][SAFI_UNICAST], p);
		if (!dest)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			vpn_leak_from_vrf_update(bgp_vpn, rec->bgp, pi);
		bgp_dest_unlock_node(dest);
	}
}

/* The held imports of the VPN paths of one family: every path of each (RD, prefix). */
static void vpn_leak_hold_import_vpn_routes(struct list *routes, afi_t afi, struct bgp *bgp_vpn)
{
	struct vpn_leak_hold_vpn_route *route;
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	struct listnode *node;
	struct peer *orig_peer;

	for (ALL_LIST_ELEMENTS_RO(routes, node, route)) {
		dest = bgp_safi_node_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], SAFI_MPLS_VPN,
					    &route->p, &route->prd);
		if (!dest)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			/* as vpn_leak_to_vrf_update_all() hands it */
			orig_peer = pi->peer;
			if (pi->extra && pi->extra->vrfleak && pi->extra->vrfleak->peer_orig)
				orig_peer = pi->extra->vrfleak->peer_orig;
			vpn_leak_to_vrf_update(bgp_vpn, pi, &route->prd, orig_peer);
		}
		bgp_dest_unlock_node(dest);
	}
}

static void vpn_leak_hold_routes_free(struct list **routes)
{
	struct listnode *node;
	void *route;

	if (!*routes)
		return;
	for (ALL_LIST_ELEMENTS_RO(*routes, node, route))
		XFREE(MTYPE_TMP, route);
	list_delete(routes);
}

/*
 * The instance of the record still runs: it is in bm->bgp (one that ended
 * is not) with the generation of the record (a later instance at its
 * address has another), and its deletion has not begun.
 */
static bool vpn_leak_hold_rec_alive(const struct vpn_leak_hold_rec *rec)
{
	return listnode_lookup(bm->bgp, rec->bgp) != NULL &&
	       rec->bgp->generation == rec->generation &&
	       !CHECK_FLAG(rec->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static bool vpn_leak_hold_rt_same(const struct ecommunity *a, const struct ecommunity *b)
{
	if (!a || !b)
		return a == b;
	return ecommunity_cmp(a, b);
}

/*
 * The export route-targets that bgp_accept_own() reads changed for rec:
 * those of a VRF instance that still runs differ from the first
 * record's, or a VRF instance that had some ended.
 */
static bool vpn_leak_hold_accept_own_changed(const struct vpn_leak_hold_rec *rec)
{
	if (!vpn_leak_hold_rec_alive(rec))
		return rec->vrf && rec->export_rt;
	return rec->bgp->inst_type == BGP_INSTANCE_TYPE_VRF &&
	       !vpn_leak_hold_rt_same(rec->export_rt, rec->bgp->vpn_policy[rec->afi]
							      .rtlist[BGP_VPN_POLICY_DIR_TOVPN]);
}

/* The installs of dir: the default instance first, then the others in their order. */
static void vpn_leak_hold_install(struct list *recs, enum vpn_policy_direction dir,
				  struct bgp *bgp_vpn)
{
	struct vpn_leak_hold_rec *rec;
	struct listnode *node;
	int pass;

	for (pass = 0; pass < 2; pass++)
		for (ALL_LIST_ELEMENTS_RO(recs, node, rec)) {
			if ((pass == 0) != (rec->bgp == bgp_vpn))
				continue;
			if (!vpn_leak_hold_rec_alive(rec))
				continue;
			/* the single routes of an export not installed whole */
			if (dir == BGP_VPN_POLICY_DIR_TOVPN && bgp_vpn)
				vpn_leak_hold_install_routes(rec, bgp_vpn);
			if (!CHECK_FLAG(rec->install, 1 << dir))
				continue;
			vpn_leak_postchange(dir, rec->afi, bgp_vpn, rec->bgp);
		}
}

void vpn_leak_hold_release(void)
{
	struct list *recs = vpn_leak_hold_recs;
	struct bgp *bgp_vpn = bgp_get_default();
	struct list *vpn_routes[AFI_MAX];
	struct vpn_leak_hold_rec *rec;
	struct listnode *node, *pnode;
	struct peer *peer;
	afi_t afi;
	bool rt_changed;

	assert(vpn_leak_hold_depth > 0);
	if (--vpn_leak_hold_depth > 0)
		return;

	/* the release publishes: nothing below is held */
	vpn_leak_hold_recs = NULL;
	memcpy(vpn_routes, vpn_leak_hold_vpn_routes, sizeof(vpn_routes));
	memset(vpn_leak_hold_vpn_routes, 0, sizeof(vpn_leak_hold_vpn_routes));
	/*
	 * but every inbound replay it asks for is one act per peer and family:
	 * the soft clears of the import installs and the accept-own replay are
	 * recorded in the session hold and done once at its release, after the
	 * prune (a caller that holds the sessions already, the model's apply,
	 * gets them at its release).
	 */
	bgp_session_hold();

	/* 1. installs: to the VPN table, then from it */
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_TOVPN, bgp_vpn);
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_FROMVPN, bgp_vpn);
	/* the held imports of single VPN paths, not the table */
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (vpn_routes[afi] && bgp_vpn)
			vpn_leak_hold_import_vpn_routes(vpn_routes[afi], afi, bgp_vpn);
		vpn_leak_hold_routes_free(&vpn_routes[afi]);
	}

	/*
	 * the VRF label in zebra follows the
	 * final policy of every family the hold saw, also one whose export
	 * was switched off (no install ran for it): what zebra should hold is
	 * computed and sent where it differs
	 */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (vpn_leak_hold_rec_alive(rec))
			bgp_vpn_label_zebra_reconcile(rec->bgp, rec->afi);

	/*
	 * 2. the prune, with the final interest of every instance: per family
	 * wherever an import lost interest, also of an
	 * instance that ended inside the hold
	 */
	vpn_leak_prune_due_run();

	for (afi = AFI_IP; afi < AFI_MAX && bgp_vpn; afi++) {
		/* 3. accept-own reads the export route-targets of VRF instances */
		rt_changed = false;
		for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
			if (rec->afi == afi && vpn_leak_hold_accept_own_changed(rec))
				rt_changed = true;
		if (!rt_changed)
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp_vpn->peer, pnode, peer))
			if (peer->afc[afi][SAFI_MPLS_VPN] &&
			    CHECK_FLAG(peer->af_flags[afi][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN))
				bgp_peer_in_replay(peer, afi, SAFI_MPLS_VPN, false);
	}

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec)) {
		if (rec->export_rt)
			ecommunity_free(&rec->export_rt);
		vpn_leak_hold_routes_free(&rec->routes);
		XFREE(MTYPE_TMP, rec);
	}
	list_delete(&recs);
	/* the replays, one per peer and family */
	bgp_session_release();
}
