// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The leak hold, see bgp_leak_hold.h. */

#include <zebra.h>

#include "frrevent.h"
#include "jhash.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_clear.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_vpn_copy.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_policy_acts.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_session_hold.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_vpn_cfg.h"
#include "bgpd/bgp_vpn_label.h"

PREDECL_HASH(vpn_leak_recs);
PREDECL_HASH(vpn_leak_export_snaps);
PREDECL_HASH(vpn_leak_wanted_rts);

/* What the release does for one (instance, family). */
struct vpn_leak_hold_rec {
	struct vpn_leak_recs_item item;
	/*
	 * The instance: its address, and its generation, which tells it from
	 * a later instance at the same address (one ended inside the hold and
	 * another was made). The address is read only while an instance of that
	 * generation runs (vpn_leak_hold_rec_alive()).
	 */
	struct bgp *bgp;
	uint64_t generation;
	afi_t afi;
	/* the directions to install, bit (1 << dir) */
	uint8_t install;
	/*
	 * the export was installed, drained or switched off as a whole: only
	 * then does the label in zebra follow
	 */
	bool export_touched;
	/*
	 * The prefixes of the unicast table whose routes are to be exported
	 * one by one (struct prefix, copies), where the family is not
	 * installed whole: a one-route edit records its route, not the family.
	 */
	struct list *routes;
	/*
	 * what the SNMP statistics follow (vpn_leak_hold_note_snmp()): they are
	 * the instance's, its record of IPv4 has it for every family
	 */
	bool snmp_switched;
	bool snmp_label;
};

/* A path of the VPN table whose import into the VRFs was held. */
struct vpn_leak_hold_vpn_route {
	struct prefix_rd prd;
	struct prefix p;
};

static int vpn_leak_hold_rec_cmp(const struct vpn_leak_hold_rec *a,
				 const struct vpn_leak_hold_rec *b)
{
	return numcmp(a->generation, b->generation) ?: numcmp(a->afi, b->afi);
}

static uint32_t vpn_leak_hold_rec_hash(const struct vpn_leak_hold_rec *rec)
{
	return jhash_3words(rec->generation, rec->generation >> 32, rec->afi, 0x6c65616b);
}

DECLARE_HASH(vpn_leak_recs, struct vpn_leak_hold_rec, item, vpn_leak_hold_rec_cmp,
	     vpn_leak_hold_rec_hash);

static int vpn_leak_hold_depth;
/* the records in the order they were made, and by their instance and family */
static struct list *vpn_leak_hold_recs;
static struct vpn_leak_recs_head vpn_leak_hold_rec_index = INIT_HASH(vpn_leak_hold_rec_index);
/*
 * Per family: the VPN paths whose import into
 * the VRFs was held (struct vpn_leak_hold_vpn_route; NULL: none), and that
 * the interest in VPN routes may have shrunk (the prune is due).
 */
static struct list *vpn_leak_hold_vpn_routes[AFI_MAX];
static bool vpn_leak_prune_due[AFI_MAX];
/* that it may have grown: the walk that is due for the copies of the EVPN routes */
static struct evpn_vpn_walks vpn_leak_walks;

/* A route-target that an instance imported when the outermost hold was taken. */
struct vpn_leak_wanted_rt {
	struct vpn_leak_wanted_rts_item item;
	/* its size, that of an extended or an IPv6 extended community */
	uint8_t size;
	uint8_t val[IPV6_ECOMMUNITY_SIZE];
};

static int vpn_leak_wanted_rt_cmp(const struct vpn_leak_wanted_rt *a,
				  const struct vpn_leak_wanted_rt *b)
{
	return numcmp(a->size, b->size) ?: memcmp(a->val, b->val, a->size);
}

static uint32_t vpn_leak_wanted_rt_hash(const struct vpn_leak_wanted_rt *rt)
{
	return jhash(rt->val, rt->size, 0x72747269);
}

DECLARE_HASH(vpn_leak_wanted_rts, struct vpn_leak_wanted_rt, item, vpn_leak_wanted_rt_cmp,
	     vpn_leak_wanted_rt_hash);

/*
 * Per family, the interest in VPN routes when the outermost hold was taken:
 * the import route-targets of all instances that imported then, each once, and
 * whether the default instance retained every VPN route then.
 */
static struct vpn_leak_wanted_rts_head vpn_leak_hold_interest[AFI_MAX];
static bool vpn_leak_hold_interest_all[AFI_MAX];

/*
 * The instances whose import from the VPN table counts for what the
 * default instance keeps: as vpn_leak_to_vrf_no_retain_filter_check()
 * asks, an instance that ends has none.
 */
static bool vpn_leak_interested(struct bgp *bgp, afi_t afi)
{
	/* a named import takes no route of a peer (as the filter) */
	return !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS) &&
	       !vrf_import_named(bgp, afi) && vpn_leak_from_vpn_active(bgp, afi, NULL);
}

static void vpn_leak_interest_free(afi_t afi)
{
	struct vpn_leak_wanted_rt *rt;
	uint32_t bucket = 0;

	while ((rt = vpn_leak_wanted_rts_pop_all(&vpn_leak_hold_interest[afi], &bucket)))
		XFREE(MTYPE_TMP, rt);
	vpn_leak_wanted_rts_fini(&vpn_leak_hold_interest[afi]);
}

static struct vpn_leak_wanted_rt vpn_leak_wanted_rt_key(const struct ecommunity *ecom, uint32_t i)
{
	struct vpn_leak_wanted_rt key = { .size = ecom->unit_size };

	assert(ecom->unit_size <= sizeof(key.val));
	memcpy(key.val, ecom->val + i * ecom->unit_size, ecom->unit_size);
	return key;
}

static void vpn_leak_interest_add(afi_t afi, const struct ecommunity *ecom)
{
	struct vpn_leak_wanted_rt *rt;
	uint32_t i;

	for (i = 0; i < ecom->size; i++) {
		rt = XCALLOC(MTYPE_TMP, sizeof(*rt));
		*rt = vpn_leak_wanted_rt_key(ecom, i);
		if (vpn_leak_wanted_rts_add(&vpn_leak_hold_interest[afi], rt))
			XFREE(MTYPE_TMP, rt);
	}
}

static void vpn_leak_interest_take(void)
{
	struct bgp *bgp_vpn = bgp_get_default();
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		vpn_leak_hold_interest_all[afi] = bgp_vpn &&
						  CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN],
							     BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
		vpn_leak_interest_free(afi);
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			if (vpn_leak_interested(bgp, afi))
				vpn_leak_interest_add(afi,
						      bgp->vpn_policy[afi]
							      .rtlist[BGP_VPN_POLICY_DIR_FROMVPN]);
	}
}

/*
 * The interest of afi grew over the whole hold: the default instance does
 * not retain every VPN route, did not at the take either, and an instance
 * imports now a route-target that no instance imported at the take. Only
 * then can a route the peers sent have been dropped at its receipt
 * (vpn_leak_to_vrf_no_retain_filter_check()) that is wanted now: the
 * inbound replay of the VPN family is due. An edit that changes no
 * interest (a route-target staged where nothing imports, one moved from
 * one importer to another, a removal, a route-map, an RD) replays nothing,
 * and resets no peer that could only be reset (bgp_peer_in_replay()).
 */
static bool vpn_leak_interest_grew(struct bgp *bgp_vpn, afi_t afi)
{
	const struct ecommunity *ecom;
	struct vpn_leak_wanted_rt key;
	struct listnode *node;
	struct bgp *bgp;
	uint32_t i;

	if (CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN], BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL) ||
	    vpn_leak_hold_interest_all[afi])
		return false;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!vpn_leak_interested(bgp, afi))
			continue;
		ecom = bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_FROMVPN];
		for (i = 0; i < ecom->size; i++) {
			key = vpn_leak_wanted_rt_key(ecom, i);
			if (!vpn_leak_wanted_rts_find(&vpn_leak_hold_interest[afi], &key))
				return true;
		}
	}
	return false;
}

/*
 * The export route-targets of a VRF instance when the outermost hold was
 * taken: what accept-own read before anything of the hold was written.
 */
struct vpn_leak_export_snap {
	struct vpn_leak_export_snaps_item item;
	uint64_t generation;
	/* copies, NULL: none */
	struct ecommunity *rt[AFI_MAX];
};

static int vpn_leak_export_snap_cmp(const struct vpn_leak_export_snap *a,
				    const struct vpn_leak_export_snap *b)
{
	return numcmp(a->generation, b->generation);
}

static uint32_t vpn_leak_export_snap_hash(const struct vpn_leak_export_snap *snap)
{
	return jhash_2words(snap->generation, snap->generation >> 32, 0x736e6170);
}

DECLARE_HASH(vpn_leak_export_snaps, struct vpn_leak_export_snap, item, vpn_leak_export_snap_cmp,
	     vpn_leak_export_snap_hash);

/* one for each instance that counted at the take */
static struct vpn_leak_export_snaps_head export_snaps = INIT_HASH(export_snaps);

/* An instance whose export route-targets accept-own reads: a VRF that does not end. */
static bool vpn_leak_export_counts(const struct bgp *bgp)
{
	return bgp->inst_type == BGP_INSTANCE_TYPE_VRF &&
	       !CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static void vpn_leak_export_free(void)
{
	struct vpn_leak_export_snap *snap;
	uint32_t bucket = 0;
	afi_t afi;

	while ((snap = vpn_leak_export_snaps_pop_all(&export_snaps, &bucket))) {
		for (afi = AFI_IP; afi < AFI_MAX; afi++)
			if (snap->rt[afi])
				ecommunity_free(&snap->rt[afi]);
		XFREE(MTYPE_TMP, snap);
	}
	vpn_leak_export_snaps_fini(&export_snaps);
}

static void vpn_leak_export_take(void)
{
	struct vpn_leak_export_snap *snap;
	struct ecommunity *ecom;
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;

	vpn_leak_export_free();
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!vpn_leak_export_counts(bgp))
			continue;
		snap = XCALLOC(MTYPE_TMP, sizeof(*snap));
		snap->generation = bgp->generation;
		for (afi = AFI_IP; afi < AFI_MAX; afi++) {
			ecom = bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN];
			snap->rt[afi] = ecom ? ecommunity_dup(ecom) : NULL;
		}
		vpn_leak_export_snaps_add(&export_snaps, snap);
	}
}

bool vpn_leak_held(void)
{
	return vpn_leak_hold_depth > 0;
}

/* The versions of allow-own-as, and the families of a setting that changed in this hold. */
static struct own_as_versions vpn_leak_own_as = { .last = OWN_AS_VERSION_MADE };
static bool vpn_leak_own_as_due[AFI_MAX];

void vpn_leak_hold_note_own_as(struct peer *peer, afi_t afi, safi_t safi)
{
	assert(vpn_leak_hold_depth > 0);
	own_as_setting_changed(&peer->own_as[afi][safi], &vpn_leak_own_as);
	/* only routes of these are exported or in the VPN table */
	if ((afi == AFI_IP || afi == AFI_IP6) && (safi == SAFI_UNICAST || safi == SAFI_MPLS_VPN))
		vpn_leak_own_as_due[afi] = true;
	/* an EVPN neighbor has routes of both */
	if (afi == AFI_L2VPN && safi == SAFI_EVPN)
		vpn_leak_own_as_due[AFI_IP] = vpn_leak_own_as_due[AFI_IP6] = true;
}

void vpn_leak_hold_take(void)
{
	if (vpn_leak_hold_depth++ == 0 && !vpn_leak_hold_recs)
		vpn_leak_hold_recs = list_new();
	/* the interest before anything of the hold is written */
	if (vpn_leak_hold_depth == 1) {
		bgp_own_as_versions_open(&vpn_leak_own_as);
		vpn_leak_interest_take();
		vpn_leak_export_take();
	}
}

static struct vpn_leak_hold_rec *vpn_leak_hold_rec_get(struct bgp *bgp, afi_t afi)
{
	const struct vpn_leak_hold_rec key = { .generation = bgp->generation, .afi = afi };
	struct vpn_leak_hold_rec *rec = vpn_leak_recs_find(&vpn_leak_hold_rec_index, &key);

	if (rec)
		return rec;

	rec = XCALLOC(MTYPE_TMP, sizeof(*rec));
	rec->bgp = bgp;
	rec->generation = bgp->generation;
	rec->afi = afi;
	listnode_add(vpn_leak_hold_recs, rec);
	vpn_leak_recs_add(&vpn_leak_hold_rec_index, rec);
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
	if (dir == BGP_VPN_POLICY_DIR_TOVPN)
		rec->export_touched = true;
	/* the prune is the family's, see vpn_leak_interest_shrinks() */
	if (shrinks && dir == BGP_VPN_POLICY_DIR_FROMVPN)
		vpn_leak_interest_shrinks(afi);
}

bool vpn_leak_hold_note_snmp(struct bgp *bgp, afi_t afi, bool switched, bool label)
{
	struct vpn_leak_hold_rec *rec;

	if (!vpn_leak_held() || afi >= AFI_MAX)
		return false;
	rec = vpn_leak_hold_rec_get(bgp, AFI_IP);
	rec->snmp_switched |= switched;
	rec->snmp_label |= label;
	return true;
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

/* What was asked for outside of a hold. A hold taken since does it at its release. */
static void vpn_leak_due_event(struct event *event)
{
	const uint32_t walks = evpn_vpn_walk_event(&vpn_leak_walks, vpn_leak_held());

	if (vpn_leak_held())
		return;
	evpn_vpn_copies_walk(walks);
	vpn_leak_prune_due_run();
}

static void vpn_leak_due_schedule(void)
{
	if (bm->master)
		event_add_event(bm->master, vpn_leak_due_event, NULL, 0, &bm->t_vpn_leak_due);
}

void vpn_leak_interest_shrinks(afi_t afi)
{
	if (afi >= AFI_MAX)
		return;
	vpn_leak_prune_due[afi] = true;
	if (!vpn_leak_held())
		vpn_leak_due_schedule();
}

void vpn_leak_interest_grows(afi_t afi)
{
	if (afi < AFI_MAX && evpn_vpn_walk_ask(&vpn_leak_walks, 1U << afi, vpn_leak_held()))
		vpn_leak_due_schedule();
}

void vpn_leak_import_begins(struct bgp *bgp, afi_t afi)
{
	if (vpn_leak_interested(bgp, afi))
		vpn_leak_interest_grows(afi);
}

bool vpn_leak_settled(void)
{
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		if (vpn_leak_prune_due[afi])
			return false;
	return !vpn_leak_held() && !vpn_leak_walks.at_release && !vpn_leak_walks.by_event;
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

	for (ALL_LIST_ELEMENTS_RO(routes, node, route)) {
		dest = bgp_safi_node_lookup(bgp_vpn->rib[afi][SAFI_MPLS_VPN], SAFI_MPLS_VPN,
					    &route->p, &route->prd);
		if (!dest)
			continue;
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			vpn_leak_to_vrf_update(bgp_vpn, pi, &route->prd, vpn_leak_policy_peer(pi));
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
 * The instance of the record still runs: bm->bgp has one of its generation (a
 * later instance at its address has another), and its deletion has not begun.
 */
static bool vpn_leak_hold_rec_alive(const struct vpn_leak_hold_rec *rec)
{
	return bgp_lookup_by_generation(rec->generation) &&
	       !CHECK_FLAG(rec->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

static bool vpn_leak_hold_rt_same(const struct ecommunity *a, const struct ecommunity *b)
{
	if (!a || !b)
		return a == b;
	return ecommunity_cmp(a, b);
}

/*
 * The export route-targets that accept-own reads
 * (bgp_accept_own_eligible()) changed in afi over the whole hold: a VRF
 * instance that runs now has others than at the take, one made in the
 * hold has some, or one that had some ended. Compared with the take
 * (vpn_leak_export_take()), not with an instance's first record: a writer
 * that sets the route-targets before it records (the first `import vrf`
 * of a source) would look unchanged, and a reflected route refused before
 * would stay refused.
 */
static bool vpn_leak_accept_own_changed(afi_t afi)
{
	struct vpn_leak_export_snap key = {}, *snap;
	struct listnode *node;
	struct bgp *bgp;

	frr_each (vpn_leak_export_snaps, &export_snaps, snap) {
		bgp = bgp_lookup_by_generation(snap->generation);
		if (bgp && !vpn_leak_export_counts(bgp))
			bgp = NULL;
		if (!vpn_leak_hold_rt_same(snap->rt[afi],
					   bgp ? bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN]
					       : NULL))
			return true;
	}
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (!vpn_leak_export_counts(bgp) ||
		    !bgp->vpn_policy[afi].rtlist[BGP_VPN_POLICY_DIR_TOVPN])
			continue;
		key.generation = bgp->generation;
		if (!vpn_leak_export_snaps_find(&export_snaps, &key))
			return true;
	}
	return false;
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
			/*
			 * an import is installed from what the
			 * VPN table holds; the replay of the peers is the
			 * family's, decided by the interest over the whole hold
			 * (vpn_leak_interest_grew()), not one per import
			 */
			if (dir == BGP_VPN_POLICY_DIR_FROMVPN) {
				if (bgp_vpn)
					vpn_leak_to_vrf_update_all(rec->bgp, bgp_vpn, rec->afi);
				continue;
			}
			vpn_leak_postchange(dir, rec->afi, bgp_vpn, rec->bgp);
		}
}

/* The SNMP statistics follow the final policy of each instance, once. */
static void vpn_leak_hold_snmp_follow(struct list *recs)
{
	struct vpn_leak_hold_rec *rec;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if ((rec->snmp_switched || rec->snmp_label) && vpn_leak_hold_rec_alive(rec))
			bgp_vpn_snmp_follow(rec->bgp, rec->snmp_switched, rec->snmp_label);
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
	bool rt_changed[AFI_MAX] = {};
	bool own_as_due[AFI_MAX];
	uint32_t own_as_first = vpn_leak_own_as.first;
	uint32_t bucket = 0;

	assert(vpn_leak_hold_depth > 0);
	if (--vpn_leak_hold_depth > 0)
		return;

	/* the release publishes: nothing below is held */
	vpn_leak_hold_recs = NULL;
	while (vpn_leak_recs_pop_all(&vpn_leak_hold_rec_index, &bucket))
		;
	vpn_leak_recs_fini(&vpn_leak_hold_rec_index);
	memcpy(vpn_routes, vpn_leak_hold_vpn_routes, sizeof(vpn_routes));
	memset(vpn_leak_hold_vpn_routes, 0, sizeof(vpn_leak_hold_vpn_routes));
	memcpy(own_as_due, vpn_leak_own_as_due, sizeof(own_as_due));
	memset(vpn_leak_own_as_due, 0, sizeof(vpn_leak_own_as_due));
	/*
	 * but every inbound replay it asks for is one act per peer and family:
	 * the soft clears of the import installs and the accept-own replay are
	 * recorded in the session hold and done once at its release, after the
	 * prune (a caller that holds the sessions already, the model's apply,
	 * gets them at its release).
	 */
	bgp_session_hold();

	/*
	 * 0. where the export route-targets that
	 * accept-own reads changed: the cached accept-own routes they no
	 * longer admit go before anything is imported (the replay of 3 asks
	 * the peers for what they admit now, after the import walk)
	 */
	for (afi = AFI_IP; afi < AFI_MAX && bgp_vpn; afi++) {
		rt_changed[afi] = vpn_leak_accept_own_changed(afi);
		if (rt_changed[afi])
			vpn_leak_accept_own_recheck(bgp_vpn, afi);
	}
	vpn_leak_export_free();

	/* 1. installs: to the VPN table, then from it */
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_TOVPN, bgp_vpn);
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_FROMVPN, bgp_vpn);
	/* 1a. the stored routes of the neighbors with another allow-own-as */
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		if (own_as_due[afi])
			vpn_leak_allowance_walk(afi, own_as_first);
	/* the peers asked again where the interest grew, once per family */
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (bgp_vpn && vpn_leak_interest_grew(bgp_vpn, afi))
			bgp_clear_soft_in(bgp_vpn, afi, SAFI_MPLS_VPN);
		vpn_leak_interest_free(afi);
	}
	/* the held imports of single VPN paths, not the table */
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (vpn_routes[afi] && bgp_vpn)
			vpn_leak_hold_import_vpn_routes(vpn_routes[afi], afi, bgp_vpn);
		vpn_leak_hold_routes_free(&vpn_routes[afi]);
	}

	/*
	 * the EVPN routes with a label that are wanted in the VPN table now: no
	 * neighbor sends those again, bgpd has them. A copy that is made here is
	 * imported at once
	 */
	evpn_vpn_copies_walk(evpn_vpn_walk_release(&vpn_leak_walks));

	/*
	 * the VRF label in zebra follows the
	 * final policy of every family whose export the hold touched, also one
	 * that was switched off (no install ran for it): what zebra should hold
	 * is computed and sent where it differs. It depends on the device of
	 * the VRF as the validity of the exports does, so it changes with them:
	 * a hold that saw an import or a single route leaves the exports as
	 * they are, and the label they are announced with
	 */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->export_touched && vpn_leak_hold_rec_alive(rec))
			bgp_vpn_label_zebra_reconcile(rec->bgp, rec->afi);

	/*
	 * 2. the prune, with the final interest of every instance: per family
	 * wherever an import lost interest, also of an
	 * instance that ended inside the hold
	 */
	vpn_leak_prune_due_run();

	for (afi = AFI_IP; afi < AFI_MAX && bgp_vpn; afi++) {
		/* 3. accept-own reads the export route-targets of VRF instances (0.) */
		if (!rt_changed[afi])
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp_vpn->peer, pnode, peer))
			if (peer->afc[afi][SAFI_MPLS_VPN] &&
			    CHECK_FLAG(peer->af_flags[afi][SAFI_MPLS_VPN], PEER_FLAG_ACCEPT_OWN))
				bgp_peer_in_replay(peer, afi, SAFI_MPLS_VPN, BGP_IN_CAUSE_REPLAY);
	}

	/* 4. the SNMP statistics of every instance follow its final policy */
	vpn_leak_hold_snmp_follow(recs);

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec)) {
		vpn_leak_hold_routes_free(&rec->routes);
		XFREE(MTYPE_TMP, rec);
	}
	list_delete(&recs);
	/* the replays, one per peer and family */
	bgp_session_release();
}
