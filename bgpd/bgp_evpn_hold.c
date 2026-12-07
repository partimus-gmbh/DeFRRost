// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the EVPN hold, see bgp_evpn_hold.h. */

#include <zebra.h>

#include "darr.h"
#include "hash.h"
#include "jhash.h"
#include "linklist.h"
#include "memory.h"
#include "prefix.h"
#include "table.h"
#include "vxlan.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_hold.h"

/* What the release does for one object. */
struct bgp_evpn_hold_rec {
	/*
	 * The instance: its address and its generation, which tells it from a
	 * later instance at the same address (as struct vpn_leak_hold_rec).
	 */
	struct bgp *bgp;
	uint64_t generation;
	/* the L2VNI, 0: the instance itself */
	vni_t vni;
	/* enum bgp_evpn_hold_act bits */
	unsigned int acts;
	/* the IP prefixes of type-5 routes to derive again, per AFI (NULL: none) */
	struct route_table *type5[AFI_MAX];
};

static int bgp_evpn_hold_depth;
/* the records in the order of their first note, and an index to find them */
static struct list *bgp_evpn_hold_recs;
static struct hash *bgp_evpn_hold_index;

static unsigned int evpn_hold_rec_key(const void *data)
{
	const struct bgp_evpn_hold_rec *rec = data;

	return jhash_3words((uint32_t)(uintptr_t)rec->bgp, (uint32_t)rec->generation, rec->vni,
			    0x5eed);
}

static bool evpn_hold_rec_equal(const void *a, const void *b)
{
	const struct bgp_evpn_hold_rec *ra = a, *rb = b;

	return ra->bgp == rb->bgp && ra->generation == rb->generation && ra->vni == rb->vni;
}

bool bgp_evpn_held(void)
{
	return bgp_evpn_hold_depth > 0;
}

void bgp_evpn_hold_take(void)
{
	if (bgp_evpn_hold_depth++ > 0)
		return;
	bgp_evpn_hold_recs = list_new();
	bgp_evpn_hold_index = hash_create(evpn_hold_rec_key, evpn_hold_rec_equal,
					  "BGP EVPN hold records");
}

static struct bgp_evpn_hold_rec *evpn_hold_rec_get(struct bgp *bgp, vni_t vni)
{
	struct bgp_evpn_hold_rec key = { .bgp = bgp, .generation = bgp->generation, .vni = vni };
	struct bgp_evpn_hold_rec *rec;

	rec = hash_lookup(bgp_evpn_hold_index, &key);
	if (rec)
		return rec;
	rec = XCALLOC(MTYPE_TMP, sizeof(*rec));
	*rec = key;
	(void)hash_get(bgp_evpn_hold_index, rec, hash_alloc_intern);
	listnode_add(bgp_evpn_hold_recs, rec);
	return rec;
}

bool bgp_evpn_hold_note(struct bgp *bgp, vni_t vni, unsigned int acts)
{
	if (!bgp_evpn_held() || !bgp)
		return false;
	evpn_hold_rec_get(bgp, vni)->acts |= acts;
	return true;
}

bool bgp_evpn_hold_note_type5(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p)
{
	struct bgp_evpn_hold_rec *rec;
	struct route_node *rn;

	if (!bgp_evpn_held() || !bgp_vrf || afi >= AFI_MAX)
		return false;
	rec = evpn_hold_rec_get(bgp_vrf, 0);
	if (!rec->type5[afi])
		rec->type5[afi] = route_table_init();
	/* the node keeps the lock of its get: route_table_finish() frees it */
	rn = route_node_get(rec->type5[afi], p);
	if (rn->info)
		route_unlock_node(rn);
	else
		rn->info = rec;
	return true;
}

/*
 * The instance of the record still runs: it is in bm->bgp with the
 * generation of the record, and its deletion has not begun (as
 * vpn_leak_hold_rec_alive()).
 */
static bool evpn_hold_rec_alive(const struct bgp_evpn_hold_rec *rec)
{
	return listnode_lookup(bm->bgp, rec->bgp) != NULL &&
	       rec->bgp->generation == rec->generation &&
	       !CHECK_FLAG(rec->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS);
}

/* p is a prefix zebra gave bgp_vrf (advertise-subnet, bgp_evpn_zebra_prefix_seen()). */
static bool type5_zebra_has(const struct bgp *bgp_vrf, const struct prefix *p)
{
	const struct prefix *zp;

	if (!bgp_vrf->evpn_info)
		return false;
	darr_foreach_p (bgp_vrf->evpn_info->zebra_prefixes, zp)
		if (prefix_same(zp, p))
			return true;
	return false;
}

/*
 * The paths of p in table (the unicast table of bgp_vrf, or one RD table of
 * its VPN table) as the advertise walk selects them: exported where
 * selected, else their routes withdrawn.
 */
static void type5_reconcile_table(struct bgp *bgp_vrf, afi_t afi, safi_t safi,
				  struct bgp_table *table, const struct prefix *p)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	bool on, one, done = false;

	if (!table)
		return;
	if (safi == SAFI_MPLS_VPN) {
		on = advertise_type5_routes_bestpath(bgp_vrf, afi, safi);
		one = true;
	} else {
		on = advertise_type5_routes_bestpath(bgp_vrf, afi, safi) ||
		     advertise_type5_routes_multipath(bgp_vrf, afi, safi);
		one = advertise_type5_routes_bestpath(bgp_vrf, afi, safi);
	}

	dest = bgp_node_lookup(table, p);
	if (!dest)
		return;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		/* a path that never goes into EVPN has no route to withdraw */
		if (!is_route_injectable_into_evpn_non_supp(bgp_vrf, afi, safi, pi))
			continue;
		if (on && !done && is_route_injectable_into_evpn(bgp_vrf, afi, safi, pi) &&
		    !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    (CHECK_FLAG(pi->flags, BGP_PATH_SELECTED) ||
		     CHECK_FLAG(pi->flags, BGP_PATH_MULTIPATH))) {
			bgp_evpn_export_type5_route(bgp_vrf, dest, pi, afi, safi);
			done = one;
			continue;
		}
		bgp_evpn_withdraw_type5_route(bgp_vrf, pi, p, afi, safi);
	}
	bgp_dest_unlock_node(dest);
}

void bgp_evpn_hold_type5_reconcile(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p)
{
	struct bgp_table *vpn = bgp_vrf->rib[afi][SAFI_MPLS_VPN];
	struct bgp_dest *pdest;
	bool unsourced;

	type5_reconcile_table(bgp_vrf, afi, SAFI_UNICAST, bgp_vrf->rib[afi][SAFI_UNICAST], p);
	if (vpn)
		for (pdest = bgp_table_top(vpn); pdest; pdest = bgp_route_next(pdest))
			type5_reconcile_table(bgp_vrf, afi, SAFI_MPLS_VPN,
					      bgp_dest_get_bgp_table_info(pdest), p);

	/* the route without a source path: zebra's prefix, the default route */
	unsourced = type5_zebra_has(bgp_vrf, p) ||
		    (p->prefixlen == 0 && evpn_default_originate_set(bgp_vrf, afi, SAFI_UNICAST));
	if (unsourced)
		bgp_evpn_advertise_type5_route(bgp_vrf, NULL, p, NULL, afi, SAFI_UNICAST, 0);
	else if (is_l3vni_live(bgp_vrf))
		/*
		 * a route without a source path is found by RD and prefix: without
		 * a live L3VNI this VRF published none, and the withdrawal could
		 * take another VRF's of the same RD (as default_originate_apply())
		 */
		bgp_evpn_withdraw_type5_route(bgp_vrf, NULL, p, afi, SAFI_UNICAST);
}

static void evpn_hold_rec_free(struct bgp_evpn_hold_rec *rec)
{
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		if (rec->type5[afi])
			route_table_finish(rec->type5[afi]);
	XFREE(MTYPE_TMP, rec);
}

/* 3. one IP-VRF: all its sources where recorded, the recorded prefixes, its imports */
static void evpn_hold_release_vrf(struct bgp_evpn_hold_rec *rec)
{
	struct route_node *rn;
	afi_t afi;

	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VRF_ADVERTISE))
		update_advertise_vrf_routes(rec->bgp);
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (!rec->type5[afi])
			continue;
		for (rn = route_top(rec->type5[afi]); rn; rn = route_next(rn))
			if (rn->info)
				bgp_evpn_hold_type5_reconcile(rec->bgp, afi, &rn->p);
	}
	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VRF_INSTALL))
		bgp_evpn_vrf_install_routes(rec->bgp);
}

/* 4. one L2VNI, the one the instance holds under the number now */
static void evpn_hold_release_vni(struct bgp_evpn_hold_rec *rec)
{
	struct bgpevpn *vpn = bgp_evpn_lookup_vni(rec->bgp, rec->vni);

	if (!vpn)
		return;
	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VNI_UPDATE))
		update_routes_for_vni(rec->bgp, vpn);
	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VNI_ADVERTISE))
		bgp_evpn_vni_advertise_global(rec->bgp, vpn);
	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VNI_INSTALL))
		bgp_evpn_install_routes(rec->bgp, vpn);
}

void bgp_evpn_hold_release(void)
{
	struct list *recs = bgp_evpn_hold_recs;
	struct bgp_evpn_hold_rec *rec;
	struct listnode *node;

	assert(bgp_evpn_hold_depth > 0);
	if (--bgp_evpn_hold_depth > 0)
		return;

	/* the release publishes: nothing below is held */
	bgp_evpn_hold_recs = NULL;
	hash_clean_and_free(&bgp_evpn_hold_index, NULL);

	/* 1. the router-id changes of the EVPN instance: RDs and system IPs first */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->vni == 0 && CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_ROUTER_ID) &&
		    evpn_hold_rec_alive(rec))
			bgp_evpn_handle_router_id_update(rec->bgp, false);
	/*
	 * 2. the flood modes: one walk of the VNIs per instance, under the
	 * final RDs, before the L2VNIs advertise what it originates
	 */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->vni == 0 && CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_FLOOD) &&
		    evpn_hold_rec_alive(rec))
			bgp_evpn_flood_control_change(rec->bgp);
	/* 3. the IP-VRFs */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->vni == 0 && evpn_hold_rec_alive(rec))
			evpn_hold_release_vrf(rec);
	/* 4. the L2VNIs */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->vni != 0 && evpn_hold_rec_alive(rec))
			evpn_hold_release_vni(rec);

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		evpn_hold_rec_free(rec);
	list_delete(&recs);
}
