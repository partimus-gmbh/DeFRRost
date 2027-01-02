// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* the EVPN hold, see bgp_evpn_hold.h. */

#include <zebra.h>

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
	/*
	 * the L2VNI and the incarnation of its bridge domain, which tells it
	 * from a later one of the VNI; both 0: the instance itself
	 */
	vni_t vni;
	uint64_t incarnation;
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
			    jhash_1word((uint32_t)rec->incarnation, 0x5eed));
}

static bool evpn_hold_rec_equal(const void *a, const void *b)
{
	const struct bgp_evpn_hold_rec *ra = a, *rb = b;

	return ra->bgp == rb->bgp && ra->generation == rb->generation && ra->vni == rb->vni &&
	       ra->incarnation == rb->incarnation;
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

static struct bgp_evpn_hold_rec *evpn_hold_rec_get(struct bgp *bgp, const struct evpn_bd *vpn)
{
	struct bgp_evpn_hold_rec key = {
		.bgp = bgp,
		.generation = bgp->generation,
		.vni = vpn ? vpn->vni : 0,
		.incarnation = vpn ? vpn->incarnation : 0,
	};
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

bool bgp_evpn_hold_note(struct bgp *bgp, const struct evpn_bd *vpn, unsigned int acts)
{
	if (!bgp_evpn_held() || !bgp)
		return false;
	evpn_hold_rec_get(bgp, vpn)->acts |= acts;
	return true;
}

bool bgp_evpn_hold_note_type5(struct bgp *bgp_vrf, afi_t afi, const struct prefix *p)
{
	struct bgp_evpn_hold_rec *rec;
	struct route_node *rn;

	if (!bgp_evpn_held() || !bgp_vrf || afi >= AFI_MAX)
		return false;
	rec = evpn_hold_rec_get(bgp_vrf, NULL);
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

static void evpn_hold_rec_free(struct bgp_evpn_hold_rec *rec)
{
	afi_t afi;

	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		if (rec->type5[afi])
			route_table_finish(rec->type5[afi]);
	XFREE(MTYPE_TMP, rec);
}

/* 3. one IP-VRF: all its sources where recorded, the recorded prefixes */
static void evpn_hold_release_vrf(struct bgp_evpn_hold_rec *rec)
{
	struct route_node *rn;
	afi_t afi;

	if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VRF_ADVERTISE))
		bgp_evpn_type5_vrf_pass(rec->bgp);
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (!rec->type5[afi])
			continue;
		for (rn = route_top(rec->type5[afi]); rn; rn = route_next(rn))
			if (rn->info)
				bgp_evpn_type5_prefix_ask(rec->bgp, afi, &rn->p);
	}
}

/* 4. one walk for all IP-VRFs whose imports or receive setting changed */
static void evpn_hold_release_imports(const struct list *recs)
{
	struct list *vrfs = list_new();
	struct bgp_evpn_hold_rec *rec;
	struct listnode *node;
	bool prefixes = false;

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec)) {
		if (rec->vni != 0 ||
		    !CHECK_FLAG(rec->acts,
				BGP_EVPN_HOLD_VRF_INSTALL | BGP_EVPN_HOLD_VRF_RT2_RECEIVE) ||
		    !evpn_hold_rec_alive(rec))
			continue;
		listnode_add(vrfs, rec->bgp);
		if (CHECK_FLAG(rec->acts, BGP_EVPN_HOLD_VRF_INSTALL))
			prefixes = true;
	}
	if (!list_isempty(vrfs))
		bgp_evpn_vrfs_import(vrfs, prefixes);
	list_delete(&vrfs);
}

/*
 * 5. one L2VNI: the bridge domain the instance holds under the number now,
 * if it is the one that recorded (else that one ended inside the hold)
 */
static void evpn_hold_release_vni(struct bgp_evpn_hold_rec *rec)
{
	struct evpn_bd *vpn = evpn_bd_lookup(rec->bgp, rec->vni);

	if (!vpn || vpn->incarnation != rec->incarnation)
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
	/*
	 * 4. their imports, before the L2VNIs: a local host on a segment takes
	 * its sequence and its proxy mark from what the peers sent
	 */
	evpn_hold_release_imports(recs);
	/* 5. the L2VNIs */
	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		if (rec->vni != 0 && evpn_hold_rec_alive(rec))
			evpn_hold_release_vni(rec);

	for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
		evpn_hold_rec_free(rec);
	list_delete(&recs);
}
