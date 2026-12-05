// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* The leak hold, see bgp_leak_hold.h. */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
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
	/* the interest of bgp in VPN routes may have shrunk */
	bool shrinks;
	/* the export route-targets at the first record, a copy (NULL: none) */
	struct ecommunity *export_rt;
};

static int vpn_leak_hold_depth;
static struct list *vpn_leak_hold_recs;
/* a VPN path's import into the VRFs was held, per family */
static bool vpn_leak_hold_walk[AFI_MAX];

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
	if (shrinks && dir == BGP_VPN_POLICY_DIR_FROMVPN)
		rec->shrinks = true;
}

void vpn_leak_hold_note_walk(afi_t afi)
{
	if (vpn_leak_held() && afi < AFI_MAX)
		vpn_leak_hold_walk[afi] = true;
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
			if (!CHECK_FLAG(rec->install, 1 << dir) || !vpn_leak_hold_rec_alive(rec))
				continue;
			vpn_leak_postchange(dir, rec->afi, bgp_vpn, rec->bgp);
		}
}

void vpn_leak_hold_release(void)
{
	struct list *recs = vpn_leak_hold_recs;
	struct bgp *bgp_vpn = bgp_get_default();
	bool walk[AFI_MAX];
	struct vpn_leak_hold_rec *rec, *pruner;
	struct listnode *node, *pnode;
	struct peer *peer;
	struct bgp *bgp;
	afi_t afi;
	bool rt_changed;

	assert(vpn_leak_hold_depth > 0);
	if (--vpn_leak_hold_depth > 0)
		return;

	/* the release publishes: nothing below is held */
	vpn_leak_hold_recs = NULL;
	memcpy(walk, vpn_leak_hold_walk, sizeof(walk));
	memset(vpn_leak_hold_walk, 0, sizeof(vpn_leak_hold_walk));

	/* 1. installs: to the VPN table, then from it */
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_TOVPN, bgp_vpn);
	vpn_leak_hold_install(recs, BGP_VPN_POLICY_DIR_FROMVPN, bgp_vpn);
	for (afi = AFI_IP; afi < AFI_MAX; afi++) {
		if (!walk[afi] || !bgp_vpn)
			continue;
		for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
			vpn_leak_to_vrf_update_all(bgp, bgp_vpn, afi);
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

	for (afi = AFI_IP; afi < AFI_MAX && bgp_vpn; afi++) {
		/* 2. the prune, with the final interest of every instance */
		pruner = NULL;
		for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
			if (!pruner && rec->afi == afi && rec->shrinks &&
			    vpn_leak_hold_rec_alive(rec))
				pruner = rec;
		if (pruner && !CHECK_FLAG(bgp_vpn->af_flags[afi][SAFI_MPLS_VPN],
					  BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL))
			vpn_leak_no_retain(pruner->bgp, bgp_vpn, afi);

		/* 3. accept-own reads the export route-targets of VRF instances */
		rt_changed = false;
		for (ALL_LIST_ELEMENTS_RO(recs, node, rec))
			if (rec->afi == afi && vpn_leak_hold_rec_alive(rec) &&
			    rec->bgp->inst_type == BGP_INSTANCE_TYPE_VRF &&
			    !vpn_leak_hold_rt_same(rec->export_rt,
						   rec->bgp->vpn_policy[afi]
							   .rtlist[BGP_VPN_POLICY_DIR_TOVPN]))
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
		XFREE(MTYPE_TMP, rec);
	}
	list_delete(&recs);
}
