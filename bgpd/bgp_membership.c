// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The logical group of a model neighbor, see bgp_membership.h.
 */

#include <zebra.h>

#include "linklist.h"
#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_updgrp.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_MEMBERSHIP, "BGP group membership");

static int membership_cmp(void *a, void *b)
{
	const struct bgp_membership *m1 = a;
	const struct bgp_membership *m2 = b;

	return strcmp(m1->name, m2->name);
}

struct bgp_membership *bgp_membership_lookup(struct bgp *bgp, const char *name)
{
	struct bgp_membership *membership;
	struct listnode *node;

	for (ALL_LIST_ELEMENTS_RO(bgp->memberships, node, membership))
		if (strcmp(membership->name, name) == 0)
			return membership;
	return NULL;
}

struct bgp_membership *bgp_membership_new(struct bgp *bgp, const char *name)
{
	struct bgp_membership *membership;

	assert(!bgp_membership_lookup(bgp, name));

	membership = XCALLOC(MTYPE_BGP_MEMBERSHIP, sizeof(struct bgp_membership));
	membership->name = XSTRDUP(MTYPE_BGP_MEMBERSHIP, name);
	membership->bgp = bgp;
	membership->members = list_new();
	/* the reference of the instance's list */
	membership->refcnt = 1;

	bgp->memberships->cmp = membership_cmp;
	listnode_add_sort(bgp->memberships, membership);
	return membership;
}

struct bgp_membership *bgp_membership_lock(struct bgp_membership *membership)
{
	assert(membership->refcnt < UINT_MAX);
	membership->refcnt++;
	return membership;
}

void bgp_membership_unlock(struct bgp_membership **membership)
{
	struct bgp_membership *gone = *membership;

	*membership = NULL;
	assert(gone->refcnt > 0);
	if (--gone->refcnt > 0)
		return;

	/* every member holds a reference: none is left */
	assert(list_isempty(gone->members));
	list_delete(&gone->members);
	XFREE(MTYPE_BGP_MEMBERSHIP, gone->name);
	XFREE(MTYPE_BGP_MEMBERSHIP, gone);
}

void bgp_membership_delete(struct bgp_membership *membership)
{
	struct peer *peer;

	while ((peer = listnode_head(membership->members)))
		peer_membership_set(peer, NULL);

	listnode_delete(membership->bgp->memberships, membership);
	bgp_membership_unlock(&membership);
}

void bgp_membership_delete_all(struct bgp *bgp)
{
	struct bgp_membership *membership;

	while ((membership = listnode_head(bgp->memberships)))
		bgp_membership_delete(membership);
}

/* peer leaves its membership, if it has one. */
static void membership_leave(struct peer *peer)
{
	if (!peer->membership)
		return;

	listnode_delete(peer->membership->members, peer);
	bgp_membership_unlock(&peer->membership);
}

void peer_membership_set(struct peer *peer, struct bgp_membership *membership)
{
	afi_t afi;
	safi_t safi;
	struct peer_af *paf;

	assert(!peer->group);
	assert(!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP));
	assert(!membership || membership->bgp == peer->bgp);

	if (peer->membership == membership)
		return;

	membership_leave(peer);
	if (membership) {
		listnode_add(membership->members, peer);
		peer->membership = bgp_membership_lock(membership);
	}

	/*
	 * The name is part of the update group's key and of the condition
	 * sent-to group: the peer moves to the update group of its new name, and its
	 * inbound policy runs again. The session stays.
	 */
	FOREACH_AFI_SAFI (afi, safi) {
		if (!peer->afc[afi][safi])
			continue;
		paf = peer_af_find(peer, afi, safi);
		if (!paf)
			continue;
		update_group_adjust_peer(paf);
		peer_on_policy_change(peer, afi, safi, 0);
	}

	/*
	 * That run stores the same routes, so nothing follows for the VPN
	 * policies that read the name.
	 */
	vpn_leak_map_input_changed(BGP_VPN_MAP_PEER_GROUP);
}

void peer_membership_drop(struct peer *peer)
{
	membership_leave(peer);
}

const char *peer_group_name(const struct peer *peer)
{
	if (peer->group)
		return peer->group->name;
	if (peer->membership)
		return peer->membership->name;
	return NULL;
}
