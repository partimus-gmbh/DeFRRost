// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The immutable flag of received MAC/IP routes in the selection.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_binding.h"
#include "bgpd/bgp_evpn_immutable.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_BINDING_PATHS, "BGP EVPN paths of an address");

/* pi was received with I. This node's own paths carry what it tells others. */
static bool immutable_received(const struct bgp_path_info *pi)
{
	return pi->sub_type == BGP_ROUTE_IMPORTED &&
	       CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_IMMUTABLE);
}

/* The selection can take pi, and not as the last choice alone (RFC 9494). */
static bool immutable_usable(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	struct community *com = bgp_attr_get_community(pi->attr);

	return !BGP_PATH_HOLDDOWN(pi) && !bgp_path_peer_down(bgp, pi) &&
	       !(com && community_include(com, COMMUNITY_LLGR_STALE));
}

/* dest is an address of a bridge domain, not a MAC. */
static bool immutable_is_address(const struct bgp_dest *dest)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(dest);

	return evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE && !is_evpn_prefix_ipaddr_none(evp);
}

/* There is something to judge: a route with I, or a mark that one has left. */
static bool immutable_asks(struct bgp_dest *dest)
{
	const struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (bgp_evpn_immutable_bound(pi) || immutable_received(pi))
			return true;
	return false;
}

void bgp_evpn_immutable_mark(struct bgp *bgp, struct evpn_bd *vpn, struct bgp_dest *dest,
			     void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					 bool bound))
{
	struct bgp_evpn_binding_path few[BGP_PATH_WALK_FEW], *paths = few;
	struct bgp_path_walk walk;
	struct bgp_path_info *pi;
	unsigned int i;

	if (!vpn || !immutable_is_address(dest) || !immutable_asks(dest))
		return;
	bgp_path_walk_start(&walk, dest);
	if (walk.count > array_size(few))
		paths = XCALLOC(MTYPE_EVPN_BINDING_PATHS, walk.count * sizeof(*paths));
	for (i = 0; i < walk.count; i++) {
		pi = walk.paths[i];
		paths[i] = (struct bgp_evpn_binding_path){
			.mac = *evpn_type2_path_info_get_mac(pi),
			.usable = immutable_usable(bgp, pi),
			.immutable = immutable_received(pi),
			/* zebra gives the static flag to the addresses of an IRB set alone */
			.own = pi->sub_type != BGP_ROUTE_IMPORTED &&
			       CHECK_FLAG(bgp_attr_get_evpn_flags(pi->attr), ATTR_EVPN_FLAG_STICKY),
		};
	}
	bgp_evpn_binding_judge(paths, walk.count, !vpn->ignore_immutable);
	/* nothing is reaped on the way: each path of the walk comes, in its order */
	for (i = 0; (pi = bgp_path_walk_next(&walk)); i++) {
		/* one that goes can still have to be told, as what it was */
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    paths[i].bound != bgp_evpn_immutable_bound(pi))
			set(dest, pi, paths[i].bound);
	}
	if (paths != few)
		XFREE(MTYPE_EVPN_BINDING_PATHS, paths);
}

bool bgp_evpn_immutable_bound(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_EVPN_BOUND);
}

int bgp_evpn_immutable_mac_cmp(const struct bgp_path_info *a, const struct bgp_path_info *b)
{
	if (!bgp_evpn_immutable_bound(a) || !bgp_evpn_immutable_bound(b))
		return 0;
	return memcmp(evpn_type2_path_info_get_mac(a), evpn_type2_path_info_get_mac(b), ETH_ALEN);
}

bool bgp_evpn_immutable_told_other(const struct bgp_path_info *pi)
{
	const struct bgp_dest *dest = pi->net;

	return immutable_is_address(dest) && dest->za_told &&
	       dest->za_immutable != bgp_evpn_immutable_bound(pi);
}

void bgp_evpn_immutable_setting_changed(struct bgp *bgp, struct evpn_bd *vpn)
{
	struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
			if (immutable_received(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED))
				break;
		if (pi)
			evpn_route_select_install(bgp, vpn, dest, pi);
	}
}
