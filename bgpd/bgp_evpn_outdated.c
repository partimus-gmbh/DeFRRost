// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The MAC/IP routes of an address that has moved, in the selection of a tenant.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_mobility.h"
#include "bgpd/bgp_evpn_outdated.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_path_walk.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, EVPN_MOBILITY_PATHS, "BGP EVPN routes of an address");

/* The MAC/IP route that pi is a copy of, over all tables between them. NULL: of none. */
static const struct prefix_evpn *outdated_source(struct bgp_path_info *pi)
{
	const struct bgp_path_info *source = bgp_get_imported_bpi_ultimate(pi);
	const struct prefix_evpn *evp;

	if (source == pi || !is_pi_family_evpn(source))
		return NULL;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(source->net);
	return evp->prefix.route_type == BGP_EVPN_MAC_IP_ROUTE ? evp : NULL;
}

/* The selection can take pi, and not as the last choice alone (RFC 9494, UPA). */
static bool outdated_usable(const struct bgp *bgp, const struct bgp_path_info *pi)
{
	struct community *com = bgp_attr_get_community(pi->attr);

	return !BGP_PATH_HOLDDOWN(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_UPA) &&
	       !bgp_path_peer_down(bgp, pi) &&
	       !(com && community_include(com, COMMUNITY_LLGR_STALE));
}

/* What MAC Mobility says of pi */
static struct bgp_evpn_mobility_path outdated_path(const struct bgp *bgp, struct bgp_path_info *pi)
{
	struct bgp_evpn_mobility_path path = {};
	const struct prefix_evpn *evp;
	uint8_t flags;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !outdated_usable(bgp, pi))
		return path;
	flags = bgp_attr_get_evpn_flags(pi->attr);
	evp = outdated_source(pi);
	if (!evp || CHECK_FLAG(flags, ATTR_EVPN_FLAG_DEFAULT_GW))
		return path;
	path.judged = true;
	path.mac = evp->prefix.macip_addr.mac;
	path.esi = *bgp_evpn_attr_get_esi(pi->attr);
	path.number = bgp_attr_get_mm_seqnum(pi->attr);
	path.is_static = CHECK_FLAG(flags, ATTR_EVPN_FLAG_STICKY);
	path.immutable = CHECK_FLAG(flags, ATTR_EVPN_FLAG_IMMUTABLE);
	return path;
}

/* There is something to judge: two routes with different numbers, or a mark of before. */
static bool outdated_asks(const struct bgp *bgp, struct bgp_dest *dest)
{
	struct bgp_evpn_mobility_path path, first = {};
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_outdated(pi))
			return true;
		path = outdated_path(bgp, pi);
		if (!path.judged)
			continue;
		if (!first.judged)
			first = path;
		else if (path.number != first.number || path.is_static != first.is_static)
			return true;
	}
	return false;
}

void bgp_evpn_outdated_mark(struct bgp *bgp, struct bgp_dest *dest, safi_t safi,
			    void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					bool outdated))
{
	struct bgp_evpn_mobility_path few[BGP_PATH_WALK_FEW], *paths = few;
	struct bgp_path_info *pi = bgp_dest_get_bgp_path_info(dest);
	struct bgp_path_walk walk;

	if (safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN)
		return;
	if (!pi || (!pi->next && !bgp_evpn_outdated(pi)) || !outdated_asks(bgp, dest))
		return;
	bgp_path_walk_start(&walk, dest);
	if (walk.count > array_size(few))
		paths = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, walk.count * sizeof(*paths));
	for (unsigned int i = 0; i < walk.count; i++)
		paths[i] = outdated_path(bgp, walk.paths[i]);
	bgp_evpn_mobility_judge(paths, walk.count);
	/* nothing is reaped on the way: each path of the walk comes, in its order */
	for (unsigned int i = 0; (pi = bgp_path_walk_next(&walk)); i++) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    paths[i].outdated != bgp_evpn_outdated(pi))
			set(dest, pi, paths[i].outdated);
	}
	bgp_path_walk_end(&walk);
	if (paths != few)
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, paths);
}

bool bgp_evpn_outdated(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_EVPN_OUTDATED);
}
