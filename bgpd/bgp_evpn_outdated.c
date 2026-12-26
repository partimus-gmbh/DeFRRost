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

/* What the attribute of a MAC/IP route says of its MAC. Not judged: it is a default gateway's */
static struct bgp_evpn_mobility_path outdated_said(const struct ethaddr *mac, struct attr *attr)
{
	uint8_t flags = bgp_attr_get_evpn_flags(attr);

	return (struct bgp_evpn_mobility_path){
		.judged = !CHECK_FLAG(flags, ATTR_EVPN_FLAG_DEFAULT_GW),
		.mac = *mac,
		.esi = *bgp_evpn_attr_get_esi(attr),
		.number = bgp_attr_get_mm_seqnum(attr),
		.is_static = CHECK_FLAG(flags, ATTR_EVPN_FLAG_STICKY),
		.immutable = CHECK_FLAG(flags, ATTR_EVPN_FLAG_IMMUTABLE),
	};
}

/* What MAC Mobility says of pi */
static struct bgp_evpn_mobility_path outdated_path(const struct bgp *bgp, struct bgp_path_info *pi)
{
	const struct prefix_evpn *evp;

	if (pi->sub_type != BGP_ROUTE_IMPORTED || !outdated_usable(bgp, pi))
		return (struct bgp_evpn_mobility_path){};
	evp = outdated_source(pi);
	if (!evp)
		return (struct bgp_evpn_mobility_path){};
	return outdated_said(&evp->prefix.macip_addr.mac, pi->attr);
}

/* The tenant that imported the MAC/IP route pi is a copy of: the first one of a chain of leaks */
static const struct bgp *outdated_tenant(const struct bgp_path_info *pi)
{
	while (!is_pi_family_evpn(pi->extra->vrfleak->parent))
		pi = pi->extra->vrfleak->parent;
	return bgp_dest_table(pi->net)->bgp;
}

/* The paths of a destination as they are judged, each with the tenant it came by */
struct outdated_paths {
	size_t n;
	struct bgp_evpn_mobility_path *paths;
	const struct bgp **tenants;
	struct bgp_evpn_mobility_path *turn;
};

/* The numbers are of one tenant's addresses: each tenant is judged by itself. */
static void outdated_judge(struct outdated_paths *of)
{
	const struct bgp *tenant;
	size_t before;

	for (size_t first = 0; first < of->n; first++) {
		tenant = of->tenants[first];
		for (before = 0; before < first && of->tenants[before] != tenant; before++)
			;
		if (!tenant || before < first)
			continue;
		for (size_t i = 0; i < of->n; i++) {
			of->turn[i] = of->paths[i];
			of->turn[i].judged = of->tenants[i] == tenant;
		}
		bgp_evpn_mobility_judge(of->turn, of->n);
		for (size_t i = 0; i < of->n; i++)
			if (of->tenants[i] == tenant)
				of->paths[i].outdated = of->turn[i].outdated;
	}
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
	struct bgp_evpn_mobility_path few[BGP_PATH_WALK_FEW], few_turn[BGP_PATH_WALK_FEW];
	const struct bgp *few_tenants[BGP_PATH_WALK_FEW];
	struct outdated_paths of = { .paths = few, .tenants = few_tenants, .turn = few_turn };
	struct bgp_path_info *pi;
	struct bgp_path_walk walk;

	if ((safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN) || !outdated_asks(bgp, dest))
		return;
	bgp_path_walk_start(&walk, dest);
	of.n = walk.count;
	if (of.n > array_size(few)) {
		of.paths = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, of.n * sizeof(*of.paths));
		of.tenants = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, of.n * sizeof(*of.tenants));
		of.turn = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, of.n * sizeof(*of.turn));
	}
	for (size_t i = 0; i < of.n; i++) {
		of.paths[i] = outdated_path(bgp, walk.paths[i]);
		of.tenants[i] = of.paths[i].judged ? outdated_tenant(walk.paths[i]) : NULL;
	}
	outdated_judge(&of);
	/* nothing is reaped on the way: each path of the walk comes, in its order */
	for (size_t i = 0; (pi = bgp_path_walk_next(&walk)); i++) {
		if (!CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    of.paths[i].outdated != bgp_evpn_outdated(pi))
			set(dest, pi, of.paths[i].outdated);
	}
	bgp_path_walk_end(&walk);
	if (of.paths != few) {
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.paths);
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.tenants);
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.turn);
	}
}

bool bgp_evpn_outdated(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_EVPN_OUTDATED);
}
