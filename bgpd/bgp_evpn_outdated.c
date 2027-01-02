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
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_mobility.h"
#include "bgpd/bgp_evpn_outdated.h"
#include "bgpd/bgp_evpn_private.h"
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

/* The selection takes pi for want of another path alone (RFC 9494, UPA). */
static bool outdated_last_choice(const struct bgp_path_info *pi)
{
	struct community *com = bgp_attr_get_community(pi->attr);

	return CHECK_FLAG(pi->flags, BGP_PATH_UPA) ||
	       (com && community_include(com, COMMUNITY_LLGR_STALE));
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

static bool outdated_is_own(const struct bgp_path_info *pi)
{
	return pi->type == ZEBRA_ROUTE_BGP && pi->sub_type == BGP_ROUTE_STATIC;
}

/* What MAC Mobility says of pi */
static struct bgp_evpn_mobility_path outdated_path(const struct bgp *bgp, struct bgp_path_info *pi)
{
	const struct prefix_evpn *evp;

	/* the selection cannot take it */
	if (BGP_PATH_HOLDDOWN(pi) || bgp_path_peer_down(bgp, pi))
		return (struct bgp_evpn_mobility_path){};
	if (outdated_last_choice(pi))
		return (struct bgp_evpn_mobility_path){ .last_choice = true };
	if (pi->sub_type != BGP_ROUTE_IMPORTED)
		return (struct bgp_evpn_mobility_path){};
	evp = outdated_source(pi);
	if (!evp)
		return (struct bgp_evpn_mobility_path){};
	return outdated_said(&evp->prefix.macip_addr.mac, pi->attr);
}

/*
 * The instance pi came to first: the tenant that imported the EVPN route it is a
 * copy of, else the one that has the path itself. Leaks follow behind it.
 */
static const struct bgp *outdated_tenant(const struct bgp_path_info *pi)
{
	const struct bgp_path_info *parent;

	while (pi->extra && pi->extra->vrfleak && (parent = pi->extra->vrfleak->parent) &&
	       !is_pi_family_evpn(parent))
		pi = parent;
	return bgp_dest_table(pi->net)->bgp;
}

/* It takes part: judged itself, or out beside an own route */
static bool outdated_asked(const struct bgp_evpn_mobility_path *path)
{
	return path->judged || path->last_choice;
}

/*
 * The route of this node's own host with the address of dest in a bridge domain
 * of tenant. It is judged where it is what this node announces: the selection of
 * the address took it, and the bridge domain has an RD (bgp_evpn_own_settle()).
 * One that is beaten, waits for the end of a graceful restart or stands for a
 * peer's host on a segment (proxy) says nothing. Not judged: there is none.
 */
static struct bgp_evpn_mobility_path outdated_own(const struct bgp *tenant,
						  const struct bgp_dest *dest)
{
	struct bgp_evpn_mobility_path path = {};
	const struct prefix *p = bgp_dest_get_prefix(dest);
	const struct bgp_path_info *pi;
	struct ethaddr no_mac = {};
	struct prefix_evpn evp;
	struct bgp_dest *host;
	struct evpn_bd *vpn;
	struct listnode *node;
	struct ipaddr ip = {};

	if (!tenant->l2vnis)
		return path;
	if (p->family == AF_INET) {
		SET_IPADDR_V4(&ip);
		ip.ipaddr_v4 = p->u.prefix4;
	} else {
		SET_IPADDR_V6(&ip);
		ip.ipaddr_v6 = p->u.prefix6;
	}
	for (ALL_LIST_ELEMENTS_RO(tenant->l2vnis, node, vpn)) {
		if (!evpn_bd_held_rd(vpn))
			continue;
		build_evpn_type2_prefix(&evp, vpn->eth_tag, &no_mac, &ip);
		host = evpn_bd_node_lookup(vpn, &evp, NULL);
		if (!host)
			continue;
		pi = CHECK_FLAG(host->flags, BGP_NODE_SELECT_DEFER) ? NULL
								    : bgp_dest_selected(host);
		if (pi && outdated_is_own(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) &&
		    !bgp_evpn_attr_is_proxy(pi->attr))
			path = outdated_said(evpn_type2_path_info_get_mac(pi), pi->attr);
		bgp_dest_unlock_node(host);
		if (path.judged)
			break;
	}
	return path;
}

/* The paths of a destination as they are judged, each with the tenant it came by */
struct outdated_paths {
	size_t n;
	struct bgp_evpn_mobility_path *paths;
	const struct bgp **tenants;
	/* one place more, for the own route */
	struct bgp_evpn_mobility_path *turn;
};

/* The numbers are of one tenant's addresses: each tenant is judged by itself. */
static void outdated_judge(const struct bgp_dest *dest, struct outdated_paths *of)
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
			if (of->tenants[i] != tenant)
				of->turn[i] = (struct bgp_evpn_mobility_path){};
		}
		of->turn[of->n] = outdated_own(tenant, dest);
		of->turn[of->n].own = true;
		bgp_evpn_mobility_judge(of->turn, of->n + 1);
		for (size_t i = 0; i < of->n; i++)
			if (of->tenants[i] == tenant)
				of->paths[i].outdated = of->turn[i].outdated;
	}
}

/*
 * There is something to judge: a mark of before, two routes with different
 * numbers, or an own route beside a path. The address of a host is a whole one.
 */
static bool outdated_asks(const struct bgp *bgp, struct bgp_dest *dest)
{
	const struct bgp *tenant, *asked = NULL;
	struct bgp_evpn_mobility_path path, first = {};
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_path_info *pi;

	if (p->prefixlen != prefix_blen(p) * 8)
		return false;
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (bgp_evpn_outdated(pi))
			return true;
		path = outdated_path(bgp, pi);
		if (!outdated_asked(&path))
			continue;
		tenant = outdated_tenant(pi);
		if (tenant != asked && outdated_own(tenant, dest).judged)
			return true;
		asked = tenant;
		if (!path.judged)
			continue;
		if (!first.judged)
			first = path;
		else if (path.number != first.number || path.is_static != first.is_static)
			return true;
	}
	return false;
}

/*
 * Judges the paths of dest as they are now. True: one has another mark than the
 * answer. set, which can be NULL, is called for each of those.
 */
static bool outdated_settle(struct bgp *bgp, struct bgp_dest *dest, safi_t safi,
			    void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					bool outdated))
{
	struct bgp_evpn_mobility_path few[BGP_PATH_WALK_FEW], few_turn[BGP_PATH_WALK_FEW + 1];
	const struct bgp *few_tenants[BGP_PATH_WALK_FEW];
	struct outdated_paths of = { .paths = few, .tenants = few_tenants, .turn = few_turn };
	struct bgp_path_info *pi;
	struct bgp_path_walk walk;
	bool differs = false;

	if ((safi != SAFI_UNICAST && safi != SAFI_MPLS_VPN) || !outdated_asks(bgp, dest))
		return false;
	bgp_path_walk_start(&walk, dest);
	of.n = walk.count;
	if (of.n > array_size(few)) {
		of.paths = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, of.n * sizeof(*of.paths));
		of.tenants = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, of.n * sizeof(*of.tenants));
		of.turn = XCALLOC(MTYPE_EVPN_MOBILITY_PATHS, (of.n + 1) * sizeof(*of.turn));
	}
	for (size_t i = 0; i < of.n; i++) {
		of.paths[i] = outdated_path(bgp, walk.paths[i]);
		of.tenants[i] = outdated_asked(&of.paths[i]) ? outdated_tenant(walk.paths[i])
							     : NULL;
	}
	outdated_judge(dest, &of);
	/* nothing is reaped on the way: each path of the walk comes, in its order */
	for (size_t i = 0; (pi = bgp_path_walk_next(&walk)); i++) {
		if (CHECK_FLAG(pi->flags, BGP_PATH_REMOVED) ||
		    of.paths[i].outdated == bgp_evpn_outdated(pi))
			continue;
		differs = true;
		if (set)
			set(dest, pi, of.paths[i].outdated);
	}
	bgp_path_walk_end(&walk);
	if (of.paths != few) {
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.paths);
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.tenants);
		XFREE(MTYPE_EVPN_MOBILITY_PATHS, of.turn);
	}
	return differs;
}

void bgp_evpn_outdated_mark(struct bgp *bgp, struct bgp_dest *dest, safi_t safi,
			    void (*set)(struct bgp_dest *dest, struct bgp_path_info *pi,
					bool outdated))
{
	outdated_settle(bgp, dest, safi, set);
}

/* dest is selected again if that changes a mark */
static void outdated_dest_ask(struct bgp_dest *dest)
{
	const struct bgp_table *table = bgp_dest_table(dest);

	if (outdated_settle(table->bgp, dest, table->safi, NULL))
		bgp_process(table->bgp, dest, NULL, table->afi, table->safi);
}

/*
 * The destinations of the copies of pi, and of theirs. The copies of one path are a
 * tree: each has one source, and what a VRF imported is not exported again. The
 * other paths beside a copy are of other sources and are not asked for: two VRFs
 * that import from each other have their paths side by side in both.
 */
static void outdated_copies_ask(const struct bgp_path_info *pi)
{
	struct bgp_copy_link *link;

	if (!pi->copies)
		return;
	frr_each (bgp_copy_links, &pi->copies->links, link) {
		if (link->kind != BGP_COPY_VPN_EXPORT && link->kind != BGP_COPY_VRF_IMPORT)
			continue;
		outdated_dest_ask(link->copy->net);
		outdated_copies_ask(link->copy);
	}
}

void bgp_evpn_outdated_host_changed(const struct bgp *tenant, const struct prefix_evpn *evp)
{
	struct prefix p = {};
	struct bgp_path_info *pi;
	struct bgp_dest *dest;
	afi_t afi;

	if (!tenant || CHECK_FLAG(tenant->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;
	ip_prefix_from_evpn_prefix(evp, &p);
	afi = family2afi(p.family);
	dest = tenant->rib[afi][SAFI_UNICAST] ? bgp_node_lookup(tenant->rib[afi][SAFI_UNICAST], &p)
					      : NULL;
	if (!dest)
		return;
	/* a peer's route that comes or goes brings its copy, and that a selection */
	outdated_dest_ask(dest);
	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		outdated_copies_ask(pi);
	bgp_dest_unlock_node(dest);
}

void bgp_evpn_outdated_domain_changed(const struct bgp *tenant, const struct evpn_bd *vpn)
{
	const struct bgp_path_info *pi;
	struct bgp_dest *dest;

	for (dest = bgp_table_top(vpn->ip_table); dest; dest = bgp_route_next(dest)) {
		pi = bgp_dest_selected(dest);
		if (pi && outdated_is_own(pi))
			bgp_evpn_outdated_host_changed(tenant, (const struct prefix_evpn *)
								       bgp_dest_get_prefix(dest));
	}
}

bool bgp_evpn_outdated(const struct bgp_path_info *pi)
{
	return CHECK_FLAG(pi->flags, BGP_PATH_EVPN_OUTDATED);
}
