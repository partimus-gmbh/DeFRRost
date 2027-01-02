// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The copies of received IP prefix routes in the VPN table, see
 * bgp_evpn_vpn_table.h.
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "linklist.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_evpn_hold.h"
#include "bgpd/bgp_evpn_mh.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_evpn_vpn_copy.h"
#include "bgpd/bgp_evpn_vpn_table.h"
#include "bgpd/bgp_evpn_vrf_import.h"
#include "bgpd/bgp_leak_hold.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_rd.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"

struct bgp_path_info *evpn_vpn_copy_route(const struct bgp_path_info *copy)
{
	const struct bgp_copy_link *link = copy->extra->evpn->projection;

	return link->record ? link->record->source : NULL;
}

/* The copy of route, the one that waits for its reap too. */
static struct bgp_path_info *vpn_copy_of(const struct bgp_path_info *route,
					 enum evpn_vrf_copy_state *state)
{
	const struct bgp_copy_link *link = bgp_copy_first(route, BGP_COPY_VPN_PROJECTION);

	if (!link)
		*state = EVPN_VRF_COPY_ABSENT;
	else if (CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
		*state = EVPN_VRF_COPY_REMOVED;
	else
		*state = EVPN_VRF_COPY_LIVE;
	return link ? link->copy : NULL;
}

struct bgp_path_info *evpn_vpn_copy_of(const struct bgp_path_info *route)
{
	enum evpn_vrf_copy_state state;
	struct bgp_path_info *copy = vpn_copy_of(route, &state);

	return state == EVPN_VRF_COPY_LIVE ? copy : NULL;
}

/* The VPN table for the prefixes of evp, with its family, NULL if there is none. */
static struct bgp_table *vpn_table_of(const struct prefix_evpn *evp, afi_t *afi)
{
	struct bgp *bgp_vpn = bgp_get_default();

	*afi = is_evpn_prefix_ipaddr_v4(evp) ? AFI_IP : AFI_IP6;
	if (!bgp_vpn || CHECK_FLAG(bgp_vpn->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return NULL;
	return bgp_vpn->rib[*afi][SAFI_MPLS_VPN];
}

/* evpn_vpn_copy_wanted() for route as it is, with what bgpd is told beside it. */
static bool vpn_copy_wanted(const struct bgp_path_info *route)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(route->net);
	struct evpn_vpn_copy_facts facts = {
		.received = route->type == ZEBRA_ROUTE_BGP && route->sub_type == BGP_ROUTE_NORMAL,
		.valid = CHECK_FLAG(route->flags, BGP_PATH_VALID),
		.removed = CHECK_FLAG(route->flags, BGP_PATH_REMOVED),
		.vpn_form = bgp_evpn_type5_route_is_vpn(evp, route),
		.route_target = evpn_attr_has_route_target(route->attr),
	};
	struct bgp_table *table;
	afi_t afi;

	/* the importers are many: they are asked only where they decide */
	if (!facts.vpn_form)
		return false;
	table = vpn_table_of(evp, &afi);
	facts.table = !!table;
	facts.keeps_all = table && CHECK_FLAG(table->bgp->af_flags[afi][SAFI_MPLS_VPN],
					      BGP_VPNVX_RETAIN_ROUTE_TARGET_ALL);
	facts.imported = table && facts.route_target && !facts.keeps_all &&
			 !vpn_leak_to_vrf_no_retain_filter_check(table->bgp, route->attr, afi);
	return evpn_vpn_copy_wanted(&facts);
}

/* What a VPN route does not carry: how EVPN encapsulates, and the EVPN communities. */
static bool vpn_copy_community(uint8_t *val, uint8_t size, void *arg)
{
	switch (val[0]) {
	case ECOMMUNITY_ENCODE_OPAQUE:
	case ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS:
		return val[1] != ECOMMUNITY_OPAQUE_SUBTYPE_ENCAP;
	case ECOMMUNITY_ENCODE_EVPN:
		return false;
	}
	return true;
}

/*
 * The attribute of the copy of route, the caller's reference. It is interned
 * before anyone compares it: the filter builds a new list of communities, which
 * is the same as the one in place by content only.
 */
static struct attr *vpn_copy_attr(const struct bgp_path_info *route)
{
	struct ecommunity *ecom;
	struct attr attr;

	bgp_attr_dup_into(&attr, route->attr);
	ecom = ecommunity_filter(bgp_attr_get_ecommunity(&attr), vpn_copy_community, NULL);
	bgp_attr_set_ecommunity(&attr, ecom);
	attr.encap_tunneltype = BGP_ENCAP_TYPE_RESERVED;
	bgp_attr_set_rmac(&attr, &(struct ethaddr){ 0 });
	return bgp_attr_intern(&attr);
}

static bool vpn_copy_same(const struct bgp_path_info *copy, const struct bgp_path_info *route,
			  const struct attr *attr)
{
	return copy->attr == attr && evpn_copy_labels_same(copy, route);
}

/* A new copy of route, which takes attr over. */
static struct bgp_path_info *vpn_copy_make(struct bgp_path_info *route, struct attr *attr)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(route->net);
	struct bgp_path_info *copy;
	struct bgp_dest *dest;
	struct prefix p = {};
	afi_t afi;
	struct bgp_table *table = vpn_table_of(evp, &afi);

	ip_prefix_from_evpn_prefix(evp, &p);
	dest = bgp_afi_node_get(table, afi, SAFI_MPLS_VPN, &p, bgp_dest_rd(route->net));
	copy = info_make(route->type, BGP_ROUTE_IMPORTED, 0, route->peer, attr, dest);
	bgp_path_info_flags_init(copy, BGP_PATH_VALID);
	bgp_copy_link(bgp_path_info_projection_new(copy), copy, route, BGP_COPY_VPN_PROJECTION);
	if (BGP_PATH_INFO_NUM_LABELS(route))
		bgp_path_info_labels_init(copy, route->extra->labels);
	bgp_path_info_add(dest, copy);
	/* the copy holds its destination */
	bgp_dest_unlock_node(dest);
	return copy;
}

static void vpn_copy_write(struct bgp_path_info *route)
{
	enum evpn_vrf_copy_action action;
	enum evpn_vrf_copy_state state;
	struct bgp_path_info *copy = vpn_copy_of(route, &state);
	struct attr *attr = vpn_copy_attr(route);
	struct bgp_table *table;
	struct bgp_dest *dest;

	action = evpn_vrf_copy_action(state, true, copy && vpn_copy_same(copy, route, attr));
	if (action == EVPN_VRF_COPY_NOTHING) {
		bgp_attr_unintern(&attr);
		return;
	}
	if (action == EVPN_VRF_COPY_MAKE) {
		copy = vpn_copy_make(route, attr);
	} else {
		if (action == EVPN_VRF_COPY_RESTORE)
			bgp_path_info_restore(copy->net, copy);
		bgp_path_attr_set(copy->net, copy, attr, BGP_PATH_ATTR_SET_ROUTE);
		evpn_copy_labels_set(copy->net, copy, route);
	}
	dest = copy->net;
	table = bgp_dest_table(dest);
	bgp_process(table->bgp, dest, copy, table->afi, table->safi);
	vpn_leak_to_vrf_update(table->bgp, copy, (struct prefix_rd *)bgp_dest_rd(dest), copy->peer);
}

/* Nothing is asked of the route: it can be another one by now, or none. */
static void vpn_copy_end(struct bgp_path_info *route)
{
	enum evpn_vrf_copy_state state;
	struct bgp_path_info *copy = vpn_copy_of(route, &state);
	const struct bgp_table *table;

	if (evpn_vrf_copy_action(state, false, false) != EVPN_VRF_COPY_REMOVE)
		return;
	table = bgp_dest_table(copy->net);
	vpn_leak_to_vrf_withdraw(copy);
	bgp_rib_remove(copy->net, copy, copy->peer, table->afi, table->safi);
}

void evpn_vpn_copy_settle(struct bgp_path_info *route, enum evpn_import_op op)
{
	if (op == EVPN_IMPORT_UPDATE && vpn_copy_wanted(route))
		vpn_copy_write(route);
	else
		vpn_copy_end(route);
}

/* route can have a copy in a family of the walk. */
static bool vpn_copy_concerned(struct bgp_path_info *route, const void *event)
{
	const struct prefix_evpn *evp = (const struct prefix_evpn *)bgp_dest_get_prefix(route->net);
	const afi_t afi = is_evpn_prefix_ipaddr_v4(evp) ? AFI_IP : AFI_IP6;
	const uint32_t *families = event;

	return CHECK_FLAG(*families, 1U << afi) && bgp_evpn_type5_route_is_vpn(evp, route);
}

void evpn_vpn_copies_walk(uint32_t families)
{
	const struct evpn_import_scope vpn_table = { .kind = EVPN_IMPORT_VPN_TABLE };
	const struct evpn_import_routes routes = {
		.types = EVPN_IMPORT_TYPE(BGP_EVPN_IP_PREFIX_ROUTE),
		.concerns = vpn_copy_concerned,
		.event = &families,
	};
	struct listnode *node;
	struct bgp *bgp;

	/* without a VPN table there is no copy, and the one that comes asks for its own walk */
	if (!families || !bgp_get_default())
		return;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp))
		bgp_evpn_import_walk(bgp, EVPN_IMPORT_UPDATE, vpn_table, &routes);
}

void evpn_vpn_copy_route_reap(struct bgp_path_info *route)
{
	struct bgp_copy_link *link;

	while ((link = bgp_copy_first(route, BGP_COPY_VPN_PROJECTION)))
		bgp_copy_unlink(link);
}

bool evpn_vpn_copy_in_place(const struct bgp_path_info *copy, const struct bgp_path_info *route)
{
	const struct prefix_evpn *evp;
	struct bgp_table *table;
	struct prefix p = {};
	afi_t afi;

	if (!copy->net || !route->net || !bgp_dest_rd(copy->net) || !bgp_dest_rd(route->net))
		return false;
	evp = (const struct prefix_evpn *)bgp_dest_get_prefix(route->net);
	if (evp->prefix.route_type != BGP_EVPN_IP_PREFIX_ROUTE)
		return false;
	ip_prefix_from_evpn_prefix(evp, &p);
	afi = family2afi(p.family);
	table = bgp_dest_table(copy->net);
	return table->bgp && table->bgp->inst_type == BGP_INSTANCE_TYPE_DEFAULT &&
	       table->afi == afi && table->safi == SAFI_MPLS_VPN &&
	       prefix_same(bgp_dest_get_prefix(copy->net), &p) &&
	       !memcmp(bgp_dest_rd(copy->net)->val, bgp_dest_rd(route->net)->val,
		       sizeof(bgp_dest_rd(route->net)->val));
}

static void vpn_copy_compare(const struct bgp_path_info *route, struct evpn_vpn_copy_counts *counts)
{
	const bool wanted = vpn_copy_wanted(route);
	enum evpn_vrf_copy_state state;
	const struct bgp_path_info *copy = vpn_copy_of(route, &state);
	struct attr *attr;

	if (state != EVPN_VRF_COPY_LIVE) {
		counts->missing += wanted;
		return;
	}
	if (!wanted) {
		counts->not_due++;
		return;
	}
	attr = vpn_copy_attr(route);
	counts->differing += !vpn_copy_same(copy, route, attr);
	bgp_attr_unintern(&attr);
}

void evpn_vpn_copies_compare(struct evpn_vpn_copy_counts *counts)
{
	const struct bgp_path_info *route;
	struct bgp_rib_iter it;
	struct listnode *node;
	struct bgp_table *rib;
	struct bgp_dest *dest;
	struct bgp *bgp;

	memset(counts, 0, sizeof(*counts));
	if (!vpn_leak_settled() || bgp_evpn_held())
		return;
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		rib = bgp->rib[AFI_L2VPN][SAFI_EVPN];
		for (dest = rib ? bgp_rib_first(&it, rib) : NULL; dest; dest = bgp_rib_next(&it))
			for (route = bgp_dest_get_bgp_path_info(dest); route; route = route->next)
				vpn_copy_compare(route, counts);
	}
}
