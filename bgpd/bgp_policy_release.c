// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The release step of bgpd, see bgp_policy_release.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_release.h"
#include "zclient.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_commit_hold.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_policy_acts.h"
#include "bgpd/bgp_policy_release.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_trace.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_zebra.h"

/* a step ran since the last walk of the update groups */
static bool groups_wait;

static unsigned int list_due_at(enum bgp_policy_place place, const struct policy_object *list)
{
	const struct bgp_policy_binding binding = { .place = place, .object = list };

	return bgp_policy_due(&binding, 1);
}

static unsigned int chain_due_at(enum bgp_policy_place place, const struct policy_chain *chain)
{
	const struct bgp_policy_binding binding = { .place = place, .chain = chain };

	return bgp_policy_due(&binding, 1);
}

/*
 * What the neighbor itself needs in a wire family, by the settings that are about
 * it, in whatever slot they are. Its bindings on the way out are those of its
 * update group.
 */
static void step_neighbor(struct peer *peer, afi_t afi, safi_t safi)
{
	const struct bgp_filter *filter = &peer->filter[afi][safi];
	const struct bgp_policy_binding bindings[] = {
		{ BGP_PLACE_IN_MAP, .chain = filter->map[RMAP_IN].chain },
		{ BGP_PLACE_IN_PREFIX_LIST, bgp_plist_object(&filter->plist[FILTER_IN]) },
		{ BGP_PLACE_IN_ACCESS_LIST, bgp_dlist_object(&filter->dlist[FILTER_IN]) },
		{ BGP_PLACE_IN_AS_PATH_LIST, bgp_aslist_object(&filter->aslist[FILTER_IN]) },
		{ BGP_PLACE_ALLOW_OWN_AS, .chain = bgp_peer_own_as_policy(peer, afi, safi)->chain },
		{ BGP_PLACE_ADVERTISE, .chain = filter->advmap.amap.chain },
		{ BGP_PLACE_CONDITION, .chain = filter->advmap.cmap.chain },
	};
	unsigned int due = bgp_policy_due(bindings, array_size(bindings));
	unsigned int causes = 0;

	/* before the walk of the groups, which announces to the ones of now */
	update_group_policies_changed(peer, afi, safi);

	if (due & BGP_ACT_REPLAY)
		causes |= BGP_IN_CAUSE_REPLAY;
	if (due & BGP_ACT_FILTER)
		causes |= BGP_IN_CAUSE_FILTER;
	if (causes)
		bgp_peer_in_replay(peer, afi, safi, causes);

	/*
	 * A change of one of the two policies is one of the family's conditional
	 * configuration, for the scanner. The conditional advertisement is sent
	 * again at once, as the other outbound bindings.
	 */
	if (due & BGP_ACT_CONDITION) {
		peer->advmap_config_change[afi][safi] = true;
		bgp_peer_out_redo(peer, afi, safi, false);
	}
}

/*
 * The networks of a VPN, ENCAP or EVPN family sit one level down, in a table
 * per RD in an RD root, each holds its own RD for bgp_static_update().
 */
static void step_networks(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_static *network;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;

	for (dest = bgp_rib_first(&it, bgp->static_routes[afi][safi]); dest;
	     dest = bgp_rib_next(&it)) {
		network = bgp_dest_get_bgp_static_info(dest);
		if (network && !network->backdoor &&
		    chain_due_at(BGP_PLACE_NETWORK, network->rmap.chain))
			bgp_static_update(bgp, bgp_dest_get_prefix(dest), network, afi, safi);
	}
}

static void step_aggregates(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct bgp_aggregate *aggregate;
	const struct prefix *p;
	struct bgp_dest *dest;
	unsigned int due;

	for (dest = bgp_table_top(bgp->aggregate[afi][safi]); dest; dest = bgp_route_next(dest)) {
		aggregate = bgp_dest_get_bgp_aggregate_info(dest);
		if (!aggregate)
			continue;
		p = bgp_dest_get_prefix(dest);
		due = chain_due_at(BGP_PLACE_AGGREGATE, aggregate->rmap.chain) |
		      chain_due_at(BGP_PLACE_AGGREGATE_SUPPRESS, aggregate->suppress_map.chain);
		if (due & BGP_ACT_SUPPRESS)
			bgp_aggregate_toggle_suppressed(aggregate, bgp, p, afi, safi, false);
		if (due & BGP_ACT_AGGREGATE)
			bgp_aggregate_route(bgp, p, afi, safi, aggregate);
	}
}

/* zebra gets the table once, for the map it goes through and for all distances of the family. */
static void step_table(struct bgp *bgp, afi_t afi, safi_t safi)
{
	unsigned int due = chain_due_at(BGP_PLACE_TABLE_MAP, bgp->table_map[afi][safi].chain);
	struct bgp_distance *distance;
	struct bgp_table *table;
	struct bgp_dest *dest;

	/* made with the first distance of the family */
	table = bgp->distance_table[afi][safi];
	for (dest = table ? bgp_table_top(table) : NULL; dest; dest = bgp_route_next(dest)) {
		distance = bgp_dest_get_bgp_distance_info(dest);
		if (distance)
			due |= list_due_at(BGP_PLACE_DISTANCE,
					   bgp_dlist_object(&distance->access_list));
	}
	if (due & BGP_ACT_TABLE)
		bgp_zebra_announce_table(bgp, afi, safi);
}

static void step_redistributions(struct bgp *bgp, afi_t afi)
{
	struct listnode *node;
	struct bgp_redist *red;
	int type;

	for (type = 0; type < ZEBRA_ROUTE_MAX; type++) {
		if (!bgp->redist[afi][type])
			continue;
		for (ALL_LIST_ELEMENTS_RO(bgp->redist[afi][type], node, red))
			if (chain_due_at(BGP_PLACE_REDISTRIBUTE, red->rmap.chain))
				bgp_redistribute_resend(bgp, afi, type, red->instance);
	}
}

static void step_instance(struct bgp *bgp)
{
	unsigned int type5 = 0;
	struct listnode *node;
	struct peer *peer;
	afi_t afi;
	safi_t safi;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		/* a group has no session */
		if (CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP))
			continue;
		FOREACH_AFI_SAFI (afi, safi)
			step_neighbor(peer, afi, safi);
	}

	FOREACH_AFI_SAFI (afi, safi) {
		step_networks(bgp, afi, safi);
		type5 |= chain_due_at(BGP_PLACE_TYPE5, bgp->adv_cmd_rmap[afi][safi].chain);
		if (!bgp_fibupd_safi(safi))
			continue;
		step_table(bgp, afi, safi);
		step_aggregates(bgp, afi, safi);
	}
	for (afi = AFI_IP; afi < AFI_MAX; afi++)
		step_redistributions(bgp, afi);
	if (type5)
		bgp_evpn_type5_vrf_pass(bgp);
}

static void step_leaks(struct bgp *bgp)
{
	afi_t afi;

	if (bgp->inst_type != BGP_INSTANCE_TYPE_DEFAULT && bgp->inst_type != BGP_INSTANCE_TYPE_VRF)
		return;
	for (afi = 0; afi < AFI_MAX; afi++) {
		if (chain_due_at(BGP_PLACE_VPN_EXPORT,
				 bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_TOVPN].chain))
			vpn_leak_policy_changed(bgp, afi, BGP_VPN_POLICY_DIR_TOVPN);
		if (chain_due_at(BGP_PLACE_VPN_IMPORT,
				 bgp->vpn_policy[afi].rmap[BGP_VPN_POLICY_DIR_FROMVPN].chain))
			vpn_leak_policy_changed(bgp, afi, BGP_VPN_POLICY_DIR_FROMVPN);
	}
}

void bgp_policy_step(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	bgp_commit_hold_scope();

	policy_release_keep();
	groups_wait = true;
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		step_instance(bgp);
	/* the leaks behind what the instances made of their own routes */
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
		step_leaks(bgp);
}

static int group_walkcb(struct update_group *updgrp, void *arg)
{
	afi_t afi = UPDGRP_AFI(updgrp);
	safi_t safi = UPDGRP_SAFI(updgrp);
	/* the group holds what the neighbors in it are bound to */
	const struct peer *conf = UPDGRP_PEER(updgrp);
	const struct bgp_filter *filter = &conf->filter[afi][safi];
	const struct bgp_policy_binding bindings[] = {
		{ BGP_PLACE_OUT_MAP, .chain = filter->map[RMAP_OUT].chain },
		{ BGP_PLACE_OUT_PREFIX_LIST, bgp_plist_object(&filter->plist[FILTER_OUT]) },
		{ BGP_PLACE_OUT_ACCESS_LIST, bgp_dlist_object(&filter->dlist[FILTER_OUT]) },
		{ BGP_PLACE_OUT_AS_PATH_LIST, bgp_aslist_object(&filter->aslist[FILTER_OUT]) },
		{ BGP_PLACE_UNSUPPRESS, .chain = filter->usmap.chain },
		{ BGP_PLACE_DEFAULT_ORIGINATE, .chain = conf->default_rmap[afi][safi].chain },
	};
	unsigned int due = bgp_policy_due_behind(bindings, array_size(bindings));
	struct update_subgroup *subgrp;

	if (!due)
		return UPDWALK_CONTINUE;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (due & BGP_ACT_ANNOUNCE) {
			if (bgp_debug_update(NULL, NULL, updgrp, 0))
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " announcing routes upon a change of its policies",
					   updgrp->id, subgrp->id);
			frrtrace(3, frr_bgp, upd_announce_route_on_policy_change, 0, updgrp->id,
				 subgrp->id);
			subgroup_announce_route(subgrp, false);
		}
		if (due & BGP_ACT_DEFAULT) {
			if (bgp_debug_update(NULL, NULL, updgrp, 0))
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " evaluating the default route upon a change of its policy",
					   updgrp->id, subgrp->id);
			frrtrace(3, frr_bgp, upd_announce_route_on_policy_change, 1, updgrp->id,
				 subgrp->id);
			/* a policy that is gone withdraws the route */
			subgroup_default_originate(subgrp);
		}
	}
	return UPDWALK_CONTINUE;
}

void bgp_policy_groups_walk(void)
{
	struct listnode *node, *nnode;
	struct bgp *bgp;

	/* a step inside the walk is followed by another one */
	while (groups_wait) {
		groups_wait = false;
		for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp))
			update_group_walk(bgp, group_walkcb, NULL);
	}
	policy_release_kept_over();
}
