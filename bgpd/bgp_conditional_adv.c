// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BGP Conditional advertisement
 * Copyright (C) 2020  Samsung R&D Institute India - Bangalore.
 *			Madhurilatha Kuruganti
 */

#include <zebra.h>

#include "bgpd/bgp_conditional_adv.h"
#include "bgpd/bgp_vty.h"

/* rmap permits a path of table (a table of bgp_family_tables_walk()). */
static bool bgp_check_rmap_prefixes_in_bgp_table(struct bgp_table *table, safi_t rib_safi,
						 void *arg)
{
	struct route_map *rmap = arg;
	struct attr dummy_attr = {0};
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_info path = {0};
	struct bgp_path_info_extra path_extra;
	const struct prefix *dest_p;
	route_map_result_t ret;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		dest_p = bgp_dest_get_prefix(dest);
		assert(dest_p);

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			bgp_attr_dup_into(&dummy_attr, pi->attr);

			/* Fill temp path_info */
			prep_for_rmap_apply(&path, &path_extra, dest, pi, pi->peer, NULL,
					    &dummy_attr);

			RESET_FLAG(dummy_attr.rmap_change_flags);

			ret = route_map_apply(rmap, dest_p, &path);
			bgp_attr_flush(&dummy_attr);

			if (ret == RMAP_PERMITMATCH) {
				bgp_dest_unlock_node(dest);
				return true;
			}
		}
	}

	return false;
}

/* The advertisement or withdrawal of the routes an advertise-map permits. */
struct cond_adv_walk {
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	struct update_subgroup *subgrp;
	struct route_map *rmap;
	enum update_type update_type;
	bool addpath_capable;
};

/* The routes of table (a table of bgp_family_tables_walk()) of the walk arg. */
static bool bgp_conditional_adv_table(struct bgp_table *table, safi_t rib_safi, void *arg)
{
	struct cond_adv_walk *walk = arg;
	struct peer *peer = walk->peer;
	afi_t afi = walk->afi;
	safi_t safi = walk->safi;
	struct update_subgroup *subgrp = walk->subgrp;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct bgp_path_info path;
	const struct prefix *dest_p;
	struct attr advmap_attr = {0}, attr = {0};
	struct bgp_path_info_extra path_extra;
	route_map_result_t ret;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		dest_p = bgp_dest_get_prefix(dest);
		assert(dest_p);

		/* a labeled-unicast receiver has a prefix's record in one RIB */
		if (safi == SAFI_LABELED_UNICAST &&
		    bgp_lu_out_owner(peer->bgp, afi, dest_p) != rib_safi)
			continue;

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			bgp_attr_dup_into(&advmap_attr, pi->attr);

			/* Fill temp path_info */
			prep_for_rmap_apply(&path, &path_extra, dest, pi, pi->peer, NULL,
					    &advmap_attr);

			RESET_FLAG(advmap_attr.rmap_change_flags);

			ret = route_map_apply(walk->rmap, dest_p, &path);
			if (ret != RMAP_PERMITMATCH ||
			    !bgp_check_selected(pi, peer, walk->addpath_capable, afi, rib_safi)) {
				bgp_attr_flush(&advmap_attr);
				continue;
			}

			/* Skip route-map checks in
			 * subgroup_announce_check while executing from
			 * the conditional advertise scanner process.
			 * otherwise when route-map is also configured
			 * on same peer, routes in advertise-map may not
			 * be advertised as expected.
			 */
			if (walk->update_type == UPDATE_TYPE_ADVERTISE &&
			    subgroup_announce_check(dest, pi, subgrp, dest_p, &attr, &advmap_attr)) {
				if (!bgp_adj_out_set_subgroup(dest, subgrp,
							      &attr, pi))
					bgp_attr_flush(&attr);
				bgp_attr_extra_discard(&advmap_attr);
			} else {
				/* If default originate is enabled for
				 * the peer, do not send explicit
				 * withdraw. This will prevent deletion
				 * of default route advertised through
				 * default originate.
				 */
				if (CHECK_FLAG(peer->af_flags[afi][safi],
					       PEER_FLAG_DEFAULT_ORIGINATE) &&
				    is_default_prefix(dest_p)) {
					bgp_attr_flush(&advmap_attr);
					break;
				}

				bgp_adj_out_unset_subgroup(dest, subgrp,
							   bgp_addpath_id_for_peer(peer, afi,
										   rib_safi,
										   &pi->tx_addpath));

				bgp_attr_flush(&advmap_attr);
			}
		}
	}
	return false;
}

static void bgp_conditional_adv_routes(struct peer *peer, afi_t afi, safi_t safi,
				       struct route_map *rmap, enum update_type update_type)
{
	struct peer_af *paf;
	struct cond_adv_walk walk = {
		.peer = peer,
		.afi = afi,
		.safi = safi,
		.rmap = rmap,
		.update_type = update_type,
	};

	paf = peer_af_find(peer, afi, safi);
	if (!paf)
		return;

	walk.subgrp = PAF_SUBGRP(paf);
	/* Ignore if subgroup doesn't exist (implies AF is not negotiated) */
	if (!walk.subgrp)
		return;

	walk.subgrp->pscount = 0;
	SET_FLAG(walk.subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING);

	bgp_cond_adv_debug("%s: %s routes to/from %s for %s", __func__,
			   update_type == UPDATE_TYPE_ADVERTISE ? "Advertise" : "Withdraw",
			   peer->host, get_afi_safi_str(afi, safi, false));

	walk.addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	SET_FLAG(walk.subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
	bgp_family_tables_walk(peer->bgp, afi, safi, bgp_conditional_adv_table, &walk);
	UNSET_FLAG(walk.subgrp->sflags, SUBGRP_STATUS_TABLE_REPARSING);
}

/*
 * The routes of the advertise-map of subgrp's peers, after a full
 * announcement of its table: that sends each route in the form of the
 * outbound policy, the routes of a met condition go in the form the
 * conditional advertisement gives them. Every full announcement (a
 * ROUTE-REFRESH, a policy change, a subgroup made or split) ends so, none
 * undoes the advertisement until the next scan. An unmet condition needs
 * nothing here: subgroup_announce_check() keeps those routes out.
 */
void bgp_conditional_adv_subgroup(struct update_subgroup *subgrp)
{
	struct peer *peer = SUBGRP_PEER(subgrp);
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct bgp_filter *filter = &peer->filter[afi][safi];
	struct cond_adv_walk walk = {
		.peer = peer,
		.afi = afi,
		.safi = safi,
		.subgrp = subgrp,
		.update_type = UPDATE_TYPE_ADVERTISE,
	};

	if (filter->advmap.update_type != UPDATE_TYPE_ADVERTISE || !filter->advmap.aname ||
	    !filter->advmap.cname || !route_map_lookup_by_name(filter->advmap.cname))
		return;
	/* the conf peer of the group may hold a map pointer older than the map */
	walk.rmap = route_map_lookup_by_name(filter->advmap.aname);
	if (!walk.rmap)
		return;
	walk.addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);
	bgp_family_tables_walk(peer->bgp, afi, safi, bgp_conditional_adv_table, &walk);
}

/*
 * The conditional advertisement of the family afi/safi of peer, an
 * established configured neighbor: the condition evaluated over the routes
 * of the family, the routes of the advertise-map sent or withdrawn. Where
 * neither the configuration (advmap_config_change) nor the routes
 * (table_changed) changed since the last scan, nothing.
 */
static void bgp_conditional_adv_family(struct peer *peer, afi_t afi, safi_t safi,
				       bool table_changed)
{
	struct bgp *bgp = peer->bgp;
	struct peer_af *paf;
	struct bgp_filter *filter;
	struct update_subgroup *subgrp;
	route_map_result_t ret;

	if (!peer->afc_nego[afi][safi])
		return;

	if (!bgp->rib[afi][bgp_rib_safi(safi)])
		return;

	filter = &peer->filter[afi][safi];

	if (!filter->advmap.aname || !filter->advmap.cname || !filter->advmap.amap ||
	    !filter->advmap.cmap)
		return;

	SET_FLAG(peer->sflags, PEER_STATUS_COND_ADV_PENDING);

	if (!peer->advmap_config_change[afi][safi] && !table_changed)
		return;

	if (BGP_DEBUG(cond_adv, COND_ADV)) {
		if (peer->advmap_table_change)
			zlog_debug("%s: %s - routes changed in BGP table.", __func__, peer->host);
		if (peer->advmap_config_change[afi][safi])
			zlog_debug("%s: %s for %s - advertise/condition map configuration is changed.",
				   __func__, peer->host, get_afi_safi_str(afi, safi, false));
	}

	/* cmap (route-map attached to exist-map or
	 * non-exist-map) map validation
	 */
	ret = bgp_family_tables_walk(bgp, afi, safi, bgp_check_rmap_prefixes_in_bgp_table,
				     filter->advmap.cmap)
		      ? RMAP_PERMITMATCH
		      : RMAP_DENYMATCH;
	bgp_cond_adv_debug("%s: Condition map routes %spresent in BGP table", __func__,
			   ret == RMAP_PERMITMATCH ? "" : "not ");

	/* Derive conditional advertisement status from
	 * condition and return value of condition-map
	 * validation.
	 */
	if (filter->advmap.condition == CONDITION_EXIST)
		filter->advmap.update_type = (ret == RMAP_PERMITMATCH) ? UPDATE_TYPE_ADVERTISE
								       : UPDATE_TYPE_WITHDRAW;
	else
		filter->advmap.update_type = (ret == RMAP_PERMITMATCH) ? UPDATE_TYPE_WITHDRAW
								       : UPDATE_TYPE_ADVERTISE;

	/*
	 * Update condadv update type so
	 * subgroup_announce_check() can properly apply
	 * outbound policy according to advertisement state
	 */
	paf = peer_af_find(peer, afi, safi);
	if (paf && (SUBGRP_PEER(PAF_SUBGRP(paf))->filter[afi][safi].advmap.update_type !=
		    filter->advmap.update_type)) {
		/* Handle change to peer advmap */
		bgp_cond_adv_debug("%s: advmap.update_type changed for peer %s, adjusting update_group.",
				   __func__, peer->host);

		update_group_adjust_peer(paf);
	}

	/*
	 * A change of the configuration: the whole table, which ends with the
	 * routes of the advertise-map (bgp_conditional_adv_subgroup()).
	 */
	if (peer->advmap_config_change[afi][safi]) {
		bgp_cond_adv_debug("%s: Configuration is changed on peer %s for %s, announce the table.",
				   __func__, peer->host, get_afi_safi_str(afi, safi, false));
		peer->advmap_config_change[afi][safi] = false;
		if (paf) {
			update_subgroup_split_peer(paf, NULL);
			subgrp = paf->subgroup;

			if (subgrp && subgrp->update_group) {
				subgroup_announce_table(subgrp);
				return;
			}
		}
	}

	/* Send update as per the conditional advertisement */
	bgp_conditional_adv_routes(peer, afi, safi, filter->advmap.amap,
				   filter->advmap.update_type);
}

/* Handler of conditional advertisement timer event.
 * Each route in the condition-map is evaluated.
 */
static void bgp_conditional_adv_timer(struct event *t)
{
	afi_t afi;
	safi_t safi;
	struct bgp *bgp = NULL;
	struct peer *peer = NULL;
	struct listnode *node, *nnode = NULL;
	bool advmap_table_changed = false;

	bgp = EVENT_ARG(t);
	assert(bgp);

	event_add_timer(bm->master, bgp_conditional_adv_timer, bgp,
			bgp->condition_check_period, &bgp->t_condition_check);

	/* loop through each peer and check if we have peers with
	 * advmap_table_change attribute set, to make sure we send
	 * conditional advertisements properly below.
	 * peer->advmap_table_change is added on incoming BGP UPDATES,
	 * but here it's used for outgoing UPDATES, hence we need to
	 * check if at least one peer got advmap_table_change.
	 */
	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
		if (peer->advmap_table_change) {
			advmap_table_changed = true;
			break;
		}
	}

	/* loop through each peer and advertise or withdraw routes if
	 * advertise-map is configured and prefix(es) in condition-map
	 * does exist(exist-map)/not exist(non-exist-map) in BGP table
	 * based on condition(exist-map or non-exist map)
	 */
	for (ALL_LIST_ELEMENTS(bgp->peer, node, nnode, peer)) {
		if (!peer_is_config_node(peer))
			continue;

		if (!peer_established(peer->connection))
			continue;

		FOREACH_AFI_SAFI (afi, safi)
			bgp_conditional_adv_family(peer, afi, safi, advmap_table_changed);
		peer->advmap_table_change = false;
	}
}

/*
 * A change of the advertise-map or the condition of the family afi/safi
 * of peer, or of one of their route-maps, acts now, with the outbound
 * policy it goes out with (bgp_peer_out_redo()): the scan of the family.
 * The period of the scanner stays for the routes the condition reads,
 * which change without a change of the configuration.
 */
void bgp_conditional_adv_config_changed(struct peer *peer, afi_t afi, safi_t safi)
{
	if (!peer_is_config_node(peer) || !peer_established(peer->connection))
		return;
	bgp_conditional_adv_family(peer, afi, safi, false);
}

/*
 * The count of advertise-maps of bgp and its scanner, derived from what is
 * configured: every neighbor family of the instance that holds an
 * advertise-map counts once. The scanner runs while the count is not 0. The
 * paths that change an advertise-map (set, unset, a member taking its
 * group's, a neighbor that goes) call this after the change; none of them
 * counts up or down, so none can skip a step. They call it when a neighbor
 * family gains or loses its advertise-map, which keeps the walk off the
 * paths that change nothing here. The conf of a peer-group is no
 * neighbor (the scanner walks bgp->peer) and is not counted. An instance
 * that is being deleted has no scanner.
 */
void bgp_conditional_adv_recount(struct bgp *bgp)
{
	struct listnode *node;
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	uint32_t count = 0;

	if (!CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer)) {
			if (!peer_is_config_node(peer))
				continue;
			FOREACH_AFI_SAFI (afi, safi)
				if (peer->filter[afi][safi].advmap.aname)
					count++;
		}

	bgp->condition_filter_count = count;
	bgp_cond_adv_debug("%s: condition_filter_count %u", __func__, count);

	if (!count) {
		if (event_is_scheduled(bgp->t_condition_check))
			event_cancel(&bgp->t_condition_check);
		return;
	}

	/* Register for conditional routes polling timer */
	if (!event_is_scheduled(bgp->t_condition_check))
		event_add_timer(bm->master, bgp_conditional_adv_timer, bgp, 0,
				&bgp->t_condition_check);
}

void bgp_conditional_adv_period_set(struct bgp *bgp, uint32_t period)
{
	/* Re-applying the same period must not delay the next scan. */
	if (bgp->condition_check_period == period)
		return;

	bgp->condition_check_period = period;

	/*
	 * The scanner picks up the configured period only when it re-arms
	 * itself, so restart it here or the new period would not apply until
	 * the previously armed interval expires.
	 */
	if (event_is_scheduled(bgp->t_condition_check)) {
		event_cancel(&bgp->t_condition_check);
		event_add_timer(bm->master, bgp_conditional_adv_timer, bgp,
				bgp->condition_check_period, &bgp->t_condition_check);
	}
}

static void peer_advertise_map_filter_update(struct peer *peer, afi_t afi,
					     safi_t safi, const char *amap_name,
					     struct route_map *amap,
					     const char *cmap_name,
					     struct route_map *cmap,
					     bool condition, bool set)
{
	struct bgp_filter *filter;
	bool filter_exists = false;

	filter = &peer->filter[afi][safi];

	/* advertise-map is already configured. */
	if (filter->advmap.aname)
		filter_exists = true;

	/*
	 * Both names also without an advertise-map: the removal on a member
	 * whose group has none leaves the member's condition name alone.
	 */
	XFREE(MTYPE_BGP_FILTER_NAME, filter->advmap.aname);
	XFREE(MTYPE_BGP_FILTER_NAME, filter->advmap.cname);

	route_map_counter_decrement(filter->advmap.amap);

	/* Removed advertise-map configuration */
	if (!set) {
		memset(&filter->advmap, 0, sizeof(filter->advmap));

		/* The last advertise-map removed cancels the scanner. */
		if (filter_exists)
			bgp_conditional_adv_recount(peer->bgp);

		/* Process peer route updates. */
		peer_on_policy_change(peer, afi, safi, 1);

		return;
	}

	/* Update filter data with newly configured values. */
	filter->advmap.aname = XSTRDUP(MTYPE_BGP_FILTER_NAME, amap_name);
	filter->advmap.cname = XSTRDUP(MTYPE_BGP_FILTER_NAME, cmap_name);
	filter->advmap.amap = amap;
	filter->advmap.cmap = cmap;
	filter->advmap.condition = condition;
	route_map_counter_increment(filter->advmap.amap);
	peer->advmap_config_change[afi][safi] = true;

	/* The first advertise-map starts the scanner. */
	if (!filter_exists) {
		filter->advmap.update_type = UPDATE_TYPE_ADVERTISE;
		bgp_conditional_adv_recount(peer->bgp);
	}

	/* Process peer route updates. */
	peer_on_policy_change(peer, afi, safi, 1);
}

/* Set advertise-map to the peer. */
int peer_advertise_map_set(struct peer *peer, afi_t afi, safi_t safi,
			   const char *advertise_name,
			   struct route_map *advertise_map,
			   const char *condition_name,
			   struct route_map *condition_map, bool condition)
{
	struct peer *member;
	struct listnode *node, *nnode;

	/* Set configuration on peer. */
	peer_advertise_map_filter_update(peer, afi, safi, advertise_name,
					 advertise_map, condition_name,
					 condition_map, condition, true);

	/* Check if handling a regular peer & Skip peer-group mechanics. */
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		/* Set override-flag and process peer route updates. */
		SET_FLAG(peer->filter_override[afi][safi][RMAP_OUT],
			 PEER_FT_ADVERTISE_MAP);
		return 0;
	}

	/*
	 * Set configuration on all peer-group members, unless they are
	 * explicitly overriding peer-group configuration.
	 */
	for (ALL_LIST_ELEMENTS(peer->group->peer, node, nnode, member)) {
		/* Skip peers with overridden configuration. */
		if (CHECK_FLAG(member->filter_override[afi][safi][RMAP_OUT],
			       PEER_FT_ADVERTISE_MAP))
			continue;

		/* Set configuration on peer-group member. */
		peer_advertise_map_filter_update(
			member, afi, safi, advertise_name, advertise_map,
			condition_name, condition_map, condition, true);
	}

	return 0;
}

/* Unset advertise-map from the peer. */
int peer_advertise_map_unset(struct peer *peer, afi_t afi, safi_t safi,
			     const char *advertise_name,
			     struct route_map *advertise_map,
			     const char *condition_name,
			     struct route_map *condition_map, bool condition)
{
	struct peer *member;
	struct listnode *node, *nnode;

	/* advertise-map is not configured */
	if (!peer->filter[afi][safi].advmap.aname)
		return 0;

	/* Unset override-flag unconditionally. */
	UNSET_FLAG(peer->filter_override[afi][safi][RMAP_OUT],
		   PEER_FT_ADVERTISE_MAP);

	/*
	 * A member takes its group's whole condition: the advertise-map, the
	 * condition map and the condition, or none when the group has none.
	 */
	if (peer_group_active(peer)) {
		struct bgp_filter *gfilter = &peer->group->conf->filter[afi][safi];

		if (gfilter->advmap.aname)
			peer_advertise_map_filter_update(peer, afi, safi, gfilter->advmap.aname,
							 gfilter->advmap.amap,
							 gfilter->advmap.cname,
							 gfilter->advmap.cmap,
							 gfilter->advmap.condition, true);
		else
			peer_advertise_map_filter_update(peer, afi, safi, NULL, NULL, NULL, NULL,
							 CONDITION_EXIST, false);
	} else
		peer_advertise_map_filter_update(
			peer, afi, safi, advertise_name, advertise_map,
			condition_name, condition_map, condition, false);

	/* Check if handling a regular peer and skip peer-group mechanics. */
	if (!CHECK_FLAG(peer->sflags, PEER_STATUS_GROUP)) {
		/* Process peer route updates. */
		bgp_cond_adv_debug("%s: Send normal update to %s for %s",
				   __func__, peer->host,
				   get_afi_safi_str(afi, safi, false));

		return 0;
	}

	/*
	 * Remove configuration on all peer-group members, unless they are
	 * explicitly overriding peer-group configuration.
	 */
	for (ALL_LIST_ELEMENTS(peer->group->peer, node, nnode, member)) {
		/* Skip peers with overridden configuration. */
		if (CHECK_FLAG(member->filter_override[afi][safi][RMAP_OUT],
			       PEER_FT_ADVERTISE_MAP))
			continue;
		/* Remove configuration on peer-group member. */
		peer_advertise_map_filter_update(
			member, afi, safi, advertise_name, advertise_map,
			condition_name, condition_map, condition, false);

		/* Process peer route updates. */
		bgp_cond_adv_debug("%s: Send normal update to %s for %s ",
				   __func__, member->host,
				   get_afi_safi_str(afi, safi, false));
	}

	return 0;
}
