// SPDX-License-Identifier: GPL-2.0-or-later
/**
 * bgp_updgrp_adv.c: BGP update group advertisement and adjacency
 *                   maintenance
 *
 *
 * @copyright Copyright (C) 2014 Cumulus Networks, Inc.
 *
 * @author Avneesh Sachdev <avneesh@sproute.net>
 * @author Rajesh Varadarajan <rajesh@sproute.net>
 * @author Pradosh Mohapatra <pradosh@sproute.net>
 */

#include <zebra.h>

#include "command.h"
#include "memory.h"
#include "prefix.h"
#include "hash.h"
#include "frrevent.h"
#include "queue.h"
#include "routemap.h"
#include "filter.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_debug.h"
#include "bgpd/bgp_route.h"
/* struct bgp_labels */
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_packet.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_updgrp.h"
#include "bgpd/bgp_advertise.h"
#include "bgpd/bgp_addpath.h"
#include "bgpd/bgp_nhc.h"
#include "bgpd/bgp_trace.h"


/********************
 * PRIVATE FUNCTIONS
 ********************/
static int bgp_adj_out_compare(const struct bgp_adj_out *o1,
			       const struct bgp_adj_out *o2)
{
	if (o1->subgroup < o2->subgroup)
		return -1;

	if (o1->subgroup > o2->subgroup)
		return 1;

	if (o1->addpath_tx_id < o2->addpath_tx_id)
		return -1;

	if (o1->addpath_tx_id > o2->addpath_tx_id)
		return 1;

	return 0;
}
RB_GENERATE(bgp_adj_out_rb, bgp_adj_out, adj_entry, bgp_adj_out_compare);

static inline struct bgp_adj_out *adj_lookup(struct bgp_dest *dest,
					     struct update_subgroup *subgrp,
					     uint32_t addpath_tx_id)
{
	struct bgp_adj_out lookup;

	if (!dest || !subgrp)
		return NULL;

	/* update-groups that do not support addpath will pass 0 for
	 * addpath_tx_id. */
	lookup.subgroup = subgrp;
	lookup.addpath_tx_id = addpath_tx_id;

	return RB_FIND(bgp_adj_out_rb, &dest->adj_out, &lookup);
}

/* Whether the neighbor has the route of adj once what is queued is sent. */
void bgp_adj_out_count(struct bgp_adj_out *adj, bool counted)
{
	if (adj->counted == counted)
		return;
	adj->counted = counted;
	if (counted)
		adj->subgroup->pscount++;
	else
		adj->subgroup->pscount--;
}

/*
 * Whether the outbound maximum of the neighbor lets the route of dest go to
 * it. A route it has takes no more room when it changes, it goes only from a
 * neighbor that has more than the maximum.
 */
bool bgp_adj_out_has_room(struct update_subgroup *subgrp, struct bgp_dest *dest,
			  uint32_t addpath_tx_id)
{
	struct peer *peer = SUBGRP_PEER(subgrp);
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	uint32_t max = peer->pmax_out[afi][safi];
	struct bgp_adj_out *adj;

	if (!CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_MAX_PREFIX_OUT) || !max)
		return true;

	adj = adj_lookup(dest, subgrp, addpath_tx_id);
	if (adj && adj->counted)
		return subgrp->pscount <= max;
	return subgrp->pscount < max;
}

static void adj_free(struct bgp_adj_out *adj)
{
	bgp_adj_out_count(adj, false);
	bgp_labels_unintern(&adj->labels);

	TAILQ_REMOVE(&(adj->subgroup->adjq), adj, subgrp_adj_train);
	SUBGRP_DECR_STAT(adj->subgroup, adj_count);

	RB_REMOVE(bgp_adj_out_rb, &adj->dest->adj_out, adj);
	bgp_dest_unlock_node(adj->dest);

	XFREE(MTYPE_BGP_ADJ_OUT, adj);
}

static void
subgrp_announce_addpath_best_selected(struct bgp_dest *dest,
				      struct update_subgroup *subgrp)
{
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct peer *peer = SUBGRP_PEER(subgrp);
	struct bgp_path_info *pi = NULL;
	struct bgp_path_info *best = NULL;
	uint16_t paths_count = 0;
	uint16_t paths_limit = peer->addpath_paths_limit[afi][safi].receive;
	/* the slot of the addpath type and count, the one the setter writes */
	safi_t tx_safi = bgp_cfg_safi(BGP_CFG_ADDPATH_TX, safi);

	best = bgp_dest_selected(dest);

	if (best && subgroup_process_announce_selected(subgrp, best, dest, afi, safi,
						       bgp_addpath_id_for_peer(peer, afi, safi,
									       &best->tx_addpath)))
		paths_count++;

	if (peer->addpath_type[afi][tx_safi] == BGP_ADDPATH_BEST_SELECTED) {
		enum bgp_path_selection_reason reason;
		char pfx_buf[PREFIX2STR_BUFFER] = {};
		int paths_eq = 0;
		struct list *list = list_new();
		uint16_t selected_limit = peer->addpath_best_selected[afi][tx_safi];
		uint16_t selected_count = 0;
		uint16_t remaining = paths_limit ? paths_limit - paths_count : selected_limit;

		/*
		 * Pick the N next best paths excluding the bestpath, counting
		 * only those the announcement takes: a candidate it rejects (a
		 * path withdrawn and waiting for its processing, history, one
		 * the peer's policy denies) takes no place of the N.
		 */
		while (selected_count < selected_limit && selected_count < remaining) {
			struct bgp_path_info *exist = NULL;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
				if (pi == best || listnode_lookup(list, pi))
					continue;

				if (bgp_path_info_cmp(peer->bgp, pi, exist, &paths_eq, NULL, 0,
						      pfx_buf, afi, safi, &reason))
					exist = pi;
			}

			if (!exist)
				break;

			listnode_add(list, exist);

			if (subgroup_process_announce_selected(
				    subgrp, exist, dest, afi, safi,
				    bgp_addpath_id_for_peer(peer, afi, safi, &exist->tx_addpath)))
				selected_count++;
		}

		for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
			if (pi == best || listnode_lookup(list, pi))
				continue;

			subgroup_process_announce_selected(subgrp, NULL, dest, afi, safi,
							   bgp_addpath_id_for_peer(peer, afi, safi,
										   &pi->tx_addpath));
		}

		list_delete(&list);
		return;
	}

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		uint32_t id = bgp_addpath_id_for_peer(peer, afi, safi,
						      &pi->tx_addpath);

		if (pi == best)
			continue;

		/* No Paths-Limit involved */
		if (!paths_limit) {
			subgroup_process_announce_selected(subgrp, pi, dest, afi, safi, id);
			continue;
		}

		if (paths_count < paths_limit) {
			if (subgroup_process_announce_selected(subgrp, pi, dest, afi, safi, id))
				paths_count++;
		} else {
			subgroup_process_announce_selected(subgrp, NULL, dest, afi, safi, id);
		}
	}
}

static void subgrp_withdraw_stale_addpath(struct updwalk_context *ctx,
					  struct update_subgroup *subgrp)
{
	struct bgp_adj_out *adj, *adj_next;
	uint32_t id;
	struct bgp_path_info *pi;
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	struct peer *peer = SUBGRP_PEER(subgrp);

	/* Look through all of the paths we have advertised for this rn and send
	 * a withdraw for the ones that are no longer present */
	RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &ctx->dest->adj_out, adj_next) {
		if (adj->subgroup != subgrp)
			continue;

		for (pi = bgp_dest_get_bgp_path_info(ctx->dest); pi;
		     pi = pi->next) {
			id = bgp_addpath_id_for_peer(peer, afi, safi,
						     &pi->tx_addpath);

			if (id == adj->addpath_tx_id) {
				break;
			}
		}

		if (!pi) {
			subgroup_process_announce_selected(subgrp, NULL,
							   ctx->dest, afi, safi,
							   adj->addpath_tx_id);
		}
	}
}

static int group_announce_route_walkcb(struct update_group *updgrp, void *arg)
{
	struct updwalk_context *ctx = arg;
	struct update_subgroup *subgrp;
	afi_t afi;
	safi_t safi;
	struct peer *peer;
	struct bgp_adj_out *adj, *adj_next;
	bool addpath_capable;

	afi = UPDGRP_AFI(updgrp);
	safi = UPDGRP_SAFI(updgrp);
	peer = UPDGRP_PEER(updgrp);
	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	if (BGP_DEBUG(update, UPDATE_OUT)) {
		struct bgp_debug_vrf dv = bgp_dest_debug_vrf(ctx->dest);

		zlog_debug("%s: afi=%s, safi=%s, p=(%s:%u:%u)%pBD", __func__, afi2str(afi),
			   safi2str(safi), dv.name, dv.id, dv.table_id, ctx->dest);
	}

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		/* An update-group that uses addpath */
		if (addpath_capable) {
			/* Send withdrawals without waiting for coalesting timer
			 * to expire.
			 */
			if (event_is_scheduled(subgrp->t_coalesce)) {
				subgrp_withdraw_stale_addpath(ctx, subgrp);

				goto done;
			}

			subgrp_withdraw_stale_addpath(ctx, subgrp);
			subgrp_announce_addpath_best_selected(ctx->dest, subgrp);
		} else {
			/* Send withdrawals without waiting for coalesting timer
			 * to expire.
			 */
			if (event_is_scheduled(subgrp->t_coalesce)) {
				if (!ctx->pi || CHECK_FLAG(ctx->pi->flags, BGP_PATH_UNUSEABLE)) {
					RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &ctx->dest->adj_out,
							 adj_next) {
						if (adj->subgroup == subgrp) {
							subgroup_process_announce_selected(
								subgrp, NULL, ctx->dest, afi, safi,
								adj->addpath_tx_id);
						}
					}
				}

				goto done;
			}

			if (ctx->pi) {
				subgroup_process_announce_selected(
					subgrp, ctx->pi, ctx->dest, afi, safi,
					bgp_addpath_id_for_peer(peer, afi, safi,
								&ctx->pi->tx_addpath));
			} else {
				RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &ctx->dest->adj_out,
						 adj_next) {
					if (adj->subgroup == subgrp) {
						subgroup_process_announce_selected(subgrp, NULL,
										   ctx->dest, afi,
										   safi,
										   adj->addpath_tx_id);
					}
				}

				/*
				 * A subgroup that has already withdrawn the prefix
				 * has nothing to send, but has still handled this
				 * change. Without the version, it cannot merge with
				 * the subgroups that did send the withdraw.
				 */
				subgrp->version = MAX(subgrp->version, ctx->dest->version);
			}
		}

done:
		/* Notify BGP Conditional advertisement */
		bgp_notify_conditional_adv_scanner(subgrp);
	}

	return UPDWALK_CONTINUE;
}

static void subgrp_show_adjq_vty(struct update_subgroup *subgrp,
				 struct vty *vty, uint8_t flags)
{
	struct bgp_table *table;
	struct bgp_adj_out *adj;
	unsigned long output_count;
	struct bgp_rib_iter it;
	struct bgp_dest *dest;
	int header1 = 1;
	struct bgp *bgp;
	int header2 = 1;

	bgp = SUBGRP_INST(subgrp);
	if (!bgp)
		return;

	table = bgp->rib[SUBGRP_AFI(subgrp)][SUBGRP_SAFI(subgrp)];

	output_count = 0;

	/* the routes of a two-level RIB are in the tables of its RDs */
	for (dest = bgp_rib_first(&it, table); dest; dest = bgp_rib_next(&it)) {
		const struct prefix *dest_p = bgp_dest_get_prefix(dest);

		RB_FOREACH (adj, bgp_adj_out_rb, &dest->adj_out) {
			if (adj->subgroup != subgrp)
				continue;

			if (header1) {
				vty_out(vty,
					"BGP table version is %" PRIu64
					", local router ID is %pI4\n",
					bgp_table_version(table), &bgp->router_id);
				vty_out(vty, BGP_SHOW_SCODE_HEADER);
				vty_out(vty, BGP_SHOW_OCODE_HEADER);
				header1 = 0;
			}
			if (header2) {
				vty_out(vty, BGP_SHOW_HEADER);
				header2 = 0;
			}
			if ((flags & UPDWALK_FLAGS_ADVQUEUE) && adj->adv &&
			    adj->adv->baa) {
				route_vty_out_tmp(vty, bgp, dest, dest_p,
						  adj->adv->baa->attr,
						  SUBGRP_SAFI(subgrp), 0, NULL,
						  false);
				output_count++;
			}
			if ((flags & UPDWALK_FLAGS_ADVERTISED) && adj->attr) {
				route_vty_out_tmp(vty, bgp, dest, dest_p,
						  adj->attr, SUBGRP_SAFI(subgrp),
						  0, NULL, false);
				output_count++;
			}
		}
	}
	bgp_rib_iter_done(&it);
	if (output_count != 0)
		vty_out(vty, "\nTotal number of prefixes %ld\n", output_count);
}

static int updgrp_show_adj_walkcb(struct update_group *updgrp, void *arg)
{
	struct updwalk_context *ctx = arg;
	struct update_subgroup *subgrp;
	struct vty *vty;

	vty = ctx->vty;
	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
		if (ctx->subgrp_id && (ctx->subgrp_id != subgrp->id))
			continue;
		vty_out(vty, "update group %" PRIu64 ", subgroup %" PRIu64 "\n",
			updgrp->id, subgrp->id);
		subgrp_show_adjq_vty(subgrp, vty, ctx->flags);
	}
	return UPDWALK_CONTINUE;
}

static void updgrp_show_adj(struct bgp *bgp, afi_t afi, safi_t safi,
			    struct vty *vty, uint64_t id, uint8_t flags)
{
	struct updwalk_context ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.vty = vty;
	ctx.subgrp_id = id;
	ctx.flags = flags;

	update_group_af_walk(bgp, afi, safi, updgrp_show_adj_walkcb, &ctx);
}

static void subgroup_coalesce_timer(struct event *event)
{
	struct update_subgroup *subgrp;
	struct bgp *bgp;
	safi_t safi;

	subgrp = EVENT_ARG(event);
	if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
		zlog_debug("u%" PRIu64 ":s%" PRIu64" announcing routes upon coalesce timer expiry(%u ms)",
			   (SUBGRP_UPDGRP(subgrp))->id, subgrp->id,
			   subgrp->v_coalesce);

	frrtrace(3, frr_bgp, upd_announce_route_on_coalesce_timer_expiry,
		 (SUBGRP_UPDGRP(subgrp))->id, subgrp->id, subgrp->v_coalesce);

	subgrp->v_coalesce = 0;
	bgp = SUBGRP_INST(subgrp);
	subgroup_announce_route(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	/* While the announce_route() may kick off the route advertisement timer
	 * for
	 * the members of the subgroup, we'd like to send the initial updates
	 * much
	 * faster (i.e., without enforcing MRAI). Also, if there were no routes
	 * to
	 * announce, this is the method currently employed to trigger the EOR.
	 */
	if (!bgp_update_delay_active(SUBGRP_INST(subgrp)) && !bgp_waits_for_fib(bgp, safi)) {
		struct peer_af *paf;
		struct peer *peer;

		SUBGRP_FOREACH_PEER (subgrp, paf) {
			peer = PAF_PEER(paf);
			struct peer_connection *connection = peer->connection;

			event_cancel(&connection->t_routeadv);
			BGP_TIMER_ON(connection->t_routeadv, bgp_routeadv_timer,
				     0);
		}
	}
}

static int update_group_announce_walkcb(struct update_group *updgrp, void *arg)
{
	struct update_subgroup *subgrp;

	UPDGRP_FOREACH_SUBGRP (updgrp, subgrp)
		subgroup_announce_all(subgrp);

	return UPDWALK_CONTINUE;
}

static int update_group_announce_rrc_walkcb(struct update_group *updgrp,
					    void *arg)
{
	struct update_subgroup *subgrp;
	afi_t afi;
	safi_t safi;
	struct peer *peer;

	afi = UPDGRP_AFI(updgrp);
	safi = UPDGRP_SAFI(updgrp);
	peer = UPDGRP_PEER(updgrp);

	/* Only announce if this is a group of route-reflector-clients */
	if (CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_REFLECTOR_CLIENT)) {
		UPDGRP_FOREACH_SUBGRP (updgrp, subgrp) {
			subgroup_announce_all(subgrp);
		}
	}

	return UPDWALK_CONTINUE;
}

/********************
 * PUBLIC FUNCTIONS
 ********************/

/**
 * Allocate an adj-out object. Do proper initialization of its fields,
 * primarily its association with the subgroup and the prefix.
 */
struct bgp_adj_out *bgp_adj_out_alloc(struct update_subgroup *subgrp,
				      struct bgp_dest *dest,
				      uint32_t addpath_tx_id)
{
	struct bgp_adj_out *adj;

	adj = XCALLOC(MTYPE_BGP_ADJ_OUT, sizeof(struct bgp_adj_out));
	adj->subgroup = subgrp;
	adj->addpath_tx_id = addpath_tx_id;

	RB_INSERT(bgp_adj_out_rb, &dest->adj_out, adj);
	bgp_dest_lock_node(dest);
	adj->dest = dest;

	TAILQ_INSERT_TAIL(&(subgrp->adjq), adj, subgrp_adj_train);
	SUBGRP_INCR_STAT(subgrp, adj_count);
	return adj;
}


struct bgp_advertise *
bgp_advertise_clean_subgroup(struct update_subgroup *subgrp,
			     struct bgp_adj_out *adj)
{
	struct bgp_advertise *adv;
	struct bgp_advertise_attr *baa;
	struct bgp_advertise *next;
	struct bgp_adv_fifo_head *fhead;

	adv = adj->adv;
	baa = adv->baa;
	next = NULL;

	if (baa) {
		fhead = &subgrp->sync->update;

		/* Unlink myself from advertise attribute FIFO.  */
		bgp_advertise_delete(baa, adv);

		/* Fetch next advertise candidate. */
		next = bgp_advertise_attr_fifo_first(&baa->fifo);

		/* Unintern BGP advertise attribute.  */
		bgp_advertise_attr_unintern(subgrp->hash, baa);
	} else
		fhead = &subgrp->sync->withdraw;


	/* Unlink myself from advertisement FIFO.  */
	bgp_adv_fifo_del(fhead, adv);

	/* Free memory.  */
	bgp_advertise_free(adj->adv);
	adj->adv = NULL;

	return next;
}

bool bgp_adj_out_set_subgroup(struct bgp_dest *dest,
			      struct update_subgroup *subgrp, struct attr *attr,
			      struct bgp_path_info *path)
{
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	struct peer *adv_peer;
	struct peer_af *paf;
	struct bgp *bgp;
	struct attr *attr_new;
	bool debug;
	bool refresh_pending = false;
	/* the labels the path goes with */
	struct bgp_labels adv_labels = {};
	/* the update against the packed and the queued tuple */
	struct bgp_labels *labels_cmp;
	bool as_packed, as_queued;
	struct bgp_debug_vrf dv = {
		.name = "Unknown",
		.id = VRF_UNKNOWN,
		.table_id = 0,
	};

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	bgp = SUBGRP_INST(subgrp);

	if (DISABLE_BGP_ANNOUNCE)
		return false;

	debug = BGP_DEBUG(update, UPDATE_OUT);
	if (debug)
		dv = bgp_dest_debug_vrf(dest);

	/* Look for adjacency information. */
	adj = adj_lookup(
		dest, subgrp,
		bgp_addpath_id_for_peer(peer, afi, safi, &path->tx_addpath));

	if (!adj) {
		adj = bgp_adj_out_alloc(
			subgrp, dest,
			bgp_addpath_id_for_peer(peer, afi, safi,
						&path->tx_addpath));
		if (!adj)
			return false;
	}
	bgp_adj_out_count(adj, true);

	/* Check if we are sending the same route. This is needed to
	 * avoid duplicate UPDATES. For instance, filtering communities
	 * at egress, neighbors will see duplicate UPDATES despite
	 * the route wasn't changed actually.
	 * Do not suppress BGP UPDATES for route-refresh.
	 *
	 * It's a duplicate UPDATE if the new attribute is the same as
	 * the one that was sent out, or the one that has been queued.
	 */
	attr_new = bgp_attr_intern(attr);

	/*
	 * The labels the path goes to the
	 * subgroup with (bgp_path_adv_labels()), not the received ones: a
	 * local label that changes alone is no duplicate.
	 */
	bgp_path_adv_labels(dest, path, peer, afi, safi, attr_new, adv_labels.label,
			    &adv_labels.num_labels);

	/*
	 * An update is the tuple of its
	 * attributes and its labels. It repeats what was packed last when both
	 * are those of the packed tuple (adj->attr, adj->labels), and what is
	 * queued when both are those of the queued tuple (baa->attr,
	 * adv->labels). Comparing the attributes with the packed ones and the
	 * labels with the queued ones would go wrong: packed (A, L1), queued
	 * (B, L2), then (A, L2) would be taken for a duplicate, the queue
	 * cancelled, and the peer would keep L1.
	 */
	labels_cmp = adv_labels.num_labels ? &adv_labels : NULL;
	as_packed = attr_new == adj->attr && bgp_labels_cmp(labels_cmp, adj->labels);
	as_queued = adj->adv && adj->adv->baa && attr_new == adj->adv->baa->attr &&
		    bgp_labels_cmp(labels_cmp, adj->adv->labels);

	/* The refresh walk clears FORCE_UPDATES before its replies are packed.
	 * Until EoRR, the last packed attributes may still predate BoRR. Replace
	 * a queued withdraw or different update even when returning to those
	 * attributes. Refresh state belongs to live peers, not the group config.
	 */
	if (adj->adv && as_packed && !as_queued) {
		SUBGRP_FOREACH_PEER (subgrp, paf) {
			if (CHECK_FLAG(PAF_PEER(paf)->af_sflags[afi][safi], PEER_STATUS_BORR_SEND)) {
				refresh_pending = true;
				break;
			}
		}
	}

	if (CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES) &&
	    !CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES) && !refresh_pending &&
	    (as_packed || as_queued)) {
		if (debug) {
			char attr_str[BUFSIZ] = {0};

			bgp_dump_attr(attr_new, attr_str, sizeof(attr_str));

			zlog_debug("%s suppress UPDATE (%s:%u:%u)%pBD w/ attr: %s, afi=%s, safi=%s",
				   peer->host, dv.name, dv.id, dv.table_id, dest, attr_str,
				   afi2str(afi), safi2str(safi));
		}

		/*
		 * Cancel queued state that differs from the update already sent.
		 * Keep a matching queued advertisement: a forced route-refresh
		 * reply must still be sent even when normal processing sees a
		 * duplicate before that reply leaves the queue.
		 */
		if (adj->adv && as_packed && !as_queued) {
			if (debug) {
				zlog_debug("%s delete queued UPDATE (%s:%u:%u)%pBD, afi=%s, safi=%s",
					   peer->host, dv.name, dv.id, dv.table_id, dest,
					   afi2str(afi), safi2str(safi));
			}

			bgp_advertise_clean_subgroup(subgrp, adj);
		}

		bgp_attr_unintern(&attr_new);

		/*
		 * If BGP is skipping sending this value to it's peers
		 * the version number should be updated just like it
		 * would if it sent the data.  Why?  Because update
		 * groups will not be coalesced until such time that
		 * the version numbers are the same.
		 *
		 * Imagine a scenario with say 2 peers and they come
		 * up and are placed in the same update group.  Then
		 * a new peer comes up a bit later.  Then a prefix is
		 * flapped that we decide for the first 2 peers are
		 * mapped to and we decide not to send the data to
		 * it.  Then unless more network changes happen we
		 * will never be able to coalesce the 3rd peer down
		 */
		subgrp->version = MAX(subgrp->version, dest->version);
		return false;
	}

	if (adj->adv)
		bgp_advertise_clean_subgroup(subgrp, adj);
	adj->adv = bgp_advertise_new();

	adv = adj->adv;
	assert(adv->pathi == NULL);
	/* bgp_path_info adj_out reference */
	adv->pathi = bgp_path_info_lock(path);

	adv->baa = bgp_advertise_attr_intern(subgrp->hash, attr_new);
	adv->adj = adj;
	/* the queued labels, see above */
	adv->labels = bgp_labels_intern(&adv_labels);

	/* Add new advertisement to advertisement attribute list. */
	bgp_advertise_add(adv->baa, adv);

	if (debug) {
		zlog_debug("%s queue UPDATE (%s:%u:%u)%pBD, afi=%s, safi=%s", peer->host, dv.name,
			   dv.id, dv.table_id, dest, afi2str(afi), safi2str(safi));
	}

	/*
	 * If the update adv list is empty, trigger the member peers'
	 * mrai timers so the socket writes can happen.
	 */
	if (!bgp_adv_fifo_count(&subgrp->sync->update)) {
		SUBGRP_FOREACH_PEER (subgrp, paf) {
			/* If there are no routes in the withdraw list, set
			 * the flag PEER_STATUS_ADV_DELAY which will allow
			 * more routes to be sent in the update message
			 */
			if (bgp_waits_for_fib(bgp, safi)) {
				adv_peer = PAF_PEER(paf);
				if (!bgp_adv_fifo_count(
						&subgrp->sync->withdraw))
					SET_FLAG(adv_peer->thread_flags,
						 PEER_THREAD_SUBGRP_ADV_DELAY);
				else
					UNSET_FLAG(adv_peer->thread_flags,
						PEER_THREAD_SUBGRP_ADV_DELAY);
			}
			bgp_adjust_routeadv(PAF_PEER(paf));
		}
	}

	bgp_adv_fifo_add_tail(&subgrp->sync->update, adv);

	subgrp->version = MAX(subgrp->version, dest->version);

	return true;
}

void bgp_adj_out_unset_subgroup(struct bgp_dest *dest, struct update_subgroup *subgrp,
				uint32_t addpath_tx_id)
{
	struct bgp_adj_out *adj;
	struct bgp_advertise *adv;
	afi_t afi;
	safi_t safi;
	struct peer *peer;
	struct peer_af *paf;

	if (DISABLE_BGP_ANNOUNCE)
		return;

	/* Lookup existing adjacency */
	adj = adj_lookup(dest, subgrp, addpath_tx_id);
	if (adj != NULL) {
		/* Clean up previous advertisement.  */
		if (adj->adv)
			bgp_advertise_clean_subgroup(subgrp, adj);

		/* If default originate is enabled and the route is default
		 * route, do not send withdraw. This will prevent deletion of
		 * the default route at the peer.
		 */
		if (subgrp->default_originate_attr && is_default_prefix(bgp_dest_get_prefix(dest))) {
			bgp_adj_out_count(adj, !!adj->attr);
			return;
		}

		bgp_adj_out_count(adj, false);
		if (adj->attr) {
			/* We need advertisement structure.  */
			adj->adv = bgp_advertise_new();
			adv = adj->adv;
			adv->adj = adj;

			/*
			 * If the update withdraw list is empty, trigger the MRAI
			 * timer for socket writes.
			 */
			if (!bgp_adv_fifo_count(&subgrp->sync->withdraw)) {
				SUBGRP_FOREACH_PEER(subgrp, paf)
					bgp_adjust_routeadv(PAF_PEER(paf));
			}

			/* Add to synchronization entry for withdraw
			 * announcement.  */
			bgp_adv_fifo_add_tail(&subgrp->sync->withdraw, adv);

			if (BGP_DEBUG(update, UPDATE_OUT)) {
				struct bgp_debug_vrf dv = bgp_dest_debug_vrf(dest);

				peer = SUBGRP_PEER(subgrp);
				afi = SUBGRP_AFI(subgrp);
				safi = SUBGRP_SAFI(subgrp);

				zlog_debug("%s queue UPDATE (withdraw) (%s:%u:%u)%pBD, afi=%s, safi=%s",
					   peer->host, dv.name, dv.id, dv.table_id, dest,
					   afi2str(afi), safi2str(safi));
			}
		} else {
			/* Free allocated information.  */
			adj_free(adj);
		}
	}

	subgrp->version = MAX(subgrp->version, dest->version);
}

void bgp_adj_out_remove_subgroup(struct bgp_dest *dest, struct bgp_adj_out *adj,
				 struct update_subgroup *subgrp)
{
	if (adj->attr)
		bgp_attr_unintern(&adj->attr);

	if (adj->adv)
		bgp_advertise_clean_subgroup(subgrp, adj);

	adj_free(adj);
}

/*
 * Go through all the routes and clean up the adj/adv structures corresponding
 * to the subgroup.
 */
void subgroup_clear_table(struct update_subgroup *subgrp)
{
	struct bgp_adj_out *aout, *taout;

	SUBGRP_FOREACH_ADJ_SAFE (subgrp, aout, taout)
		bgp_adj_out_remove_subgroup(aout->dest, aout, subgrp);
}

/*
 * The selected paths of table, a table of the routes of subgrp's family
 * (bgp_family_tables_walk()) of the RIB of safi_rib, to subgrp. A
 * labeled-unicast receiver gets of each prefix the paths of the RIB that
 * has its record (bgp_lu_out_owner()) only.
 */
static bool subgroup_announce_dests(struct bgp_table *table, safi_t safi_rib, void *arg)
{
	struct update_subgroup *subgrp = arg;
	struct peer *peer = SUBGRP_PEER(subgrp);
	afi_t afi = SUBGRP_AFI(subgrp);
	safi_t safi = SUBGRP_SAFI(subgrp);
	bool addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);
	struct bgp_dest *dest;
	struct bgp_path_info *ri;

	for (dest = bgp_table_top(table); dest; dest = bgp_route_next(dest)) {
		if (safi == SAFI_LABELED_UNICAST &&
		    bgp_lu_out_owner(peer->bgp, afi, bgp_dest_get_prefix(dest)) != safi_rib)
			continue;

		if (addpath_capable) {
			subgrp_announce_addpath_best_selected(dest, subgrp);
			continue;
		}

		for (ri = bgp_dest_get_bgp_path_info(dest); ri; ri = ri->next) {

			if (!bgp_check_selected(ri, peer, addpath_capable, afi,
						safi_rib))
				continue;

			/* If default originate is enabled for
			 * the peer, do not send explicit
			 * withdraw. This will prevent deletion
			 * of default route advertised through
			 * default originate
			 */
			if (CHECK_FLAG(peer->af_flags[afi][safi],
				       PEER_FLAG_DEFAULT_ORIGINATE) &&
			    is_default_prefix(bgp_dest_get_prefix(dest)))
				break;

			/* the record is of the receiver's family, as group_announce_route()'s */
			if (bgp_path_is_selected(ri))
				subgroup_process_announce_selected(
					subgrp, ri, dest, afi, safi,
					bgp_addpath_id_for_peer(peer, afi, safi, &ri->tx_addpath));
		}
	}
	return false;
}

/*
 * subgroup_announce_table
 *
 * The routes of subgrp's family to subgrp: every table of
 * bgp_family_tables_walk(). Its version is the RIB's version once all is
 * walked.
 */
void subgroup_announce_table(struct update_subgroup *subgrp)
{
	struct peer *peer;
	afi_t afi;
	safi_t safi;
	struct bgp_table *rib;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	/* the RIB of the family (bgp_rib_safi()) */
	rib = peer->bgp->rib[afi][bgp_rib_safi(safi)];
	if (!rib)
		return;

	if (!bgp_table_rd_root(rib) &&
	    CHECK_FLAG(peer->af_flags[afi][safi], PEER_FLAG_DEFAULT_ORIGINATE))
		subgroup_default_originate(subgrp);

	/*
	 * Of labeled unicast, the walk without the RIB of labeled unicast
	 * would never send a labeled-unicast network made before the session
	 * came up, or before a refresh.
	 */
	bgp_family_tables_walk(peer->bgp, afi, safi, subgroup_announce_dests, subgrp);

	/*
	 * We walked through the whole RIB -- make sure our version number
	 * is consistent with the one of the RIB. This should allow
	 * subgroups to merge sooner if a peer comes up when the route node
	 * with the largest version is no longer in the table. This also
	 * covers the pathological case where all routes in the table have
	 * now been deleted, and a two-level RIB that holds no RD.
	 */
	subgrp->version = MAX(subgrp->version, bgp_table_version(rib));

	/*
	 * Start a task to merge the subgroup if necessary.
	 */
	update_subgroup_trigger_merge_check(subgrp, 0);
}

/*
 * subgroup_announce_route
 *
 * Refresh all routes out to a subgroup.
 */
void subgroup_announce_route(struct update_subgroup *subgrp)
{
	struct peer *onlypeer;
	bool force_update;

	if (update_subgroup_needs_refresh(subgrp)) {
		update_subgroup_set_needs_refresh(subgrp, 0);
	}

	/*
	 * First update is deferred until ORF or ROUTE-REFRESH is received
	 */
	onlypeer = ((SUBGRP_PCOUNT(subgrp) == 1) ? (SUBGRP_PFIRST(subgrp))->peer
						 : NULL);
	if (onlypeer && CHECK_FLAG(onlypeer->af_sflags[SUBGRP_AFI(subgrp)]
						      [SUBGRP_SAFI(subgrp)],
				   PEER_STATUS_ORF_WAIT_REFRESH))
		return;

	force_update = !!CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);

	subgroup_announce_table(subgrp);

	if (force_update)
		UNSET_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES);
}

/* Count the matching rules (and calls) in a route-map */
static int route_map_match_rules(struct route_map *rmap)
{
	int count = 0;
	struct route_map_rule *rule;
	struct route_map_index *index;

	for (index = rmap->head; index; index = index->next) {
		/* Count match clauses */
		for (rule = index->match_list.head; rule; rule = rule->next)
			count++;
		/* A "call" to another map may have conditions */
		if (index->nextrm)
			count++;
	}

	return count;
}

/*
 * Perform the "set" operations in a route-map without "match" config: attr has
 * them when the map accepts, and is as it was when it denies.
 */
static route_map_result_t bgp_route_map_setting_only(struct bgp *bgp, struct route_map *rmap,
						     uint8_t rmap_type, const struct prefix *p,
						     struct attr *attr)
{
	struct bgp_policy_object asked;
	route_map_result_t ret;

	bgp_policy_object_make(&asked, NULL, NULL, bgp->peer_self, NULL, attr);

	SET_FLAG(bgp->peer_self->rmap_type, rmap_type);
	ret = route_map_apply(rmap, p, &asked.path);
	bgp->peer_self->rmap_type = 0;

	if (ret == RMAP_DENYMATCH)
		bgp_policy_object_drop(&asked);
	else
		bgp_policy_object_take(&asked, attr);
	return ret;
}

/*
 * Clean up adj-out entries for the default prefix (0.0.0.0/0 or ::/0)
 * belonging to the subgroup.  Called when transitioning from
 * "no default-originate" to "default-originate" to clear stale entries
 * before the synthesized default takes over.
 *
 * Table route entries that were previously advertised must be withdrawn
 * BEFORE the synthesized default is processed.  This ensures the peer
 * receives the withdraw first, then the new synthesized default (if any).
 *
 * For Add-Path neighbors, each path has its own addpath_tx_id, so explicit
 * withdraws are required.  For non-Add-Path, the withdraw is still needed
 * because the default-originate condition may not be met.
 *
 * We first flush all pending packets (withdraws and updates), then add the
 * table route withdraws directly to the bpacket queue.  This ensures proper
 * ordering with the subsequent synthesized default UPDATE, regardless of
 * whether the packet queue was full when we flushed.
 */
static void subgroup_default_originate_adj_out_cleanup(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_adj_out *adj, *adj_next;
	afi_t afi;
	safi_t safi_rib;

	afi = SUBGRP_AFI(subgrp);
	bgp = SUBGRP_PEER(subgrp)->bgp;

	/* the RIB of the family (bgp_rib_safi()) */
	safi_rib = bgp_rib_safi(SUBGRP_SAFI(subgrp));

	/*
	 * Flush all pending packets (withdraws and updates) to ensure proper
	 * ordering with the table route withdraws and synthesized default
	 * that will be added next.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi_rib], safi_rib, &p, NULL);
	if (!dest)
		return;

	/*
	 * Process adj-out entries for the default prefix.  These are table
	 * route entries (regular 0.0.0.0/0 from the RIB) that were previously
	 * advertised.  The synthesized default-originate route is sent directly
	 * via subgroup_default_update_packet() without using adj-out.
	 *
	 * We send the table route withdraw directly to the bpacket queue
	 * (bypassing sync->withdraw) to guarantee ordering with the
	 * synthesized default even when the packet queue limit is reached.
	 */
	RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &dest->adj_out, adj_next) {
		if (adj->subgroup != subgrp)
			continue;

		if (adj->adv)
			bgp_advertise_clean_subgroup(subgrp, adj);

		if (adj->attr) {
			/* Table route was previously advertised - send withdraw directly */
			subgroup_table_default_withdraw_packet(subgrp, adj->addpath_tx_id);
			subgrp->scount--;
			bgp_adj_out_remove_subgroup(dest, adj, subgrp);
		} else {
			adj_free(adj);
		}
	}

	subgroup_trigger_write(subgrp);
	bgp_dest_unlock_node(dest);
}

/*
 * Handle the transition from "no default-originate" to "default-originate".
 * This is called once when the configuration is applied.
 *
 * Clears any stale adj-out entries for the default prefix (0.0.0.0/0 or ::/0)
 * that were created when the table route was advertised via the normal path.
 * The synthesized default-originate route will take precedence.
 */
void subgroup_default_originate_config(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return;

	if (!(SUBGRP_AFI(subgrp) == AFI_IP || SUBGRP_AFI(subgrp) == AFI_IP6))
		return;

	/* Clear stale adj-out entries for the default prefix. */
	subgroup_default_originate_adj_out_cleanup(subgrp);

	/* Now originate the synthesized default route. */
	subgroup_default_originate(subgrp);
}

/*
 * Handle the transition from "default-originate" to "no default-originate".
 * This is called once when the configuration is removed.
 *
 * Withdraws the synthesized default if it was previously sent, then advertises
 * the table's default route (0.0.0.0/0 or ::/0) if one exists.
 *
 * Note: No adj-out cleanup is needed here.  While default-originate is active,
 * the table route is not advertised (subgroup_announce_check skips it), so
 * there are no adj-out entries to clean up.
 */
void subgroup_default_originate_unconfig(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct peer *peer;
	struct prefix p;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	afi_t afi;
	safi_t safi;
	safi_t safi_rib;
	bool addpath_capable;

	if (!subgrp)
		return;

	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);

	if (!(afi == AFI_IP || afi == AFI_IP6))
		return;

	peer = SUBGRP_PEER(subgrp);
	bgp = peer->bgp;

	/* the RIB of the family (bgp_rib_safi()) */
	safi_rib = bgp_rib_safi(safi);

	/* Build the default prefix for debug and table lookup. */
	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	/*
	 * Flush pending packets first to ensure proper ordering with the
	 * withdraw and subsequent table route update.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	/* Withdraw the synthesized default if it was previously sent. */
	if (subgrp->default_originate_attr) {
		if (bgp_debug_update(NULL, &p, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate WITHDRAW (unset)",
				   subgrp->update_group->id, subgrp->id);
		if (!DISABLE_BGP_ANNOUNCE)
			subgrp->scount--;
		bgp_attr_unintern(&subgrp->default_originate_attr);
		subgrp->default_originate_attr = NULL;
		subgroup_default_withdraw_packet(subgrp);
	}

	/* Advertise the table's default route if one exists. */
	dest = bgp_safi_node_lookup(bgp->rib[afi][safi_rib], safi_rib, &p, NULL);
	if (!dest)
		return;

	addpath_capable = bgp_addpath_encode_tx(peer, afi, safi);

	if (addpath_capable) {
		/* For Add-Path, announce all eligible paths with proper path-limit */
		subgrp_announce_addpath_best_selected(dest, subgrp);
	} else {
		/* For non-Add-Path, announce only the selected path */
		pi = bgp_dest_selected(dest);
		if (pi)
			subgroup_process_announce_selected(subgrp, pi, dest, afi, safi_rib,
							   bgp_addpath_id_for_peer(peer, afi, safi,
										   &pi->tx_addpath));
	}
	bgp_dest_unlock_node(dest);
}

/*
 * Evaluate whether the default route should be originated to a subgroup and
 * originate or withdraw it accordingly.  This is a pure re-evaluation path
 * called from timer, policy changes, and table walks.
 *
 * For config changes (adding/removing default-originate), use
 * subgroup_default_originate_config() or subgroup_default_originate_unconfig()
 * instead.
 */
void subgroup_default_originate(struct update_subgroup *subgrp)
{
	struct bgp *bgp;
	struct attr attr = { 0 };
	struct attr *new_attr = &attr;
	struct aspath *aspath;
	struct peer *from;
	struct bgp_dest *dest;
	struct bgp_path_info *pi;
	struct peer *peer;
	route_map_result_t ret = RMAP_DENYMATCH;
	route_map_result_t new_ret = RMAP_DENYMATCH;
	afi_t afi;
	safi_t safi;
	safi_t safi_rib;
	int pref = 65536;
	int new_pref = 0;
	int match_rules;
	struct route_map *rmap;
	struct prefix p;
	bool do_withdraw = false;
	bool do_debug;
	uint8_t nh_family;

	if (!subgrp)
		return;

	peer = SUBGRP_PEER(subgrp);
	afi = SUBGRP_AFI(subgrp);
	safi = SUBGRP_SAFI(subgrp);
	nh_family = peer_cap_enhe(peer, afi, safi) ? AF_INET6 : AF_INET;

	if (!(afi == AFI_IP || afi == AFI_IP6))
		return;

	/* Build the default prefix for debug and route-map evaluation. */
	memset(&p, 0, sizeof(p));
	p.family = afi2family(afi);
	p.prefixlen = 0;

	do_debug = bgp_debug_update(NULL, &p, subgrp->update_group, 0);

	/*
	 * Flush pending packets to ensure proper ordering with the
	 * synthesized default UPDATE or WITHDRAW.
	 */
	subgroup_withdraw_packet(subgrp);
	subgroup_update_packet(subgrp);

	/* the RIB of the family (bgp_rib_safi()) */
	safi_rib = bgp_rib_safi(safi);

	bgp = peer->bgp;
	from = bgp->peer_self;

	if (bgp_update_delay_active(peer->bgp))
		return;

	bgp_attr_default_set(&attr, bgp, BGP_ORIGIN_IGP);

	/* make coverity happy */
	assert(attr.aspath);

	aspath = attr.aspath;

	bgp_attr_set_med(&attr, 0);

	if ((afi == AFI_IP6) || peer_cap_enhe(peer, afi, safi)) {
		/* IPv6 global nexthop must be included. */
		attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;

		/* If the peer is on shared nextwork and we have link-local
		   nexthop set it. */
		if (bgp_nexthop_has_link_local(&peer->nexthop))
			attr.mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
	} else {
		bgp_attr_set(&attr, BGP_ATTR_NEXT_HOP);
		attr.mp_nexthop_len = IPV4_MAX_BYTELEN;
	}

	rmap = bgp_rmap_map(&peer->default_rmap[afi][safi]);

	if (peer->default_rmap[afi][safi].name) {
		if (!rmap || !rmap->head) {
			/*
			 * Route-map is configured but undefined or empty.
			 * Treat as implicit deny - withdraw the default.
			 */
			do_withdraw = true;
		}
	}

	match_rules = rmap ? route_map_match_rules(rmap) : 0;

	/*
	 * Walk the table if the route-map has match clauses, OR if it's a
	 * set-only route-map but the bgp instance requires at least one
	 * table route (backward-compatible behavior).
	 */
	if (rmap && (match_rules != 0 ||
		     !CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL))) {
		if (!bgp_rmap_map(&peer->default_rmap[afi][safi]) ||
		    !bgp_rmap_map(&peer->default_rmap[afi][safi])->head) {
			/* Route-map name is configured but the map is either
			 * absent or empty.  Treat as unmet condition.
			 */
			do_withdraw = true;
			goto rmap_done;
		}

		SET_FLAG(bgp->peer_self->rmap_type, PEER_RMAP_TYPE_DEFAULT);

		/* Iterate over the RIB to see if we can announce
		 * the default route. We announce the default
		 * route only if route-map has a match.
		 */
		for (dest = bgp_table_top(bgp->rib[afi][safi_rib]); dest;
		     dest = bgp_route_next(dest)) {
			if (!bgp_dest_has_bgp_path_info_data(dest))
				continue;

			for (pi = bgp_dest_get_bgp_path_info(dest); pi;
			     pi = pi->next) {
				struct bgp_policy_object asked;

				/* the policy reads pi and sets the default route */
				bgp_policy_object_make(&asked, NULL, NULL, bgp->peer_self, NULL,
						       &attr);

				new_ret =
					route_map_apply_ext(bgp_rmap_map(
								    &peer->default_rmap[afi][safi]),
							    bgp_dest_get_prefix(dest), pi,
							    &asked.path, &new_pref);

				if (new_ret == RMAP_PERMITMATCH) {
					if (new_pref < pref) {
						pref = new_pref;
						/* the provisional result, shared once interned */
						if (new_attr != &attr)
							bgp_attr_unintern(&new_attr);
						/* Clear reflection attributes - default-originate
						 * is self-originated, not reflected.
						 */
						bgp_attr_clear_reflection(&asked.attr);
						/* before interning: the next hop is in its key */
						subgroup_announce_reset_nhop(nh_family,
									     &asked.attr);
						new_attr = bgp_attr_intern(&asked.attr);
					}
					ret = new_ret;
				}
				/* what is left of it: an interned attribute has its parts */
				bgp_policy_object_drop(&asked);
			}
		}
		bgp->peer_self->rmap_type = 0;

		if (ret == RMAP_DENYMATCH)
			do_withdraw = true;
rmap_done:;
	}

	if (do_withdraw) {
		/* Withdraw the synthesized default if it was previously sent. */
		if (subgrp->default_originate_attr) {
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate WITHDRAW",
					   subgrp->update_group->id, subgrp->id);
			if (!DISABLE_BGP_ANNOUNCE)
				subgrp->scount--;
			bgp_attr_unintern(&subgrp->default_originate_attr);
			subgrp->default_originate_attr = NULL;
			subgroup_default_withdraw_packet(subgrp);
		}
	} else {
		struct attr attr_copy;

		/*
		 * Prepend local-AS for EBGP. Make a copy first since
		 * new_attr may be interned (shared) when route-map
		 * matched, and modifying it in place would corrupt
		 * the attribute hash.
		 */
		bgp_attr_working_copy(&attr_copy, new_attr);

		/* Apply set-only route-map to attr_copy (not new_attr)
		 * to avoid memory leak - attr_copy will be flushed.
		 * Only needed when table walk was skipped (new behavior).
		 */
		if (rmap && match_rules == 0 &&
		    CHECK_FLAG(bgp->flags, BGP_FLAG_DEFAULT_ORIGINATE_SETONLY_UNCONDITIONAL)) {
			if (bgp_route_map_setting_only(bgp, rmap, PEER_RMAP_TYPE_DEFAULT, &p,
						       &attr_copy) == RMAP_DENYMATCH) {
				/* Route-map denied - withdraw default if previously sent. */
				bgp_attr_flush(&attr_copy);
				if (new_attr != &attr)
					bgp_attr_unintern(&new_attr);
				aspath_unintern(&aspath);
				if (subgrp->default_originate_attr) {
					if (do_debug)
						zlog_debug("u%" PRIu64 ":s%" PRIu64
							   " default-originate WITHDRAW (route-map deny)",
							   subgrp->update_group->id, subgrp->id);
					if (!DISABLE_BGP_ANNOUNCE)
						subgrp->scount--;
					bgp_attr_unintern(&subgrp->default_originate_attr);
					subgrp->default_originate_attr = NULL;
					subgroup_default_withdraw_packet(subgrp);
				}
				return;
			}
			/* Clear reflection attributes - default-originate
			 * is self-originated, not reflected.
			 */
			bgp_attr_clear_reflection(&attr_copy);
		}

		/* Add gshut community after set-only so route-map
		 * cannot overwrite the shutdown signal.
		 */
		if (bgp_in_graceful_shutdown(bgp) ||
		    CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_SHUTDOWN))
			bgp_attr_add_gshut_community(&attr_copy);

		/* Handle "bgp max-med" */
		if (bgp->maxmed_active)
			bgp_attr_set_med(&attr_copy, bgp->maxmed_value);

		bgp_peer_prepend_local_as(peer, afi, safi, &attr_copy);

		bgp_attr_strip_unsent_communities(peer, afi, safi, &attr_copy);

		/*
		 * Suppress duplicate UPDATEs: bgp_attr_intern() returns
		 * the same interned pointer for identical attribute
		 * sets, so a pointer comparison is sufficient.  If the
		 * attrs differ (or this is the first origination),
		 * intern the new set, update the saved copy, and send
		 * the UPDATE.  Otherwise drop the extra reference and
		 * skip the redundant send.
		 */
		struct attr *new_interned = bgp_attr_intern(&attr_copy);

		if (subgrp->default_originate_attr != new_interned) {
			/* Attrs changed: update sentinel and send. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64 " default-originate UPDATE",
					   subgrp->update_group->id, subgrp->id);
			if (subgrp->default_originate_attr)
				bgp_attr_unintern(&subgrp->default_originate_attr);
			else if (!DISABLE_BGP_ANNOUNCE)
				subgrp->scount++;
			subgrp->default_originate_attr = new_interned;
			subgroup_default_update_packet(subgrp, new_interned, from);
		} else if (!CHECK_FLAG(bgp->flags, BGP_FLAG_SUPPRESS_DUPLICATES) ||
			   CHECK_FLAG(subgrp->sflags, SUBGRP_STATUS_FORCE_UPDATES)) {
			/* Attrs unchanged but not suppressing: re-send. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " default-originate UPDATE (re-send)",
					   subgrp->update_group->id, subgrp->id);
			subgroup_default_update_packet(subgrp, new_interned, from);
			bgp_attr_unintern(&new_interned);
		} else {
			/* Attrs unchanged: suppress duplicate. */
			if (do_debug)
				zlog_debug("u%" PRIu64 ":s%" PRIu64
					   " default-originate UPDATE suppressed (duplicate)",
					   subgrp->update_group->id, subgrp->id);
			bgp_attr_unintern(&new_interned);
		}

		bgp_attr_flush(&attr_copy);
	}

	/* attr_copy took the content, new_interned its references */
	if (new_attr != &attr)
		bgp_attr_unintern(&new_attr);
	aspath_unintern(&aspath);
}

/*
 * Announce the BGP table to a subgroup.
 *
 * At startup, we try to optimize route announcement by coalescing the
 * peer-up events. This is done only the first time - from then on,
 * subgrp->v_coalesce will be set to zero and the normal logic
 * prevails.
 */
void subgroup_announce_all(struct update_subgroup *subgrp)
{
	if (!subgrp)
		return;

	/*
	 * If coalesce timer value is not set, announce routes immediately.
	 */
	if (!subgrp->v_coalesce) {
		if (bgp_debug_update(NULL, NULL, subgrp->update_group, 0))
			zlog_debug("u%" PRIu64 ":s%" PRIu64" announcing all routes",
				   subgrp->update_group->id, subgrp->id);

		frrtrace(2, frr_bgp, upd_announce_all_routes, subgrp->update_group->id, subgrp->id);

		subgroup_announce_route(subgrp);
		return;
	}

	/*
	 * We should wait for the coalesce timer. Arm the timer if not done.
	 */
	if (!event_is_scheduled(subgrp->t_coalesce)) {
		event_add_timer_msec(bm->master, subgroup_coalesce_timer,
				     subgrp, subgrp->v_coalesce,
				     &subgrp->t_coalesce);
	}
}

/*
 * Go through all update subgroups and set up the adv queue for the
 * input route.
 */
void group_announce_route(struct bgp *bgp, afi_t afi, safi_t safi,
			  struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct updwalk_context ctx;
	ctx.pi = pi;
	ctx.dest = dest;

	/* If suppress fib is enabled, the route will be advertised when
	 * FIB status is received
	 */
	if (!bgp_check_advertise(bgp, dest, safi))
		return;

	update_group_af_walk(bgp, afi, safi, group_announce_route_walkcb, &ctx);
}

/*
 * Labeled unicast: the RIB whose selection of prefix p a labeled-unicast
 * receiver gets, so that p has one outbound record per receiver (bgpd.h).
 * The routes received in labeled unicast are in the unicast RIB, a network
 * or aggregate of labeled unicast is in the RIB of labeled unicast. While
 * the latter has a selected path of p, the receiver gets that one, else
 * the unicast RIB's.
 */
safi_t bgp_lu_out_owner(struct bgp *bgp, afi_t afi, const struct prefix *p)
{
	struct bgp_table *table = bgp->rib[afi][SAFI_LABELED_UNICAST];
	struct bgp_dest *dest;
	safi_t owner = SAFI_UNICAST;

	if (!table)
		return owner;
	dest = bgp_node_lookup(table, p);
	if (!dest)
		return owner;
	if (bgp_dest_selected(dest))
		owner = SAFI_LABELED_UNICAST;
	bgp_dest_unlock_node(dest);
	return owner;
}

/* The records of dest that labeled-unicast receivers have, withdrawn. */
static void lu_out_withdraw(struct bgp_dest *dest, afi_t afi)
{
	struct bgp_adj_out *adj, *adj_next;

	RB_FOREACH_SAFE (adj, bgp_adj_out_rb, &dest->adj_out, adj_next)
		if (SUBGRP_SAFI(adj->subgroup) == SAFI_LABELED_UNICAST)
			subgroup_process_announce_selected(adj->subgroup, NULL, dest, afi,
							   SAFI_LABELED_UNICAST,
							   adj->addpath_tx_id);
}

/*
 * The selection pi of dest, a destination of the RIB of rib_safi, to every
 * receiver family that reads that RIB: its own and, for the unicast RIB
 * and the RIB of labeled unicast, the labeled-unicast receivers where the
 * RIB has the prefix's record (bgp_lu_out_owner()). The RIB of labeled
 * unicast takes the record over while it has a selection, and gives it
 * back when it has none: the other RIB's record is withdrawn first, then
 * the owner's selection is announced, so a receiver has the prefix from
 * one of them, never from both and never from neither while one has it.
 */
void group_announce_dest(struct bgp *bgp, afi_t afi, safi_t rib_safi, struct bgp_dest *dest,
			 struct bgp_path_info *pi)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_table *unicast = bgp->rib[afi][SAFI_UNICAST];
	struct bgp_dest *other;

	if (rib_safi != SAFI_LABELED_UNICAST)
		group_announce_route(bgp, afi, rib_safi, dest, pi);
	if (rib_safi == SAFI_UNICAST) {
		if (bgp_lu_out_owner(bgp, afi, p) == SAFI_UNICAST)
			group_announce_route(bgp, afi, SAFI_LABELED_UNICAST, dest, pi);
		return;
	}
	if (rib_safi != SAFI_LABELED_UNICAST)
		return;

	other = unicast ? bgp_node_lookup(unicast, p) : NULL;
	if (pi) {
		/* the record is taken over: the unicast RIB's goes */
		if (other)
			lu_out_withdraw(other, afi);
		group_announce_route(bgp, afi, SAFI_LABELED_UNICAST, dest, pi);
	} else {
		/* the record is given back: the unicast RIB's selection goes out */
		group_announce_route(bgp, afi, SAFI_LABELED_UNICAST, dest, NULL);
		if (other && bgp_dest_selected(other))
			group_announce_route(bgp, afi, SAFI_LABELED_UNICAST, other,
					     bgp_dest_selected(other));
	}
	if (other)
		bgp_dest_unlock_node(other);
}

void update_group_show_adj_queue(struct bgp *bgp, afi_t afi, safi_t safi,
				 struct vty *vty, uint64_t id)
{
	updgrp_show_adj(bgp, afi, safi, vty, id, UPDWALK_FLAGS_ADVQUEUE);
}

void update_group_show_advertised(struct bgp *bgp, afi_t afi, safi_t safi,
				  struct vty *vty, uint64_t id)
{
	updgrp_show_adj(bgp, afi, safi, vty, id, UPDWALK_FLAGS_ADVERTISED);
}

void update_group_announce(struct bgp *bgp)
{
	update_group_walk(bgp, update_group_announce_walkcb, NULL);
}

void update_group_announce_rrclients(struct bgp *bgp)
{
	update_group_walk(bgp, update_group_announce_rrc_walkcb, NULL);
}
