// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The writers of a path in a table of bgpd: its add to a destination and
 * its reap, and the flags that the prefix count follows.
 * Copyright (C) 1996, 97, 98, 99 Kunihiro Ishiguro
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib_errors.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_copy.h"
#include "bgpd/bgp_damp.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_trace.h"

DEFINE_HOOK(bgp_snmp_update_stats,
	    (struct bgp_dest *rn, struct bgp_path_info *pi, bool added),
	    (rn, pi, added));


/*
 * The aggregates of the instance that owns the table of dest take pi in
 * (in) or give it up, where pi is usable: at its add, its reap, and where
 * its flags or its attribute change. A table whose owner selects at once
 * (the tables of EVPN's VNIs and ESes) has no aggregates.
 */
static void bgp_path_aggregates_take(struct bgp_dest *dest, struct bgp_path_info *pi, bool in)
{
	struct bgp_table *table = bgp_dest_table(dest);

	if (!table || table->owner_selects || BGP_PATH_HOLDDOWN(pi))
		return;
	if (in)
		bgp_aggregate_increment(table->bgp, bgp_dest_get_prefix(dest), pi, table->afi,
					table->safi);
	else
		bgp_aggregate_decrement(table->bgp, bgp_dest_get_prefix(dest), pi, table->afi,
					table->safi);
}

/* Destinations of tables whose owner selects at once, marked and not selected yet. */
static unsigned int bgp_path_selections_pending;

/* dest of a table whose owner selects at once waits for that selection */
static void bgp_path_dest_select_pending(struct bgp_dest *dest)
{
	if (!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_PENDING))
		bgp_path_selections_pending++;
	SET_FLAG(dest->flags, BGP_NODE_SELECT_PENDING);
}

/*
 * The table's hash of paths finds the path that a neighbor sends again or
 * withdraws (bgp_received_path_find()), and has nothing but what a neighbor sent
 * in the family of the table. The key of another path is not its own: two
 * sources can give a tenant two routes of one prefix, and the copy of a route of
 * another table has the peer of that. What the answer reads is set before the add
 * and stays until the free, so it is the same at the reap.
 */
static bool bgp_path_is_hashed(const struct bgp_path_info *pi)
{
	return pi->peer != pi->peer->bgp->peer_self && bgp_path_sent_by(pi, pi->peer);
}

void bgp_path_info_add_with_caller(const char *name, struct bgp_dest *dest,
				   struct bgp_path_info *pi)
{
	frrtrace(3, frr_bgp, bgp_path_info_add, dest, pi, name);
	struct bgp_path_info *top;
	struct bgp_table *table;

	top = bgp_dest_get_bgp_path_info(dest);

	pi->next = top;
	pi->prev = NULL;
	if (top)
		top->prev = pi;
	bgp_dest_set_bgp_path_info(dest, pi);

	table = bgp_dest_table(dest);
	if (table && bgp_path_is_hashed(pi))
		bgp_pi_hash_add(&table->pi_hash, pi);

	SET_FLAG(pi->flags_w, BGP_PATH_UNSORTED);
	/* a new path is a change to select, where the owner selects at once */
	if (table && table->owner_selects)
		bgp_path_dest_select_pending(dest);
	bgp_path_info_lock(pi);
	bgp_dest_lock_node(dest);
	peer_lock(pi->peer); /* bgp_path_info peer reference */
	bgp_dest_set_defer_flag(dest, false);
	if (pi->peer)
		pi->peer->stat_pfx_loc_rib++;
	hook_call(bgp_snmp_update_stats, dest, pi, true);
	bgp_path_aggregates_take(dest, pi, true);
}

/*
 * Do the actual removal of info from RIB, for use by bgp_process
 * completion callback *only*
 */
struct bgp_dest *bgp_path_info_reap(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;

	bgp_copy_reap(dest, pi);
	bgp_path_aggregates_take(dest, pi, false);
	/* behind the aggregates: leaving them can mark dest, which asks for the route again */
	bgp_evpn_type5_source_reap(dest, pi);
	if (pi->next)
		pi->next->prev = pi->prev;
	if (pi->prev)
		pi->prev->next = pi->next;
	else
		bgp_dest_set_bgp_path_info(dest, pi->next);

	pi->next = NULL;
	pi->prev = NULL;

	/* Remove this path from global hash (per AFI/SAFI table) */
	table = bgp_dest_table(dest);
	if (table)
		bgp_pi_hash_del(&table->pi_hash, pi);

	if (pi->peer)
		pi->peer->stat_pfx_loc_rib--;
	hook_call(bgp_snmp_update_stats, dest, pi, false);

	/* the reap of the selected path takes the selection with it */
	if (dest->selected == pi)
		dest->selected = NULL;
	/* a destination without paths has nothing left to select */
	if (!bgp_dest_get_bgp_path_info(dest))
		bgp_path_dest_selection_taken(dest);
	bgp_damp_path_reaped(pi);
	/* a copy that still keeps pi holds the entry itself */
	assert(!pi->nexthop || pi->nexthop->in_hand != pi);
	bgp_unlink_nexthop(pi);
	bgp_path_info_unlock(pi);
	return bgp_dest_unlock_node(dest);
}

struct bgp_dest *bgp_path_info_reap_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;

	bgp_copy_reap(dest, pi);
	bgp_path_aggregates_take(dest, pi, false);
	bgp_evpn_type5_source_reap(dest, pi);
	pi->next = NULL;
	pi->prev = NULL;

	/* Remove this path from global hash (per AFI/SAFI table) */
	table = bgp_dest_table(dest);
	if (table)
		bgp_pi_hash_del(&table->pi_hash, pi);

	if (pi->peer)
		pi->peer->stat_pfx_loc_rib--;
	hook_call(bgp_snmp_update_stats, dest, pi, false);
	bgp_damp_path_reaped(pi);
	/* a copy that still keeps pi holds the entry itself */
	assert(!pi->nexthop || pi->nexthop->in_hand != pi);
	bgp_unlink_nexthop(pi);
	bgp_path_info_unlock(pi);

	return bgp_dest_unlock_node(dest);
}

/* pi is in the list of paths of dest: from its add to its reap. */
static bool bgp_path_in_table(struct bgp_dest *dest, const struct bgp_path_info *pi)
{
	return pi->prev || bgp_dest_get_bgp_path_info(dest) == pi;
}

/* A path with flags is in holddown (BGP_PATH_HOLDDOWN()). */
static bool bgp_path_flags_holddown(uint32_t flags)
{
	return !CHECK_FLAG(flags, BGP_PATH_VALID) || CHECK_FLAG(flags, BGP_PATH_UNUSEABLE);
}

/*
 * The prefix count of a peer in a family, which its maximum-prefix asks, is
 * what the peer sent in that family: a copy of its EVPN route in the RIB of
 * another family does not count there.
 */
static void bgp_pcount_adjust(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;
	bool counts;

	assert(dest && bgp_dest_table(dest));
	assert(pi && pi->peer && pi->peer->bgp);

	table = bgp_dest_table(dest);

	if (pi->peer == pi->peer->bgp->peer_self)
		return;

	counts = BGP_PATH_COUNTABLE(pi) && bgp_path_sent_by(pi, pi->peer);
	if (!counts && CHECK_FLAG(pi->flags, BGP_PATH_COUNTED)) {
		UNSET_FLAG(pi->flags_w, BGP_PATH_COUNTED);

		/* slight hack, but more robust against errors. */
		if (pi->peer->pcount[table->afi][table->safi])
			pi->peer->pcount[table->afi][table->safi]--;
		else
			flog_err(EC_LIB_DEVELOPMENT, "Asked to decrement 0 prefix count for peer");
	} else if (counts && !CHECK_FLAG(pi->flags, BGP_PATH_COUNTED)) {
		SET_FLAG(pi->flags_w, BGP_PATH_COUNTED);
		pi->peer->pcount[table->afi][table->safi]++;
	}
}

/*
 * The only writer of the flags a path's events decide. A derived copy of
 * the path, as the VPN export copy that vpn_leak_from_vrf_update() makes,
 * is owned by the pass that makes it: a caller that changes an input of
 * that pass runs the pass in the same event.
 *
 * The one write of the flags of pi that its events decide (set, unset):
 * the prefix count follows, the aggregates of the instance that owns the
 * table take the path in or out where it starts or stops being usable, and
 * a change of a flag the selection reads marks the destination. A path
 * between its make and its add takes its flags here as well: its prefix
 * count goes with it into the table, the aggregates and the selection see
 * it from its add on.
 *
 * The VPN export of a source of VRF or default unicast reads REMOVED,
 * HISTORY, DAMPED and VALID, and nothing here passes the source to it. The
 * callers that change them and pass the source: bgp_reuse_timer(),
 * bgp_damp_info_clear() and bgp_clear_damp_route() through
 * bgp_damp_path_released(); bgp_damp_withdraw() and bgp_damp_update()
 * through bgp_update() and bgp_withdraw(); bgp_path_info_mark_for_delete()
 * through the selection that reaps the path and withdraws its copies. Of
 * VALID: bgp_update_check_valid_flags() through bgp_update(), also where
 * dampening suppresses the path or keeps it as history no longer;
 * bgp_nexthop_reachability_check() through bgp_static_update();
 * evaluate_paths() and install_evpn_route_entry_in_vrf(). Whether a source
 * is a UPA path follows its attribute (bgp_path_upa_follow()): the callers
 * of bgp_path_attr_set() pass it. No other flag decides whether a source has
 * a copy.
 */
static void bgp_path_flags_write(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t set,
				 uint32_t unset)
{
	bool in_table = bgp_path_in_table(dest, pi);
	uint32_t before = pi->flags;
	uint32_t after = (before | set) & ~unset;
	bool usable_before = !bgp_path_flags_holddown(before);
	bool usable_after = !bgp_path_flags_holddown(after);

	/* out of the aggregates while the path still counts under its old flags */
	if (in_table && usable_before && !usable_after)
		bgp_path_aggregates_take(dest, pi, false);
	pi->flags_w = after;
	if (CHECK_FLAG(set | unset, BGP_PATH_VALID | BGP_PATH_HISTORY | BGP_PATH_REMOVED))
		bgp_pcount_adjust(dest, pi);
	if (in_table && !usable_before && usable_after)
		bgp_path_aggregates_take(dest, pi, true);

	if (in_table && CHECK_FLAG(before ^ after, BGP_PATH_SELECTION_INPUTS))
		bgp_path_dest_mark(dest, pi);
	if (CHECK_FLAG(before ^ after, BGP_PATH_REMOVED))
		bgp_copy_removed_changed(pi);
}

void bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	/* kept for its history until the selection reaps it */
	bgp_path_flags_write(dest, pi, BGP_PATH_REMOVED, BGP_PATH_VALID);
}

/*
 * undo the effects of a previous call to bgp_path_info_mark_for_delete; typically
 * called when a route is deleted and then quickly re-added before the
 * deletion has been processed
 */
void bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	bgp_path_flags_write(dest, pi, BGP_PATH_VALID, BGP_PATH_REMOVED);
}

void bgp_path_info_restore_unusable(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	bgp_path_flags_write(dest, pi, 0, BGP_PATH_REMOVED);
}

void bgp_path_info_set_flag(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t flag)
{
	assert(!CHECK_FLAG(flag, ~(BGP_PATH_SELECTION_INPUTS | BGP_PATH_STALE)));
	bgp_path_flags_write(dest, pi, flag, 0);
}

void bgp_path_info_unset_flag(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t flag)
{
	assert(!CHECK_FLAG(flag, ~(BGP_PATH_SELECTION_INPUTS | BGP_PATH_STALE)));
	bgp_path_flags_write(dest, pi, 0, flag);
}

void bgp_path_info_note_set(struct bgp_path_info *pi, uint32_t flags)
{
	assert(!CHECK_FLAG(flags, ~BGP_PATH_OWNER_NOTES));
	SET_FLAG(pi->flags_w, flags);
}

void bgp_path_info_note_unset(struct bgp_path_info *pi, uint32_t flags)
{
	assert(!CHECK_FLAG(flags, ~BGP_PATH_OWNER_NOTES));
	UNSET_FLAG(pi->flags_w, flags);
}

void bgp_path_select_flags_set(struct bgp_path_info *pi, uint32_t flags)
{
	assert(!CHECK_FLAG(flags, ~BGP_PATH_SELECTION_WRITES));
	SET_FLAG(pi->flags_w, flags);
}

void bgp_path_select_flags_unset(struct bgp_path_info *pi, uint32_t flags)
{
	assert(!CHECK_FLAG(flags, ~BGP_PATH_SELECTION_WRITES));
	UNSET_FLAG(pi->flags_w, flags);
}

bool bgp_dest_selected_consistent(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;
	bool named = !dest->selected;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next) {
		if (pi == dest->selected)
			named = true;
		/* a copy for evaluation is never a path of a table */
		if (CHECK_FLAG(pi->flags, BGP_PATH_COPY_OF_SELECTED))
			return false;
	}
	return named && (!dest->selected || dest->selected->net == dest);
}

void bgp_dest_select(struct bgp_dest *dest, struct bgp_path_info *new_select)
{
	dest->selected = new_select;
#ifdef DEV_BUILD
	assert(bgp_dest_selected_consistent(dest));
#endif
}

void bgp_path_info_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	SET_FLAG(pi->flags_w, BGP_PATH_UNSORTED);
	bgp_path_info_to_front(dest, pi);
}

void bgp_path_info_to_front(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_path_info *first = bgp_dest_get_bgp_path_info(dest);

	if (pi == first)
		return;
	if (pi->next)
		pi->next->prev = pi->prev;
	if (pi->prev)
		pi->prev->next = pi->next;
	if (first)
		first->prev = pi;
	pi->next = first;
	pi->prev = NULL;
	bgp_dest_set_bgp_path_info(dest, pi);
}

void bgp_path_info_flags_init(struct bgp_path_info *pi, uint32_t flags)
{
	assert(!pi->prev && (!pi->net || bgp_dest_get_bgp_path_info(pi->net) != pi));
	SET_FLAG(pi->flags_w, flags);
}

/*
 * The flags of src for a copy of it: whether src is selected, from its destination.
 * What receipt did to the path of src says nothing of the attribute of the copy.
 */
static uint32_t bgp_path_flags_for_copy(const struct bgp_path_info *src)
{
	uint32_t flags = src->flags & ~(BGP_PATH_COPY_OF_SELECTED | BGP_PATH_OWN_AS_IN_FRONT |
					BGP_PATH_OWN_AS_DENIED | BGP_PATH_OWN_AS_HELD);

	if (bgp_path_is_selected(src))
		SET_FLAG(flags, BGP_PATH_COPY_OF_SELECTED);
	return flags;
}

void bgp_path_info_flags_copy(struct bgp_path_info *dst, const struct bgp_path_info *src)
{
	bgp_path_info_flags_init(dst, bgp_path_flags_for_copy(src));
}


void bgp_path_dest_selection_taken(struct bgp_dest *dest)
{
	if (!CHECK_FLAG(dest->flags, BGP_NODE_SELECT_PENDING))
		return;
	UNSET_FLAG(dest->flags, BGP_NODE_SELECT_PENDING);
	assert(bgp_path_selections_pending);
	bgp_path_selections_pending--;
}

unsigned int bgp_path_dest_selections_pending(void)
{
	return bgp_path_selections_pending;
}

/* The events that have destinations wait, one inside the other (bgp_path_dest_selections_hold()). */
static unsigned int bgp_path_selections_held;

void bgp_path_dest_selections_check(void)
{
#ifdef DEV_BUILD
	assert(bgp_path_selections_held || !bgp_path_selections_pending);
#endif
}

void bgp_path_dest_selections_hold(void)
{
	bgp_path_selections_held++;
}

void bgp_path_dest_selections_release(void)
{
	assert(bgp_path_selections_held);
	bgp_path_selections_held--;
	bgp_path_dest_selections_check();
}

struct bgp *bgp_dest_bgp(struct bgp_dest *dest)
{
	return bgp_dest_table(dest)->bgp;
}

/*
 * Mark dest for its selection after a change of pi: queued on the
 * selection of the instance that owns its table for a RIB,
 * BGP_NODE_SELECT_PENDING where the table's owner selects at once.
 */
void bgp_path_dest_mark(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table = bgp_dest_table(dest);

	if (table->owner_selects) {
		bgp_path_dest_select_pending(dest);
		return;
	}
	/* an instance being deleted selects nothing anymore */
	if (CHECK_FLAG(table->bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
		return;
	bgp_process(table->bgp, dest, pi, table->afi, table->safi);
}

void bgp_path_info_igp_changed(struct bgp_path_info *pi)
{
	bgp_path_info_unsorted(pi->net, pi);
	bgp_path_info_set_flag(pi->net, pi, BGP_PATH_IGP_CHANGED);
	bgp_path_dest_mark(pi->net, pi);
}

/* A change of the route that pi carries: its uptime, the flag, the selection. */
static void bgp_path_route_changed(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	pi->uptime = monotime(NULL);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
	bgp_path_dest_mark(dest, pi);
}

/*
 * A path received from a peer is a UPA path or a route as the attribute it
 * carries says. A UPA path this node originates is flagged at its make and
 * keeps its attribute until it is replaced, and an import is never flagged.
 */
static void bgp_path_upa_follow(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	const struct bgp_table *table = bgp_dest_table(dest);
	uint32_t flags;

	if (pi->type != ZEBRA_ROUTE_BGP || pi->sub_type != BGP_ROUTE_NORMAL ||
	    pi->peer == pi->peer->bgp->peer_self)
		return;
	flags = bgp_upa_received_flags(pi->peer, table->afi, table->safi,
				       bgp_dest_get_prefix(dest), pi->attr);
	bgp_path_flags_write(dest, pi, flags, (BGP_PATH_UPA | BGP_PATH_UPA_DROP) & ~flags);
}

/*
 * A copy goes where its source goes (bgp_path_way()), so it moves with the next
 * hop of its source, also one whose own attribute stays: that is a change of the
 * route it carries for each who made something of it, zebra, a multipath, the IP
 * prefix route. The mark of a metric is not enough, the last one does not look at
 * it. An import into a table of a VNI or of a segment is none of those: it
 * carries the next hop of its source.
 */
static void bgp_path_copies_moved(const struct bgp_path_info *source)
{
	const struct bgp_table *table;
	struct bgp_copy_link *link;

	if (!source->copies)
		return;
	frr_each (bgp_copy_links, &source->copies->links, link) {
		table = bgp_dest_table(link->copy->net);
		if (table->safi != SAFI_UNICAST && table->safi != SAFI_MPLS_VPN)
			continue;
		/* withdrawn, until its reap */
		if (CHECK_FLAG(link->copy->flags, BGP_PATH_REMOVED))
			continue;
		bgp_path_route_changed(link->copy->net, link->copy);
		bgp_process(table->bgp, link->copy->net, link->copy, table->afi, table->safi);
		bgp_path_copies_moved(link->copy);
	}
}

/*
 * The comparison of a copy reads its first source (bgp_path_info_cmp()): a
 * change there gives a copy that stays as it is another place among the paths
 * beside it. Nothing of the copy changed, so it is not marked as changed: where
 * its destination keeps the best path, zebra and the neighbors hear nothing. A
 * copy alone is compared with nothing.
 *
 * A table whose owner selects at once holds the routes as they came. They are
 * written with each change of their source and selected with that.
 */
static void bgp_path_copies_select_of(const struct bgp_path_info *source)
{
	struct bgp_path_info *copy;
	struct bgp_copy_link *link;

	if (!source->copies)
		return;
	frr_each (bgp_copy_links, &source->copies->links, link) {
		copy = link->copy;
		/* a route made of the source is compared by what it has itself */
		if (bgp_get_imported_bpi_ultimate(copy) == copy ||
		    CHECK_FLAG(copy->flags, BGP_PATH_REMOVED))
			continue;
		if (!bgp_dest_table(copy->net)->owner_selects && (copy->prev || copy->next))
			bgp_path_dest_mark(copy->net, copy);
		bgp_path_copies_select_of(copy);
	}
}

void bgp_path_copies_select(struct bgp_dest *dest)
{
	struct bgp_path_info *pi;

	for (pi = bgp_dest_get_bgp_path_info(dest); pi; pi = pi->next)
		if (CHECK_FLAG(pi->flags, BGP_PATH_UNSORTED) &&
		    bgp_get_imported_bpi_ultimate(pi) == pi)
			bgp_path_copies_select_of(pi);
}

/*
 * The only writer of a path's attribute. A derived copy of the path, as the
 * VPN export copy that vpn_leak_from_vrf_update() makes, is owned by the
 * pass that makes it: a caller that changes an input of that pass runs the
 * pass in the same event.
 *
 * The VPN export of a source of VRF or default unicast reads its attribute,
 * and nothing here passes the source to it. The callers that write such a
 * source and pass it: bgp_update(), bgp_static_update(),
 * bgp_redistribute_add(), install_evpn_route_entry_in_vrf(),
 * bgp_set_llgr_stale() and bgp_redistribute_metric_set_core() without a
 * registration in zebra (one ends in the same commit and its routes go).
 * The other callers write tables that are no source: EVPN, VPN, link-state
 * and the imports of a VRF.
 */
void bgp_path_attr_set(struct bgp_dest *dest, struct bgp_path_info *pi, struct attr *attr,
		       unsigned int how)
{
	const bool moves = pi->copies && bgp_attr_way_differs(pi->attr, attr);

	/* the aggregates count what a path carries: out under the old attribute, in under the new */
	bgp_path_aggregates_take(dest, pi, false);
	bgp_attr_unintern(&pi->attr_w);
	pi->attr_w = attr;
	bgp_path_upa_follow(dest, pi);
	bgp_path_aggregates_take(dest, pi, true);

	bgp_path_route_changed(dest, pi);
	if (moves)
		bgp_path_copies_moved(pi);
}

bool bgp_path_labels_set(struct bgp_dest *dest, struct bgp_path_info *pi,
			 const struct bgp_labels *labels)
{
	struct bgp_labels copy = {};
	uint8_t num = labels ? labels->num_labels : 0;

	if (bgp_path_info_labels_same(pi, num ? labels->label : NULL, num))
		return false;

	bgp_path_info_extra_get(pi);
	bgp_labels_unintern(&pi->extra->labels);
	pi->extra->labels = NULL;
	if (num) {
		memcpy(copy.label, labels->label, sizeof(copy.label));
		copy.num_labels = num;
		pi->extra->labels = bgp_labels_intern(&copy);
	}
	bgp_path_route_changed(dest, pi);
	return true;
}

/*
 * The path id of a path that bgpd originates. That of a neighbor's path is part
 * of its key in the table's hash and stays.
 */
void bgp_path_rx_id_set(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t id)
{
	assert(!bgp_path_is_hashed(pi));
	if (pi->addpath_rx_id == id)
		return;
	pi->addpath_rx_id = id;
	bgp_path_dest_mark(dest, pi);
}

void bgp_path_info_attr_init(struct bgp_path_info *pi, struct attr *attr)
{
	assert(!pi->prev && (!pi->net || bgp_dest_get_bgp_path_info(pi->net) != pi));
	pi->attr_w = attr;
}

void bgp_path_info_labels_init(struct bgp_path_info *pi, const struct bgp_labels *labels)
{
	struct bgp_labels copy = *labels;

	assert(!pi->prev && (!pi->net || bgp_dest_get_bgp_path_info(pi->net) != pi));
	bgp_path_info_extra_get(pi)->labels = bgp_labels_intern(&copy);
}

void bgp_path_info_attr_release(struct bgp_path_info *pi)
{
	bgp_attr_unintern(&pi->attr_w);
}

void bgp_path_info_copy_for_eval(struct bgp_path_info *dst, const struct bgp_path_info *src,
				 struct attr *attr)
{
	memcpy(dst, src, sizeof(*dst));
	dst->next = NULL;
	dst->prev = NULL;
	/* the record of the copies of src is src's own */
	dst->copies = NULL;
	dst->flags_w = bgp_path_flags_for_copy(src);
	bgp_path_info_attr_init(dst, attr);
}
