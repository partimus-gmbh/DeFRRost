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
#include "bgpd/bgp_label.h"
#include "bgpd/bgp_table.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_path.h"
#include "bgpd/bgp_trace.h"

DEFINE_HOOK(bgp_snmp_update_stats,
	    (struct bgp_dest *rn, struct bgp_path_info *pi, bool added),
	    (rn, pi, added));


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

	/* Add this path info to global hash (per AFI/SAFI table) */
	table = bgp_dest_table(dest);
	if (table)
		bgp_pi_hash_add(&table->pi_hash, pi);

	SET_FLAG(pi->flags, BGP_PATH_UNSORTED);
	bgp_path_info_lock(pi);
	bgp_dest_lock_node(dest);
	peer_lock(pi->peer); /* bgp_path_info peer reference */
	bgp_dest_set_defer_flag(dest, false);
	if (pi->peer)
		pi->peer->stat_pfx_loc_rib++;
	hook_call(bgp_snmp_update_stats, dest, pi, true);
}

/*
 * Do the actual removal of info from RIB, for use by bgp_process
 * completion callback *only*
 */
struct bgp_dest *bgp_path_info_reap(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;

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

	bgp_path_info_unlock(pi);
	return bgp_dest_unlock_node(dest);
}

struct bgp_dest *bgp_path_info_reap_unsorted(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;

	pi->next = NULL;
	pi->prev = NULL;

	/* Remove this path from global hash (per AFI/SAFI table) */
	table = bgp_dest_table(dest);
	if (table)
		bgp_pi_hash_del(&table->pi_hash, pi);

	if (pi->peer)
		pi->peer->stat_pfx_loc_rib--;
	hook_call(bgp_snmp_update_stats, dest, pi, false);
	bgp_path_info_unlock(pi);

	return bgp_dest_unlock_node(dest);
}

void bgp_path_info_mark_for_delete(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	bgp_path_info_set_flag(dest, pi, BGP_PATH_REMOVED);
	/* set of previous already took care of pcount */
	UNSET_FLAG(pi->flags, BGP_PATH_VALID);
}

/*
 * undo the effects of a previous call to bgp_path_info_mark_for_delete; typically
 * called when a route is deleted and then quickly re-added before the
 * deletion has been processed
 */
void bgp_path_info_restore(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	bgp_path_info_unset_flag(dest, pi, BGP_PATH_REMOVED);
	/* unset of previous already took care of pcount */
	SET_FLAG(pi->flags, BGP_PATH_VALID);
}

/* Adjust pcount as required */
static void bgp_pcount_adjust(struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table;

	assert(dest && bgp_dest_table(dest));
	assert(pi && pi->peer && pi->peer->bgp);

	table = bgp_dest_table(dest);

	if (pi->peer == pi->peer->bgp->peer_self)
		return;

	if (!BGP_PATH_COUNTABLE(pi) && CHECK_FLAG(pi->flags, BGP_PATH_COUNTED)) {
		UNSET_FLAG(pi->flags, BGP_PATH_COUNTED);

		/* slight hack, but more robust against errors. */
		if (pi->peer->pcount[table->afi][table->safi])
			pi->peer->pcount[table->afi][table->safi]--;
		else
			flog_err(EC_LIB_DEVELOPMENT, "Asked to decrement 0 prefix count for peer");
	} else if (BGP_PATH_COUNTABLE(pi) && !CHECK_FLAG(pi->flags, BGP_PATH_COUNTED)) {
		SET_FLAG(pi->flags, BGP_PATH_COUNTED);
		pi->peer->pcount[table->afi][table->safi]++;
	}
}

/* Set/unset bgp_path_info flags, adjusting any other state as needed.
 * This is here primarily to keep prefix-count in check.
 */
void bgp_path_info_set_flag(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t flag)
{
	SET_FLAG(pi->flags, flag);

	/* early bath if we know it's not a flag that changes countability state
	 */
	if (!CHECK_FLAG(flag, BGP_PATH_VALID | BGP_PATH_HISTORY | BGP_PATH_REMOVED))
		return;

	bgp_pcount_adjust(dest, pi);
}

void bgp_path_info_unset_flag(struct bgp_dest *dest, struct bgp_path_info *pi, uint32_t flag)
{
	UNSET_FLAG(pi->flags, flag);

	/* early bath if we know it's not a flag that changes countability state
	 */
	if (!CHECK_FLAG(flag, BGP_PATH_VALID | BGP_PATH_HISTORY | BGP_PATH_REMOVED))
		return;

	bgp_pcount_adjust(dest, pi);
}

/*
 * Mark dest for its selection after a change of pi: queued on bgp's
 * selection for a RIB, BGP_NODE_SELECT_PENDING where the table's owner
 * selects at once. bgp is the instance each caller names: the one place
 * that decides on which instance's queue a destination goes.
 */
void bgp_path_dest_mark(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi)
{
	struct bgp_table *table = bgp_dest_table(dest);

	if (table->owner_selects) {
		SET_FLAG(dest->flags, BGP_NODE_SELECT_PENDING);
		return;
	}
	bgp_process(bgp, dest, pi, table->afi, table->safi);
}

/* A change of the route that pi carries: its uptime, the flag, the selection. */
static void bgp_path_route_changed(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi)
{
	pi->uptime = monotime(NULL);
	bgp_path_info_set_flag(dest, pi, BGP_PATH_ATTR_CHANGED);
	bgp_path_dest_mark(bgp, dest, pi);
}

void bgp_path_attr_set(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
		       struct attr *attr, unsigned int how)
{
	struct bgp_table *table = bgp_dest_table(dest);
	const struct prefix *p = bgp_dest_get_prefix(dest);
	bool count = !CHECK_FLAG(how, BGP_PATH_ATTR_SET_AGGREGATE_HELD);

	/* the aggregates count what a path carries: out under the old attribute, in under the new */
	if (count)
		bgp_aggregate_decrement(bgp, p, pi, table->afi, table->safi);
	bgp_attr_unintern(&pi->attr_w);
	pi->attr_w = attr;
	if (count)
		bgp_aggregate_increment(bgp, p, pi, table->afi, table->safi);

	if (!CHECK_FLAG(how, BGP_PATH_ATTR_SET_LOCAL))
		bgp_path_route_changed(bgp, dest, pi);
}

bool bgp_path_labels_set(struct bgp *bgp, struct bgp_dest *dest, struct bgp_path_info *pi,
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
	bgp_path_route_changed(bgp, dest, pi);
	return true;
}

void bgp_path_info_attr_init(struct bgp_path_info *pi, struct attr *attr)
{
	assert(!pi->prev && (!pi->net || bgp_dest_get_bgp_path_info(pi->net) != pi));
	pi->attr_w = attr;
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
	bgp_path_info_attr_init(dst, attr);
}
