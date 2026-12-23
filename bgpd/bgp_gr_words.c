// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a restarting bgpd still has to say of its tables, see bgp_gr_words.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_GR_ITEM, "BGP graceful restart queue item");

bool bgp_gr_restarter(const struct bgp *bgp)
{
	const struct listnode *node;
	const struct peer *peer;

	if (bgp->global_gr_present_state == GLOBAL_GR)
		return true;

	for (ALL_LIST_ELEMENTS_RO(bgp->peer, node, peer))
		if (CHECK_FLAG(peer->flags, PEER_FLAG_GRACEFUL_RESTART))
			return true;

	return false;
}

static struct graceful_restart_info *info_of(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return &bgp->gr_info[afi][safi];
}

/* zebra has the entries of the table: unreachability is of the control plane alone */
static bool zebra_has_table(afi_t afi, safi_t safi)
{
	return bgp_gr_supported_for_afi_safi(afi, safi) && safi != SAFI_UNREACH;
}

/* zebra knows one L2VPN EVPN table, that of the EVPN instance */
static bool zebra_knows_table(const struct bgp *bgp, afi_t afi)
{
	return afi != AFI_L2VPN || bgp == bgp_get_evpn();
}

static bool pending_can_go(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return info_of(bgp, afi, safi)->af_enabled &&
	       bgp->present_zebra_gr_state == ZEBRA_GR_ENABLE && zebra_knows_table(bgp, afi) &&
	       bgp_zebra_gr_can_tell(bgp);
}

/* A word that was told is paid also when another instance is the EVPN instance now. */
static bool complete_can_go(struct bgp *bgp, afi_t afi, safi_t safi)
{
	return (zebra_knows_table(bgp, afi) || info_of(bgp, afi, safi)->zebra_word.told) &&
	       bgp_zebra_gr_can_tell(bgp);
}

static struct bgp_gr_item *item_new(struct bgp *bgp, afi_t afi, safi_t safi,
				    struct bgp_gr_item **holder)
{
	struct bgp_gr_item *item = XCALLOC(MTYPE_BGP_GR_ITEM, sizeof(*item));

	SET_FLAG(item->dest.flags, BGP_NODE_MARK);
	item->bgp = bgp;
	item->afi = afi;
	item->safi = safi;
	item->holder = holder;
	*holder = item;
	return item;
}

static void item_let_go(struct bgp_gr_item **holder)
{
	if (*holder)
		(*holder)->holder = NULL;
	*holder = NULL;
}

void bgp_gr_item_free(struct bgp_gr_item *item)
{
	if (item->holder)
		*item->holder = NULL;
	XFREE(MTYPE_BGP_GR_ITEM, item);
}

/*
 * Behind a selection of the table: until this mark has its turn, copies of its
 * routes can still wait for theirs in the tables of other instances.
 */
static void own_mark_put(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);

	item_let_go(&gr_info->own_item);
	gr_info->own_served = false;
	bgp_process_mark(bgp, &item_new(bgp, afi, safi, &gr_info->own_item)->dest);
}

static bool own_ended(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	const struct bgp_gr_own own = {
		.opened = gr_info->af_enabled,
		.complete = gr_info->route_sync_tier2,
		.mark_served = gr_info->own_served,
		.can_open = bgp_gr_wait_can_open(bgp),
		.waits_for_evpn = bgp_gr_waits_for_evpn(bgp, afi, safi),
		.timer_runs = event_is_scheduled(gr_info->t_select_deferral) ||
			      event_is_scheduled(gr_info->t_select_deferral_tier2) ||
			      event_is_scheduled(gr_info->t_fib_install) ||
			      event_is_scheduled(gr_info->t_route_select),
	};

	return bgp_gr_own_ended(&own);
}

/*
 * Whether the unicast table of dst gets routes from that of src: dst names it,
 * or dst imports from the VPN table by route target and src exports to it. By
 * target no list is compared, and neither is asked whether src can export at
 * this moment: a route brings targets of its own to those of the list, and one
 * that has not come yet has none to look at.
 */
static bool leaks_to(const struct bgp *src, const struct bgp *dst, afi_t afi)
{
	const struct listnode *node;
	const char *name;

	if (src == dst)
		return false;
	if (CHECK_FLAG(dst->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) &&
	    CHECK_FLAG(src->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_VRF_TO_MPLSVPN_EXPORT))
		return true;
	if (!vrf_import_named(dst, afi))
		return false;
	for (ALL_LIST_ELEMENTS_RO(dst->vpn_policy[afi].import_vrf, node, name))
		if (vrf_import_instance(name) == src)
			return true;

	return false;
}

/*
 * A type 5 route with a label and without VXLAN goes from the L2VPN EVPN table
 * into the VPN table, and from there into every table that imports by target.
 * One with an L3VNI waits for the EVPN wait itself.
 */
static bool evpn_leaks_to(const struct bgp *dst, afi_t afi)
{
	return bgp_get_evpn() &&
	       CHECK_FLAG(dst->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT);
}

/* A table whose own wait has not ended. */
struct open_table {
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;
};

/*
 * The tables that others may have to wait for, found once for a look at all
 * words: there are few of them, and mostly none, however many tables there are.
 */
struct open_tables {
	struct open_table *table;
	size_t count, size;
};

static void open_tables_find(struct open_tables *open)
{
	struct listnode *node;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	memset(open, 0, sizeof(*open));
	for (ALL_LIST_ELEMENTS_RO(bm->bgp, node, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI_GR (afi, safi) {
			if (safi == SAFI_UNREACH || own_ended(bgp, afi, safi))
				continue;
			if (open->count == open->size) {
				open->size = open->size ? 2 * open->size : 16;
				open->table = XREALLOC(MTYPE_TMP, open->table,
						       open->size * sizeof(*open->table));
			}
			open->table[open->count++] = (struct open_table){ bgp, afi, safi };
		}
	}
}

/*
 * How many tables that feed a table are open. Their own wait is asked for, not
 * their word: two instances that import from each other would wait for ever.
 */
static unsigned int feeds_open(const struct bgp *bgp, afi_t afi, const struct open_tables *open)
{
	unsigned int count = 0;

	if (afi == AFI_L2VPN)
		return 0;
	for (size_t i = 0; i < open->count; i++) {
		const struct open_table *feed = &open->table[i];

		if (feed->afi == AFI_L2VPN)
			count += feed->bgp == bgp_get_evpn() && evpn_leaks_to(bgp, afi);
		else
			count += feed->afi == afi && leaks_to(feed->bgp, bgp, afi);
	}
	return count;
}

static bool word_due(struct bgp *bgp, afi_t afi, safi_t safi, const struct open_tables *open)
{
	const struct bgp_gr_due due = {
		.hearer = BGP_GR_ZEBRA,
		.own_ended = own_ended(bgp, afi, safi),
		.feeds_open = feeds_open(bgp, afi, open),
		/* bgp_zebra_route_install() passes no route on meanwhile, but EVPN's */
		.held_back = bgp->main_zebra_update_hold && afi != AFI_L2VPN,
		.told = info_of(bgp, afi, safi)->zebra_word.told,
		.pending_can_go = pending_can_go(bgp, afi, safi),
		.complete_can_go = complete_can_go(bgp, afi, safi),
	};

	return bgp_gr_word_due(&due);
}

/* the same for the turn of one word */
static bool word_due_now(struct bgp *bgp, afi_t afi, safi_t safi)
{
	struct open_tables open = {};
	bool due;

	if (afi != AFI_L2VPN &&
	    (CHECK_FLAG(bgp->af_flags[afi][SAFI_UNICAST], BGP_CONFIG_MPLSVPN_TO_VRF_IMPORT) ||
	     vrf_import_named(bgp, afi)))
		open_tables_find(&open);
	due = word_due(bgp, afi, safi, &open);
	XFREE(MTYPE_TMP, open.table);
	return due;
}

static enum zclient_send_status word_step(struct bgp *bgp, afi_t afi, safi_t safi,
					  enum bgp_gr_word_event event, bool due)
{
	struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	enum zclient_send_status sent = ZCLIENT_SEND_SUCCESS;

	switch (bgp_gr_word_step(&gr_info->zebra_word, BGP_GR_ZEBRA, event, due)) {
	case BGP_GR_ACT_NONE:
	case BGP_GR_ACT_ASK_NEIGHBORS:
		break;
	case BGP_GR_ACT_LET_GO:
		item_let_go(&gr_info->zebra_item);
		break;
	case BGP_GR_ACT_PUT_MARK:
		bgp_process_mark(bgp, &item_new(bgp, afi, safi, &gr_info->zebra_item)->dest);
		break;
	case BGP_GR_ACT_PUT_ENTRY:
		bgp_zebra_announce_gr_word(item_new(bgp, afi, safi, &gr_info->zebra_item));
		break;
	case BGP_GR_ACT_SEND_PENDING:
		sent = bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_PENDING);
		break;
	case BGP_GR_ACT_SEND_COMPLETE:
		sent = bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE);
		break;
	}
	if (sent == ZCLIENT_SEND_FAILURE)
		(void)word_step(bgp, afi, safi, BGP_GR_WORD_SEND_FAILED, false);

	return sent;
}

void bgp_gr_mark_turn(struct bgp_dest *dest)
{
	struct bgp_gr_item *item = container_of(dest, struct bgp_gr_item, dest);
	struct bgp_gr_item **holder = item->holder;
	struct bgp *bgp = item->bgp;
	afi_t afi = item->afi;
	safi_t safi = item->safi;

	bgp_gr_item_free(item);
	if (!holder)
		return;

	if (holder == &info_of(bgp, afi, safi)->own_item) {
		info_of(bgp, afi, safi)->own_served = true;
		bgp_gr_words_ask();
		return;
	}
	(void)word_step(bgp, afi, safi, BGP_GR_WORD_MARK_TURN, word_due_now(bgp, afi, safi));
}

enum zclient_send_status bgp_gr_entry_turn(struct bgp_gr_item *item)
{
	bool held = item->holder;
	struct bgp *bgp = item->bgp;
	afi_t afi = item->afi;
	safi_t safi = item->safi;

	bgp_gr_item_free(item);
	if (!held)
		return ZCLIENT_SEND_SUCCESS;

	return word_step(bgp, afi, safi, BGP_GR_WORD_ENTRY_TURN, word_due_now(bgp, afi, safi));
}

static void word_tell_pending(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (info_of(bgp, afi, safi)->zebra_word.state == BGP_GR_WORD_OWED &&
	    pending_can_go(bgp, afi, safi))
		(void)word_step(bgp, afi, safi, BGP_GR_WORD_PENDING_CAN_GO, false);
}

void bgp_gr_words_open(struct bgp *bgp, afi_t afi, safi_t safi)
{
	item_let_go(&info_of(bgp, afi, safi)->own_item);
	info_of(bgp, afi, safi)->own_served = false;
	if (zebra_has_table(afi, safi)) {
		(void)word_step(bgp, afi, safi, BGP_GR_WORD_OPENS, false);
		word_tell_pending(bgp, afi, safi);
	}
	bgp_gr_words_ask();
}

void bgp_gr_words_completed(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (zebra_has_table(afi, safi) && !info_of(bgp, afi, safi)->af_enabled)
		(void)word_step(bgp, afi, safi, BGP_GR_WORD_COMPLETED_UNOPENED, false);
	own_mark_put(bgp, afi, safi);
}

void bgp_gr_words_selected(struct bgp *bgp, afi_t afi, safi_t safi)
{
	/* one that is not complete yet gets its mark when it is */
	if (info_of(bgp, afi, safi)->route_sync_tier2)
		own_mark_put(bgp, afi, safi);
}

static void relation_ends(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(afi, safi))
			(void)word_step(bgp, afi, safi, BGP_GR_WORD_RELATION_ENDS, false);
}

void bgp_gr_relation_begins(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	bgp->present_zebra_gr_state = ZEBRA_GR_ENABLE;
	/* a word that is on its way without a record starts again, behind PENDING */
	relation_ends(bgp);
	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(afi, safi))
			word_tell_pending(bgp, afi, safi);
	bgp_gr_words_ask();
}

void bgp_gr_relation_ends(struct bgp *bgp)
{
	bgp->present_zebra_gr_state = ZEBRA_GR_DISABLE;
	relation_ends(bgp);
	bgp_gr_words_ask();
}

/* All words at once: what zebra can be told of a wait, and each word that is due. */
static void words_look(struct event *e)
{
	struct listnode *node, *nnode;
	struct open_tables open;
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	open_tables_find(&open);
	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI_GR (afi, safi) {
			if (info_of(bgp, afi, safi)->zebra_word.state == BGP_GR_WORD_NONE)
				continue;
			word_tell_pending(bgp, afi, safi);
			(void)word_step(bgp, afi, safi,
					word_due(bgp, afi, safi, &open) ? BGP_GR_WORD_DUE
									: BGP_GR_WORD_NOT_YET,
					false);
		}
	}
	XFREE(MTYPE_TMP, open.table);
}

void bgp_gr_words_ask(void)
{
	/* the instances end behind bgp_gr_words_finish() */
	if (bm->terminating)
		return;
	event_add_event(bm->master, words_look, NULL, 0, &bm->t_gr_words);
}

void bgp_gr_words_instance_ends(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi) {
		item_let_go(&info_of(bgp, afi, safi)->own_item);
		if (zebra_has_table(afi, safi))
			(void)word_step(bgp, afi, safi, BGP_GR_WORD_INSTANCE_ENDS, false);
	}
	bgp_gr_words_ask();
}

void bgp_gr_words_finish(void)
{
	event_cancel(&bm->t_gr_words);
}
