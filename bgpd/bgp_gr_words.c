// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a restarting bgpd still has to say of its tables, see bgp_gr_words.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_fsm.h"
#include "bgpd/bgp_gr_table.h"
#include "bgpd/bgp_gr_words.h"
#include "bgpd/bgp_route.h"
#include "bgpd/bgp_zebra.h"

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

static bool own_ended(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct graceful_restart_info *gr_info = info_of(bgp, afi, safi);
	const struct bgp_gr_own own = {
		.opened = gr_info->af_enabled,
		.complete = gr_info->route_sync_tier2,
		.mark_served = true,
		.can_open = bgp_gr_wait_can_open(bgp),
		.waits_for_evpn = bgp_gr_waits_for_evpn(bgp, afi, safi),
		.timer_runs = event_is_scheduled(gr_info->t_select_deferral) ||
			      event_is_scheduled(gr_info->t_select_deferral_tier2) ||
			      event_is_scheduled(gr_info->t_fib_install) ||
			      event_is_scheduled(gr_info->t_route_select),
	};

	return bgp_gr_own_ended(&own);
}

static bool word_due(struct bgp *bgp, afi_t afi, safi_t safi)
{
	const struct bgp_gr_due due = {
		.hearer = BGP_GR_ZEBRA,
		.own_ended = own_ended(bgp, afi, safi),
		.told = info_of(bgp, afi, safi)->zebra_word.told,
		.pending_can_go = pending_can_go(bgp, afi, safi),
		.complete_can_go = complete_can_go(bgp, afi, safi),
	};

	return bgp_gr_word_due(&due);
}

static void word_step(struct bgp *bgp, afi_t afi, safi_t safi, enum bgp_gr_word_event event,
		      bool due)
{
	struct bgp_gr_word *word = &info_of(bgp, afi, safi)->zebra_word;

	switch (bgp_gr_word_step(word, BGP_GR_ZEBRA, event, due)) {
	case BGP_GR_ACT_NONE:
	case BGP_GR_ACT_LET_GO:
	case BGP_GR_ACT_ASK_NEIGHBORS:
		break;
	case BGP_GR_ACT_SEND_PENDING:
		if (bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_PENDING))
			word_step(bgp, afi, safi, BGP_GR_WORD_SEND_FAILED, false);
		break;
	case BGP_GR_ACT_PUT_MARK:
		word_step(bgp, afi, safi, BGP_GR_WORD_MARK_TURN, due);
		break;
	case BGP_GR_ACT_PUT_ENTRY:
		word_step(bgp, afi, safi, BGP_GR_WORD_ENTRY_TURN, due);
		break;
	case BGP_GR_ACT_SEND_COMPLETE:
		if (bgp_zebra_update(bgp, afi, safi, ZEBRA_CLIENT_ROUTE_UPDATE_COMPLETE))
			word_step(bgp, afi, safi, BGP_GR_WORD_SEND_FAILED, false);
		break;
	}
}

static void word_tell_pending(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (info_of(bgp, afi, safi)->zebra_word.state == BGP_GR_WORD_OWED &&
	    pending_can_go(bgp, afi, safi))
		word_step(bgp, afi, safi, BGP_GR_WORD_PENDING_CAN_GO, false);
}

void bgp_gr_words_open(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (zebra_has_table(afi, safi)) {
		word_step(bgp, afi, safi, BGP_GR_WORD_OPENS, false);
		word_tell_pending(bgp, afi, safi);
	}
	bgp_gr_words_ask();
}

void bgp_gr_words_completed(struct bgp *bgp, afi_t afi, safi_t safi)
{
	if (zebra_has_table(afi, safi) && !info_of(bgp, afi, safi)->af_enabled)
		word_step(bgp, afi, safi, BGP_GR_WORD_COMPLETED_UNOPENED, false);
	bgp_gr_words_ask();
}

static void relation_ends(struct bgp *bgp)
{
	afi_t afi;
	safi_t safi;

	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(afi, safi))
			word_step(bgp, afi, safi, BGP_GR_WORD_RELATION_ENDS, false);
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
	struct bgp *bgp;
	afi_t afi;
	safi_t safi;

	for (ALL_LIST_ELEMENTS(bm->bgp, node, nnode, bgp)) {
		if (CHECK_FLAG(bgp->flags, BGP_FLAG_DELETE_IN_PROGRESS))
			continue;
		FOREACH_AFI_SAFI_GR (afi, safi) {
			if (info_of(bgp, afi, safi)->zebra_word.state != BGP_GR_WORD_OWED)
				continue;
			word_tell_pending(bgp, afi, safi);
			if (word_due(bgp, afi, safi))
				word_step(bgp, afi, safi, BGP_GR_WORD_DUE, true);
		}
	}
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

	FOREACH_AFI_SAFI_GR (afi, safi)
		if (zebra_has_table(afi, safi))
			word_step(bgp, afi, safi, BGP_GR_WORD_INSTANCE_ENDS, false);
	bgp_gr_words_ask();
}

void bgp_gr_words_finish(void)
{
	event_cancel(&bm->t_gr_words);
}
