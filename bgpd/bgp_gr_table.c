// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of a restarting table: see bgp_gr_table.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_gr_table.h"

enum bgp_gr_retention bgp_gr_retention(const struct bgp_gr_retention_facts *facts)
{
	if (facts->neighbors ? facts->neighbor_restarter : facts->mode_restarter)
		return BGP_GR_RETAINS_BY_ITSELF;
	if (facts->evpn_tenant && !facts->mode_written && facts->evpn_retains)
		return BGP_GR_RETAINS_BY_EVPN;
	return BGP_GR_RETAINS_NOTHING;
}

bool bgp_gr_vrf_keeps_nothing(const struct bgp_gr_vrf_facts *facts)
{
	return facts->loaded && facts->connected && facts->known && !facts->retained &&
	       !facts->terminating;
}

bool bgp_gr_window_open(const struct bgp_gr_window *window)
{
	return window->startup || window->loading || window->neighbors_awaited;
}

bool bgp_gr_restart_over(bool load_over, bool table_open)
{
	return load_over && !table_open;
}

bool bgp_gr_wait_opens(enum bgp_gr_opener opener, const struct bgp_gr_wait *wait)
{
	switch (opener) {
	case BGP_GR_OPENER_LOAD:
		return !wait->first_tier_over && !wait->first_timer_runs;
	case BGP_GR_OPENER_NEIGHBOR:
		return !wait->first_timer_runs && (!wait->first_tier_over || !wait->opened);
	case BGP_GR_OPENER_EVPN_WAIT:
		return !wait->opened && !wait->own_wait_to_come;
	case BGP_GR_OPENER_SECOND_TIER:
		return wait->opened && !wait->second_tier_over && !wait->second_timer_runs &&
		       !wait->complete;
	case BGP_GR_OPENER_EVPN_ROLE:
		return !wait->opened && wait->can_open && !wait->first_timer_runs;
	case BGP_GR_OPENER_EVPN_MOVE:
		return wait->first_tier_over && wait->second_tier_over &&
		       !wait->first_timer_runs && !wait->second_timer_runs && wait->owing &&
		       wait->unsaid && wait->imports_wait;
	}

	return false;
}

enum bgp_gr_distance bgp_gr_distance(const struct bgp_gr_distance_facts *facts)
{
	if (facts->external)
		return facts->multihop_configured ? BGP_GR_MULTIHOP : BGP_GR_DIRECT;
	if (facts->session_known)
		return facts->session_direct ? BGP_GR_DIRECT : BGP_GR_MULTIHOP;
	return BGP_GR_DISTANCE_UNKNOWN;
}

enum bgp_gr_wait_end bgp_gr_wait_end(bool first_tier_over, const struct bgp_gr_awaited *awaited)
{
	if (!awaited->direct && !awaited->unknown && !awaited->multihop)
		return BGP_GR_WAIT_ENDS;
	if (first_tier_over || awaited->direct)
		return BGP_GR_WAIT_GOES_ON;
	if (awaited->unknown && !awaited->heard)
		return BGP_GR_WAIT_GOES_ON;
	return BGP_GR_FIRST_TIER_ENDS;
}

bool bgp_gr_timer_gives_up(bool second_tier, bool session_seen, enum bgp_gr_distance distance)
{
	return second_tier || !session_seen || distance == BGP_GR_DIRECT;
}

bool bgp_gr_question_open(bool asked, uint32_t answered_conn, uint32_t conn, bool used)
{
	return used && asked && answered_conn != conn;
}

bool bgp_gr_answers_over(time_t since, time_t now, uint32_t limit)
{
	return since && now - since >= (time_t)limit;
}

uint32_t bgp_gr_look_again(uint32_t previous, bool by_itself, bool needed)
{
	if (!needed)
		return 0;
	if (!previous)
		return BGP_GR_LOOK_FIRST_MS;
	return by_itself ? MIN(2 * previous, BGP_GR_LOOK_MAX_MS) : previous;
}

/*
 * What keeps the wait of a table open, whoever ended its last part: the
 * neighbors, a route left to select or one that zebra has not answered for, a
 * route that has no valid next hop or no VNI yet, or the EVPN wait. zebra
 * sweeps what was not sent again once it hears that the table is complete, so
 * that is said only when nothing does. The answers for the routes of the first
 * tier come before the wait for the second one: those routes go to the
 * neighbors then. The time for the open work begins when all that has an end of
 * its own is over.
 */
enum bgp_gr_table_hold bgp_gr_table_hold(const struct bgp_gr_table *table)
{
	if (table->complete)
		return BGP_GR_COMPLETE;
	if (!table->first_tier_over)
		return BGP_GR_HOLD_NEIGHBORS;
	if (table->installing)
		return BGP_GR_HOLD_INSTALLATION;
	if (!table->tiers_over)
		return BGP_GR_HOLD_NEIGHBORS;
	if (table->deferred)
		return BGP_GR_HOLD_SELECTION;
	if (table->opened && table->work_open && !table->answers_over)
		return BGP_GR_HOLD_ANSWERS;
	if (table->evpn_wait)
		return BGP_GR_HOLD_EVPN;
	return BGP_GR_HOLD_NONE;
}

bool bgp_gr_own_ended(const struct bgp_gr_own *own)
{
	if (own->waits_for_evpn || own->timer_runs)
		return false;

	return own->opened ? own->complete && own->mark_served : !own->can_open;
}

bool bgp_gr_word_due(const struct bgp_gr_due *due)
{
	if (!due->own_ended || due->feeds_open)
		return false;

	if (due->hearer == BGP_GR_NEIGHBORS)
		return !due->feeds_owing && !due->installing && !due->words_unsaid;

	return !due->work_open && !due->held_back && !due->words_unsaid && due->complete_can_go &&
	       (due->told || !due->pending_can_go);
}

bool bgp_gr_word_waits_for_install(const struct bgp_gr_due *due)
{
	struct bgp_gr_due answered = *due;

	answered.installing = false;
	return !bgp_gr_word_due(due) && bgp_gr_word_due(&answered);
}

/* The word has to be said (again), nothing in a queue stands for it. */
static enum bgp_gr_word_action word_owed(struct bgp_gr_word *word)
{
	bool in_queue = word->state == BGP_GR_WORD_MARKED || word->state == BGP_GR_WORD_QUEUED;

	word->state = BGP_GR_WORD_OWED;
	word->told = false;
	return in_queue ? BGP_GR_ACT_LET_GO : BGP_GR_ACT_NONE;
}

static enum bgp_gr_word_action word_moves(struct bgp_gr_word *word, enum bgp_gr_word_state state,
					  enum bgp_gr_word_action action)
{
	word->state = state;
	return action;
}

enum bgp_gr_word_action bgp_gr_word_step(struct bgp_gr_word *word, enum bgp_gr_hearer hearer,
					 enum bgp_gr_word_event event, bool due)
{
	const bool zebra = hearer == BGP_GR_ZEBRA;
	enum bgp_gr_word_action action;

	switch (event) {
	case BGP_GR_WORD_OPENS:
		return word_owed(word);
	case BGP_GR_WORD_COMPLETED_UNOPENED:
		if (zebra && word->state == BGP_GR_WORD_NONE)
			word->state = BGP_GR_WORD_OWED;
		return BGP_GR_ACT_NONE;
	case BGP_GR_WORD_NOT_YET:
		if (word->state == BGP_GR_WORD_MARKED || word->state == BGP_GR_WORD_QUEUED)
			return word_moves(word, BGP_GR_WORD_OWED, BGP_GR_ACT_LET_GO);
		if (!zebra && word->state == BGP_GR_WORD_NONE)
			word->state = BGP_GR_WORD_OWED;
		return BGP_GR_ACT_NONE;
	case BGP_GR_WORD_GOES_BEHIND:
		if (word->state != BGP_GR_WORD_MARKED && word->state != BGP_GR_WORD_QUEUED)
			return BGP_GR_ACT_NONE;
		return word_moves(word, BGP_GR_WORD_OWED, BGP_GR_ACT_LET_GO);
	case BGP_GR_WORD_PENDING_CAN_GO:
		if (!zebra || word->state != BGP_GR_WORD_OWED || word->told)
			return BGP_GR_ACT_NONE;
		word->told = true;
		return BGP_GR_ACT_SEND_PENDING;
	case BGP_GR_WORD_SEND_FAILED:
		return zebra ? word_owed(word) : BGP_GR_ACT_NONE;
	case BGP_GR_WORD_DUE:
		if (word->state != BGP_GR_WORD_OWED)
			return BGP_GR_ACT_NONE;
		return word_moves(word, BGP_GR_WORD_MARKED, BGP_GR_ACT_PUT_MARK);
	case BGP_GR_WORD_MARK_TURN:
		if (word->state != BGP_GR_WORD_MARKED)
			return BGP_GR_ACT_NONE;
		if (!due)
			return word_moves(word, BGP_GR_WORD_OWED, BGP_GR_ACT_NONE);
		if (zebra)
			return word_moves(word, BGP_GR_WORD_QUEUED, BGP_GR_ACT_PUT_ENTRY);
		return word_moves(word, BGP_GR_WORD_NONE, BGP_GR_ACT_ASK_NEIGHBORS);
	case BGP_GR_WORD_ENTRY_TURN:
		if (word->state != BGP_GR_WORD_QUEUED)
			return BGP_GR_ACT_NONE;
		if (!due)
			return word_moves(word, BGP_GR_WORD_OWED, BGP_GR_ACT_NONE);
		return word_moves(word, BGP_GR_WORD_NONE, BGP_GR_ACT_SEND_COMPLETE);
	case BGP_GR_WORD_RELATION_ENDS:
		if (!zebra)
			return BGP_GR_ACT_NONE;
		if (word->state != BGP_GR_WORD_NONE)
			return word_owed(word);
		word->told = false;
		return BGP_GR_ACT_NONE;
	case BGP_GR_WORD_INSTANCE_ENDS:
		action = word_owed(word);
		word->state = BGP_GR_WORD_NONE;
		return action;
	case BGP_GR_WORD_EVENT_MAX:
		break;
	}

	return BGP_GR_ACT_NONE;
}
