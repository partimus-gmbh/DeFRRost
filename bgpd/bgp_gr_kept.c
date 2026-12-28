// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether zebra kept anything of an earlier bgpd, see bgp_gr_kept.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_gr_kept.h"

bool bgp_gr_told_awaited(const struct bgp_gr_told_state *state)
{
	return state->waits;
}

/* What the sessions waited for is there, or nobody waits for it any more. */
static void wait_ends(struct bgp_gr_told_state *state, struct bgp_gr_told_todo *todo)
{
	if (!state->waits)
		return;
	state->waits = false;
	todo->sessions_start = true;
}

struct bgp_gr_told_todo bgp_gr_told_step(struct bgp_gr_told_state *state,
					 enum bgp_gr_told_event event)
{
	struct bgp_gr_told_todo todo = {};

	switch (event) {
	case BGP_GR_TOLD_START:
		state->waits = true;
		todo.timer_starts = true;
		break;
	case BGP_GR_TOLD_START_ALONE:
		break;
	case BGP_GR_TOLD_MESSAGE:
		todo.word_begins = !state->begun;
		state->begun = true;
		break;
	case BGP_GR_TOLD_INVENTORY_LATE:
		/* the first one counts whenever it comes */
		if (state->told != BGP_GR_TOLD_NOT_YET) {
			state->begun = false;
			break;
		}
		fallthrough;
	case BGP_GR_TOLD_INVENTORY_OVER:
		state->told = state->begun ? BGP_GR_TOLD_WORD : BGP_GR_TOLD_NO_WORD;
		todo.word_counts = state->begun;
		state->begun = false;
		todo.timer_stops = state->waits;
		wait_ends(state, &todo);
		break;
	case BGP_GR_TOLD_LOST:
		/* what the next zebra has kept it says itself */
		state->begun = false;
		break;
	case BGP_GR_TOLD_TIME_OVER:
		wait_ends(state, &todo);
		break;
	case BGP_GR_TOLD_NEVENTS:
		break;
	}

	return todo;
}

bool bgp_gr_passes_on(const struct bgp_gr_kept_facts *facts)
{
	return facts->installs_nothing || facts->clients || (facts->evpn && !facts->evpn_domain);
}

bool bgp_gr_kept_nothing(const struct bgp_gr_kept_facts *facts)
{
	return facts->told == BGP_GR_TOLD_WORD && !facts->kept && !bgp_gr_passes_on(facts);
}

bool bgp_gr_forwarding_kept(bool restarts, bool configured, bool kept_nothing)
{
	return restarts && configured && !kept_nothing;
}
