// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "bgpd/bgp_rd_entry.h"

bool bgp_rd_entry_releasable(const struct bgp_rd_entry_state *state, enum bgp_rd_owner_phase owner)
{
	return state->phase == BGP_RD_ENTRY_ATTACHED && owner == BGP_RD_OWNER_LIVE &&
	       !state->nodes && !state->holds;
}

/* An entry in its root that may go now is listed, once. */
static unsigned int bgp_rd_entry_reconsider(struct bgp_rd_entry_state *state,
					    enum bgp_rd_owner_phase owner)
{
	if (state->listed || !bgp_rd_entry_releasable(state, owner))
		return 0;
	state->listed = true;
	return BGP_RD_ENTRY_LIST;
}

/* The last hold of an entry out of its root takes it with it. */
static unsigned int bgp_rd_entry_last_hold(struct bgp_rd_entry_state *state)
{
	if (state->holds)
		return 0;
	state->phase = BGP_RD_ENTRY_DESTROYED;
	return BGP_RD_ENTRY_DESTROY;
}

static unsigned int bgp_rd_entry_step_new(struct bgp_rd_entry_state *state,
					  enum bgp_rd_owner_phase owner,
					  enum bgp_rd_entry_event event)
{
	switch (event) {
	case BGP_RD_ENTRY_EV_MADE:
		if (state->holds || state->nodes || state->listed || owner == BGP_RD_OWNER_ENDED)
			return BGP_RD_ENTRY_INVALID;
		state->holds = 1;
		return 0;
	case BGP_RD_ENTRY_EV_LINK:
		if (!state->holds || owner == BGP_RD_OWNER_ENDED)
			return BGP_RD_ENTRY_INVALID;
		state->phase = BGP_RD_ENTRY_ATTACHED;
		return 0;
	case BGP_RD_ENTRY_EV_HOLD:
		if (!state->holds)
			return BGP_RD_ENTRY_INVALID;
		state->holds++;
		return 0;
	case BGP_RD_ENTRY_EV_RELEASE:
		/* made and given up before it went into its root */
		if (!state->holds)
			return BGP_RD_ENTRY_INVALID;
		state->holds--;
		return bgp_rd_entry_last_hold(state);
	case BGP_RD_ENTRY_EV_NODE_ADD:
	case BGP_RD_ENTRY_EV_NODE_GONE:
	case BGP_RD_ENTRY_EV_POP:
	case BGP_RD_ENTRY_EV_UNLIST:
	case BGP_RD_ENTRY_EV_TEARDOWN:
		break;
	}
	return BGP_RD_ENTRY_INVALID;
}

static unsigned int bgp_rd_entry_step_attached(struct bgp_rd_entry_state *state,
					       enum bgp_rd_owner_phase owner,
					       enum bgp_rd_entry_event event)
{
	unsigned int actions = 0;

	switch (event) {
	case BGP_RD_ENTRY_EV_NODE_ADD:
		if (owner == BGP_RD_OWNER_ENDED)
			return BGP_RD_ENTRY_INVALID;
		state->nodes++;
		return 0;
	case BGP_RD_ENTRY_EV_NODE_GONE:
		if (!state->nodes)
			return BGP_RD_ENTRY_INVALID;
		state->nodes--;
		return bgp_rd_entry_reconsider(state, owner);
	case BGP_RD_ENTRY_EV_HOLD:
		state->holds++;
		return 0;
	case BGP_RD_ENTRY_EV_RELEASE:
		if (!state->holds)
			return BGP_RD_ENTRY_INVALID;
		state->holds--;
		return bgp_rd_entry_reconsider(state, owner);
	case BGP_RD_ENTRY_EV_POP:
		if (!state->listed || owner != BGP_RD_OWNER_LIVE)
			return BGP_RD_ENTRY_INVALID;
		state->listed = false;
		/* filled again or held meanwhile: it stays, a give back lists it again */
		if (!bgp_rd_entry_releasable(state, owner))
			return 0;
		state->phase = BGP_RD_ENTRY_DESTROYED;
		return BGP_RD_ENTRY_DETACH | BGP_RD_ENTRY_DESTROY;
	case BGP_RD_ENTRY_EV_UNLIST:
		if (!state->listed || owner == BGP_RD_OWNER_LIVE)
			return BGP_RD_ENTRY_INVALID;
		state->listed = false;
		return BGP_RD_ENTRY_UNLIST;
	case BGP_RD_ENTRY_EV_TEARDOWN:
		if (owner == BGP_RD_OWNER_LIVE)
			return BGP_RD_ENTRY_INVALID;
		if (state->listed) {
			state->listed = false;
			actions |= BGP_RD_ENTRY_UNLIST;
		}
		state->phase = BGP_RD_ENTRY_DETACHED;
		actions |= BGP_RD_ENTRY_DETACH;
		return actions | bgp_rd_entry_last_hold(state);
	case BGP_RD_ENTRY_EV_MADE:
	case BGP_RD_ENTRY_EV_LINK:
		break;
	}
	return BGP_RD_ENTRY_INVALID;
}

static unsigned int bgp_rd_entry_step_detached(struct bgp_rd_entry_state *state,
					       enum bgp_rd_entry_event event)
{
	switch (event) {
	case BGP_RD_ENTRY_EV_NODE_GONE:
		/* a holder lets go of a destination of the entry */
		if (!state->nodes)
			return BGP_RD_ENTRY_INVALID;
		state->nodes--;
		return 0;
	case BGP_RD_ENTRY_EV_RELEASE:
		if (!state->holds)
			return BGP_RD_ENTRY_INVALID;
		state->holds--;
		return bgp_rd_entry_last_hold(state);
	case BGP_RD_ENTRY_EV_MADE:
	case BGP_RD_ENTRY_EV_LINK:
	case BGP_RD_ENTRY_EV_NODE_ADD:
	/* nobody finds an entry out of its root to take a new hold */
	case BGP_RD_ENTRY_EV_HOLD:
	case BGP_RD_ENTRY_EV_POP:
	case BGP_RD_ENTRY_EV_UNLIST:
	case BGP_RD_ENTRY_EV_TEARDOWN:
		break;
	}
	return BGP_RD_ENTRY_INVALID;
}

unsigned int bgp_rd_entry_step(struct bgp_rd_entry_state *state, enum bgp_rd_owner_phase owner,
			       enum bgp_rd_entry_event event)
{
	switch (state->phase) {
	case BGP_RD_ENTRY_NEW:
		return bgp_rd_entry_step_new(state, owner, event);
	case BGP_RD_ENTRY_ATTACHED:
		return bgp_rd_entry_step_attached(state, owner, event);
	case BGP_RD_ENTRY_DETACHED:
		return bgp_rd_entry_step_detached(state, event);
	case BGP_RD_ENTRY_DESTROYED:
		break;
	}
	return BGP_RD_ENTRY_INVALID;
}

bool bgp_rd_entry_release_may_pop(unsigned int popped, unsigned int budget)
{
	return popped < budget;
}

bool bgp_rib_resume_takes(enum bgp_rib_resume mode, int cmp)
{
	if (mode == BGP_RIB_RESUME_AT)
		return cmp >= 0;
	return cmp > 0;
}
