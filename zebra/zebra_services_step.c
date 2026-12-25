// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The steps to the delivery of a gateway's MAC (zebra_services_step.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_services_step.h"

enum zsvc_goal zsvc_goal(const struct zsvc_goal_facts *facts, enum zsvc_why *why)
{
	*why = ZSVC_WHY_NOTHING;
	if (facts->role == ZSVC_VRRP_MASTER && facts->device && (!facts->routes || facts->handle))
		return ZSVC_GOAL_SERVING;

	if (!facts->standby_forwarding || !facts->routes || facts->role != ZSVC_VRRP_BACKUP)
		*why = ZSVC_WHY_NO_BACKUP;
	else if (!facts->handle)
		*why = ZSVC_WHY_HANDLE;
	else if (!facts->device)
		*why = ZSVC_WHY_DEVICE;
	else if (!facts->alone)
		*why = ZSVC_WHY_NOT_ALONE;
	else if (facts->ipv4 && facts->rpf == ZSVC_RPF_DROPS)
		*why = ZSVC_WHY_RPF;
	else if (facts->ipv4 && facts->rpf == ZSVC_RPF_UNKNOWN)
		*why = ZSVC_WHY_RPF_UNKNOWN;
	else if (facts->other_filter)
		*why = ZSVC_WHY_OTHER_FILTER;
	return *why == ZSVC_WHY_NOTHING ? ZSVC_GOAL_FORWARDING : ZSVC_GOAL_CLOSED;
}

/* What draws frames comes in from the addresses on, protection comes first */
enum zsvc_obj zsvc_step_order(enum zsvc_goal goal, unsigned int i)
{
	static const enum zsvc_obj to_open[ZSVC_OBJS] = { ZSVC_OBJ_ADDR, ZSVC_OBJ_ENTRY,
							  ZSVC_OBJ_FILTER };
	static const enum zsvc_obj to_close[ZSVC_OBJS] = { ZSVC_OBJ_FILTER, ZSVC_OBJ_ENTRY,
							   ZSVC_OBJ_ADDR };

	return goal == ZSVC_GOAL_CLOSED ? to_close[i] : to_open[i];
}

/*
 * The filter first: a macvlan takes the frames for its MAC also without a
 * carrier, and without the set's addresses this node would route those for them
 * back out. An entry in front of a filter that does not come in goes at once, if
 * the node has just learned that it cannot route: the frames go to the master.
 */
static enum zsvc_word word_closed(enum zsvc_obj obj, const struct zsvc_known *known)
{
	if (obj == ZSVC_OBJ_FILTER)
		return ZSVC_WORD_IN;
	if (known->done[ZSVC_OBJ_FILTER])
		return ZSVC_WORD_OUT;
	return obj == ZSVC_OBJ_ENTRY && known->filter_refused ? ZSVC_WORD_OUT : ZSVC_WORD_WAIT;
}

static enum zsvc_word word_serving(enum zsvc_obj obj, const struct zsvc_known *known)
{
	switch (obj) {
	case ZSVC_OBJ_ENTRY:
		return known->done[ZSVC_OBJ_ADDR] ? ZSVC_WORD_IN : ZSVC_WORD_WAIT;
	case ZSVC_OBJ_FILTER:
		return known->done[ZSVC_OBJ_ADDR] && known->done[ZSVC_OBJ_ENTRY] ? ZSVC_WORD_OUT
										 : ZSVC_WORD_WAIT;
	case ZSVC_OBJ_ADDR:
	case ZSVC_OBJS:
		break;
	}
	return ZSVC_WORD_IN;
}

/*
 * The entry and the filter are never left in together, the frames would be lost
 * here with a master beside. If the filter does not go the entry does, and the
 * removal is still asked for: behind it both are tried from the start.
 */
static enum zsvc_word word_forwarding(enum zsvc_obj obj, const struct zsvc_known *known)
{
	if (obj == ZSVC_OBJ_ADDR || known->filter_stays)
		return ZSVC_WORD_OUT;
	if (obj == ZSVC_OBJ_ENTRY || known->entry_refused)
		return ZSVC_WORD_IN;
	return known->done[ZSVC_OBJ_ENTRY] ? ZSVC_WORD_OUT : ZSVC_WORD_WAIT;
}

enum zsvc_word zsvc_step_word(enum zsvc_goal goal, enum zsvc_obj obj,
			      const struct zsvc_known *known)
{
	switch (goal) {
	case ZSVC_GOAL_SERVING:
		return word_serving(obj, known);
	case ZSVC_GOAL_FORWARDING:
		return word_forwarding(obj, known);
	case ZSVC_GOAL_CLOSED:
		break;
	}
	return word_closed(obj, known);
}

bool zsvc_step_filter_due(enum zsvc_goal goal, const struct zsvc_known *known)
{
	switch (goal) {
	case ZSVC_GOAL_SERVING:
		return known->done[ZSVC_OBJ_ADDR] && known->done[ZSVC_OBJ_ENTRY];
	case ZSVC_GOAL_FORWARDING:
		/* its own one is not in the way, and is in again if the entry is refused */
		return !known->entry_refused || known->done[ZSVC_OBJ_FILTER];
	case ZSVC_GOAL_CLOSED:
		break;
	}
	return known->done[ZSVC_OBJ_FILTER];
}
