// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2027 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "label_hold.h"
#include "lib_errors.h"
#include "log.h"
#include "zclient.h"

struct label_hold_result label_hold_step(enum label_hold_state state, enum label_hold_event event,
					 bool ready)
{
	struct label_hold_result result = { .state = state };

	switch (state) {
	case LABEL_HOLD_OFF:
		if (event != LABEL_HOLD_EV_WANT && event != LABEL_HOLD_EV_OTHER)
			break;
		result.state = ready ? LABEL_HOLD_ASKS : LABEL_HOLD_WAITS;
		result.ask = ready;
		break;

	case LABEL_HOLD_WAITS:
	case LABEL_HOLD_REFUSED:
		switch (event) {
		case LABEL_HOLD_EV_WANT:
		case LABEL_HOLD_EV_OTHER:
		case LABEL_HOLD_EV_CONNECTED:
			result.state = ready ? LABEL_HOLD_ASKS : LABEL_HOLD_WAITS;
			result.ask = ready;
			break;
		case LABEL_HOLD_EV_UNWANT:
			result.state = LABEL_HOLD_OFF;
			break;
		case LABEL_HOLD_EV_LOST:
			result.state = LABEL_HOLD_WAITS;
			break;
		case LABEL_HOLD_EV_GIVEN:
		case LABEL_HOLD_EV_REFUSED:
			break;
		}
		break;

	case LABEL_HOLD_HELD:
		switch (event) {
		case LABEL_HOLD_EV_OTHER:
			result.state = LABEL_HOLD_ASKS_OTHER;
			result.give_back = LABEL_GIVE_BACK_OTHER;
			result.ask = true;
			break;
		case LABEL_HOLD_EV_UNWANT:
			result.state = LABEL_HOLD_OFF;
			result.use = LABEL_USE_STOP;
			result.give_back = LABEL_GIVE_BACK_ALL;
			break;
		case LABEL_HOLD_EV_LOST:
			result.state = LABEL_HOLD_KEPT;
			break;
		case LABEL_HOLD_EV_WANT:
		case LABEL_HOLD_EV_CONNECTED:
		case LABEL_HOLD_EV_GIVEN:
		case LABEL_HOLD_EV_REFUSED:
			break;
		}
		break;

	case LABEL_HOLD_KEPT:
		switch (event) {
		case LABEL_HOLD_EV_OTHER:
			/* nobody can give the other numbers, and these are not meant any more */
			result.state = ready ? LABEL_HOLD_ASKS : LABEL_HOLD_WAITS;
			result.use = LABEL_USE_STOP;
			result.ask = ready;
			break;
		case LABEL_HOLD_EV_UNWANT:
			result.state = LABEL_HOLD_OFF;
			result.use = LABEL_USE_STOP;
			break;
		case LABEL_HOLD_EV_CONNECTED:
			result.state = ready ? LABEL_HOLD_ASKS_AGAIN : LABEL_HOLD_KEPT;
			result.ask = ready;
			break;
		case LABEL_HOLD_EV_WANT:
		case LABEL_HOLD_EV_LOST:
		case LABEL_HOLD_EV_GIVEN:
		case LABEL_HOLD_EV_REFUSED:
			break;
		}
		break;

	case LABEL_HOLD_ASKS:
	case LABEL_HOLD_ASKS_AGAIN:
	case LABEL_HOLD_ASKS_OTHER:
		switch (event) {
		case LABEL_HOLD_EV_GIVEN:
			result.state = LABEL_HOLD_HELD;
			if (state == LABEL_HOLD_ASKS)
				result.use = LABEL_USE_START;
			else if (state == LABEL_HOLD_ASKS_AGAIN)
				result.use = LABEL_USE_AGAIN;
			else
				result.use = LABEL_USE_OTHER;
			break;
		case LABEL_HOLD_EV_REFUSED:
			result.state = LABEL_HOLD_REFUSED;
			result.give_back = LABEL_GIVE_BACK_ALL;
			if (state != LABEL_HOLD_ASKS)
				result.use = LABEL_USE_STOP;
			break;
		case LABEL_HOLD_EV_LOST:
			if (state == LABEL_HOLD_ASKS_AGAIN) {
				result.state = LABEL_HOLD_KEPT;
				break;
			}
			/* the numbers in use are given back already */
			result.state = LABEL_HOLD_WAITS;
			if (state == LABEL_HOLD_ASKS_OTHER)
				result.use = LABEL_USE_STOP;
			break;
		case LABEL_HOLD_EV_WANT:
		case LABEL_HOLD_EV_OTHER:
		case LABEL_HOLD_EV_UNWANT:
		case LABEL_HOLD_EV_CONNECTED:
			break;
		}
		break;
	}

	return result;
}

static bool label_range_same(const struct label_range *a, const struct label_range *b)
{
	return a->start == b->start && a->end == b->end;
}

enum label_answer label_range_ask(struct zclient *sync, const struct label_range *range)
{
	uint32_t start, end;

	zclient_sync_want(sync);
	if (sync->sock < 0)
		return LABEL_ANSWER_LOST;
	if (lm_get_label_chunk(sync, 0, range->start, range->end - range->start + 1, &start,
			       &end) == 0)
		return LABEL_ANSWER_GIVEN;
	return sync->sock < 0 ? LABEL_ANSWER_LOST : LABEL_ANSWER_REFUSED;
}

void label_range_give_back(struct zclient *sync, const struct label_range *range)
{
	if (sync->sock < 0)
		return;
	if (lm_release_label_chunk(sync, range->start, range->end) < 0)
		zlog_warn("The label range %u-%u was not given back to zebra", range->start,
			  range->end);
}

static bool label_manager_ready(struct zclient *sync)
{
	return sync && sync->sock >= 0;
}

static const struct label_manager_calls label_manager_zebra = {
	.want = zclient_sync_want,
	.ready = label_manager_ready,
	.ask = label_range_ask,
	.give_back = label_range_give_back,
};

DECLARE_DLIST(label_holds, struct label_hold, item);

/* Every hold of the daemon. */
static struct label_holds_head all_holds = INIT_DLIST(all_holds);

void label_hold_init(struct label_hold *hold, const char *name, struct zclient *sync,
		     void (*use)(void *arg, enum label_use use), void *arg)
{
	*hold = (struct label_hold){
		.state = LABEL_HOLD_OFF,
		.name = name,
		.sync = sync,
		.calls = &label_manager_zebra,
		.use = use,
		.arg = arg,
	};
	label_holds_add_tail(&all_holds, hold);
}

void label_hold_fini(struct label_hold *hold)
{
	assert(hold->state == LABEL_HOLD_OFF);
	label_holds_del(&all_holds, hold);
}

/*
 * The session that gave them is gone, and zebra has taken them back. The daemon
 * hears of the end by an event: whatever it does before that finds a session that
 * is not ready.
 */
static void label_hold_none_held(struct label_hold *hold)
{
	for (size_t i = 0; i < hold->num; i++)
		hold->ranges[i].held = false;
}

static void label_hold_give_back(struct label_hold *hold, enum label_give_back which)
{
	struct label_hold_range *range;

	for (size_t i = 0; i < hold->num; i++) {
		range = &hold->ranges[i];
		if (!hold->calls->ready(hold->sync)) {
			label_hold_none_held(hold);
			return;
		}
		if (!range->held || which == LABEL_GIVE_BACK_NONE ||
		    (which == LABEL_GIVE_BACK_OTHER &&
		     label_range_same(&range->given, &range->wanted)))
			continue;
		range->held = false;
		hold->calls->give_back(hold->sync, &range->given);
	}
}

static enum label_hold_event label_hold_ask(struct label_hold *hold)
{
	struct label_hold_range *range;

	/* it can have ended while ranges were given back */
	if (!hold->calls->ready(hold->sync)) {
		label_hold_none_held(hold);
		return LABEL_HOLD_EV_LOST;
	}

	for (size_t i = 0; i < hold->num; i++) {
		range = &hold->ranges[i];
		if (range->held)
			continue;
		switch (hold->calls->ask(hold->sync, &range->wanted)) {
		case LABEL_ANSWER_GIVEN:
			range->given = range->wanted;
			range->held = true;
			break;
		case LABEL_ANSWER_REFUSED:
			flog_err(EC_LIB_LABEL_RANGE_REFUSED,
				 "%s: zebra does not give the label range %u-%u, somebody else holds a part of it ('show debugging label-table' names them). The labels are not used. A dynamic-label-block in the router's mpls keeps the free labels of bgpd and ldpd out of it",
				 hold->name, range->wanted.start, range->wanted.end);
			return LABEL_HOLD_EV_REFUSED;
		case LABEL_ANSWER_LOST:
			label_hold_none_held(hold);
			return LABEL_HOLD_EV_LOST;
		}
	}
	return LABEL_HOLD_EV_GIVEN;
}

static void label_hold_event(struct label_hold *hold, enum label_hold_event event)
{
	struct label_hold_result result;

	assert(!hold->busy);
	hold->busy = true;
	do {
		result = label_hold_step(hold->state, event, hold->calls->ready(hold->sync));
		hold->state = result.state;
		if (result.use == LABEL_USE_STOP)
			hold->use(hold->arg, result.use);
		label_hold_give_back(hold, result.give_back);
		if (result.use != LABEL_USE_NONE && result.use != LABEL_USE_STOP)
			hold->use(hold->arg, result.use);
		if (result.ask)
			event = label_hold_ask(hold);
	} while (result.ask);
	hold->busy = false;
}

void label_holds_lost(void)
{
	struct label_hold *hold;

	frr_each (label_holds, &all_holds, hold) {
		label_hold_none_held(hold);
		label_hold_event(hold, LABEL_HOLD_EV_LOST);
	}
}

void label_holds_connected(void)
{
	struct label_hold *hold;

	/* whatever was given was given by another session */
	label_holds_lost();

	frr_each (label_holds, &all_holds, hold)
		if (hold->state == LABEL_HOLD_KEPT)
			label_hold_event(hold, LABEL_HOLD_EV_CONNECTED);
	frr_each (label_holds, &all_holds, hold)
		if (hold->state == LABEL_HOLD_WAITS)
			label_hold_event(hold, LABEL_HOLD_EV_CONNECTED);
}

void label_hold_want(struct label_hold *hold, const struct label_range *ranges, size_t num)
{
	bool other = hold->num != num;

	assert(num > 0 && num <= LABEL_HOLD_RANGES && (!hold->num || hold->num == num));
	hold->num = num;
	for (size_t i = 0; i < num; i++) {
		other = other || !label_range_same(&hold->ranges[i].wanted, &ranges[i]);
		hold->ranges[i].wanted = ranges[i];
	}
	hold->calls->want(hold->sync);
	label_hold_event(hold, other ? LABEL_HOLD_EV_OTHER : LABEL_HOLD_EV_WANT);
}

void label_hold_want_given(struct label_hold *hold, const struct label_range *range)
{
	struct label_hold_range *own = &hold->ranges[0];

	assert(hold->num <= 1);
	if (!hold->calls->ready(hold->sync)) {
		label_hold_want(hold, range, 1);
		return;
	}
	if (own->held)
		hold->calls->give_back(hold->sync, &own->given);
	hold->num = 1;
	own->given = *range;
	own->held = true;
	own->wanted = *range;
	label_hold_event(hold, LABEL_HOLD_EV_OTHER);
}

void label_hold_unwant(struct label_hold *hold)
{
	label_hold_event(hold, LABEL_HOLD_EV_UNWANT);
}
