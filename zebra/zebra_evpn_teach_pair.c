// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has the pair of devices that the frames for the switches below segments go through
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_teach_pair.h"

enum zevpn_pair_seen zevpn_pair_judge(const struct zevpn_pair_link *near,
				      const struct zevpn_pair_link *far, ifindex_t *remove)
{
	const bool near_ours = near->there && near->proven, far_ours = far->there && far->proven;

	*remove = near_ours ? near->ifindex : far_ours ? far->ifindex : IFINDEX_INTERNAL;
	if (!near->there && !far->there)
		return ZEVPN_PAIR_SEEN_NONE;
	if (!near_ours && !far_ours)
		return ZEVPN_PAIR_SEEN_OTHER;
	if (near_ours && far_ours && near->peer == far->ifindex && far->peer == near->ifindex &&
	    near->up && far->up && !near->enslaved && !far->enslaved)
		return ZEVPN_PAIR_SEEN_WHOLE;
	return ZEVPN_PAIR_SEEN_DAMAGED;
}

static enum zevpn_pair_op pair_fail(struct zevpn_pair *pair, int error, int64_t now)
{
	pair->state = ZEVPN_PAIR_FAILED;
	pair->error = error ? error : EIO;
	pair->again = now + ZEVPN_PAIR_PAUSE;
	return ZEVPN_PAIR_OP_NONE;
}

static enum zevpn_pair_op pair_seen(struct zevpn_pair *pair, const struct zevpn_pair_event *event,
				    int64_t now)
{
	if (event->error)
		return pair_fail(pair, event->error, now);
	pair->seen_into = event->into;
	pair->seen_out = event->out;
	/* a segment may want it as soon as zebra knows its configuration */
	if (!pair->wanted && !pair->settled) {
		pair->state = ZEVPN_PAIR_UNKNOWN;
		return ZEVPN_PAIR_OP_NONE;
	}
	switch (event->seen) {
	case ZEVPN_PAIR_SEEN_NONE:
		pair->state = ZEVPN_PAIR_NONE;
		if (!pair->wanted)
			return ZEVPN_PAIR_OP_NONE;
		/* somebody takes away what was made a moment ago */
		return pair->made ? pair_fail(pair, ENODEV, now) : ZEVPN_PAIR_OP_MAKE;
	case ZEVPN_PAIR_SEEN_OTHER:
		pair->state = pair->wanted ? ZEVPN_PAIR_TAKEN : ZEVPN_PAIR_NONE;
		return ZEVPN_PAIR_OP_NONE;
	case ZEVPN_PAIR_SEEN_DAMAGED:
		pair->state = ZEVPN_PAIR_UNKNOWN;
		return pair->made || pair->removed == ZEVPN_PAIR_REMOVALS
			       ? pair_fail(pair, EBUSY, now)
			       : ZEVPN_PAIR_OP_REMOVE;
	case ZEVPN_PAIR_SEEN_WHOLE:
		break;
	}
	if (!pair->wanted) {
		pair->state = ZEVPN_PAIR_UNKNOWN;
		return pair->removed == ZEVPN_PAIR_REMOVALS ? pair_fail(pair, EBUSY, now)
							    : ZEVPN_PAIR_OP_REMOVE;
	}
	if (pair->state == ZEVPN_PAIR_READY && pair->into == event->into && pair->out == event->out)
		return ZEVPN_PAIR_OP_NONE;
	pair->state = ZEVPN_PAIR_UNKNOWN;
	return ZEVPN_PAIR_OP_EMPTY;
}

static enum zevpn_pair_op pair_done(struct zevpn_pair *pair, int error, int64_t now)
{
	if (error)
		return pair_fail(pair, error, now);
	switch (pair->op) {
	case ZEVPN_PAIR_OP_MAKE:
		pair->made = true;
		return ZEVPN_PAIR_OP_LOOK;
	case ZEVPN_PAIR_OP_REMOVE:
		pair->removed++;
		return ZEVPN_PAIR_OP_LOOK;
	case ZEVPN_PAIR_OP_EMPTY:
		pair->state = ZEVPN_PAIR_READY;
		pair->into = pair->seen_into;
		pair->out = pair->seen_out;
		pair->error = 0;
		break;
	case ZEVPN_PAIR_OP_NONE:
	case ZEVPN_PAIR_OP_LOOK:
		break;
	}
	return ZEVPN_PAIR_OP_NONE;
}

static enum zevpn_pair_op pair_pass(struct zevpn_pair *pair)
{
	if (!pair->wanted && (!pair->settled || pair->state == ZEVPN_PAIR_NONE))
		return ZEVPN_PAIR_OP_NONE;
	return ZEVPN_PAIR_OP_LOOK;
}

enum zevpn_pair_op zevpn_pair_step(struct zevpn_pair *pair, const struct zevpn_pair_event *event,
				   int64_t now)
{
	const bool pause = pair->state == ZEVPN_PAIR_FAILED && now < pair->again;
	enum zevpn_pair_op op = ZEVPN_PAIR_OP_NONE;

	switch (event->type) {
	case ZEVPN_PAIR_EV_PASS:
		pair->made = false;
		pair->removed = 0;
		pair->wanted = event->wanted;
		pair->settled = event->settled;
		if (!pause)
			op = pair_pass(pair);
		break;
	case ZEVPN_PAIR_EV_LOST:
		if (pair->state != ZEVPN_PAIR_READY)
			break;
		/* new filters a moment ago did not help */
		if (pair->lost && now - pair->lost < ZEVPN_PAIR_PAUSE) {
			op = pair_fail(pair, event->error, now);
			break;
		}
		pair->made = false;
		pair->removed = 0;
		pair->lost = now;
		pair->state = ZEVPN_PAIR_UNKNOWN;
		op = ZEVPN_PAIR_OP_LOOK;
		break;
	case ZEVPN_PAIR_EV_END:
		pair->made = false;
		pair->removed = 0;
		pair->wanted = false;
		pair->settled = true;
		op = pair_pass(pair);
		break;
	case ZEVPN_PAIR_EV_SEEN:
		op = pair_seen(pair, event, now);
		break;
	case ZEVPN_PAIR_EV_DONE:
		op = pair_done(pair, event->error, now);
		break;
	}
	pair->op = op;
	return op;
}
