// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a node that is new, or was cut off, gives its hosts the ports of its segments
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_start.h"

static void start_hold(struct zevpn_start *start, int64_t now)
{
	start->place = ZEVPN_START_HOLDS;
	start->since = now;
}

static void start_serve(struct zevpn_start *start)
{
	start->place = ZEVPN_START_SERVES;
	start->since = 0;
	start->is_new = false;
}

/* When the ports are held, and for how long. False: there is no verdict. */
static bool start_judge(struct zevpn_start *start, const struct zevpn_start_facts *facts,
			int64_t now)
{
	if (start->place == ZEVPN_START_NOT_JUDGED) {
		/* a node that is not new needs no limit */
		if (!facts->ready || (!facts->marked && !facts->limit_known))
			return false;
		start_hold(start, now);
		start->is_new = true;
	}
	if (facts->marked && start->is_new) {
		start->is_new = false;
		start->since = 0;
		if (start->place == ZEVPN_START_HOLDS)
			start->place = ZEVPN_START_SERVES;
	}

	if (facts->uplinks == ZEVPN_START_UPLINKS_DOWN) {
		start->place = ZEVPN_START_CUT_OFF;
		return true;
	}
	if (start->place == ZEVPN_START_CUT_OFF) {
		/* uplinks that are not asked for any more say nothing of the routes */
		if (facts->uplinks == ZEVPN_START_UPLINKS_GOOD) {
			start_hold(start, now);
			start->is_new = false;
		} else if (start->since)
			start->place = ZEVPN_START_HOLDS;
		else
			start_serve(start);
	}
	if (start->place == ZEVPN_START_HOLDS &&
	    (facts->routes_in || now - start->since >= facts->limit))
		start_serve(start);
	return true;
}

/* What the ports are to be told. */
static enum zevpn_start_ports start_ports(const struct zevpn_start *start,
					  const struct zevpn_start_facts *facts)
{
	switch (start->place) {
	case ZEVPN_START_HOLDS:
		return ZEVPN_START_PORTS_HELD;
	case ZEVPN_START_CUT_OFF:
		return ZEVPN_START_PORTS_CUT_OFF;
	case ZEVPN_START_SERVES:
		return ZEVPN_START_PORTS_FREE;
	case ZEVPN_START_NOT_JUDGED:
		break;
	}
	return facts->uplinks == ZEVPN_START_UPLINKS_DOWN ? ZEVPN_START_PORTS_LEFT_CUT_OFF
							  : ZEVPN_START_PORTS_LEFT;
}

/* The same write waits after a refusal. The other one does not: it can be in front of a hold. */
static bool start_mark_waits(struct zevpn_start *start, enum zevpn_start_op op, int64_t now)
{
	if (start->refused != op || now >= start->mark_at)
		start->mark_at = 0;
	return start->mark_at;
}

/* The mark goes, the ports hear, the links are released, the mark comes. */
static enum zevpn_start_op start_next(struct zevpn_start *start, enum zevpn_start_event event,
				      enum zevpn_start_ports ports, int64_t now)
{
	const enum zevpn_start_op was = start->op;
	const bool serves = start->place == ZEVPN_START_SERVES;

	if (start->place != ZEVPN_START_NOT_JUDGED && !serves &&
	    start->marks != ZEVPN_START_MARKS_OFF &&
	    !start_mark_waits(start, ZEVPN_START_MARK_OFF, now))
		return ZEVPN_START_MARK_OFF;
	if (start->ports != ports) {
		start->ports = ports;
		return ZEVPN_START_TELL_PORTS;
	}
	if (!serves || start->marks == ZEVPN_START_MARKS_ON ||
	    start_mark_waits(start, ZEVPN_START_MARK_ON, now))
		return ZEVPN_START_NOTHING;
	if (was != ZEVPN_START_ASK_RELEASED)
		return ZEVPN_START_ASK_RELEASED;
	/* who releases the last one says so */
	return event == ZEVPN_START_EV_DONE ? ZEVPN_START_MARK_ON : ZEVPN_START_NOTHING;
}

struct zevpn_start_answer zevpn_start_step(struct zevpn_start *start, enum zevpn_start_event event,
					   const struct zevpn_start_facts *facts, int64_t now)
{
	const bool mark = start->op == ZEVPN_START_MARK_ON || start->op == ZEVPN_START_MARK_OFF;
	struct zevpn_start_answer answer = {};

	if (event == ZEVPN_START_EV_DONE && mark) {
		start->marks = start->op == ZEVPN_START_MARK_ON ? ZEVPN_START_MARKS_ON
								: ZEVPN_START_MARKS_OFF;
		start->mark_at = 0;
	} else if (event == ZEVPN_START_EV_FAILED && mark) {
		/* some ports can have it now */
		start->marks = ZEVPN_START_MARKS_NOT_KNOWN;
		start->refused = start->op;
		start->mark_at = now + ZEVPN_START_MARK_AGAIN;
	} else if (event == ZEVPN_START_EV_SEGMENT) {
		start->marks = ZEVPN_START_MARKS_NOT_KNOWN;
		start->mark_at = 0;
		start->ports = ZEVPN_START_PORTS_LEFT;
	}
	if (event == ZEVPN_START_EV_LOOK || event == ZEVPN_START_EV_SEGMENT)
		start->op = ZEVPN_START_NOTHING;

	answer.judged = start_judge(start, facts, now);
	answer.hold = start->place == ZEVPN_START_HOLDS;
	if (answer.hold)
		answer.look_at = start->since + facts->limit;
	start->op = start_next(start, event, start_ports(start, facts), now);
	answer.op = start->op;
	if (start->mark_at && (!answer.look_at || start->mark_at < answer.look_at))
		answer.look_at = start->mark_at;
	return answer;
}
