// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How a backend's start and its last connection ended, see mgmt_be_start.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <stddef.h>

#include "mgmtd/mgmt_be_start.h"

/* The end of a connection that nobody gave a reason for */
static enum mgmt_be_end end_of_step(const struct mgmt_be_start *start)
{
	switch (start->step) {
	case MGMT_BE_STEP_WAITING:
		return MGMT_BE_END_LEFT_WAITING;
	case MGMT_BE_STEP_VALIDATING:
		return MGMT_BE_END_LEFT_VALIDATING;
	case MGMT_BE_STEP_APPLYING:
		return MGMT_BE_END_LEFT_APPLYING;
	case MGMT_BE_STEP_CONFIGURED:
		return start->partly ? MGMT_BE_END_RAN_PARTLY : MGMT_BE_END_RAN;
	case MGMT_BE_STEP_DOWN:
	case MGMT_BE_STEP_COUNT:
		break;
	}
	return MGMT_BE_END_NONE;
}

/* The backend did not get its configuration, for a reason that is about it */
static bool end_is_failed_start(enum mgmt_be_end end)
{
	switch (end) {
	case MGMT_BE_END_REFUSED:
	case MGMT_BE_END_LATE_VALIDATING:
	case MGMT_BE_END_LATE_APPLYING:
	case MGMT_BE_END_LEFT_VALIDATING:
	case MGMT_BE_END_LEFT_APPLYING:
	case MGMT_BE_END_DROPPED:
		return true;
	case MGMT_BE_END_NONE:
	case MGMT_BE_END_RAN:
	case MGMT_BE_END_RAN_PARTLY:
	case MGMT_BE_END_LEFT_WAITING:
	case MGMT_BE_END_COUNT:
		break;
	}
	return false;
}

/* The first reason of a connection counts, what follows comes from it */
static bool cause_set(struct mgmt_be_start *start, enum mgmt_be_end cause)
{
	if (start->step == MGMT_BE_STEP_DOWN || start->cause != MGMT_BE_END_NONE)
		return false;
	start->cause = cause;
	return true;
}

bool mgmt_be_start_step(struct mgmt_be_start *start, enum mgmt_be_start_event event)
{
	enum mgmt_be_end end;

	switch (event) {
	case MGMT_BE_START_CONNECTED:
		start->step = MGMT_BE_STEP_WAITING;
		start->cause = MGMT_BE_END_NONE;
		start->partly = false;
		return false;
	case MGMT_BE_START_SENT:
		if (start->step == MGMT_BE_STEP_WAITING)
			start->step = MGMT_BE_STEP_VALIDATING;
		return false;
	case MGMT_BE_START_ACCEPTED:
		if (start->step == MGMT_BE_STEP_VALIDATING)
			start->step = MGMT_BE_STEP_APPLYING;
		return false;
	case MGMT_BE_START_REFUSED:
		return start->step == MGMT_BE_STEP_VALIDATING &&
		       cause_set(start, MGMT_BE_END_REFUSED);
	case MGMT_BE_START_TROUBLE:
		if (start->step != MGMT_BE_STEP_APPLYING || start->partly ||
		    start->cause != MGMT_BE_END_NONE)
			return false;
		start->partly = true;
		return true;
	case MGMT_BE_START_LATE:
		if (start->step == MGMT_BE_STEP_VALIDATING)
			cause_set(start, MGMT_BE_END_LATE_VALIDATING);
		else if (start->step == MGMT_BE_STEP_APPLYING)
			cause_set(start, MGMT_BE_END_LATE_APPLYING);
		return false;
	case MGMT_BE_START_CONFIGURED:
		/* a connection that ends for a reason is not up */
		if (start->step == MGMT_BE_STEP_DOWN || start->cause != MGMT_BE_END_NONE)
			return false;
		start->step = MGMT_BE_STEP_CONFIGURED;
		start->last = MGMT_BE_END_NONE;
		return false;
	case MGMT_BE_START_DROPPED:
		return cause_set(start, MGMT_BE_END_DROPPED);
	case MGMT_BE_START_GONE:
		if (start->step == MGMT_BE_STEP_DOWN)
			return false;
		end = start->cause != MGMT_BE_END_NONE ? start->cause : end_of_step(start);
		start->step = MGMT_BE_STEP_DOWN;
		start->cause = MGMT_BE_END_NONE;
		start->partly = false;
		/* one that tried nothing does not hide why the one before failed */
		if (end == MGMT_BE_END_LEFT_WAITING && end_is_failed_start(start->last))
			return false;
		start->last = end;
		return true;
	case MGMT_BE_START_EVENT_COUNT:
		break;
	}
	return false;
}

bool mgmt_be_end_has_reason(enum mgmt_be_end end)
{
	return end == MGMT_BE_END_REFUSED || end == MGMT_BE_END_RAN_PARTLY ||
	       end == MGMT_BE_END_DROPPED;
}

static const struct {
	const char *name;
	const char *text;
} ends[MGMT_BE_END_COUNT] = {
	[MGMT_BE_END_NONE] = { "none", "nothing to report" },
	[MGMT_BE_END_RAN] = { "ran", "it ran with its configuration, then its connection closed" },
	[MGMT_BE_END_RAN_PARTLY] = { "ran-partly",
				     "it could not apply all of its configuration, then its connection closed" },
	[MGMT_BE_END_REFUSED] = { "refused", "it refused its configuration" },
	[MGMT_BE_END_LATE_VALIDATING] = { "validation-timeout",
					  "it did not check its configuration in time, mgmtd closed the connection" },
	[MGMT_BE_END_LATE_APPLYING] = { "apply-timeout",
					"it did not apply its configuration in time, mgmtd closed the connection" },
	[MGMT_BE_END_LEFT_WAITING] = { "closed-before-configuration",
				       "its connection closed before mgmtd sent its configuration" },
	[MGMT_BE_END_LEFT_VALIDATING] = { "closed-while-validating",
					  "its connection closed while it checked its configuration" },
	[MGMT_BE_END_LEFT_APPLYING] = { "closed-while-applying",
					"its connection closed while it applied its configuration" },
	[MGMT_BE_END_DROPPED] = { "dropped", "mgmtd closed its connection" },
};

const char *mgmt_be_end_name(enum mgmt_be_end end)
{
	return end < MGMT_BE_END_COUNT ? ends[end].name : ends[MGMT_BE_END_NONE].name;
}

const char *mgmt_be_end_text(enum mgmt_be_end end)
{
	return end < MGMT_BE_END_COUNT ? ends[end].text : ends[MGMT_BE_END_NONE].text;
}
