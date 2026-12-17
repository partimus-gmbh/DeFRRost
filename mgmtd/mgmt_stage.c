// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The staging of a load's classic lines, one line at a time, without I/O
 * (mgmtd/mgmt_stage.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <string.h>

#include "mgmtd/mgmt_stage.h"

static void refuse(struct mgmt_stage_step *step, enum mgmt_stage_reason reason)
{
	step->action = MGMT_STAGE_REFUSE;
	step->reason = reason;
}

static int depth_change(enum mgmt_stage_node node)
{
	switch (node) {
	case MGMT_STAGE_NODE_ENTER:
		return 1;
	case MGMT_STAGE_NODE_EXIT:
		return -1;
	case MGMT_STAGE_NODE_NONE:
	case MGMT_STAGE_NODE_COUNT:
		break;
	}
	return 0;
}

/*
 * A line of a direct block, or a deferred line that opens one: recorded
 * with its node change, never run here. Inside the block only deferred
 * lines and the exit that leaves it belong.
 */
static void step_direct(const struct mgmt_stage_line *line, struct mgmt_stage_step *step)
{
	int change = depth_change(line->node);

	if (line->cls == MGMT_STAGE_DEFERRED) {
		/* an exit from a direct block outside of one */
		if (!line->in_direct && change < 0) {
			refuse(step, MGMT_STAGE_REASON_CONTEXT);
			return;
		}
	} else if (line->cls != MGMT_STAGE_STRUCTURAL || change >= 0) {
		/* a line that edits or moves elsewhere inside a direct block */
		refuse(step, MGMT_STAGE_REASON_CONTEXT);
		return;
	}
	step->action = MGMT_STAGE_RECORD_DIRECT;
	step->direct_depth = change;
}

void mgmt_stage_line_dispatch(const struct mgmt_stage_match *match, struct mgmt_stage_step *step)
{
	memset(step, 0, sizeof(*step));
	step->action = MGMT_STAGE_RUN;
}

void mgmt_stage_line_step(const struct mgmt_stage_line *line, struct mgmt_stage_step *step)
{
	memset(step, 0, sizeof(*step));
	step->action = MGMT_STAGE_CONTINUE;

	/* the parser never walks up: the stream carries every exit */
	if (line->result == MGMT_STAGE_NO_MATCH) {
		refuse(step, MGMT_STAGE_REASON_UNKNOWN);
		return;
	}
	if (line->cls == MGMT_STAGE_REFUSED || line->cls >= MGMT_STAGE_CLASS_COUNT) {
		refuse(step, MGMT_STAGE_REASON_FORBIDDEN);
		return;
	}
	if (line->sticky) {
		refuse(step, MGMT_STAGE_REASON_STICKY);
		return;
	}
	if (line->cls == MGMT_STAGE_DEFERRED || line->in_direct) {
		step_direct(line, step);
		return;
	}
	switch (line->result) {
	case MGMT_STAGE_SUCCESS:
		step->keeps_edit = line->cls == MGMT_STAGE_MODEL || line->cls == MGMT_STAGE_SPLIT;
		break;
	case MGMT_STAGE_NOTHING_TODO:
		/* a success without an edit, as the file reader takes it */
		break;
	case MGMT_STAGE_WARNING:
	case MGMT_STAGE_NO_MATCH:
	case MGMT_STAGE_ERROR:
	case MGMT_STAGE_RESULT_COUNT:
		refuse(step, MGMT_STAGE_REASON_RESULT);
		break;
	}
}

void mgmt_stage_end(bool in_direct, bool sticky, struct mgmt_stage_step *step)
{
	memset(step, 0, sizeof(*step));
	step->action = MGMT_STAGE_CONTINUE;
	if (sticky)
		refuse(step, MGMT_STAGE_REASON_STICKY);
	else if (in_direct)
		refuse(step, MGMT_STAGE_REASON_CONTEXT);
}

enum mgmt_load_staging mgmt_stage_report(enum mgmt_stage_reason reason)
{
	switch (reason) {
	case MGMT_STAGE_REASON_NONE:
		return MGMT_LOAD_STAGE_OK;
	case MGMT_STAGE_REASON_UNKNOWN:
		return MGMT_LOAD_STAGE_UNKNOWN;
	case MGMT_STAGE_REASON_STICKY:
		return MGMT_LOAD_STAGE_STICKY;
	case MGMT_STAGE_REASON_CONTEXT:
		return MGMT_LOAD_STAGE_CONTEXT;
	case MGMT_STAGE_REASON_FORBIDDEN:
	case MGMT_STAGE_REASON_RESULT:
	case MGMT_STAGE_REASON_COUNT:
		break;
	}
	return MGMT_LOAD_STAGE_LINE_REFUSED;
}
