// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra gives its Ethernet segments up in front of a stop
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_mh_leave.h"

/* Whether the script is to find the file. */
static bool leave_file_wanted(const struct zevpn_leave *leave,
			      const struct zevpn_leave_facts *facts)
{
	if (leave->ended)
		return false;
	return leave->until ? !leave->over : facts->wanted;
}

static enum zevpn_leave_op leave_next(const struct zevpn_leave *leave,
				      const struct zevpn_leave_facts *facts)
{
	const bool wanted = leave_file_wanted(leave, facts);

	if (leave->told != !!leave->until && !leave->ended)
		return ZEVPN_LEAVE_TELL_PORTS;
	if (leave->file_at ||
	    leave->file == (wanted ? ZEVPN_LEAVE_FILE_THERE : ZEVPN_LEAVE_FILE_NONE))
		return ZEVPN_LEAVE_NOTHING;
	return wanted ? ZEVPN_LEAVE_WRITE : ZEVPN_LEAVE_REMOVE;
}

struct zevpn_leave_answer zevpn_leave_step(struct zevpn_leave *leave, enum zevpn_leave_event event,
					   const struct zevpn_leave_facts *facts, int64_t now)
{
	struct zevpn_leave_answer answer = {};

	switch (event) {
	case ZEVPN_LEAVE_EV_ASKED:
		if (leave->ended)
			break;
		/*
		 * Each request has its whole time, and all of the work: a segment can have come
		 * since the script before went on. What is given up stays so.
		 */
		leave->until = now + ZEVPN_LEAVE_LIMIT;
		leave->told = false;
		leave->over = false;
		break;
	case ZEVPN_LEAVE_EV_ENDS:
		leave->ended = true;
		/* there is no later try */
		leave->file_at = 0;
		break;
	case ZEVPN_LEAVE_EV_DONE:
		if (leave->op == ZEVPN_LEAVE_TELL_PORTS)
			leave->told = !!leave->until;
		else
			leave->file = leave->op == ZEVPN_LEAVE_WRITE ? ZEVPN_LEAVE_FILE_THERE
								     : ZEVPN_LEAVE_FILE_NONE;
		break;
	case ZEVPN_LEAVE_EV_FAILED:
		leave->file = ZEVPN_LEAVE_FILE_NOT_KNOWN;
		leave->file_at = now + ZEVPN_LEAVE_FILE_AGAIN;
		break;
	case ZEVPN_LEAVE_EV_LOOK:
		break;
	}

	if (leave->until && !leave->ended && now >= leave->until)
		leave->until = 0;
	if (!leave->until)
		leave->over = false;
	else if (leave->told && !facts->owed)
		leave->over = true;
	if (leave->file_at && now >= leave->file_at)
		leave->file_at = 0;

	leave->op = leave_next(leave, facts);
	answer.op = leave->op;
	answer.leaves = !!leave->until;
	answer.late = leave->over || leave->ended;
	if (!leave->ended) {
		answer.look_at = leave->until;
		if (leave->file_at && (!answer.look_at || leave->file_at < answer.look_at))
			answer.look_at = leave->file_at;
	}
	return answer;
}
