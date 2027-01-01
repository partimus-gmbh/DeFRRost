// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra does with the stale state of a restarted client in one VRF.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_gr_record.h"

#define WHOLE	   (1 << ZEBRA_GR_WHOLE)
#define EVERYTHING ((1 << ZEBRA_GR_NFAMILIES) - 1 + WHOLE)

/* a family that the client says nothing about is not complete */
static bool all_complete(const struct zebra_gr_record *record, bool evpn)
{
	return record->complete[ZEBRA_GR_IPV4] && record->complete[ZEBRA_GR_IPV6] &&
	       (record->complete[ZEBRA_GR_EVPN] || !evpn);
}

/* More is stale. A stale time that runs is that of this restart, it goes on. */
static void timer_runs(struct zebra_gr_record *record, struct zebra_gr_todo *todo)
{
	if (record->timer)
		return;
	record->timer = true;
	/* an end that waits is that of an earlier restart */
	record->over = false;
	todo->timer_starts = true;
}

static void timer_ends(struct zebra_gr_record *record, struct zebra_gr_todo *todo)
{
	todo->timer_stops = record->timer;
	record->timer = false;
}

struct zebra_gr_todo zebra_gr_record_step(struct zebra_gr_record *record, enum zebra_gr_event event,
					  enum zebra_gr_family family, bool evpn)
{
	struct zebra_gr_todo todo = {};

	switch (event) {
	case ZEBRA_GR_PENDING:
		record->complete[family] = false;
		break;
	case ZEBRA_GR_COMPLETE:
		record->complete[family] = true;
		todo.sweep = 1 << family;
		if (all_complete(record, evpn)) {
			todo.sweep |= WHOLE;
			timer_ends(record, &todo);
			todo.ends = !record->asked;
		}
		break;
	case ZEBRA_GR_ENABLED:
		record->asked = true;
		break;
	case ZEBRA_GR_SESSION_BACK_WITHOUT:
		record->away = false;
		fallthrough;
	case ZEBRA_GR_DISABLED:
		todo.sweep = EVERYTHING;
		timer_ends(record, &todo);
		todo.ends = true;
		break;
	case ZEBRA_GR_SESSION_ENDS:
		record->away = true;
		record->asked = false;
		for (family = 0; family < ZEBRA_GR_NFAMILIES; family++)
			record->complete[family] = false;
		timer_runs(record, &todo);
		break;
	case ZEBRA_GR_SESSION_BACK:
		record->away = false;
		break;
	case ZEBRA_GR_TIME_OVER:
		record->timer = false;
		record->over = true;
		todo.sweep = EVERYTHING;
		todo.end_waits = true;
		break;
	case ZEBRA_GR_END_DUE:
		todo.ends = record->over && !record->asked;
		record->over = false;
		break;
	case ZEBRA_GR_NEVENTS:
		break;
	}

	return todo;
}

struct zebra_gr_todo zebra_gr_record_older_ends(struct zebra_gr_record *record,
						const struct zebra_gr_record *older,
						bool older_first, bool evpn)
{
	struct zebra_gr_todo todo = {};

	if (!older)
		return todo;

	if (record->away) {
		/* the end of the stale time swept what any ended session said */
		if (!record->timer)
			return todo;
	} else {
		for (enum zebra_gr_family family = 0; family < ZEBRA_GR_NFAMILIES; family++)
			if (record->complete[family])
				todo.sweep |= 1 << family;
		if (all_complete(record, evpn)) {
			todo.sweep |= WHOLE;
			return todo;
		}
	}

	if (older->timer && (!record->timer || older_first)) {
		record->timer = true;
		record->over = false;
		todo.timer_taken = true;
	} else {
		timer_runs(record, &todo);
	}
	return todo;
}

struct zebra_gr_sessions zebra_gr_session_ends(bool synchronous, uint32_t session_id,
					       uint32_t number)
{
	/* a record can keep what the main session said, that is for its own end alone */
	if (synchronous || session_id)
		return (struct zebra_gr_sessions){ .first = number, .last = number };
	/* an earlier life of the daemon is at its end too */
	return (struct zebra_gr_sessions){ .first = 0, .last = number };
}
