// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the dataplane holds of a nexthop group: the decisions, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_nhg_fib.h"

/* One request at a time: while one is on its way its answer decides. */
static enum nhg_fib_action send_if_needed(const struct nhg_fib_state *state, bool usable)
{
	if (!usable || state->queued)
		return NHG_FIB_NOTHING;
	return !state->installed || state->stale ? NHG_FIB_SEND : NHG_FIB_NOTHING;
}

enum nhg_fib_action nhg_fib_step(struct nhg_fib_state *state, enum nhg_fib_event event,
				 bool usable, bool named)
{
	/* answered already, or by somebody zebra did not ask */
	if ((event == NHG_FIB_ACCEPTED || event == NHG_FIB_REFUSED) && !state->queued)
		return NHG_FIB_NOTHING;

	switch (event) {
	case NHG_FIB_WANTED:
		return send_if_needed(state, usable);
	case NHG_FIB_OUTDATED:
		state->stale = state->installed || state->queued;
		return NHG_FIB_NOTHING;
	case NHG_FIB_EXCHANGED:
		/* one that cannot be sent waits: the answer says what is there */
		state->stale = state->installed || state->queued;
		return usable ? NHG_FIB_SEND : NHG_FIB_NOTHING;
	case NHG_FIB_LOST:
		/* the request on its way may have been taken before the loss */
		state->installed = false;
		state->stale = state->queued;
		return NHG_FIB_NOTHING;
	case NHG_FIB_FORGOTTEN:
		*state = (struct nhg_fib_state){};
		return NHG_FIB_NOTHING;
	case NHG_FIB_SENT:
		state->queued = true;
		state->stale = false;
		return NHG_FIB_NOTHING;
	case NHG_FIB_NOT_SENT:
		state->stale = state->installed || state->queued;
		return NHG_FIB_NOTHING;
	case NHG_FIB_TAKEN_BEFORE:
		/* if the last one is refused this is what the dataplane has */
		state->installed = state->installed || state->queued;
		return NHG_FIB_NOTHING;
	case NHG_FIB_ACCEPTED:
		/*
		 * Also a request that no longer counts may have left an object,
		 * which is to be replaced now or deleted in the end.
		 */
		state->queued = false;
		state->installed = true;
		state->stale = state->stale || !named;
		return state->stale ? send_if_needed(state, usable) : NHG_FIB_TELL_INSTALLED;
	case NHG_FIB_REFUSED: {
		bool again = usable && (state->stale || !named);

		/*
		 * What was there before is there still. The same request is not
		 * repeated by itself, whoever needs the group next asks again.
		 */
		state->queued = false;
		state->stale = state->installed;
		return again ? NHG_FIB_SEND : NHG_FIB_TELL_FAILED;
	}
	}

	assert(!"Reached end of function we should never hit");
}

bool nhg_fib_keeps(const struct nhg_fib_state *state, bool keeps)
{
	return !keeps && state->installed && !state->queued && !state->stale;
}

bool nhg_fib_kept_end(enum nhg_fib_event event)
{
	switch (event) {
	case NHG_FIB_TAKEN_BEFORE:
	case NHG_FIB_ACCEPTED:
	case NHG_FIB_LOST:
	case NHG_FIB_FORGOTTEN:
		return true;
	case NHG_FIB_WANTED:
	case NHG_FIB_OUTDATED:
	case NHG_FIB_EXCHANGED:
	case NHG_FIB_SENT:
	case NHG_FIB_NOT_SENT:
	case NHG_FIB_REFUSED:
		break;
	}
	return false;
}

static bool same_member(const struct nhg_fib_member *a, const struct nhg_fib_member *b)
{
	return a->id == b->id && a->weight == b->weight && a->request == b->request;
}

bool nhg_fib_named(const struct nhg_fib *fib, const struct nhg_fib_member *members, uint16_t count)
{
	uint16_t i;

	if (!fib->request || fib->count != count)
		return false;
	for (i = 0; i < count; i++)
		if (!same_member(&fib->members[i], &members[i]))
			return false;
	return true;
}

bool nhg_fib_names(const struct nhg_fib *fib, uint32_t id, uint64_t request)
{
	uint16_t i;

	if (!fib->request)
		return false;
	for (i = 0; i < fib->count; i++)
		if (fib->members[i].id == id)
			return fib->members[i].request == request;
	return false;
}

bool nhg_fib_left(const struct nhg_fib *fib, const struct nhg_fib_member *members, uint16_t count,
		  bool (*dropped)(uint32_t id))
{
	uint16_t i, left = 0;

	if (!fib->request)
		return false;
	/* both lists are in the order of the group's members */
	for (i = 0; i < fib->count; i++) {
		if (left < count && same_member(&fib->members[i], &members[left]))
			left++;
		else if (!dropped(fib->members[i].id))
			return false;
	}
	return left == count;
}

/* The member of this id, NULL: the last request did not name it as it is. */
static struct nhg_fib_member *named_member(const struct nhg_fib *fib,
					   const struct nhg_fib_member *member)
{
	uint16_t i;

	for (i = 0; i < fib->count; i++)
		if (fib->members[i].id == member->id && fib->members[i].request == member->request)
			return &fib->members[i];
	return NULL;
}

void nhg_fib_hold(const struct nhg_fib *fib, struct nhg_fib_member *members, uint16_t count)
{
	const struct nhg_fib_member *before;
	uint16_t i;

	for (i = 0; i < count; i++) {
		before = named_member(fib, &members[i]);
		members[i].held = before && before->held;
	}
}

void nhg_fib_taken(struct nhg_fib *fib, const struct nhg_fib_member *members, uint16_t count)
{
	struct nhg_fib_member *named;
	uint16_t i;

	/* one that was lost since is not among them, or was sent again */
	for (i = 0; i < count; i++) {
		named = named_member(fib, &members[i]);
		if (named)
			named->held = true;
	}
}

bool nhg_fib_holds(struct nhg_fib *fib, bool (*dropped)(uint32_t id))
{
	bool holds = false;
	uint16_t i;

	for (i = 0; i < fib->count; i++) {
		struct nhg_fib_member *member = &fib->members[i];

		member->held = member->held && !dropped(member->id);
		holds = holds || member->held;
	}
	return holds;
}
