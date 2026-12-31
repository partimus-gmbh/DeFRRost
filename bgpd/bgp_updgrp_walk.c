// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The walk of a table for one group of receivers, in pieces.
 *
 * A walk of a large table takes seconds, and many groups can owe one at the
 * same time. So each walk goes in pieces, and the walks of the whole daemon
 * take turns: one piece of one walk between two looks at the sockets.
 *
 * Between two pieces everything can happen to the table and to the group.
 * What makes that safe is that a walk has no copy of anything: it sends what
 * the table says when it comes by. A change in between is sent when it
 * happens, wherever the walk stands. What the group has been sent is right
 * for each destination that was visited or has changed since the last
 * request, and for all of them at the end.
 */

#include <zebra.h>

#include "bgpd/bgp_updgrp_walk.h"

unsigned int bgp_owed_step(struct bgp_owed *owed, enum bgp_owed_event event)
{
	switch (event) {
	case BGP_OWED_ASK:
		owed->what = MAX(owed->what, BGP_OWED_TABLE);
		break;
	case BGP_OWED_ASK_FORCE:
		owed->what = BGP_OWED_TABLE_FORCE;
		break;
	case BGP_OWED_HOLD:
		owed->held = true;
		break;
	case BGP_OWED_RELEASE:
		owed->held = false;
		break;
	case BGP_OWED_TAKE:
		if (!owed->held)
			owed->what = BGP_OWED_NOTHING;
		break;
	case BGP_OWED_END:
		owed->what = BGP_OWED_NOTHING;
		break;
	}
	return owed->what != BGP_OWED_NOTHING && !owed->held ? BGP_OWED_DO_TIMER_START
							     : BGP_OWED_DO_TIMER_STOP;
}

void bgp_walk_init(struct bgp_walk *walk)
{
	memset(walk, 0, sizeof(*walk));
}

static unsigned int walk_open(struct bgp_walk *walk)
{
	walk->state = BGP_WALK_OPEN;
	walk->moved = false;
	walk->marked = false;
	walk->wrapped = false;
	return BGP_WALK_DO_REWIND | BGP_WALK_DO_JOIN;
}

static unsigned int walk_wait(struct bgp_walk *walk)
{
	walk->state = BGP_WALK_WAIT;
	return BGP_WALK_DO_TIMER_START;
}

/* No table is owed any more. Its place in the turns is the caller's to give back. */
static void walk_close(struct bgp_walk *walk)
{
	if (walk->state == BGP_WALK_OPEN)
		walk->told = true;
	walk->state = BGP_WALK_NONE;
	walk->force = false;
	walk->moved = false;
	walk->marked = false;
	walk->wrapped = false;
}

/* The whole table once more from where the walk stands. */
static unsigned int walk_again(struct bgp_walk *walk)
{
	walk->wrapped = false;
	walk->marked = walk->moved;
	return walk->marked ? BGP_WALK_DO_MARK : 0;
}

static unsigned int step_none(struct bgp_walk *walk, enum bgp_walk_event event)
{
	switch (event) {
	case BGP_WALK_ASK:
	case BGP_WALK_ASK_FORCE:
		return walk_open(walk);
	case BGP_WALK_ASK_LATER:
		return walk_wait(walk);
	case BGP_WALK_MOVED:
	case BGP_WALK_STOP:
		return 0;
	case BGP_WALK_TIMER:
	case BGP_WALK_PIECE:
	case BGP_WALK_END:
	case BGP_WALK_ROUND:
		break;
	}
	return BGP_WALK_INVALID;
}

static unsigned int step_wait(struct bgp_walk *walk, enum bgp_walk_event event)
{
	switch (event) {
	case BGP_WALK_ASK:
	case BGP_WALK_ASK_FORCE:
		return BGP_WALK_DO_TIMER_STOP | walk_open(walk);
	case BGP_WALK_TIMER:
		return walk_open(walk);
	case BGP_WALK_ASK_LATER:
	case BGP_WALK_MOVED:
		return 0;
	case BGP_WALK_STOP:
		walk_close(walk);
		return BGP_WALK_DO_TIMER_STOP;
	case BGP_WALK_PIECE:
	case BGP_WALK_END:
	case BGP_WALK_ROUND:
		break;
	}
	return BGP_WALK_INVALID;
}

static unsigned int step_open(struct bgp_walk *walk, enum bgp_walk_event event)
{
	switch (event) {
	case BGP_WALK_ASK:
	case BGP_WALK_ASK_FORCE:
	case BGP_WALK_ASK_LATER:
		return walk_again(walk);
	case BGP_WALK_MOVED:
		return 0;
	case BGP_WALK_PIECE:
		walk->moved = true;
		return BGP_WALK_DO_JOIN;
	case BGP_WALK_END:
		if (walk->marked && !walk->wrapped) {
			walk->wrapped = true;
			walk->moved = false;
			return BGP_WALK_DO_REWIND | BGP_WALK_DO_JOIN;
		}
		walk_close(walk);
		return BGP_WALK_DO_FINISH;
	case BGP_WALK_ROUND:
		if (!walk->wrapped)
			break;
		walk_close(walk);
		return BGP_WALK_DO_FINISH;
	case BGP_WALK_STOP:
		walk_close(walk);
		return BGP_WALK_DO_LEAVE;
	case BGP_WALK_TIMER:
		break;
	}
	return BGP_WALK_INVALID;
}

static bool event_asks(enum bgp_walk_event event)
{
	return event == BGP_WALK_ASK || event == BGP_WALK_ASK_FORCE || event == BGP_WALK_ASK_LATER;
}

unsigned int bgp_walk_step(struct bgp_walk *walk, enum bgp_walk_event event)
{
	if (event == BGP_WALK_ASK_FORCE)
		walk->force = true;
	/* the whole table under the policies of now: from its end on the version counts again */
	if (event_asks(event))
		walk->foreign = false;
	else if (event == BGP_WALK_MOVED)
		walk->foreign = true;

	switch (walk->state) {
	case BGP_WALK_NONE:
		return step_none(walk, event);
	case BGP_WALK_WAIT:
		return step_wait(walk, event);
	case BGP_WALK_OPEN:
		return step_open(walk, event);
	}
	return BGP_WALK_INVALID;
}

unsigned int bgp_walk_split(struct bgp_walk *walk, const struct bgp_walk *from)
{
	unsigned int todo = 0;

	bgp_walk_init(walk);
	walk->told = from->told || from->state == BGP_WALK_OPEN;
	switch (from->state) {
	case BGP_WALK_NONE:
		break;
	case BGP_WALK_WAIT:
		todo = bgp_walk_step(walk, BGP_WALK_ASK_LATER);
		break;
	case BGP_WALK_OPEN:
		todo = bgp_walk_step(walk, from->force ? BGP_WALK_ASK_FORCE : BGP_WALK_ASK);
		break;
	}
	/* a walk that others asked for does not say that its routes are theirs */
	walk->foreign = true;
	return todo;
}

enum bgp_walk_event bgp_walk_piece(const struct bgp_walk *walk, const struct bgp_walk_table *table,
				   void *arg)
{
	bool behind;

	do {
		behind = false;
		if (!table->next(arg, &behind))
			return BGP_WALK_END;
		if (walk->wrapped && behind)
			return BGP_WALK_ROUND;
		table->visit(arg);
	} while (!table->spent(arg));
	return BGP_WALK_PIECE;
}
