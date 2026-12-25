// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The read of a whole kernel table in turns, without I/O. See netlink_walk.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/netlink_walk.h"

/* The dump gave no table: another one, or the rows of one before it, or the error */
static void no_table(struct netlink_walk *walk, bool can_pass)
{
	if (walk->whole) {
		walk->err = 0;
		walk->state = NETLINK_WALK_GIVE;
	} else if (can_pass && walk->asked < walk->most)
		walk->state = NETLINK_WALK_ASK;
	else
		walk->state = NETLINK_WALK_OVER;
}

void netlink_walk_step(struct netlink_walk *walk, enum netlink_walk_event ev, int err,
		       bool can_pass)
{
	switch (ev) {
	case NETLINK_WALK_EV_BEGIN:
		if (walk->state == NETLINK_WALK_OVER)
			*walk = (struct netlink_walk){ .state = NETLINK_WALK_ASK,
						       .most = walk->most };
		return;
	case NETLINK_WALK_EV_ASKED:
		if (walk->state != NETLINK_WALK_ASK)
			return;
		walk->asked++;
		walk->rows_went = false;
		walk->state = NETLINK_WALK_TAKE;
		return;
	case NETLINK_WALK_EV_NOT_ASKED:
		if (walk->state != NETLINK_WALK_ASK)
			return;
		walk->asked++;
		walk->err = err;
		no_table(walk, can_pass);
		return;
	case NETLINK_WALK_EV_WHOLE:
		if (walk->state != NETLINK_WALK_TAKE)
			return;
		walk->err = 0;
		walk->state = walk->whole ? NETLINK_WALK_GIVE : NETLINK_WALK_LISTEN;
		walk->whole = true;
		return;
	case NETLINK_WALK_EV_LISTENED:
		if (walk->state == NETLINK_WALK_LISTEN)
			walk->state = walk->rows_went && walk->asked < walk->most
					      ? NETLINK_WALK_ASK
					      : NETLINK_WALK_GIVE;
		return;
	case NETLINK_WALK_EV_FAILED:
		if (walk->state != NETLINK_WALK_TAKE)
			return;
		walk->err = err;
		no_table(walk, can_pass);
		return;
	case NETLINK_WALK_EV_BROKEN:
		if (walk->state != NETLINK_WALK_TAKE)
			return;
		walk->err = err;
		walk->state = NETLINK_WALK_SETTLE;
		return;
	case NETLINK_WALK_EV_SETTLED:
		if (walk->state == NETLINK_WALK_SETTLE)
			no_table(walk, can_pass);
		return;
	case NETLINK_WALK_EV_GIVEN:
		if (walk->state == NETLINK_WALK_GIVE)
			walk->state = NETLINK_WALK_OVER;
		return;
	case NETLINK_WALK_EV_ROW_WENT:
		if (walk->state == NETLINK_WALK_TAKE || walk->state == NETLINK_WALK_LISTEN)
			walk->rows_went = true;
		return;
	case NETLINK_WALK_EV_MAX:
		break;
	}
	assert(!"no event of a read");
}

enum netlink_walk_state netlink_walk_next(const struct netlink_walk *walk, bool room)
{
	return walk->state == NETLINK_WALK_GIVE && !room ? NETLINK_WALK_PAUSE : walk->state;
}

bool netlink_walk_still(const struct netlink_walk *walk)
{
	return walk->state != NETLINK_WALK_OVER && !walk->whole;
}
