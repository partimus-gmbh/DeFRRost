// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The read of a whole kernel table in turns, without I/O.
 *
 * The kernel gives a table as a dump, one datagram for each time zebra takes
 * one, and a large table takes it seconds. The dplane pthread takes one datagram
 * in a turn and does its other work between two turns:
 *
 * - The rows of a dump count once it ended whole. One that failed is taken off
 *   the socket to its end, which has one dump at a time, and asked for again.
 * - The kernel goes on where it was by counting rows. A row that goes away in
 *   front of that place makes it pass over another one, and nothing in the dump
 *   says so. Then the table is dumped a second time and the rows of both count.
 *   A table that never stands still is dumped twice and no more.
 * - Until a dump ended whole zebra ends no row itself (netlink_walk_still()).
 *   So the first dump passes over no row that a read in one go would have.
 *
 * What comes in between is newer than the rows. Who hands them on puts it behind
 * them, or an old row would stand for good.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_NETLINK_WALK_H
#define _ZEBRA_NETLINK_WALK_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What the next turn does */
enum netlink_walk_state {
	NETLINK_WALK_OVER,   /* nothing: it did not begin, or ended with err */
	NETLINK_WALK_ASK,    /* ask the kernel for a dump */
	NETLINK_WALK_TAKE,   /* take a datagram of the dump */
	NETLINK_WALK_SETTLE, /* take what is left of a dump that failed */
	NETLINK_WALK_LISTEN, /* wait for what the kernel told until the dump's end */
	NETLINK_WALK_GIVE,   /* hand on rows */
	NETLINK_WALK_PAUSE,  /* nothing until there is room, of netlink_walk_next() alone */
};

enum netlink_walk_event {
	NETLINK_WALK_EV_BEGIN,
	/* the request went out, or did not */
	NETLINK_WALK_EV_ASKED,
	NETLINK_WALK_EV_NOT_ASKED,
	/* the dump ended whole */
	NETLINK_WALK_EV_WHOLE,
	/* it failed: the kernel ended it, or goes on with it */
	NETLINK_WALK_EV_FAILED,
	NETLINK_WALK_EV_BROKEN,
	/* nothing of the dump that failed is left */
	NETLINK_WALK_EV_SETTLED,
	/* what the kernel told until the dump's end has come */
	NETLINK_WALK_EV_LISTENED,
	/* all rows are handed on */
	NETLINK_WALK_EV_GIVEN,
	/* a row left the table */
	NETLINK_WALK_EV_ROW_WENT,
	NETLINK_WALK_EV_MAX,
};

struct netlink_walk {
	enum netlink_walk_state state;
	unsigned int most;  /* dumps to ask for */
	unsigned int asked; /* dumps asked for */
	bool rows_went;	    /* since the dump under way began */
	bool whole;	    /* a dump ended whole, its rows are kept */
	int err;	    /* of the last dump: 0 or a negative errno */
};

/*
 * err is the error of NOT_ASKED, FAILED and BROKEN, a negative errno, and
 * can_pass says that another dump may end better.
 */
extern void netlink_walk_step(struct netlink_walk *walk, enum netlink_walk_event ev, int err,
			      bool can_pass);

/*
 * The state, but for rows without room: who gets them has too many of them to do
 * already. A dump goes on, its rows take little until they are handed on, and
 * the longer it runs the more rows change under it.
 */
extern enum netlink_walk_state netlink_walk_next(const struct netlink_walk *walk, bool room);

/* zebra's own writes to the table wait */
extern bool netlink_walk_still(const struct netlink_walk *walk);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_NETLINK_WALK_H */
