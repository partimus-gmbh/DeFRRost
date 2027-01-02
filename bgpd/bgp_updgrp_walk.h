// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_UPDGRP_WALK_H
#define _FRR_BGP_UPDGRP_WALK_H

#include "typesafe.h"

/*
 * The walk of a table for one group of receivers, in pieces: who owes the
 * whole table, how far it is, and what may only happen behind its end. No
 * table, timer or packet is touched here. bgp_walk_step() says what the
 * caller has to do, bgp_walk_piece() asks the caller for the destinations.
 */

/*
 * What one neighbor is owed of the table of a family, before its group is asked to
 * walk it. It is the neighbor's own and goes with it from group to group: two
 * neighbors of one group can be owed different things. It is made by the request,
 * and it ends where the group of the neighbor is asked, whose struct bgp_walk owes
 * the table from there on, or where the session or the family of the neighbor ends.
 *
 * The timer behind a request says when the group is asked, and nothing about what
 * is owed.
 *
 * While the stored routes of the neighbor are read again it is held: the table is
 * about to change. What it is owed grows by each request and waits, no timer runs,
 * and a walk that another neighbor of the group asked for does not answer it.
 */
enum bgp_owed_what {
	BGP_OWED_NOTHING,
	/* what differs from what was sent */
	BGP_OWED_TABLE,
	/* also what is as it was sent: another next hop of this neighbor, a refresh */
	BGP_OWED_TABLE_FORCE,
};

/* Only bgp_owed_step() writes it. All 0 for a new neighbor. */
struct bgp_owed {
	enum bgp_owed_what what;
	bool held;
};

enum bgp_owed_event {
	BGP_OWED_ASK,
	BGP_OWED_ASK_FORCE,
	/* the reads of the stored routes begin, and are over or given up */
	BGP_OWED_HOLD,
	BGP_OWED_RELEASE,
	/* the group of the neighbor is asked */
	BGP_OWED_TAKE,
	/* the session or the family ends, the reads can go on */
	BGP_OWED_END,
};

/* What the caller does. A timer that runs is not started again. */
#define BGP_OWED_DO_TIMER_START (1 << 0)
#define BGP_OWED_DO_TIMER_STOP	(1 << 1)

extern unsigned int bgp_owed_step(struct bgp_owed *owed, enum bgp_owed_event event);

PREDECL_DLIST(bgp_walk_turns);

enum bgp_walk_state {
	/* the group has the whole table, or was never asked for it */
	BGP_WALK_NONE,
	/* the table is owed, a timer runs before the first piece */
	BGP_WALK_WAIT,
	/* the table is owed, the walk has its place in the turns */
	BGP_WALK_OPEN,
};

struct bgp_walk {
	enum bgp_walk_state state;
	/* something went out for the group before this walk: a change is not left to it */
	bool told;
	/*
	 * The group was split off, or came under other policies, and the table
	 * was not asked for since: what it was told is not what the others of
	 * its update group were told, however far the versions agree.
	 */
	bool foreign;
	/* what the group has already is sent again (a refresh), until the end */
	bool force;
	/* a destination was visited since the walk stood before the first one */
	bool moved;
	/*
	 * The table was asked for again on the way: the walk goes on to the
	 * end of the table, then from its start (wrapped) to the mark, the
	 * place where it stood. So a request never sends it back, and
	 * requests that come faster than a walk ends keep no destination
	 * from its turn.
	 */
	bool marked;
	bool wrapped;

	struct bgp_walk_turns_item turn;
};

DECLARE_DLIST(bgp_walk_turns, struct bgp_walk, turn);

enum bgp_walk_event {
	/* the whole table is asked for, as it and the policies are now */
	BGP_WALK_ASK,
	/* the same, and what the group has already is sent again */
	BGP_WALK_ASK_FORCE,
	/* the same as BGP_WALK_ASK for a group that waits for more receivers first */
	BGP_WALK_ASK_LATER,
	/*
	 * The group came under other policies, with its queue and with its
	 * walk, which goes on under them. Who moves it asks for the table, or
	 * sends the routes himself that the policies tell apart.
	 */
	BGP_WALK_MOVED,
	/* the timer ran out */
	BGP_WALK_TIMER,
	/* what bgp_walk_piece() returns: the piece is over before its walk, */
	BGP_WALK_PIECE,
	/* there is no destination behind it, */
	BGP_WALK_END,
	/* it is at the mark again */
	BGP_WALK_ROUND,
	/* the group or its table goes */
	BGP_WALK_STOP,
};
#define BGP_WALK_EVENTS (BGP_WALK_STOP + 1)

/* What the caller does, in this order. */
#define BGP_WALK_DO_TIMER_STOP	(1 << 0)
#define BGP_WALK_DO_TIMER_START (1 << 1)
/* the place of the walk is where the mark is from now on, a mark before goes */
#define BGP_WALK_DO_MARK (1 << 2)
/* the walk stands before the first destination */
#define BGP_WALK_DO_REWIND (1 << 3)
/* the walk goes behind all others in the turns, or out of them */
#define BGP_WALK_DO_JOIN  (1 << 4)
#define BGP_WALK_DO_LEAVE (1 << 5)
/*
 * All is walked: the version of the group is the table's, its receivers are
 * written to (End-of-RIB and EoRR may be all that is left), the merge check.
 */
#define BGP_WALK_DO_FINISH (1 << 6)
/* the event has no meaning in this state, nothing has changed */
#define BGP_WALK_INVALID (1 << 7)

extern void bgp_walk_init(struct bgp_walk *walk);
extern unsigned int bgp_walk_step(struct bgp_walk *walk, enum bgp_walk_event event);

/*
 * walk becomes that of a new group, split off the group of from, which has
 * what that one was told, its version, and what it has queued. It owes what
 * from owes: a timer too, or a walk of its own from the start of the table.
 * Returns what the caller has to do for walk, from is as it was.
 */
extern unsigned int bgp_walk_split(struct bgp_walk *walk, const struct bgp_walk *from);

/*
 * The table is owed: the group gets no End-of-RIB and no EoRR. Its version
 * says nothing meanwhile: the newest destination may be one of the first.
 */
static inline bool bgp_walk_owes(const struct bgp_walk *walk)
{
	return walk->state != BGP_WALK_NONE;
}

/*
 * Whether the version of the group says what it was told, so that it can
 * merge with one of the same version, in either direction.
 */
static inline bool bgp_walk_merges(const struct bgp_walk *walk)
{
	return !bgp_walk_owes(walk) && !walk->foreign;
}

/*
 * Whether a change of the best path goes to the group now. All do, before
 * and behind the place of the walk: the walk reads the table when it comes
 * by, so it repeats a change and never takes it back. Only a group that was
 * told nothing yet leaves an announcement to the walk it waits for.
 */
static inline bool bgp_walk_takes_change(const struct bgp_walk *walk, bool withdrawal)
{
	return withdrawal || walk->state != BGP_WALK_WAIT || walk->told;
}

/*
 * Whether the writers come behind the piece, the pieces-th since the table was asked for:
 * behind the 1st, the 2nd, the 4th and so on. Behind each one, routes with the same
 * attributes that lie far apart would never share an UPDATE. So the first routes go out at
 * once, and the queue is emptied as often as the table doubles. A change that is queued
 * meanwhile does not wait for it.
 */
static inline bool bgp_walk_writes(uint32_t pieces)
{
	return pieces && !(pieces & (pieces - 1));
}

/* The table as a piece sees it. The place of the walk is with the caller. */
struct bgp_walk_table {
	/*
	 * To the first destination behind the place of the walk, false
	 * without one. *behind: it is behind the mark, too.
	 */
	bool (*next)(void *arg, bool *behind);
	/* the destination there, as it is now, to the group */
	void (*visit)(void *arg);
	/* the time of the piece is over */
	bool (*spent)(void *arg);
};

/*
 * One piece of an open walk: at least one destination, if there is one.
 * Returns the event for bgp_walk_step(). Nothing is held between two pieces.
 */
extern enum bgp_walk_event bgp_walk_piece(const struct bgp_walk *walk,
					  const struct bgp_walk_table *table, void *arg);

#endif /* _FRR_BGP_UPDGRP_WALK_H */
