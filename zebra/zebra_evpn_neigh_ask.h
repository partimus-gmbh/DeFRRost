// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the host of an address at an Ethernet segment is asked, decided without I/O.
 *
 * A host that says nothing is not gone. While other nodes can speak for the hosts of
 * the segment, only a missing answer ends what this node says of one, and the answer can
 * go to another node, as the host's bond chooses. So:
 *
 * - A host whose row has grown old is asked once, unless a peer says that it hears it.
 *   Until the outcome the node says what it said.
 * - Without an answer the node's own word is held for the hold time, as that of a peer
 *   is whose route has ended. How long that is follows from the other nodes of the
 *   segment: zask_hold_until().
 * - Behind the hold time the host is asked once more, and that question alone decides. A
 *   question that began before does not.
 *
 * A row that has failed and one that was deleted are two events. The first is a missing
 * answer. The second is no word about the host, and ends what this node said by itself.
 *
 * A question waits for its turn (DUE), is part of the wish for the row (TURN), and is out
 * once the kernel has taken it (OUT). It is due until it was sent or its reason has
 * ended. What comes back names the question by its number: with another number it is
 * about one that nobody waits for any more. The kernel can lose what it tells, so nobody
 * waits for longer than ZASK_LATE_MSEC: then it is due again.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_NEIGH_ASK_H
#define _ZEBRA_EVPN_NEIGH_ASK_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_evpn_addr_owner.h"

#ifdef __cplusplus
extern "C" {
#endif

enum zask_state {
	ZASK_NONE = 0,
	/* it waits for its turn */
	ZASK_DUE,
	/* it is in the wish for the row, and no answer of the kernel has come to that */
	ZASK_TURN,
	/* the kernel asks the host for zebra */
	ZASK_OUT,
	/* the kernel had something of its own to find out about the host, and tells of it */
	ZASK_WAITS,
};

/* Of an address. All zero: a new entry, or one with another MAC */
struct zask {
	enum zask_state state;
	/* names the question that is due, has its turn or is out. 0: there is none */
	uint32_t number;
	/* the hold time is over, and the next question decides */
	bool over;
	/* that of now, in TURN and OUT, was asked for behind the hold time */
	bool decides;
	/* the host was asked and did not answer here, and nothing has changed since */
	bool unanswered;
	/* in TURN: a missing answer was told, and it cannot be known to which question */
	bool overtaken;
	/* the word that is held is the node's own, no peer said it */
	bool own;
};

struct zask_facts {
	/* the MAC is at a segment here, and others can speak for its hosts */
	bool shared;
	/* the port of the segment is up */
	bool in_reach;
	/* the kernel's row has the MAC, no answer and no question, or zebra is to make it so */
	bool silent;
	/* the route of a peer says that the host answers there. A held word is none */
	bool peer_active;
	/* this node says that the host answers here */
	bool active;
	/* a word is held */
	bool held;
	/* and its hold time is over, by zask_hold_until() of now */
	bool hold_over;
	/*
	 * a number that no question had before, of any address: an entry can be freed and made
	 * anew while an operation of the one before is on its way
	 */
	uint32_t fresh;
};

enum zask_event {
	/* any of the facts can be another one */
	ZASK_EV_FACTS,
	/* the pace lets it go now */
	ZASK_EV_TURN,
	/* the operation has ended: the kernel asks the host */
	ZASK_EV_SENT,
	/* the kernel asks already, has an answer or has no row of this host: nothing was written */
	ZASK_EV_LEFT,
	/* it has failed, or nobody knows what came of it */
	ZASK_EV_FAILED,
	/* the host has answered here */
	ZASK_EV_ANSWERED,
	/*
	 * nothing has come of it for too long, neither from the kernel that asks the host nor of
	 * what that had to find out. What zebra has read of the row is out of date then
	 */
	ZASK_EV_LATE,
	/* the kernel has asked, for zebra or by itself, and has heard nothing */
	ZASK_EV_NO_ANSWER,
	/* somebody has deleted the row */
	ZASK_EV_ENDED,
	ZASK_EV_HOLD_OVER,
	/* a peer says less than before: a proxy route or none */
	ZASK_EV_PEER_LESS,
	/*
	 * the hold time of a word can end at another time now: another node of the segment has
	 * gone or has come, a setting is another one, or the MAC is at its segment again
	 */
	ZASK_EV_TIMES,
};

/*
 * Another node of the segment: its Ethernet Segment route is there, or is not, since then.
 * One that graceful restart keeps for the node is there too, as nobody here can tell it from
 * another. So the short time counts beside a node that restarts, and a host whose bond turns
 * to that node meanwhile is withdrawn here, unless the restart is shorter than that time
 */
struct zask_other {
	bool there;
	int64_t since_msec;
};

/*
 * When the hold time of a word is over that is held since held_msec.
 *
 * No answer here can mean that another node has heard the host. One that is there says so
 * within seconds, short_msec. One that has gone can hear the host still, as its port can be
 * up, and it says so when it is back: long_msec from when it went. So the word is held for
 * the short time, for as long as that from when a node came, as it has to hear of the host
 * first, and for the long time from when one went that is not back. Each of the others
 * counts: nobody knows which one of them the host answers.
 *
 * others: those that are there and those that went, count of them
 */
extern int64_t zask_hold_until(int64_t held_msec, const struct zask_other *others, uint32_t count,
			       int64_t short_msec, int64_t long_msec);

struct zask_do {
	/* this node does not say any more that the host answers here */
	bool own_ends;
	/* and its word is held from now on, for the whole hold time */
	bool hold;
	/* the word that is held ends */
	bool hold_ends;
	/* the question waits for its turn from now on */
	bool queue;
	/* and not at once: the one before it has failed */
	bool later;
	/* the wish for the row has a question now */
	bool ask;
};

/* number: of SENT, LEFT and FAILED, that of the question in the wish that was sent */
extern struct zask_do zask_step(struct zask *ask, const struct zask_facts *facts,
				enum zask_event event, uint32_t number);

/*
 * What the row says of the host behind the event. was: before it, there: the kernel has
 * a row with the host's MAC still
 */
extern enum zaddr_host zask_host(enum zaddr_host was, enum zask_event event, bool there,
				 const struct zask_do *todo);

/*
 * The pace. A turn comes every tenth of a second. What counts is when the kernel gets a
 * question: one whose operation has not ended can still go out, whatever zebra thinks of
 * the question by then. So a place belongs to the operation, from the turn on, and is free
 * when that has ended. However long the operations wait, no more than ZASK_AT_ONCE go out
 * together.
 *
 * An end can be lost, that of a row whose device has gone is. Behind ZASK_LATE_MSEC nobody
 * can tell that from a dataplane that stands still, and nobody else has a turn, but for one
 * question more, for which a place is kept. When the end of any operation comes that was
 * sent behind the late one, its place is free. So it takes as many lost ends as there are
 * places, and none that comes, to stop the asking: then nothing comes back at all.
 */
#define ZASK_TURN_MSEC 100
#define ZASK_AT_ONCE   50
/* a question that has failed waits so long before it is due again */
#define ZASK_PAUSE_MSEC 1000
/*
 * The kernel needs some 10 s at most to find out about a host, unless it is told to try more
 * often. If it was slower than this, the next question finds it at that
 */
#define ZASK_LATE_MSEC 60000

struct zask_place {
	/* of the question */
	uint32_t number;
	/* the operation is on its way since then */
	bool sent;
	int64_t since_msec;
	/* the end of one that was sent later has come */
	bool passed;
};

/* All zero: nobody is asked. In front those that were sent first */
struct zask_pace {
	struct zask_place places[ZASK_AT_ONCE];
	uint32_t count;
};

/* How many questions can have their turn now */
extern uint32_t zask_pace_room(struct zask_pace *pace, int64_t now_msec);
/* The question has its turn */
extern void zask_pace_turn(struct zask_pace *pace, uint32_t number);
/* It has its turn no more. Without an operation its place is free */
extern void zask_pace_no_turn(struct zask_pace *pace, uint32_t number);
/* An operation has it, and that one has ended */
extern void zask_pace_sent(struct zask_pace *pace, uint32_t number, int64_t now_msec);
extern void zask_pace_ended(struct zask_pace *pace, uint32_t number);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_NEIGH_ASK_H */
