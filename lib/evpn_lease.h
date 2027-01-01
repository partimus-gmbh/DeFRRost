// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How long this node may hold a VLAN of a single-active port open.
 *
 * Another node of the segment takes the VLAN 3 s after its last path to this
 * node is gone. The path is there while a BGP neighbor holds this node, that
 * is until the neighbor's hold time is over. bgpd works out up to when that is
 * certain and says it in one number, the sign. zebra closes at it.
 *
 * The evidence is a KEEPALIVE or an UPDATE that the neighbor's TCP has: it
 * came later than the time before its write, so the neighbor holds this node
 * from then on for its hold time. What is heard from the neighbor says nothing.
 *
 * A break is a moment from which no neighbor is certain to hold this node any
 * more. Another node may have taken over since, also when a neighbor is back.
 * The sign counts the breaks, so none is lost between two looks at it.
 *
 * It holds on three conditions:
 * - The neighbors of all nodes of a segment give out the same routes. Then the
 *   last path to this node is one of its own sessions.
 * - A neighbor that has a message reads it before its hold time is over. One
 *   that hangs, gives this node up and cannot tell it is not noticed before the
 *   deadline.
 * - One of bgpd and zebra lives. If both are killed at once, the port is closed
 *   by the stop script only.
 *
 * The functions do no I/O, take no lock and ask no clock, but for evpn_lease_now().
 * A struct evpn_lease and the connections in it are bgpd's, under one mutex: its
 * main thread and its I/O thread both change them. evpn_lease_ask() is for zebra.
 * Times are ms of a clock that goes on while the machine sleeps, and never 0.
 *
 * What zebra has is the sign as it was said last. So bgpd says evpn_lease_sign()
 * behind each evpn_lease_step() and each evpn_lease_break(), before it lets the
 * mutex go: a break that waits is one that zebra does not know, and the old
 * deadline goes on.
 */

#ifndef _FRR_EVPN_LEASE_H
#define _FRR_EVPN_LEASE_H

#include "lib/typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The sign: 20 bits count the breaks, 44 bits are the deadline. */
#define EVPN_LEASE_TIME_BITS 44
#define EVPN_LEASE_FOREVER   ((UINT64_C(1) << EVPN_LEASE_TIME_BITS) - 1)
#define EVPN_LEASE_BREAKS    ((UINT32_C(1) << (64 - EVPN_LEASE_TIME_BITS)) - 1)

/* The longest time between two heartbeats, and between two questions of zebra. */
#define EVPN_LEASE_LOOK_MS 500

/*
 * The clock of both daemons, in ms. 0: this system has none that goes on while the machine
 * sleeps. bgpd says nothing then: a deadline would still hold behind a sleep, when the
 * neighbors have given this node up.
 */
extern uint64_t evpn_lease_now(void);

PREDECL_DLIST(evpn_lease_conns);

/* A message that went into the socket whole. */
struct evpn_lease_msg {
	/* before its write, 0: there is none */
	uint64_t time;
	/* octets written to the socket with its last one */
	uint64_t end;
};

/* One connection with a neighbor. Zeroed for each new socket. */
struct evpn_lease_conn {
	struct evpn_lease_conns_item item;

	/* the session counts, see evpn_lease_counts() */
	bool counts;
	/* the socket has ended or failed */
	bool ended;
	/* the agreed hold time in ms, 0: the neighbor never gives up */
	uint32_t hold;

	/*
	 * The message whose acknowledgment is waited for, and the newest one
	 * behind it. With the first alone, all that is acknowledged together
	 * with it would be lost, and a healthy node closed too early.
	 */
	struct evpn_lease_msg proof;
	struct evpn_lease_msg newest;
	/* before the write of the last message that the neighbor has, 0: none */
	uint64_t has;
};

DECLARE_DLIST(evpn_lease_conns, struct evpn_lease_conn, item);

struct evpn_lease {
	struct evpn_lease_conns_head conns;
	/* modulo EVPN_LEASE_BREAKS + 1 */
	uint32_t breaks;
	/* 0: nobody holds this node */
	uint64_t until;
	/* bgpd ends, nothing opens any more */
	bool final;
};

/* What bgpd knows of a session. */
struct evpn_lease_session {
	bool established;
	/* L2VPN EVPN is agreed */
	bool evpn;
	/* its instance is the one that runs EVPN */
	bool evpn_instance;
	/* the first EVPN routes of this node are out on it */
	bool routes_out;
	/* the neighbor's address is known not to resolve */
	bool address_down;
	/* EVPN routes from it are ignored since a malformed one */
	bool deaf;
};

/*
 * The neighbor has this node's EVPN routes and others learn them from it.
 * Being deaf changes nothing in that: it is about what this node receives.
 */
extern bool evpn_lease_counts(const struct evpn_lease_session *session);

/* This node learns from it what other nodes of the segment say. */
extern bool evpn_lease_hears(const struct evpn_lease_session *session);

/*
 * May bgpd say "open"? counts and hears: of any session. A node that hears
 * nobody does not know who else is open, so it does not begin. One that is open
 * already stays: the others see it.
 */
extern bool evpn_lease_may_open(bool counts, bool hears, bool is_open);

/* end: the octets written to the socket with the last one of the message */
extern void evpn_lease_written(struct evpn_lease_conn *conn, uint64_t before, uint64_t end);

/* acked: the octets that the neighbor's TCP has, on a socket that still stands */
extern void evpn_lease_acked(struct evpn_lease_conn *conn, uint64_t acked);

/* A session that begins to count proves itself anew. */
extern void evpn_lease_set_counts(struct evpn_lease_conn *conn, bool counts);

/*
 * Behind every change of a connection, and each EVPN_LEASE_LOOK_MS for the
 * renewal. The sign is said under the same mutex.
 */
extern void evpn_lease_step(struct evpn_lease *lease, uint64_t now);

/*
 * A break by itself: before EVPN moves to another instance or changes its
 * identity, and, final, before bgpd takes leave of its neighbors. The sign is
 * said under the same mutex.
 */
extern void evpn_lease_break(struct evpn_lease *lease, bool final);

extern uint64_t evpn_lease_sign(const struct evpn_lease *lease);

static inline uint64_t evpn_lease_sign_of(uint32_t breaks, uint64_t until)
{
	return ((uint64_t)breaks << EVPN_LEASE_TIME_BITS) | until;
}

static inline uint32_t evpn_lease_sign_breaks(uint64_t sign)
{
	return (uint32_t)(sign >> EVPN_LEASE_TIME_BITS);
}

static inline uint64_t evpn_lease_sign_until(uint64_t sign)
{
	return sign & EVPN_LEASE_FOREVER;
}

enum evpn_lease_answer {
	/* a word "open" counts */
	EVPN_LEASE_HOLDS,
	/* closed, the words stay: bgpd stands or is gone, or nobody holds this node */
	EVPN_LEASE_WAITS,
	/* closed, every word is forgotten and asked for again under a new number */
	EVPN_LEASE_BROKEN,
};

/*
 * alive: the connection of the sign is open. same: a break of it was told, with this
 * count. When to ask: evpn_lease_heard_ask().
 */
extern enum evpn_lease_answer evpn_lease_ask(bool alive, bool same, uint32_t breaks, uint64_t sign,
					     uint64_t now);

/* ------------------------------------------------------------------ */
/* The heartbeat: bgpd says the sign over a connection of its own     */
/* ------------------------------------------------------------------ */

/*
 * bgpd says the sign each EVPN_LEASE_LOOK_MS and at each change, over a ZAPI
 * connection that carries nothing else: on the one with the routes it would wait
 * behind them. The sign has an end in itself, so a heartbeat that is late, or never
 * comes, closes the ports and never opens them.
 *
 * Two connections can overtake each other. So the word "open" has the count of
 * breaks with it that it was made under, and zebra takes it only beside a
 * heartbeat with the same count, of the same life of bgpd. One that is not taken
 * is asked for again: the heartbeat that is still to come is a break for zebra.
 *
 * The break can also be the one that comes later: the word opens the VLAN beside
 * the heartbeat of before. It is open then as long as one that was open already,
 * up to the break or the end time, and the next word is made under the new count.
 */

/* bgpd's end of that connection. Zeroed at first. */
struct evpn_lease_beat {
	bool connected;
	/* zebra knows whose connection it is */
	bool greeted;
	/* a message is in the socket in part */
	bool rest;
	/* the sign is to be said, and a new connection was tried for it */
	bool due;
	bool tried;
	/* the sign that was due last is in the socket */
	bool said;
};

enum evpn_lease_beat_todo {
	EVPN_LEASE_BEAT_NOTHING,
	EVPN_LEASE_BEAT_CONNECT,
	EVPN_LEASE_BEAT_HELLO,
	/* the rest of the message that is in the socket in part */
	EVPN_LEASE_BEAT_REST,
	/* the sign as it is now */
	EVPN_LEASE_BEAT_SAY,
};

enum evpn_lease_beat_result {
	EVPN_LEASE_BEAT_WHOLE,
	EVPN_LEASE_BEAT_PART,
	/* the socket takes nothing, zebra does not listen: at the next heartbeat again */
	EVPN_LEASE_BEAT_LATER,
	/* there is no connection, the caller has closed its socket */
	EVPN_LEASE_BEAT_LOST,
};

/* A change, or the time for the next heartbeat. No message waits: the newest sign is said. */
extern void evpn_lease_beat_due(struct evpn_lease_beat *beat);
/* To be done until it is EVPN_LEASE_BEAT_NOTHING. */
extern enum evpn_lease_beat_todo evpn_lease_beat_next(const struct evpn_lease_beat *beat);
/* What evpn_lease_beat_next() said was tried. */
extern void evpn_lease_beat_done(struct evpn_lease_beat *beat, enum evpn_lease_beat_todo what,
				 enum evpn_lease_beat_result result);

/*
 * zebra's end. What a connection said last, for as long as it is open. Each one has a higher
 * number than those before it, and belongs to a life of bgpd.
 */
struct evpn_lease_said {
	uint32_t session;
	uint32_t life;
	uint64_t sign;
};

/* What was made of it. Zeroed at first. */
struct evpn_lease_heard {
	/* a break of this connection was told, with this count */
	bool told;
	uint32_t session;
	uint32_t breaks;
};

/*
 * What the sign says at now. said: of the life of bgpd whose words zebra takes, whatever
 * other ones say, NULL: that one has said nothing, or its connection is not open.
 * EVPN_LEASE_BROKEN comes once for each break and for each new connection, the caller
 * forgets its words then.
 *
 * It is asked behind each heartbeat and each end of a connection, each
 * EVPN_LEASE_LOOK_MS, at the deadline if that is earlier, and before a word "open" is
 * taken. On any answer but EVPN_LEASE_HOLDS the caller closes at once.
 *
 * Heartbeats can wait in zebra's own queue, behind a main thread that was busy. The
 * caller hears all of them in their order before it asks: the deadline of an old one
 * would close a healthy port, and a break that waits would leave an open one open.
 */
extern enum evpn_lease_answer evpn_lease_heard_ask(struct evpn_lease_heard *heard,
						   const struct evpn_lease_said *said,
						   uint64_t now);

/* Nobody asks any more. The next one who does begins with a break. */
extern void evpn_lease_heard_forget(struct evpn_lease_heard *heard);

/*
 * Behind evpn_lease_heard_ask(), with the same said: a word "open" that this bgpd made under
 * this count is for the sign that zebra has.
 */
extern bool evpn_lease_takes(const struct evpn_lease_heard *heard,
			     const struct evpn_lease_said *said, uint32_t breaks);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_LEASE_H */
