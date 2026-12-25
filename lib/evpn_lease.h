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
 * certain and publishes one number, the sign. zebra closes at it.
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
 * The functions do no I/O, take no lock and ask no clock. A struct evpn_lease
 * and the connections in it are bgpd's, under one mutex: its main thread and
 * its I/O thread both change them. evpn_lease_ask() is for zebra. Times are ms
 * of a clock that goes on while the machine sleeps, and never 0.
 *
 * What zebra has is the sign as it was stored last. So bgpd stores
 * evpn_lease_sign() behind each evpn_lease_step() and each evpn_lease_break(),
 * before it lets the mutex go: a break that waits is one that zebra does not
 * know, and the old deadline goes on.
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
 * renewal. The sign is stored under the same mutex.
 */
extern void evpn_lease_step(struct evpn_lease *lease, uint64_t now);

/*
 * A break by itself: before EVPN moves to another instance or changes its
 * identity, and, final, before bgpd takes leave of its neighbors. The sign is
 * stored under the same mutex.
 */
extern void evpn_lease_break(struct evpn_lease *lease, bool final);

extern uint64_t evpn_lease_sign(const struct evpn_lease *lease);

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
	/* closed, the words stay: whoever writes the sign stands or is gone */
	EVPN_LEASE_WAITS,
	/* closed, every word is forgotten and asked for again under a new number */
	EVPN_LEASE_BROKEN,
};

/*
 * alive: the writer of the sign lives. same: it is the writer that was seen
 * last, with this count of breaks. When to ask: evpn_lease_reader_ask().
 */
extern enum evpn_lease_answer evpn_lease_ask(bool alive, bool same, uint32_t breaks, uint64_t sign,
					     uint64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_LEASE_H */
