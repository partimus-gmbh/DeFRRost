// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Whether this node has heard what its EVPN neighbors had to say when it came.
 *
 * Who decides by what other nodes say of an Ethernet segment (the preference that a
 * node in charge has, a port that may have one open node alone) has to know that
 * nobody else is there, and not only that nobody was heard of. That is so once each
 * configured EVPN session gave its End-of-RIB and what came in front of it counts, or its
 * limit is over, while a session is up of which that is so. It ends with the last such
 * session: what comes back behind it is heard anew.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_FIRST_ROUTES_H
#define _FRR_BGP_EVPN_FIRST_ROUTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lib/evpn_port_step.h"
#include "lib/zapi_evpn.h"

struct attr;
struct bgp;
struct peer;

/* from the start of the first session, for one that is not up: at least */
#define BGP_EVPN_FIRST_ROUTES_DOWN_MS 10000
/* from its own start, for a neighbor without graceful restart: it may send none */
#define BGP_EVPN_FIRST_ROUTES_PLAIN_MS 10000
/* the same for one with it, which owes an End-of-RIB */
#define BGP_EVPN_FIRST_ROUTES_OWED_MS 120000
/* zebra's startup delay as long as it has not said it, or does not know the message */
#define BGP_EVPN_STARTUP_DELAY_MS 180000

/*
 * How long a neighbor without a session is waited for. The one that is missing can be the
 * node that serves, and then nobody else may say so.
 */
enum bgp_evpn_absent {
	/* 10 seconds: a port that all nodes may have open */
	BGP_EVPN_ABSENT_SHORT,
	/*
	 * One open node alone, or a port that zebra holds while the others serve: the
	 * startup delay, if it is longer
	 */
	BGP_EVPN_ABSENT_LONG,
	BGP_EVPN_ABSENT_WAITS,
};

/* delay: zebra's startup delay in ms */
static inline uint64_t bgp_evpn_absent_ms(enum bgp_evpn_absent wait, uint64_t delay)
{
	return wait == BGP_EVPN_ABSENT_LONG ? MAX(delay, BGP_EVPN_FIRST_ROUTES_DOWN_MS)
					    : BGP_EVPN_FIRST_ROUTES_DOWN_MS;
}

/* An EVPN session that is configured and not shut down. */
struct bgp_evpn_session {
	bool up;
	/* the rest is of one that is up. It is given, and the routes in front of it count */
	bool end_of_rib;
	/* it is owed, or it is given and the routes in front of it do not count yet */
	bool graceful;
	/* it gave routes that it has from other nodes, so it would name one that serves */
	bool passes_on;
	/* in ms, of a clock that never goes back */
	uint64_t since;
	/* of each one, by the same clock: when it was configured */
	uint64_t counted;
	/* the same: since when there is no route to its address. 0: there is one, or nobody knows */
	uint64_t unreachable;
	/* whose it is, for the caller */
	struct peer *peer;
	/* the answer of the look: it is waited for */
	bool awaited;
};

struct bgp_evpn_first_routes {
	enum evpn_first_routes state;
	/* the sessions that are waited for */
	unsigned int awaited;
	/* the ms until one of their limits is over, 0: none runs */
	unsigned int rest;
	/* when the last one of them is, 0: none runs */
	uint64_t over;
	/*
	 * When it was in last, 0 behind the end: who was configured before is waited for no
	 * more, and a neighbor that is new has its time
	 */
	uint64_t heard;
};

/*
 * absent: bgp_evpn_absent_ms(). It counts from the first session, so that a neighbor which
 * comes to the configuration in the wait moves the end by 10 seconds at most. It is 10 seconds
 * for a node that heard all before, where a new neighbor would hold back a takeover, and as
 * long as one that is up and gave its routes passes on those of others.
 *
 * A neighbor that is dead takes its address out of the underlay, and one that serves and is
 * late does not. So one without a route has 10 seconds from the time it went, and with a new
 * route the whole time again.
 *
 * heard: the answer of the look before with the same wait. The caller looks behind each
 * change, and in rest. What is in with the long wait is so with the short one too.
 */
extern struct bgp_evpn_first_routes bgp_evpn_first_routes_look(struct bgp_evpn_session *sessions,
							       unsigned int count, uint64_t absent,
							       uint64_t heard, uint64_t now);

/*
 * The answer of the last look, by the time that a missing neighbor has. It stays as it is
 * within a pass of the election, and with each move of one of them all local segments get one.
 */
extern enum evpn_first_routes bgp_evpn_first_routes(enum bgp_evpn_absent wait);

static inline bool bgp_evpn_first_routes_in(enum bgp_evpn_absent wait)
{
	return bgp_evpn_first_routes(wait) == EVPN_FIRST_ROUTES_IN;
}

/*
 * What zebra is told of it. zebra holds the ports of a node that is new, or whose
 * uplinks return, until these routes are in, by the long wait: others serve meanwhile.
 * While no uplink is there a session can stay up for its hold time, so what it gave
 * counts again when its neighbor can be reached.
 *
 * "In" is a promise about routes, so it goes behind them. One event can bring the
 * neighbor back and take up its routes, in any order, and these wait in two queues:
 * an instance selects, then they are sent. So a fact that changes only marks, and
 * one look behind the event decides. The look does what the step asks for, tells it
 * the facts again, and so on until there is nothing to do. The step does no I/O.
 *
 * zebra hears of a node of a segment when there is a route to it. A zebra that is new, or a
 * node that boots, can have that route later than the neighbors gave theirs, so "in" waits for
 * the next hops of the segments too. A node that is dead takes its address out of the underlay:
 * the wait has the time of a neighbor without a route, 10 seconds from its begin, whatever the
 * next hops do meanwhile. "In" that is said stands while a next hop goes: that is news of a
 * node that zebra knew.
 */
struct bgp_evpn_word_facts {
	enum evpn_first_routes state;
	/* the address of a neighbor whose session is up can be reached, as far as is known */
	bool reachable;
	/* a graceful restart: the EVPN table waits, and none of its routes is selected before */
	bool table_waits;
	/* no domain runs, or the configuration has no neighbor and no range of them for it */
	bool nobody;
	/* the configuration is read */
	bool loaded;
	/* the number of the connection to zebra, 0: there is none */
	int conn;
	/* an instance did not make all selections that were due at the last BGP_EVPN_WORD_TAKE */
	bool selects;
	/* a route waits to be sent, or zebra's replay names more */
	bool sends;
	/*
	 * An ES or A-D route of a neighbor has a next hop that this zebra did not answer for, or
	 * has no route to (bgp_nht_election_hop_open()). It is not asked for once "in" is said.
	 */
	bool hop_open;
};

struct bgp_evpn_word {
	/* what zebra was told last, and in which connection. 0: in none */
	enum zapi_evpn_first_routes told;
	int told_conn;
	/* "in" is on its way behind the routes, in this connection. 0: it is not */
	int goes_conn;
	/* since when there is nobody, 0: there is somebody, or it is not known */
	uint64_t nobody_since;
	/* since when a next hop alone held "in" back, in this connection. 0: none did */
	uint64_t hop_since;
	int hop_conn;
};

enum bgp_evpn_word_op {
	BGP_EVPN_WORD_NOTHING,
	/* note which instances have a selection to make now */
	BGP_EVPN_WORD_TAKE,
	BGP_EVPN_WORD_SEND,
};

struct bgp_evpn_word_answer {
	enum bgp_evpn_word_op op;
	enum zapi_evpn_first_routes word;
	/* look again after so many ms, 0: with the next mark */
	unsigned int rest;
};

extern struct bgp_evpn_word_answer bgp_evpn_word_step(struct bgp_evpn_word *word,
						      const struct bgp_evpn_word_facts *facts,
						      uint64_t now);

/*
 * A fact of the word, or the route to a neighbor, can have changed: both are looked at behind
 * the event that runs.
 */
extern void bgp_evpn_first_routes_mark(void);
/* Whether the EVPN table waits, at each look at what a restart of bgpd still owes. */
extern void bgp_evpn_first_routes_table_look(bool waits);
/*
 * The answer for a next hop of ES or A-D routes, or the last such route on it went: "in" can
 * have waited for that.
 */
extern void bgp_evpn_first_routes_hop_look(void);
/* bgp made a selection, or never will: the word can have waited for that */
extern void bgp_evpn_first_routes_selected(struct bgp *bgp);

/* What is waited for, "" where nothing is. */
extern void bgp_evpn_first_routes_why(enum bgp_evpn_absent wait, char *buf, size_t len);
/* The seconds until the last limit is over, 0: none runs. */
extern unsigned int bgp_evpn_first_routes_rest(enum bgp_evpn_absent wait);
/* zebra says how long it holds the ports. */
extern void bgp_evpn_first_routes_delay(uint32_t seconds);
/* EVPN routes of peer with these attributes came. */
extern void bgp_evpn_first_routes_received(struct peer *peer, const struct attr *attr);
/* A session came up or went down, or gave its End-of-RIB, or a neighbor came or went. */
extern void bgp_evpn_first_routes_heed(void);
extern void bgp_evpn_first_routes_finish(void);

#endif /* _FRR_BGP_EVPN_FIRST_ROUTES_H */
