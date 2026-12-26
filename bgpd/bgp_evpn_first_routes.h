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

/* from the start of the first session, for one that is not up */
#define BGP_EVPN_FIRST_ROUTES_DOWN_MS 10000
/* from its own start, for a neighbor without graceful restart: it may send none */
#define BGP_EVPN_FIRST_ROUTES_PLAIN_MS 10000
/* the same for one with it, which owes an End-of-RIB */
#define BGP_EVPN_FIRST_ROUTES_OWED_MS 120000

/* An EVPN session that is configured and not shut down. */
struct bgp_evpn_session {
	bool up;
	/* the rest is of one that is up. It is given, and the routes in front of it count */
	bool end_of_rib;
	/* it is owed, or it is given and the routes in front of it do not count yet */
	bool graceful;
	/* in ms, of a clock that never goes back */
	uint64_t since;
	/* of each one, by the same clock: when it was configured */
	uint64_t counted;
};

struct bgp_evpn_first_routes {
	enum evpn_first_routes state;
	/* the sessions that are waited for */
	unsigned int awaited;
	/* the ms until one of their limits is over, 0: none runs */
	unsigned int rest;
	/*
	 * When it was in last, 0 behind the end: who was configured before is waited for no
	 * more, and a neighbor that is new has its time
	 */
	uint64_t heard;
};

/* heard: the answer of the look before. The caller looks behind each change, and in rest. */
extern struct bgp_evpn_first_routes
bgp_evpn_first_routes_look(const struct bgp_evpn_session *sessions, unsigned int count,
			   uint64_t heard, uint64_t now);

/*
 * The answer of the last look. It stays as it is within a pass of the election, and with
 * each move of it all local segments get one.
 */
extern enum evpn_first_routes bgp_evpn_first_routes(void);

static inline bool bgp_evpn_first_routes_in(void)
{
	return bgp_evpn_first_routes() == EVPN_FIRST_ROUTES_IN;
}

/* What is waited for, "" where nothing is. */
extern void bgp_evpn_first_routes_why(char *buf, size_t len);
/* A session came up or went down, or gave its End-of-RIB, or a neighbor came or went. */
extern void bgp_evpn_first_routes_heed(void);
extern void bgp_evpn_first_routes_finish(void);

#endif /* _FRR_BGP_EVPN_FIRST_ROUTES_H */
