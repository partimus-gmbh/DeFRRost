// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How often a neighbor without a session is dialled.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_DIAL_PACE_H
#define _FRR_BGP_DIAL_PACE_H

#include <stdbool.h>
#include <stdint.h>

/* What ends a wait between two dials, or makes it another one. */
enum bgp_dial_event {
	/* it is out: the next dial begins */
	BGP_DIAL_OVER,
	/* the neighbor's address is reachable again */
	BGP_DIAL_BACK,
	/* the session is up */
	BGP_DIAL_ESTABLISHED,
	BGP_DIAL_EVENT_MAX,
};

/*
 * The wait behind the dial that follows ev, in seconds. wait: the one before.
 * first: the configured one, which the backoff doubles each time up to max. A
 * configured one above that stays.
 */
extern uint32_t bgp_dial_wait(enum bgp_dial_event ev, uint32_t wait, uint32_t first, uint32_t max,
			      bool backoff);

/* The dials for an address that came back. All 0 at first and with a session. */
struct bgp_dial_back {
	/* when the last one was made, in milliseconds. 0: none */
	int64_t made;
	/* the address came back, and no dial was made since */
	bool pending;
};

/*
 * When a neighbor whose address is reachable again is dialled, in milliseconds
 * as now is: at once, but one time only in each first wait (max at most), or a
 * route that flaps makes a dial each time.
 */
extern int64_t bgp_dial_back_due(const struct bgp_dial_back *back, int64_t now, uint32_t first,
				 uint32_t max);

/*
 * The neighbor is dialled now. Only this is a dial: one that was due and was not
 * made, as the address was gone again, does not count.
 */
extern void bgp_dial_back_made(struct bgp_dial_back *back, int64_t now);

#endif /* _FRR_BGP_DIAL_PACE_H */
