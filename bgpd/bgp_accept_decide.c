// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an accepted connection means for the connections its neighbor has, and
 * for the one that this router would open.
 *
 * RFC 4724 section 5: with graceful restart a new connection of the peer ends
 * an Established session, and the new one is retained. Without it the session
 * stays, and the new connection is refused at its OPEN (RFC 4271 section 6.8,
 * bgp_collision_detect()).
 *
 * A connection that the peer has closed by now tells of no restart. Both ends
 * dialled, the peer kept the other connection and closed this one, and it was
 * accepted only after the other had become the session. It gives way to every
 * connection that can still become the session or is it. Without one it is
 * taken, for the NOTIFICATION that may be on it.
 *
 * This router opens none beside an accepted one that can become the session.
 * The peer would accept it when the first is the session at its end, live, and
 * have to take it for a restart. The dial waits until the accepted one is the
 * session or has ended. A peer that is gone ends nothing, so the wait has a
 * time, which ends before the next dial would have been due. Two ends cannot
 * wait for each other: what one waits for is what the other has dialled.
 */

#include <zebra.h>

#include "bgpd/bgp_accept_decide.h"

/* a TCP connection that is the session or can become it */
static bool bgp_accept_competes(enum bgp_fsm_status status)
{
	return status == OpenSent || status == OpenConfirm || status == Established;
}

/* the same for an accepted one, which is a TCP connection in Active too */
static bool bgp_accepted_competes(enum bgp_fsm_status status)
{
	return status == Active || bgp_accept_competes(status);
}

enum bgp_accept_action bgp_accept_decide(const struct bgp_accept_facts *facts)
{
	if (facts->own == Clearing || facts->own == Deleted)
		return BGP_ACCEPT_DROP;

	if (facts->closed &&
	    (bgp_accept_competes(facts->own) || bgp_accepted_competes(facts->accepted)))
		return BGP_ACCEPT_DROP;

	if (facts->own == Established && facts->graceful)
		return BGP_ACCEPT_RESTART;

	return BGP_ACCEPT_TAKE;
}

bool bgp_accept_waits(enum bgp_fsm_status own)
{
	return own == Clearing;
}

/* An OPEN exchange takes a few round trips, more than this is a silent peer. */
#define BGP_DIAL_WAIT_MAX 60

bool bgp_dial_waits(enum bgp_fsm_status accepted, bool time_over)
{
	return !time_over && bgp_accepted_competes(accepted);
}

uint32_t bgp_dial_wait_time(uint32_t connect_retry)
{
	return MAX(1, MIN(connect_retry / 2, BGP_DIAL_WAIT_MAX));
}
