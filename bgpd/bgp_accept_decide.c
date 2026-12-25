// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an accepted connection means for the connections its neighbor has.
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
 */

#include <zebra.h>

#include "bgpd/bgp_accept_decide.h"

/* a TCP connection that is the session or can become it */
static bool bgp_accept_competes(enum bgp_fsm_status status)
{
	return status == OpenSent || status == OpenConfirm || status == Established;
}

enum bgp_accept_action bgp_accept_decide(const struct bgp_accept_facts *facts)
{
	if (facts->own == Clearing || facts->own == Deleted)
		return BGP_ACCEPT_DROP;

	/* an accepted one is a TCP connection in Active too */
	if (facts->closed && (bgp_accept_competes(facts->own) || facts->accepted == Active ||
			      bgp_accept_competes(facts->accepted)))
		return BGP_ACCEPT_DROP;

	if (facts->own == Established && facts->graceful)
		return BGP_ACCEPT_RESTART;

	return BGP_ACCEPT_TAKE;
}

bool bgp_accept_waits(enum bgp_fsm_status own)
{
	return own == Clearing;
}
