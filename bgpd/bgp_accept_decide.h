// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_ACCEPT_DECIDE_H
#define _FRR_BGP_ACCEPT_DECIDE_H

#include "bgpd/bgpd.h"

/* What becomes of a connection that a configured neighbor opened. */
enum bgp_accept_action {
	/* it is closed, nothing else changes */
	BGP_ACCEPT_DROP,
	/* it runs beside the neighbor's own connection until its OPEN */
	BGP_ACCEPT_TAKE,
	/* the peer restarted: the session ends, the new connection is taken */
	BGP_ACCEPT_RESTART,
};

struct bgp_accept_facts {
	/* the neighbor's own connection, whoever opened it */
	enum bgp_fsm_status own;
	/* the connection accepted before, Idle without one */
	enum bgp_fsm_status accepted;
	/* graceful restart was negotiated for the session (PEER_STATUS_NSF_MODE) */
	bool graceful;
	/* the peer has closed the new connection (sockopt_tcp_peer_closed()) */
	bool closed;
};

extern enum bgp_accept_action bgp_accept_decide(const struct bgp_accept_facts *facts);

/*
 * The new connection sends its OPEN only once the neighbor's own one has left
 * Clearing: until then the peer's OPEN would be refused.
 */
extern bool bgp_accept_waits(enum bgp_fsm_status own);

/*
 * The neighbor's own connection is not dialled beside an accepted one that can
 * become the session. accepted is the status of that one, Idle without one.
 * time_over: the dial has waited for bgp_dial_wait_time() seconds.
 */
extern bool bgp_dial_waits(enum bgp_fsm_status accepted, bool time_over);
extern uint32_t bgp_dial_wait_time(uint32_t connect_retry);

#endif /* _FRR_BGP_ACCEPT_DECIDE_H */
