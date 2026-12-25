// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This node's own path of a host, in the tables of a bridge domain.
 *
 * bgpd makes the path of zebra's word about a host of a port. It lives from
 * that word to the word that takes the host back: only zebra knows whether the
 * host is here, and it says each of the two once. A peer's route that wins does
 * not end the path, it lies beside the winner and wins again by itself when
 * that one goes.
 *
 * It is announced, has a route in the global table, unless it is beaten: the
 * selection took another path. Two static paths (RFC 7432 section 15.2) are the
 * exception: a static path of this node is configuration, and every node that
 * has it announces it. While a graceful restart has the selection wait nothing
 * is decided: a path is beaten if it was. One that zebra says, also again, is
 * not until a selection has looked at it: a peer that kept this node's routes
 * would drop the host's at the End-of-RIB otherwise.
 *
 * Nothing here reads or changes a table: see bgp_evpn_own_settle() for that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_OWN_H
#define _FRR_BGP_EVPN_OWN_H

#include <stdbool.h>

/* The path and its destination, as they are behind a selection or in its place. */
struct bgp_evpn_own {
	/* zebra has not taken it back */
	bool live;
	/* the best path of the destination is another one */
	bool other_best;
	/* the path and the best one are both static */
	bool both_static;
	/* the selection of the destination waits */
	bool waits;
	/* it was beaten, as of the last selection, and zebra has not said it since */
	bool was_beaten;
	/* the path has its route in the global table */
	bool announced;
};

/* Whether the path is beaten. The caller keeps the answer with the path. */
extern bool bgp_evpn_own_beaten(const struct bgp_evpn_own *own);

enum bgp_evpn_own_step {
	BGP_EVPN_OWN_LEAVE,
	/* its route goes into the global table, or takes over what the path has now */
	BGP_EVPN_OWN_ANNOUNCE,
	BGP_EVPN_OWN_WITHDRAW,
};

/* What happens to the route of the path in the global table. */
extern enum bgp_evpn_own_step bgp_evpn_own_step(const struct bgp_evpn_own *own);

/* What zebra says of the path */
enum bgp_evpn_own_word {
	/* the host is here */
	BGP_EVPN_OWN_SAID,
	/* it is not any more */
	BGP_EVPN_OWN_GONE,
	/* a peer's route has it now, one that bgpd told */
	BGP_EVPN_OWN_TAKEN,
};

/*
 * Whether zebra is told the best path again. It declines a peer's route while
 * it has the host, and nothing changes in bgpd when that ends: so it hears of
 * the winner when it says a host that is beaten here, and when the host is
 * gone. Where a route has taken the host zebra declines none: it has the best
 * path, or that is on its way behind the one it has. Each new best path is told
 * when it wins, and zebra hears them in their order.
 */
extern bool bgp_evpn_own_tells_winner(const struct bgp_evpn_own *own, enum bgp_evpn_own_word word);

#endif /* _FRR_BGP_EVPN_OWN_H */
