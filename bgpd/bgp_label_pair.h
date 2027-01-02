// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which label goes out beside a next hop.
 *
 * A label says something to the router that gave it out alone. RFC 8277, section 3.2,
 * for labeled unicast and VPN routes: with the next hop as it was received the label
 * stays the received one, beside another next hop it is the one that the router of
 * this next hop has bound to the prefix, and without one the route is not propagated.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_LABEL_PAIR_H
#define _FRR_BGP_LABEL_PAIR_H

#ifdef __cplusplus
extern "C" {
#endif

/* What the route has in its label field */
enum bgp_label_received {
	/* it came without a label */
	BGP_LABEL_RECEIVED_NONE,
	/* the VNI of a tunnel: nobody takes a label for the route */
	BGP_LABEL_RECEIVED_VNI,
	/* right beside any next hop: this router gave it out, or it is a part of a SID */
	BGP_LABEL_RECEIVED_ANY_HOP,
	/* another router gave it out */
	BGP_LABEL_RECEIVED_FOREIGN,
	BGP_LABEL_RECEIVED_KINDS
};

/* What this router has bound to the route, to forward by */
enum bgp_label_bound {
	BGP_LABEL_BOUND_NONE,
	/* asked for and not here yet */
	BGP_LABEL_BOUND_AWAITED,
	/* implicit null: packets come without a label (RFC 3032, section 2.1) */
	BGP_LABEL_BOUND_IMPLICIT_NULL,
	BGP_LABEL_BOUND_VALUE,
	BGP_LABEL_BOUND_KINDS
};

enum bgp_label_pair {
	BGP_LABEL_PAIR_RECEIVED,
	BGP_LABEL_PAIR_BOUND,
	/* the others are no pair: the route is not sent */
	BGP_LABEL_PAIR_AWAITED,
	/* the next hop is this router, the label another router's */
	BGP_LABEL_PAIR_FOREIGN_LABEL,
	/* the next hop is another router, which gave out no label */
	BGP_LABEL_PAIR_NO_LABEL,
	BGP_LABEL_PAIRS
};

extern enum bgp_label_pair bgp_label_pair_of(bool next_hop_is_this_router,
					     enum bgp_label_received received,
					     enum bgp_label_bound bound);

/* The word of the show commands for a route that is not sent, NULL for one that is */
extern const char *bgp_label_pair_word(enum bgp_label_pair pair);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_LABEL_PAIR_H */
