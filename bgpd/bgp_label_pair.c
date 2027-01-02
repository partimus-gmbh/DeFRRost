// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which label goes out beside a next hop: see bgp_label_pair.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_label_pair.h"

static enum bgp_label_pair pair_here(enum bgp_label_received received, enum bgp_label_bound bound)
{
	switch (bound) {
	case BGP_LABEL_BOUND_IMPLICIT_NULL:
	case BGP_LABEL_BOUND_VALUE:
		return BGP_LABEL_PAIR_BOUND;
	case BGP_LABEL_BOUND_AWAITED:
		return BGP_LABEL_PAIR_AWAITED;
	case BGP_LABEL_BOUND_NONE:
	case BGP_LABEL_BOUND_KINDS:
		break;
	}
	return received == BGP_LABEL_RECEIVED_FOREIGN ? BGP_LABEL_PAIR_FOREIGN_LABEL
						      : BGP_LABEL_PAIR_NO_LABEL;
}

enum bgp_label_pair bgp_label_pair_of(bool next_hop_is_this_router,
				      enum bgp_label_received received, enum bgp_label_bound bound)
{
	if (received == BGP_LABEL_RECEIVED_ANY_HOP)
		return BGP_LABEL_PAIR_RECEIVED;
	if (next_hop_is_this_router)
		return pair_here(received, bound);
	if (received == BGP_LABEL_RECEIVED_FOREIGN)
		return BGP_LABEL_PAIR_RECEIVED;
	/* no label at all is no label of this router: the next hop takes the packets as they are */
	if (received == BGP_LABEL_RECEIVED_NONE && bound == BGP_LABEL_BOUND_IMPLICIT_NULL)
		return BGP_LABEL_PAIR_BOUND;
	if (received == BGP_LABEL_RECEIVED_NONE && bound == BGP_LABEL_BOUND_AWAITED)
		return BGP_LABEL_PAIR_AWAITED;
	return BGP_LABEL_PAIR_NO_LABEL;
}

const char *bgp_label_pair_word(enum bgp_label_pair pair)
{
	switch (pair) {
	case BGP_LABEL_PAIR_AWAITED:
		return "labelAwaited";
	case BGP_LABEL_PAIR_FOREIGN_LABEL:
		return "labelOfAnotherRouter";
	case BGP_LABEL_PAIR_NO_LABEL:
		return "noLabelOfNextHop";
	case BGP_LABEL_PAIR_RECEIVED:
	case BGP_LABEL_PAIR_BOUND:
	case BGP_LABEL_PAIRS:
		break;
	}
	return NULL;
}
