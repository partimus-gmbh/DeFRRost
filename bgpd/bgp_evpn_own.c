// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This node's own path of a host, in the tables of a bridge domain.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_own.h"

bool bgp_evpn_own_beaten(const struct bgp_evpn_own *own)
{
	if (own->waits)
		return own->was_beaten;
	return own->other_best && !own->both_static;
}

enum bgp_evpn_own_step bgp_evpn_own_step(const struct bgp_evpn_own *own)
{
	if (own->live && !bgp_evpn_own_beaten(own))
		return BGP_EVPN_OWN_ANNOUNCE;
	return own->announced ? BGP_EVPN_OWN_WITHDRAW : BGP_EVPN_OWN_LEAVE;
}

bool bgp_evpn_own_tells_winner(const struct bgp_evpn_own *own, enum bgp_evpn_own_word word)
{
	switch (word) {
	case BGP_EVPN_OWN_SAID:
		return own->live && !own->waits && bgp_evpn_own_beaten(own);
	case BGP_EVPN_OWN_GONE:
		return own->other_best;
	case BGP_EVPN_OWN_TAKEN:
		break;
	}
	return false;
}
