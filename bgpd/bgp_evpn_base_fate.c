// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* What a commit does to the instance of the EVPN underlay, see bgp_evpn_base_fate.h. */

#include <zebra.h>

#include "bgpd/bgp_evpn_base_fate.h"

enum bgp_evpn_base_fate bgp_evpn_base_fate_decide(const struct bgp_evpn_base_facts *facts)
{
	if (!facts->runs)
		return BGP_EVPN_BASE_NONE;
	/* before the move: one that does both gets no settings */
	if (facts->ends)
		return BGP_EVPN_BASE_LEAVE_ENDING;
	if (facts->moves || !facts->on)
		return BGP_EVPN_BASE_LEAVE_STAYING;
	return BGP_EVPN_BASE_KEEP;
}
