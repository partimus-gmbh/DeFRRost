// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* Which BGP instance an EVPN domain runs over, see bgp_evpn_attach_decide.h. */

#include <zebra.h>

#include "bgpd/bgp_evpn_attach_decide.h"

enum bgp_evpn_attach_act bgp_evpn_attach_decide(const struct bgp_evpn_attach_facts *facts)
{
	if (!facts->attached)
		return facts->made && facts->wanted_runs && !facts->stops ? BGP_EVPN_ATTACH_TAKE
									  : BGP_EVPN_ATTACH_NONE;
	if (facts->stops)
		return BGP_EVPN_ATTACH_LEAVE_SILENT;
	/* before the move: one that does both gets no settings */
	if (facts->holder_ends)
		return BGP_EVPN_ATTACH_LEAVE_ENDING;
	return facts->domain_stays && facts->underlay_stays ? BGP_EVPN_ATTACH_KEEP
							    : BGP_EVPN_ATTACH_LEAVE_STAYING;
}
