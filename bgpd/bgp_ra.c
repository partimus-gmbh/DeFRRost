// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* On which interfaces zebra sends router advertisements for bgpd */

#include <zebra.h>

#include "bgpd/bgp_ra.h"

enum bgp_ra_need bgp_ra_need(const struct bgp_ra_facts *facts)
{
	if (!facts->wanted || !facts->vrf || facts->group || facts->temporary || facts->deleted)
		return BGP_RA_NEED_NONE;
	if (facts->unnumbered)
		return facts->interface ? BGP_RA_NEED_INTERFACE : BGP_RA_NEED_NONE;
	return facts->ipv6 && facts->extended ? BGP_RA_NEED_NEXT_HOPS : BGP_RA_NEED_NONE;
}

enum bgp_ra_send bgp_ra_step(enum bgp_ra_told told, bool needed, bool settled)
{
	switch (told) {
	case BGP_RA_ABSENT:
		return BGP_RA_SEND_NONE;
	case BGP_RA_NOTHING:
		if (needed)
			return BGP_RA_START;
		return settled ? BGP_RA_STOP : BGP_RA_SEND_NONE;
	case BGP_RA_ON:
		return needed ? BGP_RA_SEND_NONE : BGP_RA_STOP;
	case BGP_RA_OFF:
		return needed ? BGP_RA_START : BGP_RA_SEND_NONE;
	}
	assert(!"Reached end of function we should never hit");
}

enum bgp_ra_told bgp_ra_told_after(enum bgp_ra_told told, enum bgp_ra_send send, bool sent)
{
	if (send == BGP_RA_SEND_NONE)
		return told;
	if (!sent)
		return BGP_RA_NOTHING;
	return send == BGP_RA_START ? BGP_RA_ON : BGP_RA_OFF;
}
