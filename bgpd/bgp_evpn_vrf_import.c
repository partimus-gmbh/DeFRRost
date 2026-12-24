// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an EVPN route may be in an IP-VRF, without I/O.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_vrf_import.h"

enum evpn_vrf_import_answer evpn_vrf_import_judge(const struct evpn_vrf_import_facts *facts,
						  struct ethaddr *rmac)
{
	memset(rmac, 0, sizeof(*rmac));

	if (facts->macip) {
		if (facts->strips)
			return EVPN_VRF_IMPORT_STRIPPED;
		if (facts->own_site)
			return EVPN_VRF_IMPORT_OWN_SITE;
		if (facts->local_segment)
			return EVPN_VRF_IMPORT_LOCAL_SEGMENT;
	} else if (facts->vpn_route) {
		return EVPN_VRF_IMPORT_VPN_ROUTE;
	}

	/* the route and the VTEP's entry in the bridge would point at this node */
	if (facts->own_rmac && !is_zero_mac(&facts->rmac))
		return EVPN_VRF_IMPORT_OWN_MAC;

	/*
	 * RFC 9136 3.2: the gateway IP is the overlay index, and a router MAC
	 * beside it "is ignored if present".
	 */
	if (!facts->macip && facts->overlay == EVPN_VRF_IMPORT_OVERLAY_GATEWAY)
		return EVPN_VRF_IMPORT;

	*rmac = facts->rmac;
	return EVPN_VRF_IMPORT;
}

enum evpn_vrf_copy_action evpn_vrf_copy_action(enum evpn_vrf_copy_state state, bool wanted,
					       bool same)
{
	switch (state) {
	case EVPN_VRF_COPY_ABSENT:
		return wanted ? EVPN_VRF_COPY_MAKE : EVPN_VRF_COPY_NOTHING;
	case EVPN_VRF_COPY_LIVE:
		if (!wanted)
			return EVPN_VRF_COPY_REMOVE;
		return same ? EVPN_VRF_COPY_NOTHING : EVPN_VRF_COPY_UPDATE;
	case EVPN_VRF_COPY_REMOVED:
		return wanted ? EVPN_VRF_COPY_RESTORE : EVPN_VRF_COPY_NOTHING;
	}
	return EVPN_VRF_COPY_NOTHING;
}
