// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a received IP prefix route has a copy in the VPN table, see
 * bgp_evpn_vpn_copy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_vpn_copy.h"

bool evpn_vpn_copy_wanted(const struct evpn_vpn_copy_facts *facts)
{
	if (!facts->received || !facts->valid || facts->removed)
		return false;
	if (!facts->vpn_form || !facts->route_target)
		return false;
	return facts->table && (facts->keeps_all || facts->imported);
}

bool evpn_vpn_walk_ask(struct evpn_vpn_walks *walks, uint32_t families, bool held)
{
	if (held)
		walks->at_release |= families;
	else
		walks->by_event |= families;
	return !held && families;
}

uint32_t evpn_vpn_walk_release(struct evpn_vpn_walks *walks)
{
	const uint32_t now = walks->at_release;

	walks->at_release = 0;
	/* it finds what was asked for before it too */
	walks->by_event &= ~now;
	return now;
}

uint32_t evpn_vpn_walk_event(struct evpn_vpn_walks *walks, bool held)
{
	const uint32_t now = walks->by_event;

	walks->by_event = 0;
	if (!held)
		return now;
	walks->at_release |= now;
	return 0;
}
