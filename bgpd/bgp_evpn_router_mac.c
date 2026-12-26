// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tunnel address and the router MAC of a route, see bgp_evpn_router_mac.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_router_mac.h"

struct ethaddr bgp_evpn_rmac_primary(const struct ipaddr *address,
				     const struct zapi_evpn_l3_said *tenant,
				     const struct ethaddr *configured)
{
	if (!is_zero_mac(&tenant->router_mac) && ipaddr_is_same(address, &tenant->source))
		return tenant->router_mac;
	return is_zero_mac(configured) ? tenant->own : *configured;
}

struct bgp_evpn_rmac_pair bgp_evpn_rmac_choose(const struct bgp_evpn_rmac_facts *facts)
{
	const struct bgp_evpn_rmac_pair *instance = &facts->instance;
	struct bgp_evpn_rmac_pair pair = facts->primary ? *facts->primary : *instance;

	if (!is_zero_mac(&instance->mac) && ipaddr_is_same(&pair.address, &instance->address))
		pair.mac = instance->mac;
	else if (!facts->primary)
		pair.mac = *zapi_evpn_l3_said_rmac(facts->tenant);
	return pair;
}
