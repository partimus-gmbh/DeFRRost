// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* Where the host has to be known that a gateway IP names, see bgp_evpn_gateway.h. */

#include "bgpd/bgp_evpn_gateway.h"

enum bgp_evpn_gateway_place bgp_evpn_gateway_place(const struct bgp_evpn_gateway_facts *facts)
{
	if (!facts->resolves || !facts->ifindex)
		return BGP_EVPN_GATEWAY_NOWHERE;
	if (facts->bd)
		return facts->bd_of_tenant ? BGP_EVPN_GATEWAY_BD : BGP_EVPN_GATEWAY_NOWHERE;
	if (facts->l3vni_svi == facts->ifindex)
		return BGP_EVPN_GATEWAY_TENANT_BDS;
	if (facts->consumer && facts->host_route)
		return BGP_EVPN_GATEWAY_OWN_TABLE;
	return BGP_EVPN_GATEWAY_NOWHERE;
}
