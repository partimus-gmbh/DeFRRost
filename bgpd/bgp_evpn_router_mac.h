// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which tunnel address and which router MAC a route of this node has: the two are
 * one pair, since a receiver sends to the one address it knows a router MAC at.
 * All of it is decided here, without I/O, from what zebra said and the configuration.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _BGP_EVPN_ROUTER_MAC_H
#define _BGP_EVPN_ROUTER_MAC_H

#include "ipaddr.h"
#include "zapi_evpn.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A tunnel address and the router MAC beside it */
struct bgp_evpn_rmac_pair {
	struct ipaddr address;
	struct ethaddr mac;
};

/* What a route of a tenant takes its pair from */
struct bgp_evpn_rmac_facts {
	/*
	 * The instance that gives the route its address, and the router MAC written on
	 * its endpoint, zero for none: the bridge domain of a MAC/IP route, the tenant
	 * of an IP prefix route.
	 */
	struct bgp_evpn_rmac_pair instance;
	/* what zebra said of the tenant's L3VNI */
	const struct zapi_evpn_l3_said *tenant;
	/*
	 * The primary pair of the tenant, NULL for a route that does not have it: one
	 * that is not of this node alone, or whose tenant does not advertise the pair.
	 */
	const struct bgp_evpn_rmac_pair *primary;
};

/*
 * The MAC beside address in the tenant's primary pair: the one written on the tenant's
 * endpoint where that has the address, else the configured one (zero: none), else the
 * MAC of the tenant's SVI.
 */
extern struct ethaddr bgp_evpn_rmac_primary(const struct ipaddr *address,
					    const struct zapi_evpn_l3_said *tenant,
					    const struct ethaddr *configured);

/*
 * The pair of a route. With the address of its instance's endpoint it has the MAC that
 * is written there, also where that is the primary address. Else it has the primary
 * pair, or what the devices of the tenant have.
 */
extern struct bgp_evpn_rmac_pair bgp_evpn_rmac_choose(const struct bgp_evpn_rmac_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _BGP_EVPN_ROUTER_MAC_H */
