// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The gateway IP of a prefix route (RFC 9136, a GW IP overlay index), resolved in
 * the VRF of a tenant. zebra's answer says over which interface the address is
 * reached. That is not enough: it has to be a host that a MAC/IP route names, and
 * the way that zebra took says where that route has to be. Computed here without
 * I/O, bgp_evpn.c looks there.
 */

#ifndef _FRR_BGP_EVPN_GATEWAY_H
#define _FRR_BGP_EVPN_GATEWAY_H

#include <zebra.h>

#include "lib/if.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp_evpn_gateway_facts {
	/* gateway IPs are resolved (resolve-gateway-ip) */
	bool resolves;
	/* the interface of zebra's answer, 0: the address is not reached */
	ifindex_t ifindex;
	/* which is the SVI of a bridge domain, and one that this tenant has */
	bool bd;
	bool bd_of_tenant;
	/* the SVI of the tenant's L3VNI, 0: none */
	ifindex_t l3vni_svi;
	/* the tenant has no L3VNI and imports (bgp_evpn_is_consumer()) */
	bool consumer;
	/* zebra took a route of the address itself, not one that covers it */
	bool host_route;
};

/* Where a MAC/IP route of the address makes the gateway known */
enum bgp_evpn_gateway_place {
	/* nowhere: the gateway is not resolved */
	BGP_EVPN_GATEWAY_NOWHERE = 0,
	/* in the bridge domain of the interface */
	BGP_EVPN_GATEWAY_BD,
	/* in any bridge domain of the tenant: the L3VNI leads to all of their hosts */
	BGP_EVPN_GATEWAY_TENANT_BDS,
	/* in the tenant's own table: it has the hosts of other VTEPs and maybe no bridge domain */
	BGP_EVPN_GATEWAY_OWN_TABLE,
};

extern enum bgp_evpn_gateway_place
bgp_evpn_gateway_place(const struct bgp_evpn_gateway_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_GATEWAY_H */
