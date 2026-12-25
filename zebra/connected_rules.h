// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which connected and local routes the addresses of an interface call for.
 *
 * A subnet has one connected route on an interface, a host address has one
 * local route, however many addresses share them. What they are is asked
 * here from the addresses as they stand, without I/O. zebra/connected.c
 * alone tells the RIB.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_CONNECTED_RULES_H
#define _ZEBRA_CONNECTED_RULES_H

#include "lib/if.h"
#include "lib/nexthop.h"
#include "lib/prefix.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* what becomes of a route for a prefix that the kernel has of its own */
enum connected_kernel_route {
	/* no address of its interface has to do with it: a kernel route */
	CONNECTED_KERNEL_KEEP,
	/* it does for an address that asks for no route: the connected route */
	CONNECTED_KERNEL_ADOPT,
	/* zebra makes the connected route itself */
	CONNECTED_KERNEL_DROP,
};

/* The subnet of an address. False: it has none (0.0.0.0/0, a tunnel's). */
extern bool connected_subnet(const struct connected *ifc, struct prefix *subnet);

/* The host prefix of an address. False: it has no local route (IPv6 link local). */
extern bool connected_host(const struct connected *ifc, struct prefix *host);

/*
 * The address of ifp the connected route of subnet comes from, NULL when
 * there is to be none. Without counts as not there (NULL: all count).
 */
extern const struct connected *connected_subnet_source(const struct interface *ifp,
						       const struct prefix *subnet,
						       const struct connected *without);

/* The same for the local route of host. */
extern const struct connected *connected_host_source(const struct interface *ifp,
						     const struct prefix *host,
						     const struct connected *without);

/*
 * Whether an address of ifp asks for the connected route of subnet, also one
 * that is not usable now.
 */
extern bool connected_subnet_asked(const struct interface *ifp, const struct prefix *subnet);

/* The metric the connected route has from ifc. */
extern uint32_t connected_metric(const struct connected *ifc);

/*
 * The interface a route with the nexthops nh is on link of, 0: it goes through
 * a gateway, or not out of one interface. Only one on link can be connected.
 */
extern ifindex_t connected_route_ifindex(const struct nexthop *nh);

/*
 * The kernel has a route for p in vrf, on link of the interface ifindex (0: of
 * none). The addresses of that interface alone decide on it: those of another
 * one ask for a route of their own, beside it.
 */
extern enum connected_kernel_route connected_kernel_route(struct vrf *vrf, const struct prefix *p,
							  ifindex_t ifindex);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_CONNECTED_RULES_H */
