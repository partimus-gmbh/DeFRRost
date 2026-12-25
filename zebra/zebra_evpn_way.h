// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The way out of an EVPN next hop, without I/O.
 *
 * bgpd names the tenant of a next hop, the VNI of the tenant's L3 instance and,
 * for a downstream VNI, what goes into the packet. The interface follows from
 * the instance as it is when the route is decided: its SVI, or a single VXLAN
 * device for a downstream VNI. evpn_way_decide() says which one, or why none.
 *
 * What an instance offers to next hops is held and compared
 * (evpn_way_offer_asks()), so a change asks for a look at the routes. A look
 * is one item in the queue for each tenant: what is asked for while it waits
 * adds up (evpn_way_ask()), and the work is taken in front of the look, so what
 * is asked for while it runs waits for the next one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_WAY_H
#define _ZEBRA_EVPN_WAY_H

#include <zebra.h>

#include "lib/ipaddr.h"
#include "lib/vrf.h"
#include "lib/vxlan.h"
#include "zebra/zebra_evpn_place.h"

#ifdef __cplusplus
extern "C" {
#endif

enum evpn_way {
	/* the SVI of the named tenant's L3 instance */
	EVPN_WAY_SVI = 0,
	/* a downstream VNI: the single VXLAN device of the named tenant's instance, */
	EVPN_WAY_NAMED_DEVICE,
	/* that of the VRF which the route's table belongs to, */
	EVPN_WAY_TABLE_DEVICE,
	/* or that of the instance which has the downstream VNI on this node */
	EVPN_WAY_TARGET_DEVICE,
	/* the named tenant takes routes without an L3VNI: the one device that it has */
	EVPN_WAY_CONSUMER_DEVICE,

	/* none: the number that the next hop names leads to no VRF that is up */
	EVPN_WAY_NO_VRF,
	/* the VRF has no L3 instance, and takes no routes without one either */
	EVPN_WAY_NO_L3VNI,
	/* the instance has another VNI than the next hop names */
	EVPN_WAY_VNI_MISMATCH,
	/* the instance does not serve, enum zevpn_word says why */
	EVPN_WAY_L3VNI_DOWN,
	/* nobody has a single VXLAN device for the downstream VNI */
	EVPN_WAY_NO_DEVICE,
	/* the tenant without an L3VNI has no device, enum zevpn_word says why, */
	EVPN_WAY_CONSUMER_DOWN,
	/* or one whose address cannot reach a VTEP of this family */
	EVPN_WAY_CONSUMER_FAMILY,
};

/* All of it as it is now, nothing an earlier decision chose */
struct evpn_way_facts {
	/* the next hop: the VNI of the instance it names (0: none) */
	vni_t own;
	/* and whether it has a downstream VNI */
	bool target;

	/* the number that it names leads to a VRF that is up */
	bool vrf;
	/* the VNI of the L3 instance of that VRF, 0: it has none */
	vni_t l3vni;
	/* which is up */
	bool up;

	/* the VRF has none and takes routes without it, */
	bool consumer;
	/* has its device, */
	bool consumer_up;
	/* and the VTEP is of the family of the device's address, if that has one */
	bool consumer_reaches;

	/* who offers a single VXLAN device: an instance that is up on one */
	bool named_device;
	bool table_device;
	bool target_device;
};

/*
 * The tenant comes first, for a downstream VNI too: nobody lends a device to
 * a next hop whose tenant is gone, is down or has another VNI by now. The
 * named instance's own device goes before any other, its table of next hops
 * has the neighbor on that one. A tenant without an L3VNI has its device or no way:
 * what other tenants have says nothing about it.
 */
extern enum evpn_way evpn_way_decide(const struct evpn_way_facts *facts);

/*
 * Whether a next hop that names the VNI own holds its VTEP in the tenant's
 * instance, which has l3vni (0: there is none), and brings it a router MAC.
 * consumer: the tenant takes routes without one, and holds them itself. Its way
 * out, or that it has none, does not matter.
 */
extern bool evpn_way_holds(vni_t l3vni, bool consumer, vni_t own);

/* What next hops take from an instance. One that is not up offers nothing. */
struct evpn_way_offer {
	bool up;
	struct zevpn_if_id svi;
	struct zevpn_if_id device;
	vrf_id_t device_vrf;
	/* the device's local address, IPADDR_NONE without one */
	struct ipaddr source;
	/* the device is a single one: every tenant's downstream VNIs may leave by it */
	bool single;
};

/* The work of a look. The groups whose members name the tenant are always the first. */
#define EVPN_LOOK_TENANT 0x1 /* those with a next hop that names the tenant */
#define EVPN_LOOK_ALL	 0x2 /* those with a downstream VNI, whomever they name */
#define EVPN_LOOK_SETTLE                                                                          \
	0x4 /* first, from the RIB, what the tenant's routes hold in its instance */
#define EVPN_LOOK_GROUPS 0x8 /* the groups alone, no route by itself */
/* the routes on groups with NEXTHOP_GROUP_TELLS, whomever they name: the tenant is VRF_UNKNOWN */
#define EVPN_LOOK_TOLD 0x10

/* The work that follows from what an instance offered and offers now, 0 for none */
extern unsigned int evpn_way_offer_asks(const struct evpn_way_offer *held,
					const struct evpn_way_offer *now);

/* work adds to what waits for a tenant. True if nothing waited: an item has to be queued. */
extern bool evpn_way_ask(unsigned int *waits, unsigned int work);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_WAY_H */
