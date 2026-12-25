// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Which VTEPs the nexthop group of an Ethernet segment has in an IP-VRF, and
 * with which router MAC, without I/O.
 *
 * zebra resolves a group's next hop by the neighbor entry bgpd gives it: the
 * VTEP's address with a router MAC. The MAC comes from the hosts the VTEP
 * announces to the IP-VRF. A VTEP that announces none with a router MAC has not
 * said that it routes for the IP-VRF (RFC 9135 5.1 and 5.2), and what is sent
 * to it is lost: it is no member of the groups there, whatever its Ethernet
 * A-D routes say of the segment.
 */

#ifndef _FRR_BGP_EVPN_NHG_MEMBER_H
#define _FRR_BGP_EVPN_NHG_MEMBER_H

#include <stdbool.h>
#include <stddef.h>

#include "ipaddr.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The copies of host routes in an IP-VRF behind one next hop. */
struct evpn_vtep_rmac_copies {
	const void *arg;
	/* the one after a copy, for NULL the first, NULL for no more */
	const void *(*next)(const void *arg, const void *after);
	/* its router MAC, false for a copy that is not valid */
	bool (*rmac)(const void *copy, struct ethaddr *rmac);
};

/*
 * The copy the VTEP's router MAC comes from, NULL for none, and the MAC, zero
 * for none. current stays while it has one, so that hosts which come and go
 * change nothing.
 */
extern const void *evpn_vtep_rmac_choose(const struct evpn_vtep_rmac_copies *copies,
					 const void *current, struct ethaddr *rmac);

/* What zebra is told when the router MAC of a VTEP is chosen again, in this order. */
enum evpn_vtep_rmac_step {
	EVPN_VTEP_RMAC_NOTHING = 0,
	/* another MAC of the same neighbor */
	EVPN_VTEP_RMAC_NEIGHBOR,
	/* the neighbor is there before a group uses it */
	EVPN_VTEP_RMAC_NEIGHBOR_THEN_GROUPS,
	/* and goes after the last group left it */
	EVPN_VTEP_RMAC_GROUPS_THEN_NO_NEIGHBOR,
};

/* kept: the MAC chosen last, which a new zebra gets too. Zero for none. */
extern enum evpn_vtep_rmac_step evpn_vtep_rmac_step(const struct ethaddr *kept,
						    const struct ethaddr *chosen);

/*
 * The address of a VTEP in the group for IPv4 or for IPv6 hosts, and its
 * neighbor's. false: a VTEP with an IPv6 address has none for IPv4, its IPv4
 * hosts use the group for IPv6.
 */
extern bool evpn_nhg_gateway(const struct ipaddr *vtep, bool v6, struct ipaddr *gateway);

/* A VTEP with a gateway in the group: active by its Ethernet A-D routes, and has a router MAC. */
extern bool evpn_nhg_is_member(bool active, bool has_rmac);

/* What becomes of a group in zebra, and whether the routes that use it are looked at again. */
enum evpn_nhg_step {
	EVPN_NHG_NOTHING = 0,
	EVPN_NHG_SEND,
	/* the routes wait for it */
	EVPN_NHG_SEND_THEN_ROUTES,
	EVPN_NHG_DELETE_THEN_ROUTES,
};

/* active: zebra has the group. changed: its members are others than zebra was told. */
extern enum evpn_nhg_step evpn_nhg_step(bool active, bool any_member, bool changed);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_NHG_MEMBER_H */
