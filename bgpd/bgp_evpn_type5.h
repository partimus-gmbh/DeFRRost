// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The EVPN IP prefix route (type 5) that a tenant makes from a source, a path
 * of its IPv4 or IPv6 unicast table: whether the source should have one, and
 * what that asks of the route it has. Both answers are pure functions of
 * their arguments, tests/bgpd/test_bgp_evpn_type5_step.c runs them over every
 * combination. bgp_evpn.c reads the facts and does the steps.
 */

#ifndef _FRR_BGP_EVPN_TYPE5_H
#define _FRR_BGP_EVPN_TYPE5_H

#include "ipaddr.h"
#include "prefix.h"

/* Which paths of a family are sources: none, the selected one, every one. */
enum bgp_evpn_type5_mode {
	BGP_EVPN_TYPE5_OFF,
	BGP_EVPN_TYPE5_BEST_PATH,
	BGP_EVPN_TYPE5_GATEWAY,
	BGP_EVPN_TYPE5_MODES,
};

/* What decides over a source, but for the export map, which is asked last. */
struct bgp_evpn_type5_facts {
	/* no EVPN instance, or it or the tenant's instance is being deleted */
	bool ending;
	enum bgp_evpn_type5_mode mode;
	/*
	 * No packet can go by it: not valid (its next hop is not reachable), removed,
	 * kept for its history or damped, or its address has left the leaf
	 */
	bool unusable;
	/* announces its prefix as unreachable */
	bool unreachable;
	/* suppressed by an aggregate */
	bool suppressed;
	bool selected;
	/* imported from EVPN and so no route of the tenant's own */
	bool evpn_import;
	/* D-PATH keeps it in the table of the tenant (bgp_dpath_path_stays()) */
	bool dpath_stays;
	/* the tenant has a live L3VNI and an RD */
	bool l3vni;
};

/*
 * Whether the source of facts should have a route. map_denies, which can be
 * NULL, is called with arg only for a source that everything else lets pass.
 */
extern bool bgp_evpn_type5_wanted(const struct bgp_evpn_type5_facts *facts,
				  bool (*map_denies)(void *arg), void *arg);

/*
 * What can have changed of the attribute of a route since it was written. The
 * attribute is made of that of the source and of settings of the tenant, and
 * each change of these leaves one of the following behind. A change of anything
 * else, as the metric of a next hop or another path of the prefix, leaves none.
 */
struct bgp_evpn_type5_changes {
	/* a walk or the release of a hold asks: for a setting of the tenant */
	bool setting;
	/* the family has an export map, and that reads more than the attribute */
	bool map;
	/* the source has the mark of a change of its attribute */
	bool marked;
	/* the selection that asks has taken that mark, of the path it selected */
	bool mark_taken;
};

/* Whether the route has a gateway IP, or why it goes to this VTEP */
enum bgp_evpn_type5_gateway {
	BGP_EVPN_TYPE5_HAS_GATEWAY = 0,
	/* the source goes to a device, a VRF for example, or the map gave a zero address */
	BGP_EVPN_TYPE5_NO_NEXT_HOP,
	/* it has a link-local address alone, which means nothing on another router */
	BGP_EVPN_TYPE5_ON_A_LINK,
	/* RFC 9136 3.1: the gateway IP is of the family of the prefix */
	BGP_EVPN_TYPE5_OTHER_FAMILY,
	/* nobody asked for one: neither gateway-ip enable nor the export map */
	BGP_EVPN_TYPE5_NOT_ASKED_FOR,
};

/* What decides over the gateway IP, the first that answers counts. */
struct bgp_evpn_type5_hops {
	/* of the prefix */
	uint8_t family;
	/*
	 * The export map set the gateway IP itself, to clause, an address of the
	 * family of the prefix. 0.0.0.0 and :: are none. It counts with
	 * gateway-ip enable and without
	 */
	bool has_clause;
	struct ipaddr clause;
	/* gateway-ip enable: the next hop is the gateway IP */
	bool next_hop_wanted;
	/*
	 * The next hop that the export map gave, where the packets of the source go,
	 * and the global address it has beside a link-local one: each AF_UNSPEC or
	 * 0.0.0.0 or :: for none, an IPv4 one never in its mapped form
	 */
	struct prefix map, way, global;
};

/* *gateway is written with a gateway IP alone: an IPv4 address of an IPv6 route in its mapped form. */
extern enum bgp_evpn_type5_gateway bgp_evpn_type5_gateway_ip(const struct bgp_evpn_type5_hops *hops,
							     struct ipaddr *gateway);

/* The attribute of a live route is what it would be made now: it is not made again. */
extern bool bgp_evpn_type5_attr_stands(const struct bgp_evpn_type5_changes *changes);

/* The route that a source has: the live one, else the removed one in the wanted place. */
enum bgp_evpn_type5_found {
	BGP_EVPN_TYPE5_NONE,
	/* live, in the wanted place, as it would be written now */
	BGP_EVPN_TYPE5_SAME,
	/* live, in the wanted place, with another attribute, label or path id */
	BGP_EVPN_TYPE5_DIFFERENT,
	/* live, under another RD or in the table of another instance */
	BGP_EVPN_TYPE5_ELSEWHERE,
	/* in the wanted place, removed and not reaped yet */
	BGP_EVPN_TYPE5_REMOVED,
	BGP_EVPN_TYPE5_FOUNDS,
};

enum bgp_evpn_type5_action {
	BGP_EVPN_TYPE5_KEEP,
	BGP_EVPN_TYPE5_MAKE,
	BGP_EVPN_TYPE5_WRITE,
	BGP_EVPN_TYPE5_REMOVE,
	/* remove it, then look again: a source has one live route at most */
	BGP_EVPN_TYPE5_REMOVE_AND_LOOK,
	/* restore it and write it */
	BGP_EVPN_TYPE5_RESTORE,
};

extern enum bgp_evpn_type5_action bgp_evpn_type5_step(bool wanted, enum bgp_evpn_type5_found found);

#endif /* _FRR_BGP_EVPN_TYPE5_H */
