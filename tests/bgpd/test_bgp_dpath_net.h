// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One prefix in a fabric of up to four leaves and three tenants that import from each
 * other, with the rules of bgpd/bgp_dpath.c and the steps of bgp_path_info_cmp().
 * No bytes, no timers. test_bgp_dpath_net.c is the fabric, the programs that use it
 * say which fabrics and what has to hold.
 */

#ifndef _FRR_TEST_BGP_DPATH_NET_H
#define _FRR_TEST_BGP_DPATH_NET_H

#include <zebra.h>

#include "bgpd/bgp_dpath.h"

#define LEAVES	4
#define TENANTS 3
#define HOMES	2
#define S	0
#define T	1
#define U	2
#define BIT(n)	(1u << (n))

/* AS numbers of the model */
enum { AS_LEAF = 1, AS_SPINE = 5, AS_FABRIC = 6, AS_TENANT = 7, AS_CUSTOMER = 10 };

enum fabric {
	/* iBGP between all leaves, behind a reflector it is the same */
	FABRIC_IBGP,
	/* each leaf has an AS, eBGP over a spine */
	FABRIC_SPINE,
	/* the same, all leaves have one AS */
	FABRIC_ONE_AS,
	/* the first two leaves are one AS, each other one has its own, eBGP between leaves */
	FABRIC_MIXED,
	FABRICS,
};

enum mode {
	/* the best path becomes the EVPN route */
	MODE_BEST,
	/* gateway-ip: every path does, one of them is told */
	MODE_GATEWAY,
	/* gateway-ip with ADD-PATH: every one is told */
	MODE_GATEWAY_ALL,
	MODES,
};

enum source {
	/* a network of the leaf, no address behind it */
	SOURCE_CONNECTED,
	/* a customer's router, eBGP */
	SOURCE_CUSTOMER,
	/* from an IGP, redistributed */
	SOURCE_IGP,
	/* from a neighbor of the VPN table */
	SOURCE_VPN,
	/* an aggregate, with what its contributors gave it */
	SOURCE_AGGREGATE,
};

struct home {
	uint8_t leaf, tenant;
	enum source source;
	/* a customer's AS, and how often it is in the path */
	uint8_t as, times;
	uint8_t med;
	/* SOURCE_AGGREGATE: the D-PATH (path_index()) and the answer of the rules */
	uint8_t dpath;
	struct bgp_dpath_from from;
};

/* One wrong rule each, planted beside the right ones */
enum fault {
	/* a route at home goes out with the id of its tenant */
	FAULT_HOME_HAS_ID,
	/* a route of a VPN neighbor goes out with the id of the tenant */
	FAULT_VPN_HAS_TENANT_ID,
	/* an aggregate counts as made here, whatever its contributors have passed */
	FAULT_AGGREGATE_FORGETS,
	/* a path that is not the best one is announced */
	FAULT_TELLS_UNUSED,
	/* what is announced hangs on the paths beside the best one */
	FAULT_TELLS_MULTIPATH,
	/* every tenant has the same id */
	FAULT_ONE_ID,
	/* a route in VPN form counts as made here */
	FAULT_FABRIC_AS_HOME,
	/* the domain that this leaf wrote at a leak counts like one the route came with */
	FAULT_OWN_DOMAIN_COUNTS,
	/* and a leaked copy is behind every route from another leaf */
	FAULT_COPY_LAST,
	/* a leaked copy shares the load with the tenant's own best path */
	FAULT_COPY_SHARES,
	/* against a redistributed route only the domains count that the other one came with */
	FAULT_RECEIVED_BEFORE_DISTANCE,
	/* a route at home leaks with the id of a domain that is not its tenant's */
	FAULT_HOME_LEAKS_FOREIGN,
	/* a redistributed route is compared with each other path, not with the best of them */
	FAULT_DISTANCE_PAIRWISE,
	/* a leaked EVPN route is not announced again */
	FAULT_NOT_AGAIN,
	/* a leak is refused where the route has been in the target before */
	FAULT_TARGET_REFUSES,
	/* a route at home leaks without the id of its tenant */
	FAULT_HOME_LEAKS_BARE,
	/* the administrative distance of a redistributed route comes before the D-PATH */
	FAULT_DISTANCE_FIRST,
	/* a copy of a customer's route leads into its tenant, not to the router */
	FAULT_COPY_ASKS_AGAIN,
	/* fewer domains beat a higher weight where one route is redistributed */
	FAULT_DOMAINS_OVER_WEIGHT,
	FAULTS,
};

struct net {
	uint8_t leaves;
	/* bits of tenants */
	uint8_t has[LEAVES];
	/* what a tenant imports by name, and by EVPN route targets */
	uint8_t imports[LEAVES][TENANTS], targets[LEAVES][TENANTS];
	bool direct;
	enum mode mode;
	enum fabric fabric;
	/* bits of leaves whose tenants have ids */
	uint8_t ids;
	/* bits of leaves with readvertise-evpn-routes disable */
	uint8_t disable;
	/* every tenant has an AS of its own, by tenant, 0: that of the leaf */
	uint8_t tenant_as[TENANTS];
	/* how often an own AS may be in a path: from a neighbor, at an import, at the spine */
	uint8_t own_as_neighbor, own_as_import, own_as_spine;
	/* the import allows only the AS of the leaf itself */
	bool own_as_session_alone;
	bool any_as, one_path, imported_attributes;
	/* a leaked copy never joins the tenant's own best path */
	bool copy_shares_not;
	/* sessions that are down: a bit for each other leaf */
	uint8_t down[LEAVES];
	/* an aggregate of the tenant suppresses the route: a bit for each */
	uint8_t suppressed[LEAVES];
	/* a map: LOCAL_PREF (0: unset) and MED at the leak and at the announcement */
	uint8_t leak_pref[LEAVES][TENANTS], out_pref[LEAVES][TENANTS], out_med[LEAVES][TENANTS];
	/* and the weight at the leak (0: unset) */
	uint16_t leak_weight[LEAVES][TENANTS];
	uint8_t homes;
	struct home home[HOMES];
	/* the router ID of a customer: before or behind the leaves, and between them */
	uint8_t customer_first;
	/* a bit for each enum fault */
	uint32_t faults;
};

/* Where a packet goes from a tenant of a leaf */
struct hop {
	enum { HOP_NONE, HOP_THERE, HOP_TO } kind;
	uint8_t leaf, tenant;
};

struct verdict {
	/* one end for every order of arrival, by proof. Else by looking at each order. */
	bool proved;
	/* there are too many orders of arrival, some were drawn */
	bool drawn;
	/* a tenant that has to have the prefix has none */
	bool missing;
	/* with a session down: whoever is still heard has it from the fabric, too */
	bool hidden;
	/* the AS path alone keeps it away: no leaf can tell it, or it was told and refused */
	bool barred;
	/* a packet does not arrive */
	bool lost;
	/* there is an end without any of these */
	bool fine;
	/* the prefix is gone and somebody has it */
	bool stays, always_stays;
	/* there is an order in which it never comes to rest */
	bool restless;
	/* a leaf says something else than its best path says */
	bool untrue;
	/* the first domain of a D-PATH is not the tenant that has the prefix */
	bool astray;
	unsigned int ends;
	/* by leaf and tenant: the homes that packets come to, over all ends */
	uint8_t exits[LEAVES][TENANTS];
	uint8_t lost_at[LEAVES];
	/* the D-PATH of the best path, and how it came, of the last end */
	uint8_t dpath[LEAVES][TENANTS];
	struct bgp_dpath_from from[LEAVES][TENANTS];
	/* and where its packets go, of all paths that share the load */
	uint8_t hops[LEAVES][TENANTS];
	struct hop hop[LEAVES][TENANTS][8];
	/* who has the prefix in some end, and who has not */
	uint8_t present[LEAVES], absent[LEAVES];
};

/* The prefix is there, and then gone. explore: look at each order, also where there is a proof. */
extern struct verdict net_ask(const struct net *net, bool explore);

extern const struct bgp_dpath *path_view(uint8_t index);
extern uint8_t path_index(const struct bgp_dpath *path);
extern struct bgp_dpath_tenant tenant_of(const struct net *net, uint8_t leaf, uint8_t tenant);

/* What the step of the selection sees of a path */
struct model_path {
	bool leaked, fabric, local, redistributed, ebgp, vpn;
	uint8_t leaf, tenant;
	uint8_t slot;
	/* the source of a leaked copy is a route of the fabric */
	bool source_fabric;
	struct bgp_dpath_from from;
	/* router: the home of the customer's router that it goes to, from 1 on */
	uint8_t dpath, pref, med, router;
	uint16_t as, weight;
	/* the attributes of the first source */
	uint16_t source_as;
	uint8_t source_med;
	uint8_t distance, router_id;
};

/* below 0: a is better. *equal: they share the load */
extern int model_cmp(const struct net *net, uint8_t leaf, uint8_t tenant,
		     const struct model_path *a, const struct model_path *b, bool *equal);
/* The best one of path[], whatever their order: the selection of a tenant's table */
extern const struct model_path *best_of(const struct net *net, uint8_t leaf, uint8_t tenant,
					const struct model_path *path, unsigned int count);
extern uint16_t as_index(const uint8_t *as, uint8_t length);

#endif /* _FRR_TEST_BGP_DPATH_NET_H */
