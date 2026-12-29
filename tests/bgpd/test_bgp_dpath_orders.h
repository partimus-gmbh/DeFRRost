// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What test_bgp_dpath_net.c, the fabric, and test_bgp_dpath_orders.c, the orders in which
 * its messages arrive, know of each other. The programs use test_bgp_dpath_net.h.
 */

#ifndef _FRR_TEST_BGP_DPATH_ORDERS_H
#define _FRR_TEST_BGP_DPATH_ORDERS_H

#include <zebra.h>

#include "tests/bgpd/test_bgp_dpath_net.h"

/* ADD-PATH: the home in the first one, a leaked copy in the second. Else the second alone. */
#define SLOTS  2
#define VALUES 200
/* the route itself, and a copy from each tenant */
#define KINDS (1 + TENANTS)

/* What a leaf heard: by the leaf that told it, tenant and slot */
struct heard {
	uint16_t of[LEAVES][TENANTS][SLOTS];
};

struct ask {
	const struct net *net;
	struct bgp_dpath_tenant id[LEAVES][TENANTS];
	/* where a packet to a customer's router goes from a tenant */
	struct hop router[HOMES][LEAVES][TENANTS];
	/* the routers' addresses are not asked for */
	bool any_router;
	uint8_t homes;
};

/* An AS path became longer than any that comes to rest */
extern bool as_runaway;

extern uint32_t hash_bytes(const void *data, size_t size);
extern bool planted(const struct net *net, enum fault fault);
extern bool hears(const struct net *net, uint8_t leaf, uint8_t other);
/* Whether leaf has a use for what it hears of tenant. What it has none for changes nothing. */
extern bool wants(const struct net *net, uint8_t leaf, uint8_t tenant);
/*
 * What a leaf that heard one route puts into the table of tenant for it: the route, and
 * the copy that leaked from each tenant that has the route. A bit for each, in kind[].
 */
extern uint8_t kinds_of_route(const struct ask *ask, uint8_t leaf, uint8_t tenant, uint8_t other,
			      uint8_t of, uint8_t slot, uint16_t number,
			      struct model_path kind[KINDS]);
extern unsigned int table_of_homes(const struct ask *ask, uint8_t leaf, uint8_t tenant,
				   uint8_t homes, struct model_path *table);
/* What leaf announces for path, a number of a route, 0 for nothing */
extern uint16_t told(const struct ask *ask, uint8_t leaf, uint8_t tenant,
		     const struct model_path *path, bool selected);
/* The table of EVPN routes knows no tenant: RFC 10039 6.1 keeps the D-PATH out of it */
extern uint16_t told_of_two(uint16_t a, uint16_t b);
extern void leaf_tells(const struct ask *ask, uint8_t leaf, const struct heard *heard,
		       uint16_t tells[TENANTS][SLOTS]);

/* What each tenant of each leaf can tell */
struct values {
	unsigned int count;
	uint16_t of[VALUES];
};

struct box {
	struct values may[LEAVES][TENANTS][SLOTS];
};

/* All it can ever tell, false when that is too much */
extern bool everything_of(const struct ask *ask, struct box *everything);

/* Whether that shrinks to one route each, which is the end for every order then */
extern bool box_shrinks(const struct ask *ask, const struct box *everything,
			struct heard heard[LEAVES]);

struct state {
	struct heard heard[LEAVES];
};

/*
 * All ends that some order leads to from one of begin[]. *restless: an order goes on for
 * ever. *drawn: there are too many orders, some were drawn. The caller frees *end.
 */
extern unsigned int orders_walk(const struct ask *ask, const struct state *begin,
				unsigned int begins, struct state **end, bool *restless,
				bool *drawn);

#endif /* _FRR_TEST_BGP_DPATH_ORDERS_H */
