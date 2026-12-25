// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What one pass does with the copies of a received EVPN route.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_IMPORT_PLAN_H
#define _FRR_BGP_EVPN_IMPORT_PLAN_H

#include "ipaddr.h"
#include "prefix.h"

/*
 * A received route has copies in the bridge domains, the tenants and the
 * Ethernet segment that want it. The pass knows two things: the places that
 * want the route as it is now, and the copies its record names. From them
 * alone follows which copies end and which places get theirs written:
 *
 * - a live copy in the scope of the pass that stands in no wanted place ends;
 * - each wanted place takes one step, however often it was named. The step
 *   makes the copy, writes it, restores it or finds it as it is due;
 * - a copy that waits for its reap is left to its place: wanted, the step
 *   restores it, else its end was before;
 * - a copy outside of the scope is not touched.
 *
 * No function here reads a route, a table or a target.
 */

/* The table of a target that a place is in. The order is that of the ends. */
enum evpn_import_part {
	/* a bridge domain's */
	EVPN_IMPORT_IP_TABLE = 0,
	EVPN_IMPORT_MAC_TABLE,
	/* a tenant's unicast table */
	EVPN_IMPORT_TENANT,
	EVPN_IMPORT_SEGMENT,
	/* no table: what the route says of an EVI as a node of its segment (bgp_evpn_handover.h) */
	EVPN_IMPORT_MEMBER,
};

/* Where one copy of a route can stand: the rest of its key is the route's. */
struct evpn_import_place {
	/* the bridge domain, tenant, segment or record, compared as an address alone */
	const void *target;
	enum evpn_import_part part;
	/* of an Ethernet A-D route in a bridge domain or a record: its next hop is in the key */
	struct ipaddr vtep;
};

/* A place that wants the route. */
struct evpn_import_want {
	struct evpn_import_place place;
	/* a tenant's: the router MAC its copy gets */
	struct ethaddr rmac;
	/* evpn_import_plan()'s own */
	unsigned int seq;
};

/* A copy that is there. */
struct evpn_import_have {
	struct evpn_import_place place;
	/* not marked for its removal */
	bool live;
	/* the pass is for its target too */
	bool in_scope;
	/* what the caller knows it by */
	void *copy;
	/* evpn_import_plan()'s own */
	bool ends;
	unsigned int seq;
};

struct evpn_import_plan {
	/* the first of the copies end, in this order, before the first step */
	size_t ends;
	/* the first of the wanted places take their step, in this order */
	size_t steps;
};

/*
 * Orders both arrays. The ends: within a bridge domain the IP table before the
 * MAC table, the bridge domains before the tenants, these before the segment,
 * the records last. The steps: the bridge domains, then the tenants, then the
 * segment, then the records, and
 * within each the order the places were named in.
 */
extern struct evpn_import_plan evpn_import_plan(struct evpn_import_want *want, size_t n_want,
						struct evpn_import_have *have, size_t n_have);

#endif /* _FRR_BGP_EVPN_IMPORT_PLAN_H */
