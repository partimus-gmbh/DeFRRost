// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one pass that gives a received EVPN route its copies.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_EVPN_IMPORT_PASS_H
#define _FRR_BGP_EVPN_IMPORT_PASS_H

struct bgp;
struct bgp_path_info;

enum evpn_import_op {
	/* the copies become what the route and the targets give now */
	EVPN_IMPORT_UPDATE = 0,
	/* no copy is left, whatever the route or a target says */
	EVPN_IMPORT_END,
};

/* The targets a pass is for. The copies in all others stay as they are. */
struct evpn_import_scope {
	enum {
		/* each, and the copy in the VPN table */
		EVPN_IMPORT_ALL = 0,
		/* each tenant */
		EVPN_IMPORT_TENANTS,
		/* the tenants with a mark, of the walk that is on its way */
		EVPN_IMPORT_TENANTS_MARKED,
		/* the bridge domains of the walk that is on its way (bgp_evpn_import.h) */
		EVPN_IMPORT_BDS_WALKED,
		/* the bridge domain or segment at target */
		EVPN_IMPORT_ONE,
		/* the copy in the VPN table, and no target */
		EVPN_IMPORT_VPN_TABLE,
		/* the records of what a node of a segment says (bgp_evpn_handover.h) */
		EVPN_IMPORT_MEMBERS,
	} kind;
	const void *target;
};

extern const struct evpn_import_scope evpn_import_everywhere;
extern const struct evpn_import_scope evpn_import_members;

/*
 * The only function that makes, writes, restores or ends the copies of a
 * received EVPN route in the bridge domains, the tenants and the Ethernet
 * segment, and what it says in the records of a segment. A path that came from
 * no neighbor has none and is left alone.
 *
 * UPDATE asks which places want the route as it is now. A route that is
 * removed, has no route target or is of the own site is wanted nowhere, and
 * one that is not valid by the records alone: a node whose next hop does not
 * resolve here can be open all the same. A target takes the routes of its own EVPN instance and no others, so
 * a walk over the table of one instance sees every route that can have a copy
 * in it. Then every copy in the scope that stands in no such place ends, and
 * each place takes its step (bgp_evpn_import_plan.h): no event ends copies
 * before a change to make them again behind it.
 *
 * END reads the record of the copies and nothing else (bgp_copy.h).
 *
 * No pass runs inside a pass. The selections it marks in the tables whose owner
 * selects at once are done when it ends.
 */
extern void bgp_evpn_import_pass(struct bgp_path_info *route, enum evpn_import_op op,
				 struct evpn_import_scope scope);

/* The routes a walk is for: of these types and, with concerns, those it says yes to. */
struct evpn_import_routes {
#define EVPN_IMPORT_TYPE(route_type) (1U << (route_type))
	uint32_t types;
	bool (*concerns)(struct bgp_path_info *route, const void *event);
	const void *event;
};

/*
 * One walk over the EVPN table of bgp, with a pass for each route of routes. An
 * event that changes many targets walks once, with all of them in the scope.
 */
extern void bgp_evpn_import_walk(struct bgp *bgp, enum evpn_import_op op,
				 struct evpn_import_scope scope,
				 const struct evpn_import_routes *routes);

#endif /* _FRR_BGP_EVPN_IMPORT_PASS_H */
