// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The run-time side of the one publisher of static routes: the hold, the
 * queue of requested destinations, the facts of the connection to zebra,
 * the flush of a destination through the pure decisions of
 * static_publisher.h, the encoding and the send of what they decide, and
 * the retry of failed sends. Nothing else sends static routes to zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_PUBLISH_H_
#define _STATIC_PUBLISH_H_

#include "lib/memory.h"
#include "lib/typesafe.h"
#include "lib/zclient.h"

#include "staticd/static_publisher.h"

#ifdef __cplusplus
extern "C" {
#endif

struct route_node;
struct static_nexthop;
struct static_path;

DECLARE_MTYPE(STATIC_DEST_RECS);

PREDECL_DLIST(static_dest_list);
PREDECL_DLIST(static_dest_queue);
PREDECL_DLIST(static_dest_owing);

/*
 * The publisher's record of a destination: the paths of one table of a
 * prefix (a route node of a VRF's table of staticd). It lives while the
 * table has a path or the destination owes zebra a withdrawal.
 */
struct static_dest {
	struct route_node *rn;
	uint32_t table;
	/* the records of the table's paths, sorted by key */
	struct static_pub_path_rec *recs;
	size_t nrecs;
	struct static_pub_dest_rec rec;
	/* in the queue of requested destinations */
	bool queued;
	/* in the list of destinations that owe zebra a send */
	bool owing;
	struct static_dest_list_item item;
	struct static_dest_queue_item qitem;
	struct static_dest_owing_item oitem;
};

DECLARE_DLIST(static_dest_list, struct static_dest, item);

/* The record of the table of rn, created when it has none. */
extern struct static_dest *static_dest_get(struct route_node *rn, uint32_t table);

/*
 * The hold: requests made while one is held are flushed when the last
 * hold is released. Every caller that changes what the publisher reads
 * takes one around its work.
 */
extern void static_pub_hold(void);
extern void static_pub_release(void);

/* The destination of the table of rn is decided again at the release of the hold. */
extern void static_pub_request(struct route_node *rn, uint32_t table);
/* Every destination of rn, each table it holds a path or a record of. */
extern void static_pub_request_route(struct route_node *rn);
/* Every destination of an explicit table. */
extern void static_pub_request_tables(void);
/* Every destination staticd holds. */
extern void static_pub_request_all(void);

/* The connection to zebra's generation: a new one at each disconnect. */
extern uint32_t static_pub_generation(void);

/* The default VRF's table, told on this connection. */
extern void static_pub_default_table(uint32_t table);

/*
 * static_pub_commit_ok() for a route's next hops from (running) and to (the
 * candidate) under zebra's facts as known now.
 */
extern bool static_pub_commit_known(const struct static_plan_nh *from, size_t nfrom,
				    const struct static_plan_nh *to, size_t nto, bool from_unknown,
				    struct static_pub_added *added);

/*
 * The reasons (STATIC_PUB_R_*) as text into buf. table: the table that the
 * route names by its number, 0 if it names none.
 */
extern const char *static_pub_reasons_str(uint32_t reasons, uint32_t table, char *buf, size_t size);

/* zebra's capabilities arrived on this connection. */
extern void static_pub_capabilities(bool mpls, uint32_t ecmp);
/* The connection to zebra dropped: what it was told counts no more. */
extern void static_pub_disconnected(void);

/*
 * The reasons the path pn is inactive (STATIC_PUB_R_*), as the publisher
 * last decided them: none before its first decision.
 */
extern uint32_t static_path_reasons(const struct static_path *pn);
/* Whether the publisher puts nh into its path's image when the path has no reasons. */
extern bool static_nexthop_eligible(const struct static_nexthop *nh);

/* The answer of the next hop tracking that nh holds on this connection. */
extern bool static_nexthop_nht_routes(const struct static_nexthop *nh);

/*
 * The record of a destination freed without a send (shutdown): rn's info
 * no longer holds it.
 */
extern void static_dest_free_all(struct route_node *rn);

extern void static_publish_init(void);
extern void static_publish_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_PUBLISH_H_ */
