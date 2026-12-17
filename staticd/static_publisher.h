// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one publisher of static routes: what staticd holds of the routes it
 * sends to zebra, and the decisions of what to send and when, without I/O.
 * The caller hands in every list and does every send.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_PUBLISHER_H_
#define _STATIC_PUBLISHER_H_

#include "lib/if.h"
#include "lib/prefix.h"

#include "staticd/static_model_plan.h"

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/*
 * A configured destination: the VRF name as zebra sees it (vrf_of_l3vpn()),
 * the table selector, AFI, SAFI as sent (multicast for a multicast route),
 * the masked destination and the masked source prefix. A source of length
 * zero is none and is held as all zero, so a source-specific route from ::/0
 * is the destination of the ordinary route of its prefix.
 */
struct static_pub_dest {
	char vrf[VRF_NAMSIZ + 1];
	/* 0: the VRF's own table, else an explicit table */
	uint32_t table;
	afi_t afi;
	safi_t safi;
	struct prefix dst;
	struct prefix_ipv6 src;
};

/* The order of destinations, 0 where a and b are one. */
extern int static_pub_dest_cmp(const struct static_pub_dest *a, const struct static_pub_dest *b);

/* A destination of a configuration with its next hops, conf->nhs[first..first + count). */
struct static_pub_conf_dest {
	struct static_pub_dest dest;
	size_t first;
	size_t count;
};

/*
 * The static routes a configuration holds: its destinations in the order
 * of static_pub_dest_cmp(), each with its next hops in the order of
 * static_plan_nh_cmp(). The entries of one destination are merged (a
 * route and a source-specific route from ::/0), and of two next hops of
 * one destination with one identity (static_plan_nh_id_cmp()) the first in
 * that order is kept.
 */
struct static_pub_conf {
	struct static_pub_conf_dest *dests;
	size_t ndests;
	struct static_plan_nh *nhs;
	size_t nnhs;
};

/*
 * The static routes of frr-static in the tree root (NULL for none) into
 * conf, the next hop VRFs through the l3vpn names of that tree. Free with
 * static_pub_conf_free().
 */
extern void static_pub_collect(const struct lyd_node *root, struct static_pub_conf *conf);
extern void static_pub_conf_free(struct static_pub_conf *conf);

/* The destination dest in conf, NULL if conf holds none. */
extern const struct static_pub_conf_dest *static_pub_conf_find(const struct static_pub_conf *conf,
							       const struct static_pub_dest *dest);

/*
 * The touched destinations from the configuration from to the configuration
 * to: every destination of either whose next hops differ in any field, in
 * the order of static_pub_dest_cmp(), into touched, which holds
 * from->ndests + to->ndests entries. Returns their count.
 */
extern size_t static_pub_touched(const struct static_pub_conf *from,
				 const struct static_pub_conf *to, struct static_pub_dest *touched);

/* A path at a destination: zebra keeps one route of staticd per distance and metric. */
struct static_pub_key {
	uint8_t distance;
	uint32_t metric;
};

extern int static_pub_key_cmp(const struct static_pub_key *a, const struct static_pub_key *b);

/*
 * Where an image goes: the destination VRF's id and the explicit table (0
 * for the VRF's own, which zebra resolves). With the destination's AFI,
 * SAFI, prefix and source it names zebra's table entry.
 */
struct static_pub_place {
	vrf_id_t vrf_id;
	uint32_t table;
};

/* A next hop as an image carries it to zebra. A field its kind has not is zero. */
struct static_pub_hop {
	enum static_plan_kind kind;
	struct ipaddr addr;
	ifindex_t ifindex;
	vrf_id_t vrf_id;
	uint16_t weight;
	uint32_t color;
	bool onlink;
	enum static_plan_drop drop;
	uint8_t num_labels;
	mpls_label_t labels[MPLS_MAX_LABELS];
	uint8_t num_segs;
	struct in6_addr segs[SRV6_MAX_SIDS];
	enum srv6_headend_behavior encap_behavior;
	struct in6_addr encap_source;
};

/* The order of hops by everything they hold, the identity first: kind, address, interface, VRF. */
extern int static_pub_hop_cmp(const struct static_pub_hop *a, const struct static_pub_hop *b);
/* Whether a and b are one next hop: kind, address, interface index and VRF id. */
extern bool static_pub_hop_same(const struct static_pub_hop *a, const struct static_pub_hop *b);

/*
 * The complete route of a path as zebra is told it: place, distance,
 * metric, the tag of the set and the next hops, at least one.
 */
struct static_pub_image {
	struct static_pub_place place;
	struct static_pub_key key;
	uint32_t tag;
	uint32_t nhops;
	struct static_pub_hop *hops;
};

/* Whether a and b are the same route in every field. */
extern bool static_pub_image_same(const struct static_pub_image *a,
				  const struct static_pub_image *b);

/* What a path or an orphan still owes zebra. */
enum static_pub_owed {
	STATIC_PUB_OWED_NOTHING,
	/* the path's current image */
	STATIC_PUB_OWED_IMAGE,
	/* the delete of the path's last submitted image */
	STATIC_PUB_OWED_DELETE,
};

/*
 * The record of a path. The configured identity (destination, distance,
 * metric) and the members stay with the caller. last is the image last
 * submitted to zebra (sent, or buffered for sending), of the connection
 * generation given: an image of an earlier connection never counts as
 * submitted. Its next hops belong to the record.
 */
struct static_pub_path_rec {
	struct static_pub_key key;
	/* the reasons the path is inactive, as last decided (STATIC_PUB_R_*) */
	uint32_t reasons;
	bool has_last;
	bool last_buffered;
	uint32_t last_generation;
	struct static_pub_image last;
	enum static_pub_owed owed;
};

/*
 * A withdrawal owed for the last image of a path that is gone: the place
 * and key of the route zebra holds, of the connection generation given.
 */
struct static_pub_orphan {
	struct static_pub_place place;
	struct static_pub_key key;
	uint32_t generation;
};

/* The record of a destination: its orphan withdrawals. */
struct static_pub_dest_rec {
	struct static_pub_orphan *orphans;
	size_t norphans;
};

/* A new record of the path key, nothing submitted, nothing owed. */
extern void static_pub_path_init(struct static_pub_path_rec *rec, struct static_pub_key key);
/* The record's memory freed, the record as after static_pub_path_init(). */
extern void static_pub_path_fini(struct static_pub_path_rec *rec);
extern void static_pub_dest_fini(struct static_pub_dest_rec *rec);

/*
 * The path of rec leaves its destination dest: its last image, where one is
 * submitted on the connection generation gen, becomes an orphan withdrawal
 * of dest (once per place and key). The record is freed.
 */
extern void static_pub_path_leave(struct static_pub_dest_rec *dest,
				  struct static_pub_path_rec *rec, uint32_t gen);

/* The paths of the next hops nhs[0..n) into keys, sorted, each once: their count. */
extern size_t static_pub_paths(const struct static_plan_nh *nhs, size_t n,
			       struct static_pub_key *keys);

/*
 * Phase A of a destination: from the next hops it holds, held[0..nheld),
 * to its configured next hops, want[0..nwant), both of the table given.
 * The memory operations into ops (static_plan_diff(), nheld + nwant
 * entries), their count returned. The path records recs[0..*nrecs), sorted
 * by key, become the records of the paths of want, sorted: a record whose
 * path has no next hop in want leaves (static_pub_path_leave()), a path of
 * want without a record gets a new one. recs holds *nrecs + nwant entries.
 */
extern size_t static_pub_phase_a(const struct static_plan_nh *held, size_t nheld,
				 const struct static_plan_nh *want, size_t nwant, uint32_t table,
				 struct static_plan_op *ops, struct static_pub_path_rec *recs,
				 size_t *nrecs, struct static_pub_dest_rec *dest, uint32_t gen);

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_PUBLISHER_H_ */
