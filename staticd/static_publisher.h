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
 * A configured destination: the VRF name as zebra sees it (vrf_model_linux_vrf()),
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
 * conf, the next hop VRFs through the vrf names of that tree. Free with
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
 * for the VRF's own, which zebra resolves). ztable is the table zebra puts
 * it in, as known when the image was made: the explicit table, else the
 * VRF's own (0 where not known). It is not part of the place.
 *
 * zebra keeps one route per table id, AFI, SAFI, prefix, source, distance
 * and metric: a VRF's own table and an explicit table of the same id are
 * one, and neither the VRF nor the tag tells two routes apart there. An
 * image replaces, and a delete removes, whatever route of staticd zebra
 * holds there.
 */
struct static_pub_place {
	vrf_id_t vrf_id;
	uint32_t table;
	uint32_t ztable;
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
	/*
	 * For a gateway zebra resolves in its RIB, the answer of the next hop
	 * tracking it is resolved against (static_pub_facts.nht_answer). zebra
	 * resolves a route's gateways when the route is sent and not when the
	 * RIB changes, so a new answer makes a new image. Not sent to zebra.
	 */
	uint32_t answer;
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

/* A copy of the image from into to, whose hops it allocates. */
extern void static_pub_image_copy(struct static_pub_image *to, const struct static_pub_image *from);
/* The hops of an image from static_pub_image_copy() freed. */
extern void static_pub_image_fini(struct static_pub_image *image);

/* The answer of zebra's next hop tracking for a gateway. */
enum static_pub_nht {
	STATIC_PUB_NHT_NEVER,
	/* answered without next hops */
	STATIC_PUB_NHT_ZERO,
	/* answered with next hops */
	STATIC_PUB_NHT_ROUTES,
};

/*
 * The run-time facts of a member (a configured next hop), kept by the
 * caller and current at every projection. An answer of the next hop
 * tracking counts on the connection that gave it only.
 */
struct static_pub_facts {
	enum static_pub_nht nht;
	uint32_t nht_generation;
	/* which answer nht is: it differs from the one before at every answer */
	uint32_t nht_answer;
	/* the interface's index, IFINDEX_INTERNAL while it is not known */
	ifindex_t ifindex;
	/* the BFD gate of a monitored gateway: closed while its session is not up */
	bool gate_closed;
	/* the next hop's VRF, VRF_UNKNOWN while it is not known */
	vrf_id_t vrf_id;
};

/*
 * Whether the member nh with the facts f goes into its path's image on the
 * connection gen: its VRF known and its gate open, a gateway answered with
 * next hops on gen, a gateway on an interface or an interface with the
 * interface's index known. A blackhole always.
 */
extern bool static_pub_eligible(const struct static_plan_nh *nh, const struct static_pub_facts *f,
				uint32_t gen);

/*
 * Whether a member also tracks its gateway in unicast: its BFD session
 * takes its source automatically, the source comes from the unicast
 * resolution (BFD packets follow unicast forwarding), and its route's
 * SAFI is not unicast, whose tracking gives it already.
 */
extern bool static_pub_tracks_source(safi_t safi, bool auto_source);

/* The reasons a path is inactive (a set of them): it has no image while one holds. */
/* zebra's capabilities are not known on this connection */
#define STATIC_PUB_R_CAPABILITIES (1u << 0)
/* the destination's VRF is not known */
#define STATIC_PUB_R_VRF (1u << 1)
/* an explicit table while the default VRF's table on this connection is not known */
#define STATIC_PUB_R_TABLE_FACTS (1u << 2)
/* an explicit table that is the default VRF's own or another VRF's */
#define STATIC_PUB_R_TABLE (1u << 3)
/* more configured next hops than zebra's ECMP limit */
#define STATIC_PUB_R_ECMP (1u << 4)
/* a configured next hop with labels while zebra has no MPLS */
#define STATIC_PUB_R_MPLS (1u << 5)
/* a blackhole beside a forwarding next hop */
#define STATIC_PUB_R_BLACKHOLE (1u << 6)

/*
 * The reasons a commit may not add to a path: what zebra takes, under its
 * capabilities when they are known. The others are run-time facts (the
 * VRF inventory and the tables its VRFs hold) that hold a path inactive.
 */
#define STATIC_PUB_R_REFUSED (STATIC_PUB_R_ECMP | STATIC_PUB_R_MPLS | STATIC_PUB_R_BLACKHOLE)

/*
 * A path of a commit with a reason it did not have: its table, key, the
 * reasons added, its count of next hops and zebra's ECMP limit.
 */
struct static_pub_added {
	uint32_t table;
	struct static_pub_key key;
	uint32_t reasons;
	size_t count;
	uint32_t ecmp;
};

/* The facts of the connection to zebra. */
struct static_pub_global {
	/* the connection's generation: a new one at each disconnect */
	uint32_t generation;
	bool capabilities;
	uint32_t ecmp;
	bool mpls;
	/* the default VRF's table, told on this connection */
	bool default_table_known;
	uint32_t default_table;
	/* the tables of the other VRFs, as last told */
	const uint32_t *vrf_tables;
	size_t nvrf_tables;
};

/*
 * Whether a commit adds no reason to a path of the destination dest (its
 * table aside) in the VRF vrf_id. from are the next hops of every table
 * the running configuration has for it, to those of the candidate. A path
 * (table and key) of to may not have a reason of STATIC_PUB_R_REFUSED
 * under g that the same path of from does not have, so an unrelated
 * commit is never refused because of a path admitted inactive earlier.
 * from_unknown: from is not known to be what is committed (the full
 * configuration a connecting process is proposed), nothing counts as
 * added. Where a reason is added, the first such path into added.
 */
extern bool static_pub_commit_ok(const struct static_pub_dest *dest, vrf_id_t vrf_id,
				 const struct static_plan_nh *from, size_t nfrom,
				 const struct static_plan_nh *to, size_t nto, bool from_unknown,
				 const struct static_pub_global *g, struct static_pub_added *added);

/* What a send does. */
enum static_pub_send_kind {
	/* the image of a path, added or replacing what zebra holds at its place and key */
	STATIC_PUB_SEND_IMAGE,
	/* the delete of what zebra holds at a place and key */
	STATIC_PUB_SEND_DELETE,
};

struct static_pub_send {
	enum static_pub_send_kind kind;
	struct static_pub_place place;
	struct static_pub_key key;
	/* the image of an image send */
	const struct static_pub_image *image;
	/* the index of the path's record, -1 for an orphan withdrawal */
	int path;
};

/* One destination as phase B and the flush see it. */
struct static_pub_input {
	const struct static_pub_dest *dest;
	/* the destination VRF's id, VRF_UNKNOWN while it is not known */
	vrf_id_t vrf_id;
	/* the destination VRF's own table as zebra told it, 0 where not known */
	uint32_t vrf_table;
	/* the configured next hops of every path with their facts */
	const struct static_plan_nh *nhs;
	const struct static_pub_facts *facts;
	size_t n;
	/* a record per path of nhs, sorted by key (static_pub_phase_a()) */
	struct static_pub_path_rec *recs;
	size_t nrecs;
	struct static_pub_dest_rec *rec;
};

/*
 * Phase B's result, arrays of the caller: reasons and images hold nrecs
 * entries, hops n, sends 2 * nrecs + the number of orphans.
 */
struct static_pub_projection {
	uint32_t *reasons;
	/* a path without an image has nhops 0 */
	struct static_pub_image *images;
	struct static_pub_hop *hops;
	struct static_pub_send *sends;
	size_t nsends;
};

/*
 * Phase B of a destination: per path its reasons and its complete image
 * (none where it has reasons or no eligible member), with the highest tag
 * of all its members and the eligible members as hops in the order of
 * static_pub_hop_cmp(). Then the sends that take zebra from the last
 * images of this connection and the orphan withdrawals to the images.
 * Image sends come first: where a next hop leaves path X for path Y, Y is
 * sent before X, otherwise and to break a cycle the lowest distance and
 * metric first. Deletes come last: of paths without an image or with an
 * image at another place, then of orphans whose place and key no image
 * takes.
 */
extern void static_pub_phase_b(const struct static_pub_input *in, const struct static_pub_global *g,
			       struct static_pub_projection *out);

/* The result of a send (zclient_route_send()). */
enum static_pub_result {
	STATIC_PUB_SENT,
	/* in the connection's buffer: it fails later only with the connection */
	STATIC_PUB_BUFFERED,
	STATIC_PUB_FAILED,
};

/*
 * Transition C: the records of a destination, its path records recs[0..
 * nrecs) and dest, after the send s on the connection gen with the result
 * r. A sent or buffered image is the path's last image, it owes nothing,
 * an image it had at another place is owed as an orphan withdrawal, and an
 * orphan at the image's place and key is gone. A sent or buffered delete
 * removes the orphan at its place and key, else the path's last image
 * there. A failure changes nothing but what is owed: the image, or the
 * delete of the path's last image (an orphan owes by being there).
 * Returns whether the send failed.
 */
extern bool static_pub_transition(struct static_pub_path_rec *recs, size_t nrecs,
				  struct static_pub_dest_rec *dest, const struct static_pub_send *s,
				  enum static_pub_result r, uint32_t gen);

/* Whether the destination owes zebra anything on the connection gen. */
extern bool static_pub_owes(const struct static_pub_path_rec *recs, size_t nrecs,
			    const struct static_pub_dest_rec *dest, uint32_t gen);

/* The caller's side of a flush. */
struct static_pub_io {
	/* make the send s of the destination dest */
	enum static_pub_result (*send)(const struct static_pub_dest *dest,
				       const struct static_pub_send *s, void *arg);
	/* the reasons of the path rec changed to rec->reasons, from those given; NULL for none */
	void (*reasons)(const struct static_pub_dest *dest, const struct static_pub_path_rec *rec,
			uint32_t from, void *arg);
	void *arg;
};

/*
 * The flush of one destination on the connection g->generation: what an
 * earlier connection submitted or owed is forgotten, phase B runs into
 * work, the reasons of every path are recorded, then the sends are made in
 * order through io->send, each result through transition C. After a
 * failed send none is made: the paths of the sends not made owe them.
 * Returns whether a send failed.
 */
extern bool static_pub_flush(const struct static_pub_input *in, const struct static_pub_global *g,
			     struct static_pub_projection *work, const struct static_pub_io *io);

/*
 * The flush of the destinations ins[0..n) that zebra keeps at one route
 * node: one AFI, SAFI, prefix and source, any VRF and table. Each is
 * flushed as static_pub_flush() does, with works[i] for ins[i], and on the
 * connection's one order: a delete whose route has the zebra table and
 * key of an image of another destination is sent before every other send,
 * since the image would take that route and the delete then remove it.
 * After a failed send none is made. A delete sent removes zebra's route
 * whoever submitted it: another destination's image there is no longer
 * submitted, its withdrawals there are done, and its image is sent again
 * in the same flush. Returns whether a send failed.
 */
extern bool static_pub_flush_group(const struct static_pub_input *ins, size_t n,
				   const struct static_pub_global *g,
				   struct static_pub_projection *works,
				   const struct static_pub_io *io);

/* The retry timer of failed sends: 1 s, doubled at each failure to at most 30 s. */
#define STATIC_PUB_RETRY_FIRST_MS 1000
#define STATIC_PUB_RETRY_MAX_MS	  30000

struct static_pub_retry {
	uint32_t delay_ms;
	bool armed;
};

/* What the caller does with its timer. */
enum static_pub_retry_action {
	STATIC_PUB_RETRY_KEEP,
	/* arm it with delay_ms */
	STATIC_PUB_RETRY_ARM,
	STATIC_PUB_RETRY_STOP,
};

/*
 * The retry timer after the flushes of one hold: failed where a send
 * failed, owed where any destination still owes. A failure arms it with
 * the next delay, nothing owed stops it and resets the delay, an armed
 * timer is kept while something is owed.
 */
extern enum static_pub_retry_action static_pub_retry_update(struct static_pub_retry *r,
							    bool failed, bool owed);
/* The timer fired: it is no longer armed. The caller then flushes what is owed. */
extern void static_pub_retry_fired(struct static_pub_retry *r);
/* A new connection: the delay starts again, the timer is stopped. */
extern void static_pub_retry_reset(struct static_pub_retry *r);

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_PUBLISHER_H_ */
