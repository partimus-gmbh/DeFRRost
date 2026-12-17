// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The next hops of one route entry of frr-static as staticd holds them:
 * which ECMP sets (paths) the configured next hops make, and what staticd
 * does to go from the next hops it holds to the configured ones. Without
 * I/O and without memory of its own: the caller hands in every array.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _STATIC_MODEL_PLAN_H_
#define _STATIC_MODEL_PLAN_H_

#include "lib/bfd.h"
#include "lib/ipaddr.h"
#include "lib/mpls.h"
#include "lib/srv6.h"
#include "lib/vrf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The kind of a next hop: the list of frr-static it comes from. */
enum static_plan_kind {
	STATIC_PLAN_BLACKHOLE,
	STATIC_PLAN_GATEWAY,
	STATIC_PLAN_GATEWAY_IF,
	STATIC_PLAN_INTERFACE,
};

/* What a blackhole does with a packet. */
enum static_plan_drop {
	STATIC_PLAN_DISCARD,
	STATIC_PLAN_REJECT,
};

/*
 * The BFD monitoring of a gateway: off, or a session with these settings.
 * A field of an unset leaf is zero.
 */
struct static_plan_bfd {
	bool on;
	bool multi_hop;
	bool has_source;
	struct ipaddr source;
	/* empty for none */
	char profile[BFD_PROFILE_NAME_LEN];
};

/*
 * A next hop of a route: what identifies it (kind, address, interface,
 * VRF), the ECMP set it joins (table, distance, metric) and what it
 * carries. A field the kind has not is zero.
 */
struct static_plan_nh {
	enum static_plan_kind kind;
	struct ipaddr addr;
	char ifname[IFNAMSIZ + 1];
	/* the VRF of the next hop: the route's, or the one it leaks into */
	char vrf[VRF_NAMSIZ + 1];

	uint32_t table;
	uint8_t distance;
	uint32_t metric;

	uint32_t tag;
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
	struct static_plan_bfd bfd;
};

/* An ECMP set: the next hops of one table, distance and metric. */
struct static_plan_path {
	uint32_t table;
	uint8_t distance;
	uint32_t metric;
	/* the tag the RIB holds for the set: the highest of its next hops */
	uint32_t tag;
	bool has_blackhole;
	bool has_forwarding;
	/* the next hops, first in the caller's index array, count of them */
	size_t first;
	size_t count;
};

/*
 * The ECMP sets of the next hops nhs[0..n) in paths, each set's next hops
 * as indexes into nhs in idx[first..first + count), in the order of nhs.
 * paths and idx hold n entries. Returns the number of sets.
 */
extern size_t static_plan_paths(const struct static_plan_nh *nhs, size_t n,
				struct static_plan_path *paths, size_t *idx);

/* The first set of paths[0..n) with a blackhole beside a forwarding next hop, NULL if none. */
extern const struct static_plan_path *static_plan_mixed(const struct static_plan_path *paths,
							size_t n);

/* Whether a and b are one next hop of a route: kind, address, interface and VRF. */
extern bool static_plan_same_nh(const struct static_plan_nh *a, const struct static_plan_nh *b);

/* Whether a and b carry the same: everything but the identity and the set. */
extern bool static_plan_same_settings(const struct static_plan_nh *a,
				      const struct static_plan_nh *b);

/*
 * The order of next hops by everything they hold: the identity first (kind,
 * address, interface, VRF), then the set (table, distance, metric), then
 * what they carry. 0 where a and b are equal in every field, the fields a
 * kind has not included (they are zero).
 */
extern int static_plan_nh_cmp(const struct static_plan_nh *a, const struct static_plan_nh *b);

/* The order of next hops by their identity alone: kind, address, interface, VRF. */
extern int static_plan_nh_id_cmp(const struct static_plan_nh *a, const struct static_plan_nh *b);

/*
 * What staticd does to a held next hop or a configured one. The order of
 * the operations is the order in which staticd applies them: every next
 * hop enters its new set (add, move) before any set loses one (remove),
 * so a route that has next hops before and after the change never has
 * none on the way. A move takes a held next hop out of its set and into
 * another in one step.
 */
enum static_plan_op_kind {
	/* create the configured next hop want in its set */
	STATIC_PLAN_ADD,
	/* the held next hop held into the set of want, with want's settings */
	STATIC_PLAN_MOVE,
	/* the held next hop held takes the settings of want, in its set */
	STATIC_PLAN_UPDATE,
	/* delete the held next hop held */
	STATIC_PLAN_REMOVE,
};

/*
 * What an operation does to the BFD monitoring of its next hop. staticd's
 * client of the session decides from the session's state whether the next
 * hop is installed: the plan does not see that state.
 */
enum static_plan_bfd_op {
	/* the monitoring stays as it is, also where it is off */
	STATIC_PLAN_BFD_KEEP,
	/* monitor with the settings of want */
	STATIC_PLAN_BFD_START,
	/* the session of the held next hop takes the settings of want */
	STATIC_PLAN_BFD_CHANGE,
	/* end the monitoring of the held next hop */
	STATIC_PLAN_BFD_STOP,
};

/*
 * The BFD operation from the monitoring held to want's, NULL for a next
 * hop that is not held (an add) or not wanted (a remove).
 */
extern enum static_plan_bfd_op static_plan_bfd_op(const struct static_plan_bfd *held,
						  const struct static_plan_bfd *want);

/* Whether a and b are the same monitoring: off both, or on with the same settings. */
extern bool static_plan_same_bfd(const struct static_plan_bfd *a, const struct static_plan_bfd *b);

struct bfd_key;

/*
 * The key bfdd finds for staticd's registration of the BFD session of nh,
 * a monitored gateway, from the configuration alone (bfd_key_of_client()):
 * its next hop's VRF, the gateway, the source (none where unset, also
 * where a multi-hop session takes the address of the route to the
 * gateway), multi-hop and the interface of a gateway on an interface.
 */
extern void static_plan_bfd_key(const struct static_plan_nh *nh, struct bfd_key *key);

/* What two gateways are to bfdd. */
enum static_plan_bfd_pair {
	/* two sessions, or a gateway that is not monitored */
	STATIC_PLAN_BFD_APART,
	/* one session, the same tuple with the same settings */
	STATIC_PLAN_BFD_AGREE,
	/* one session, the same tuple with two settings: bfdd runs the last registration's */
	STATIC_PLAN_BFD_DIFFER,
	/*
	 * two tuples that bfdd can find as one session: an unset interface or
	 * source against a set one
	 */
	STATIC_PLAN_BFD_OVERLAP,
};

/*
 * What the gateways a and b are to bfdd. Their tuples are the keys of
 * their registrations (static_plan_bfd_key()): VRF, family, gateway,
 * source (none where unset), multi-hop and the interface of a single-hop
 * session. Equal tuples are one session, agreeing where the profile is
 * the same. Tuples that differ only where one of them is unset
 * (bfd_key_same()) overlap: bfdd's wildcard search can find either
 * registration's session for the other. Any field set to two values, or
 * a gateway that is not monitored, makes two sessions.
 *
 * The relation holds for pairs only: a gateway without interface overlaps
 * the same gateway on eth0 and on eth1, which are two sessions between
 * themselves.
 */
extern enum static_plan_bfd_pair static_plan_bfd_pair(const struct static_plan_nh *a,
						      const struct static_plan_nh *b);

struct static_plan_op {
	enum static_plan_op_kind kind;
	/* index into the held next hops, -1 for an add */
	int held;
	/* index into the configured next hops, -1 for a remove */
	int want;
	/* what the operation does to the BFD monitoring of its next hop */
	enum static_plan_bfd_op bfd;
};

/*
 * The operations from the next hops staticd holds for a prefix, held[0..
 * nheld) (all its tables), to the configured next hops of the route entry
 * of the table given, want[0..nwant) (each of that table). Held next hops of
 * other tables are not touched, and neither is a held next hop of table
 * that is configured with the same set and settings. ops holds nheld +
 * nwant entries. Returns the number of operations.
 */
extern size_t static_plan_diff(const struct static_plan_nh *held, size_t nheld,
			       const struct static_plan_nh *want, size_t nwant, uint32_t table,
			       struct static_plan_op *ops);

#ifdef __cplusplus
}
#endif

#endif /* _STATIC_MODEL_PLAN_H_ */
