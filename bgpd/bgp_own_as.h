// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How often an AS of this router may stand in the path of a route: where an AS
 * stands in a path, what an allowance says to it, what a receipt asks for, and
 * what follows for the VRFs when a neighbor's setting changes. Functions
 * without I/O and without state, but for those that begin with bgp_.
 *
 * The elements of a path are the ASes of its sequences and its sets, a set as a
 * whole. An AS that stands in a set twice counts twice. Where one segment of a
 * sequence ends and the next begins says nothing, and an empty segment is no
 * element. A run is a row of the same AS side by side, as long as it goes. A
 * set is always a run of its own.
 */

#ifndef _FRR_BGP_OWN_AS_H
#define _FRR_BGP_OWN_AS_H

#include "asn.h"

struct aspath;
struct attr;
struct bgp_dest;
struct bgp_labels;
struct bgp_path_info;
struct bgp_path_info_extra;
struct bgp_route_evpn;
struct own_as_answer;
struct peer;

#ifdef __cplusplus
extern "C" {
#endif

enum aspath_scope {
	/* every segment, a confederation's as the others */
	ASPATH_SCOPE_ALL,
	/* the segments of a confederation taken out first, the rest is one path */
	ASPATH_SCOPE_PUBLIC,
};

/* What a path says of one AS */
struct aspath_as_facts {
	/* its members of the path */
	uint32_t count;
	/* the runs of it */
	uint32_t separate;
	/* the members of its longest run */
	uint32_t longest;
	/* it stands in the first run, in one before the last, in the last */
	bool neighbor;
	bool transit;
	bool origin;
};

/* No path is an empty one. */
extern struct aspath_as_facts aspath_as_facts(const struct aspath *aspath, as_t as,
					      enum aspath_scope scope);

enum own_as_kind {
	OWN_AS_NONE = 0,
	/* in as many elements as the number */
	OWN_AS_COUNT,
	OWN_AS_UNLIMITED,
	/* in any number where the AS is the origin */
	OWN_AS_ORIGIN,
};

/* What is allowed. All zero: nothing. */
struct own_as_allowance {
	enum own_as_kind kind;
	/* of OWN_AS_COUNT */
	uint8_t number;
	/* and only in one run */
	bool only_consecutive;
};

/* A route whose path says facts of an AS of this router is accepted. */
extern bool own_as_accepts(const struct aspath_as_facts *facts,
			   const struct own_as_allowance *allowance);

extern bool own_as_allowance_same(const struct own_as_allowance *a,
				  const struct own_as_allowance *b);

/*
 * The AS that receipt puts in front of what a neighbor sent, 0: none. as is the
 * one of the instance, local_as the one in use toward the neighbor. With dual-as
 * they can be the same: no other AS stands between the two routers then.
 */
extern as_t own_as_in_front(as_t as, as_t local_as, bool prepend_on_receive);

/*
 * A received path. Of one that is prepended the first AS is what receipt has put
 * in front (own_as_in_front()): the neighbor has not sent it, and no question of
 * a receipt is about it.
 */
struct own_as_path {
	const struct aspath *aspath;
	bool prepended;
};

/* The ASes of this router that a received path is asked for */
struct own_as_receiver {
	/* of the instance */
	as_t as;
	/* the other one toward this neighbor, 0: none */
	as_t local_as;
	/* 0: no confederation */
	as_t confed_id;
};

/* The policy that says for which routes the allowance is */
enum own_as_gate {
	/* there is one, and it has not run for this route */
	OWN_AS_GATE_UNASKED,
	/* or there is none */
	OWN_AS_GATE_PERMITS,
	OWN_AS_GATE_DENIES,
};

enum own_as_receipt {
	OWN_AS_ACCEPTED,
	OWN_AS_REFUSED,
	OWN_AS_REFUSED_CONFED,
	/* OWN_AS_GATE_UNASKED alone: its answer decides */
	OWN_AS_ASK_GATE,
};

/*
 * The decision of a receipt about a path: of the one that arrives, and of one
 * that is stored when the setting it was accepted with is another now.
 */
extern enum own_as_receipt own_as_receipt(const struct own_as_path *path,
					  const struct own_as_receiver *receiver,
					  const struct own_as_allowance *allowance,
					  enum own_as_gate gate);

/*
 * The same for attr as a route that peer sends to dest, with the setting it has
 * now. overlay: the EVPN overlay index that came beside attr, NULL for none and
 * where it is a part of attr. Asks the policies beside the setting about a copy, also
 * where no AS of this router is in the path: what they say is for the VRFs too, and
 * the import policy can write the AS of one into it. answer: what they said, theirs
 * until they change (bgp_own_as_accepted() keeps it).
 */
extern enum own_as_receipt bgp_own_as_receipt(struct peer *peer, afi_t afi, safi_t safi,
					      struct bgp_dest *dest, struct attr *attr,
					      struct bgp_labels *labels,
					      const struct bgp_route_evpn *overlay,
					      struct own_as_answer *answer);

/*
 * The version of a setting: it says whether a stored path was judged with the
 * setting of now. One counter gives them all, so none comes twice, and at its
 * end it gives none: a path without a version, or at a setting without one, is
 * not judged.
 */
#define OWN_AS_VERSION_NONE 0
/* of a setting that has not changed since its neighbor was made */
#define OWN_AS_VERSION_MADE 1
#define OWN_AS_VERSION_BITS 24
#define OWN_AS_VERSION_MAX  ((1U << OWN_AS_VERSION_BITS) - 1)

struct own_as_versions {
	/* the last one given, OWN_AS_VERSION_NONE: at its end */
	uint32_t last;
	/* the first one of the transition that is open */
	uint32_t first;
};

/* A neighbor's setting in one family */
struct own_as_setting {
	struct own_as_allowance allowance;
	uint32_t version;
	/* the version in front of the transition that gave version */
	uint32_t before;
};

/*
 * The setting of peer in afi and safi, which is the wire family or the RIB: labeled
 * unicast has it in the place of unicast. And the policies beside it.
 */
struct bgp_rmap;
extern const struct own_as_setting *bgp_peer_own_as(const struct peer *peer, afi_t afi,
						    safi_t safi);
extern const struct bgp_rmap *bgp_peer_own_as_policy(const struct peer *peer, afi_t afi,
						     safi_t safi);

/*
 * The versions begin anew while a transition can still get one of its own: when
 * fewer than this are left at its start.
 */
#define OWN_AS_VERSIONS_LEFT 1024

extern void own_as_versions_open(struct own_as_versions *versions);
/*
 * In front of a transition: whether every stored path and every setting has to get
 * another version first (own_as_version_anew(), then own_as_setting_anew()), so
 * that the counter can go back to its start (own_as_versions_anew()).
 */
extern bool own_as_versions_end(const struct own_as_versions *versions);
/* The version of a path that is under setting: judged with it or not, as before. */
extern uint32_t own_as_version_anew(const struct own_as_setting *setting, uint32_t version);
extern void own_as_setting_anew(struct own_as_setting *setting);
extern void own_as_versions_anew(struct own_as_versions *versions);
extern void own_as_setting_changed(struct own_as_setting *setting,
				   struct own_as_versions *versions);
extern bool own_as_setting_is_new(const struct own_as_setting *setting, uint32_t first);
extern bool own_as_judged(const struct own_as_setting *setting, uint32_t version);

/*
 * receipt has accepted the route that is stored as path, with the setting of
 * peer, and has put an AS in front of it or not (prepended). answer is what the
 * policies said of the route. It says all of the path anew each time, also where the
 * route is as it was: what the path says is how it was made, whatever local-as and
 * policies the neighbor has since. A copy of the path says nothing of it, and its
 * reader goes to the received one.
 */
extern void bgp_own_as_accepted(struct bgp_path_info *path, const struct peer *peer, afi_t afi,
				safi_t safi, bool prepended, const struct own_as_answer *answer);
/* What the policies said of the route at its last receipt. */
extern struct own_as_answer bgp_own_as_kept(const struct bgp_path_info *received);
/* The path of extra ends, or it gets another part. */
extern void bgp_own_as_extra_end(struct bgp_path_info_extra *extra);
/*
 * Put the AS in front of the path of attr, the working copy of a route of peer
 * behind the import policies. Whether there is one: with prepend-on-receive, a
 * local-as that is not the AS of the instance.
 */
extern bool bgp_own_as_prepend(const struct peer *peer, struct attr *attr);
/*
 * The AS path of path without the AS that receipt has put in front of it, NULL:
 * it has none. The caller's to unintern.
 */
extern struct aspath *bgp_own_as_path_behind(const struct bgp_path_info *path);

/* Whose imports of a stored path a changed setting concerns */
enum own_as_ask {
	/* a receipt would refuse it now: nobody has it any more */
	OWN_AS_ASK_NOBODY,
	/* the VRFs whose AS stands in the path: the others never refused it */
	OWN_AS_ASK_IN_PATH,
	/* it may have been kept from every one */
	OWN_AS_ASK_EVERYBODY,
};

/*
 * version: the one receipt judged the path with. receipt: its decision with the
 * setting of now. without: its decision where nothing is allowed, which no
 * setting refuses more than.
 */
extern enum own_as_ask own_as_change_asks(const struct own_as_setting *setting, uint32_t version,
					  enum own_as_receipt receipt, enum own_as_receipt without);
/*
 * The questions about received, a stored route that peer has sent in the family:
 * bgp_own_as_receipt() with the setting of now, own_as_change_asks(), and
 * whether a change may have kept it from the VRFs since it was judged, so that
 * the same route again is a new one for them.
 */
extern enum own_as_receipt bgp_own_as_stored_receipt(struct peer *peer, afi_t afi, safi_t safi,
						     const struct bgp_path_info *received);
extern enum own_as_ask bgp_own_as_change_asks(struct peer *peer, afi_t afi, safi_t safi,
					      const struct bgp_path_info *received);
extern bool bgp_own_as_may_be_held_back(const struct peer *peer, afi_t afi, safi_t safi,
					const struct bgp_path_info *received);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_OWN_AS_H */
