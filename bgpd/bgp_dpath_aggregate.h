// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an aggregate knows of the domains that its contributors have passed (RFC
 * 10039 section 5.3), kept while they come and go. The answer is the one of
 * bgp_dpath_aggregate_add() over all of them, in an order that does not depend on
 * the one they came in.
 */

#ifndef _FRR_BGP_DPATH_AGGREGATE_H
#define _FRR_BGP_DPATH_AGGREGATE_H

#include "bgpd/bgp_dpath.h"

#ifdef __cplusplus
extern "C" {
#endif

struct bgp_dpath_wire;

/* The contributors that came on one way with one D-PATH */
struct bgp_dpath_group {
	enum bgp_dpath_way way;
	/* one reference of its own, NULL: without a D-PATH */
	struct bgp_dpath_wire *path;
	/* and of these the ones with the Partial bit */
	unsigned long count, partial;
};

/* Zeroed memory: no contributor */
struct bgp_dpath_contributors {
	/* a dynamic array in the order of the way, the octets and the domains written here */
	struct bgp_dpath_group *groups;
	/* the aggregate: where it comes from, and the D-PATH of one of the groups */
	struct bgp_dpath_from from;
	struct bgp_dpath_wire *path;
	/* the D-PATH of a contributor has the Partial bit, and so has the one of the aggregate */
	bool partial;
	/* what the aggregate in the table was made with */
	struct bgp_dpath_from installed;
};

/* path is a shared one or NULL, partial its Partial bit */
extern void bgp_dpath_contributor_add(struct bgp_dpath_contributors *all, enum bgp_dpath_way way,
				      struct bgp_dpath_wire *path, bool partial);
/* One that was added with the same way and the same path */
extern void bgp_dpath_contributor_remove(struct bgp_dpath_contributors *all, enum bgp_dpath_way way,
					 struct bgp_dpath_wire *path, bool partial);
extern void bgp_dpath_contributors_clear(struct bgp_dpath_contributors *all);

/*
 * The contributors have passed different domains: in a tenant with an id the
 * aggregate goes to no other domain, not into the fabric, not into the VPN and not
 * into another tenant, and its routes go out beside it. A neighbor in IPv4 or IPv6
 * unicast, who gets no D-PATH from anybody, gets it like every aggregate.
 */
extern bool bgp_dpath_contributors_differ(const struct bgp_dpath_contributors *all);

/* Whether two routes come from the same place, for all that a rule reads */
extern bool bgp_dpath_from_same(const struct bgp_dpath_from *a, const struct bgp_dpath_from *b);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_DPATH_AGGREGATE_H */
