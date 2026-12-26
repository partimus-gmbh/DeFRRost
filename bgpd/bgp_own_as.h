// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * How often an AS of this router may stand in the path of a route: where an AS
 * stands in a path, and what an allowance says to it. Functions without I/O
 * and without state.
 *
 * The elements of a path are the ASes of its sequences and its sets, a set as a
 * whole. An AS that stands in a set twice counts twice. Where one segment of a
 * sequence ends and the next begins says nothing, and an empty segment is no
 * element. A run is a row of the same AS side by side, as long as it goes. A
 * set is always a run of its own.
 */

#ifndef _FRR_BGP_OWN_AS_H
#define _FRR_BGP_OWN_AS_H

#include "bgpd/bgp_aspath.h"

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

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_OWN_AS_H */
