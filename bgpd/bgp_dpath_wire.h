// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The octets of the BGP D-PATH attribute (RFC 10039 section 4): reading them,
 * what is malformed, putting a domain in front, and one shared copy of each value.
 * bgpd/bgp_dpath.h has the rules that read the domains.
 */

#ifndef _FRR_BGP_DPATH_WIRE_H
#define _FRR_BGP_DPATH_WIRE_H

#include <zebra.h>

#include "bgpd/bgp_dpath.h"
#include "lib/memory.h"
#include "lib/typesafe.h"

#ifdef __cplusplus
extern "C" {
#endif

DECLARE_MTYPE(BGP_DPATH);

/* A domain in a segment, and the shortest attribute: one segment of one domain */
#define BGP_DPATH_DOMAIN_SIZE 7
#define BGP_DPATH_MIN_SIZE    8

/* What is wrong with received octets */
enum bgp_dpath_fault {
	BGP_DPATH_SOUND,
	/* less than 8 octets in all */
	BGP_DPATH_TOO_SHORT,
	/* a segment of no domain */
	BGP_DPATH_EMPTY_SEGMENT,
	/* a segment that is longer than what is left */
	BGP_DPATH_OVER_END,
	/* 1 to 7 octets behind the last whole segment */
	BGP_DPATH_SHORT_REST,
	BGP_DPATH_FAULTS,
};

PREDECL_HASH(bgp_dpath_wires);

/*
 * A D-PATH as it came. The octets are kept, so that a reflector sends what it got:
 * the same domains can stand in other segments. They are all that a message gets:
 * how many domains this node wrote (path.written) is for its own selection.
 */
struct bgp_dpath_wire {
	/* 0: not shared, it belongs to whoever has it */
	unsigned long refcnt;
	struct bgp_dpath_wires_item item;
	/* the domains of all segments */
	struct bgp_dpath path;
	uint16_t size;
	uint8_t *octets;
};

extern enum bgp_dpath_fault bgp_dpath_wire_check(const uint8_t *octets, size_t size);
/* A few words for the log */
extern const char *bgp_dpath_fault_str(enum bgp_dpath_fault fault);

/* NULL where bgp_dpath_wire_check() finds a fault */
extern struct bgp_dpath_wire *bgp_dpath_wire_read(const uint8_t *octets, size_t size);

/* One more of wire, not shared */
extern struct bgp_dpath_wire *bgp_dpath_wire_dup(const struct bgp_dpath_wire *wire);

/*
 * A new D-PATH: domain, written by this node, in front of in (NULL: of none), which
 * stays as it is. NULL where the result is longer than an attribute can be.
 */
extern struct bgp_dpath_wire *bgp_dpath_wire_prepend(const struct bgp_dpath_wire *in,
						     const struct bgp_dpath_domain *domain);

/*
 * The shared copy of wire, with one reference more. One that is not shared yet
 * belongs to the table from here on, or is freed where the table has the same one.
 */
extern struct bgp_dpath_wire *bgp_dpath_wire_intern(struct bgp_dpath_wire *wire);
/* Give a reference back, or free one that is not shared. *wire is NULL then. */
extern void bgp_dpath_wire_unintern(struct bgp_dpath_wire **wire);
/* The number of shared values */
extern size_t bgp_dpath_wire_count(void);

/* Two shared values are the same one when they have the same octets and the same written */
extern uint32_t bgp_dpath_wire_key(const struct bgp_dpath_wire *wire);

/* The domains of wire, those of a route without a D-PATH for NULL */
extern const struct bgp_dpath *bgp_dpath_of(const struct bgp_dpath_wire *wire);

/* The families that carry a D-PATH: IP-VPN and EVPN */
extern bool bgp_dpath_family(afi_t afi, safi_t safi);

/* What the routes that an UPDATE announces are, for the check of its D-PATH */
struct bgp_dpath_update {
	/* prefixes in the NLRI field, which are IPv4 unicast */
	bool nlri;
	/* an MP_REACH_NLRI, and its family */
	bool mp_reach;
	afi_t afi;
	safi_t safi;
};

/*
 * Whether all routes of an UPDATE with a sound D-PATH are treated as withdrawn: it
 * announces a route of another family. Beside withdrawals alone it means nothing.
 */
extern bool bgp_dpath_update_refused(const struct bgp_dpath_update *update);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_DPATH_WIRE_H */
