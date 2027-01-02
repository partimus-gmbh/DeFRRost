// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The rules of the BGP Domain Path (D-PATH, RFC 10039) between the tenants of a
 * node. In a fabric each tenant is a domain of its own, so a leaf that leaks a
 * route from one tenant to another is a gateway between two domains.
 *
 * Every function here is a pure function of its arguments: no table, no attribute,
 * no byte of a message. tests/bgpd/test_bgp_dpath.c asks each of them for every
 * combination, tests/bgpd/test_bgp_dpath_walk.c builds fabrics from them.
 */

#ifndef _FRR_BGP_DPATH_H
#define _FRR_BGP_DPATH_H

#include <zebra.h>

#ifdef __cplusplus
extern "C" {
#endif

/* A DOMAIN-ID. The two numbers are opaque. */
struct bgp_dpath_id {
	uint32_t global_admin;
	uint16_t local_admin;
};

/* ISF_SAFI_TYPE: for the operator alone, no rule reads it */
enum bgp_dpath_isf {
	BGP_DPATH_ISF_LOCAL = 0,
	BGP_DPATH_ISF_EVPN = 70,
	BGP_DPATH_ISF_IPVPN = 128,
};

struct bgp_dpath_domain {
	struct bgp_dpath_id id;
	uint8_t isf;
};

/* The domains of all segments, the last one that was put in front comes first */
struct bgp_dpath {
	uint16_t length;
	const struct bgp_dpath_domain *domain;
	/* the first ones, which this node put there: the route reached it without them */
	uint16_t written;
};

/* A tenant as a domain. Without an id it takes no part. */
struct bgp_dpath_tenant {
	bool has_id;
	struct bgp_dpath_id id;
};

/* The way on which a path came into the table of its tenant */
enum bgp_dpath_way {
	/* nobody said: the answer of zeroed memory */
	BGP_DPATH_WAY_NOT_KNOWN,
	/* made on this node in this tenant: a network, redistributed, from a customer */
	BGP_DPATH_WAY_MADE_HERE,
	/* an EVPN route that the tenant imports */
	BGP_DPATH_WAY_FABRIC,
	/* leaked from another tenant of this node */
	BGP_DPATH_WAY_LEAKED,
	/* from the VPN table, of a neighbor */
	BGP_DPATH_WAY_VPN,
	BGP_DPATH_WAYS,
};

/* Which network a path comes from. No answer stands for another one. */
enum bgp_dpath_origin {
	BGP_DPATH_NOT_KNOWN,
	/* at home here: it has passed no domain yet */
	BGP_DPATH_HOME,
	/* from another node of the tenant's own domain */
	BGP_DPATH_THIS_DOMAIN,
	/* from another domain, by a gateway */
	BGP_DPATH_BY_GATEWAY,
	BGP_DPATH_ORIGINS,
};

struct bgp_dpath_from {
	enum bgp_dpath_origin origin;
	/* BY_GATEWAY: this node is the gateway */
	bool leaked;
	/* it came over the fabric of its tenant: that domain is behind it when it leaves */
	bool crossed_fabric;
};

/* path: the D-PATH that the path has in the table of its tenant */
extern struct bgp_dpath_from bgp_dpath_from(enum bgp_dpath_way way, const struct bgp_dpath *path);

/* Whether path has passed the domain of tenant */
extern bool bgp_dpath_looped(const struct bgp_dpath *path, const struct bgp_dpath_tenant *tenant);

enum bgp_dpath_door {
	/* closed: nothing goes out */
	BGP_DPATH_REFUSED_LOOPED,
	BGP_DPATH_REFUSED_NOT_KNOWN,
	/* closed: another path of the prefix is the one in use */
	BGP_DPATH_REFUSED_NOT_SELECTED,
	/* open: with the D-PATH that the path has */
	BGP_DPATH_AS_IT_IS,
	/* open: with the domain of the source in front of it */
	BGP_DPATH_WITH_DOMAIN,
	BGP_DPATH_DOORS,
};

/*
 * A path of source leaks to another tenant. This is where one domain ends and the
 * next one begins, and the one place that writes a domain. mark: what to put in
 * front, for BGP_DPATH_WITH_DOMAIN alone.
 *
 * Whether the route has been in the other tenant before is not asked. The copy can be
 * the only way there while a session is down, and bgp_dpath_announce() keeps it on
 * this node.
 */
extern enum bgp_dpath_door bgp_dpath_leak(const struct bgp_dpath_tenant *source,
					  const struct bgp_dpath_from *from,
					  const struct bgp_dpath *path,
					  struct bgp_dpath_domain *mark);

/*
 * A path of tenant goes into the fabric of tenant as an EVPN route. selected: it
 * is the best path of its prefix. The caller never asks for a path that came from
 * that fabric.
 */
extern enum bgp_dpath_door bgp_dpath_announce(const struct bgp_dpath_tenant *tenant,
					      const struct bgp_dpath_from *from,
					      const struct bgp_dpath *path, bool selected);

/*
 * The step of the path selection in the table of a tenant behind LOCAL_PREF (section 6.1,
 * rule 1): below 0 when a is the better one. Two paths that differ here never share the
 * load. The domains count that a route had when it reached this node, in a tenant without
 * an id too. The RFC writes the domain of a leak when the route leaves the node. Two
 * leaves that both leak a route and count that domain find the own copy and the one of
 * the other leaf alike, can each take the other's, and withdraw their own.
 */
extern int bgp_dpath_cmp(const struct bgp_dpath *a, const struct bgp_dpath *b);

/* What an aggregate has of its contributors, added one by one */
struct bgp_dpath_aggregate {
	bool begun;
	struct bgp_dpath_from from;
	/* that of the first contributor, not copied */
	struct bgp_dpath path;
};

/*
 * The aggregate is announced, leaked and has a D-PATH where all contributors have
 * passed the same domains. Else its origin is BGP_DPATH_NOT_KNOWN, which no door
 * lets out, and the contributors go out on their own.
 */
extern void bgp_dpath_aggregate_add(struct bgp_dpath_aggregate *aggregate,
				    const struct bgp_dpath_from *from,
				    const struct bgp_dpath *path);

/* What a commit refuses */
enum bgp_dpath_refusal {
	BGP_DPATH_ACCEPTED,
	/* an id of 0:0 */
	BGP_DPATH_ID_ZERO,
	/* two tenants of the node have one id */
	BGP_DPATH_ID_TWICE,
	/* one of two tenants that leak has an id */
	BGP_DPATH_ID_ON_ONE_SIDE,
	/* a tenant with an id takes routes from the VPN table or gives it routes */
	BGP_DPATH_ID_AND_VPN,
	BGP_DPATH_REFUSALS,
};

struct bgp_dpath_facts {
	struct bgp_dpath_tenant tenant;
	/* it imports from the VPN table or exports to it, by route targets */
	bool vpn;
};

/* leaks: one of the two imports from the other one by its name */
extern enum bgp_dpath_refusal bgp_dpath_refuses(const struct bgp_dpath_facts *one,
						const struct bgp_dpath_facts *other, bool leaks);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_DPATH_H */
