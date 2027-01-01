// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What the rules of D-PATH (bgpd/bgp_dpath.h) are asked about a path of a table:
 * on which way it came there, and what its attribute has. A path stores none of
 * it, so nothing has to follow when its source or the id of its tenant changes.
 */

#ifndef _FRR_BGP_DPATH_PATH_H
#define _FRR_BGP_DPATH_PATH_H

#include "bgpd/bgp_dpath.h"

#ifdef __cplusplus
extern "C" {
#endif

struct attr;
struct bgp;
struct bgp_path_info;
struct json_object;
struct vty;

/* The way of path, one of the unicast table of an instance */
extern enum bgp_dpath_way bgp_dpath_way_of(const struct bgp_path_info *path);

/* Where path comes from, as the rules see it */
extern struct bgp_dpath_from bgp_dpath_from_of(const struct bgp_path_info *path);

/*
 * The step of the selection behind LOCAL_PREF between two paths of a table of safi: below
 * 0 when a is the better one. It is for a tenant's table alone, of unicast routes: a route
 * in the EVPN or the VPN table is not imported into a tenant (section 6.1, rule 1).
 */
extern int bgp_dpath_path_cmp(safi_t safi, const struct bgp_path_info *a,
			      const struct bgp_path_info *b);
/*
 * Before the administrative distance, at equal LOCAL_PREF, for a redistributed route
 * against another one: a local rule, which the RFC has not. All domains count, that of a
 * leak on this node too: a route at home here stays in front of a copy.
 */
extern int bgp_dpath_length_cmp(const struct bgp_path_info *a, const struct bgp_path_info *b);

/*
 * path, of the unicast table of source, leaks to another tenant with attr, which is
 * made for that copy: it gets the domain of source where the answer is
 * BGP_DPATH_WITH_DOMAIN. Every other answer but BGP_DPATH_AS_IT_IS is a closed door.
 */
extern enum bgp_dpath_door bgp_dpath_path_leak(const struct bgp *source,
					       const struct bgp_path_info *path, struct attr *attr);

/* Whether path, of the unicast table of tenant, is not announced into its fabric */
extern bool bgp_dpath_path_stays(const struct bgp *tenant, const struct bgp_path_info *path);

/*
 * What a D-PATH says about path, shown with attr: into the object json_path, or as
 * lines for NULL. safi is that of its table. With a domain id also which door is
 * closed for a path of the tenant.
 */
extern void bgp_dpath_path_show(struct vty *vty, struct json_object *json_path,
				const struct bgp *bgp, safi_t safi,
				const struct bgp_path_info *path, const struct attr *attr);

/*
 * The one writer of the domain id of an instance. A change asks its selections, its
 * announcements and its leaks again.
 */
extern void bgp_dpath_tenant_set(struct bgp *tenant, const struct bgp_dpath_tenant *want);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_DPATH_PATH_H */
