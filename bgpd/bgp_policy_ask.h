// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What bgpd asks a chain of policies: one function for each place that has one.
 *
 * Each makes the object of its place (bgp_policy_object.h), asks the policies of
 * chain in their order and is true when one of them accepts. The chain is that
 * of a binding, never NULL: a place without a policy has nothing to ask. A name
 * of it that names no policy rejects.
 *
 * afi and safi are the family that the policy is bound in. A route that a
 * neighbor sent or gets as labeled unicast has SAFI_LABELED_UNICAST there, in
 * whatever table it is.
 *
 * What a caller does not see: which attribute is copied for the question, and
 * which fields of a path are read. What it has to know stands at the function:
 * whether attr is changed, and what it is after a reject.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_POLICY_ASK_H
#define _FRR_BGP_POLICY_ASK_H

#include "policy_chain.h"
#include "policy_statement.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_own_as_answer.h"
#include "bgpd/bgp_route.h"

struct bgp_route_evpn;

/*
 * A route that peer sent, before it is a path of dest. attr is a copy that the
 * caller made and ends: it is changed, also by a policy that rejects in the end.
 * labels: those of the route, NULL for none. color: the color of SR-TE that the
 * policy set, written by an accept alone, NULL for a caller without a use for it.
 */
extern bool bgp_policy_ask_import(const struct policy_chain *chain, afi_t afi, safi_t safi,
				  struct peer *peer, struct bgp_dest *dest,
				  struct bgp_labels *labels, struct attr *attr, uint32_t *color);

/*
 * The same route, whether and how often it may have an AS of this router in its
 * path. overlay: the EVPN overlay index that came beside attr, NULL where it is a
 * part of attr or there is none. Both stay as they are. What the answer grants is
 * the policy's, and the caller holds it to keep it (bgpd/bgp_own_as_grant.h).
 */
extern struct own_as_answer bgp_policy_ask_own_as(const struct policy_chain *chain, afi_t afi,
						  safi_t safi, struct peer *peer,
						  struct bgp_dest *dest, struct bgp_labels *labels,
						  const struct bgp_route_evpn *overlay,
						  const struct attr *attr);

/*
 * path of dest on its way to the neighbor to, by the export policy or by the one
 * for suppressed routes. from: the neighbor of path, this router for a route of
 * its own. attr is the caller's copy, as at the import. decide_only: a reflected
 * route keeps its attributes, attr stays.
 */
extern bool bgp_policy_ask_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
				  struct peer *to, struct peer *from, struct bgp_dest *dest,
				  const struct bgp_path_info *path, bool decide_only,
				  struct attr *attr);

/*
 * The same for a conditional advertisement. The conditions read path as it is in
 * the table, and sent-to the neighbor to. The actions change attr.
 */
extern bool bgp_policy_ask_advertise(const struct policy_chain *chain, afi_t afi, safi_t safi,
				     struct peer *to, struct peer *from, struct bgp_dest *dest,
				     const struct bgp_path_info *path, struct attr *attr);

/*
 * A show of what the neighbor to was sent, with a policy beside it. Nothing says
 * there who sent the route: it is asked as one of the neighbor itself. attr is
 * changed, as at the import.
 */
extern bool bgp_policy_ask_shown(const struct policy_chain *chain, afi_t afi, safi_t safi,
				 struct peer *to, const struct prefix *p, struct attr *attr);

/*
 * Whether path of dest is one that the policy accepts: the condition of a
 * conditional advertisement, and a show of the table. Nothing is changed.
 */
extern bool bgp_policy_ask_path(const struct policy_chain *chain, afi_t afi, safi_t safi,
				struct bgp_dest *dest, const struct bgp_path_info *path);

/*
 * A path on its way to zebra. told is what zebra is told of it: its attribute
 * with the metric, the tag and the next hop of the policy, also after a reject.
 * It names the parts of the attribute of path and is there to read.
 */
extern bool bgp_policy_ask_rib(const struct policy_chain *chain, afi_t afi, safi_t safi,
			       const struct bgp_path_info *path, struct attr *told);

/*
 * A route that instance makes and that is no path yet: a network, an aggregate,
 * a redistributed route, a default route that needs none in the table. type: the
 * ZEBRA_ROUTE_ that a redistributed route has, else 0. attr and color are
 * written by an accept alone.
 */
extern bool bgp_policy_ask_made(const struct policy_chain *chain, afi_t afi, safi_t safi,
				const struct bgp *instance, const struct prefix *p, uint8_t type,
				struct attr *attr, uint32_t *color);

/*
 * A default route that needs one in the table: the conditions read path of dest,
 * the actions change a copy of attr. After an accept that copy is in *made, and
 * the caller ends it. result has the entry that accepted: of all paths the one
 * whose entry is furthest to the front counts (policy_decider_cmp()).
 */
extern bool bgp_policy_ask_default(const struct policy_chain *chain, afi_t afi, safi_t safi,
				   const struct bgp *instance, struct bgp_dest *dest,
				   const struct bgp_path_info *path, const struct attr *attr,
				   struct attr *made, struct policy_result *result);

/*
 * Whether an aggregate of instance suppresses path. The conditions see whose
 * route path is, its prefix, its family and its protocol, and an attribute
 * without anything in it. Nothing is changed.
 */
extern bool bgp_policy_ask_suppress(const struct policy_chain *chain, afi_t afi, safi_t safi,
				    const struct bgp *instance, const struct bgp_path_info *path);

/* Whether path of dest gets the SRv6 SID of instance. Nothing is changed. */
extern bool bgp_policy_ask_srv6_sid(const struct policy_chain *chain, afi_t afi, safi_t safi,
				    const struct bgp *instance, struct bgp_dest *dest,
				    const struct bgp_path_info *path);

/*
 * path on its way from the table of a VRF into that of the VPN, or back. peer:
 * the neighbor of path, the one of the instance where it has none. attr is the
 * caller's copy and has the next hop and the words of a policy from before: it
 * is changed, also by a policy that rejects in the end.
 *
 * A next hop that the policy gives is written whole, for others, and is in *hop:
 * a fixed address, of the family of the prefix where the policy gives both.
 * Everything else it says of a next hop is for a neighbor, and a link-local
 * address alone is for nobody: *hop is AF_UNSPEC then and attr has the next hop
 * from in front of the policy. color is always written.
 */
extern bool bgp_policy_ask_leak(const struct policy_chain *chain, afi_t afi, safi_t safi,
				struct peer *peer, const struct bgp_path_info *path,
				struct attr *attr, struct prefix *hop, uint32_t *color);

/*
 * A route of tenant on its way into EVPN as an ip-prefix route. path of dest is
 * where it comes from, both NULL for one that tenant itself makes, a static
 * route of BGP to the conditions. attr is an interned one. After an accept
 * *mapped is what the policy made of it, interned too, else it is not written.
 */
extern bool bgp_policy_ask_tenant_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
					 const struct bgp *tenant, const struct prefix *p,
					 struct bgp_dest *dest, const struct bgp_path_info *path,
					 const struct attr *attr, struct attr **mapped);

/*
 * What a chain is asked without a route (enum policy_question): whether one of
 * its policies answers yes for the family. A name that names nothing says no.
 */
extern bool bgp_policy_answers(const struct policy_chain *chain, enum policy_question question,
			       afi_t afi, safi_t safi);

#endif /* _FRR_BGP_POLICY_ASK_H */
