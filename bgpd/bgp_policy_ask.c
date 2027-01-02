// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What bgpd asks a chain of policies: one function for each place that has one.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_check.h"
#include "policy_config.h"

#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_policy_ask.h"
#include "bgpd/bgp_policy_object.h"

/* POLICY_FAMILY_END for a family that no entry can name: it is for all of them, or not for it. */
static enum policy_family family_of(afi_t afi, safi_t safi)
{
	const bool ipv6 = afi == AFI_IP6;

	if (afi == AFI_L2VPN)
		return safi == SAFI_EVPN ? POLICY_FAMILY_EVPN : POLICY_FAMILY_END;
	if (afi != AFI_IP && !ipv6)
		return POLICY_FAMILY_END;
	if (safi == SAFI_UNICAST)
		return ipv6 ? POLICY_FAMILY_IPV6_UNICAST : POLICY_FAMILY_IPV4_UNICAST;
	if (safi == SAFI_MULTICAST)
		return ipv6 ? POLICY_FAMILY_IPV6_MULTICAST : POLICY_FAMILY_IPV4_MULTICAST;
	if (safi == SAFI_LABELED_UNICAST)
		return ipv6 ? POLICY_FAMILY_IPV6_LABELED : POLICY_FAMILY_IPV4_LABELED;
	if (safi == SAFI_MPLS_VPN)
		return ipv6 ? POLICY_FAMILY_IPV6_VPN : POLICY_FAMILY_IPV4_VPN;
	if (safi == SAFI_FLOWSPEC)
		return ipv6 ? POLICY_FAMILY_IPV6_FLOWSPEC : POLICY_FAMILY_IPV4_FLOWSPEC;
	if (safi == SAFI_UNREACH)
		return ipv6 ? POLICY_FAMILY_IPV6_UNREACHABILITY : POLICY_FAMILY_IPV4_UNREACHABILITY;
	return POLICY_FAMILY_END;
}

/* The conditions read match, the actions change set. result: NULL for a caller without a use. */
static bool chain_accepts(const struct policy_chain *chain, afi_t afi, safi_t safi,
			  const struct prefix *p, const struct bgp_policy_object *match,
			  struct bgp_policy_object *set, struct policy_result *result)
{
	const struct policy_route route = {
		.family = family_of(afi, safi),
		.prefix = p,
		.match = match,
		.set = set,
		.ops = &bgp_policy_route_ops,
	};

	return policy_chain_apply(chain, &route, result);
}

/* The question about a copy that goes with it. */
static bool chain_decides(const struct policy_chain *chain, afi_t afi, safi_t safi,
			  const struct prefix *p, struct bgp_policy_object *asked)
{
	const bool accept = chain_accepts(chain, afi, safi, p, asked, asked, NULL);

	bgp_policy_object_drop(asked);
	return accept;
}

bool bgp_policy_ask_import(const struct policy_chain *chain, afi_t afi, safi_t safi,
			   struct peer *peer, struct bgp_dest *dest, struct bgp_labels *labels,
			   struct attr *attr, uint32_t *color)
{
	struct bgp_policy_object asked;

	bgp_policy_object_over(&asked, dest, NULL, peer, NULL, attr);
	asked.extra.labels = labels;
	if (!chain_accepts(chain, afi, safi, bgp_dest_get_prefix(dest), &asked, &asked, NULL))
		return false;
	if (color)
		*color = asked.extra.srte_color;
	return true;
}

struct own_as_answer bgp_policy_ask_own_as(const struct policy_chain *chain, afi_t afi,
					   safi_t safi, struct peer *peer, struct bgp_dest *dest,
					   struct bgp_labels *labels,
					   const struct bgp_route_evpn *overlay,
					   const struct attr *attr)
{
	struct bgp_policy_object asked;
	struct bgp_route_evpn *beside;
	bool accept;

	bgp_policy_object_make(&asked, dest, NULL, peer, NULL, attr);
	asked.extra.labels = labels;
	if (overlay) {
		beside = XMALLOC(MTYPE_BGP_EVPN_OVERLAY, sizeof(*beside));
		*beside = *overlay;
		/* a part of its own, for the end of the object to free */
		beside->refcnt = 0;
		bgp_attr_set_evpn_overlay(&asked.attr, beside);
	}
	accept = chain_decides(chain, afi, safi, bgp_dest_get_prefix(dest), &asked);
	return own_as_answer_of(accept, asked.own_as_grant ? &asked.own_as_grant->grant : NULL);
}

bool bgp_policy_ask_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
			   struct peer *to, struct peer *from, struct bgp_dest *dest,
			   const struct bgp_path_info *path, bool decide_only, struct attr *attr)
{
	const struct prefix *p = bgp_dest_get_prefix(dest);
	struct bgp_policy_object asked;

	if (decide_only) {
		bgp_policy_object_make(&asked, dest, path, to, from, attr);
		return chain_decides(chain, afi, safi, p, &asked);
	}
	bgp_policy_object_over(&asked, dest, path, to, from, attr);
	return chain_accepts(chain, afi, safi, p, &asked, &asked, NULL);
}

bool bgp_policy_ask_advertise(const struct policy_chain *chain, afi_t afi, safi_t safi,
			      struct peer *to, struct peer *from, struct bgp_dest *dest,
			      const struct bgp_path_info *path, struct attr *attr)
{
	struct bgp_policy_object match, set;
	bool accept;

	/* the path as it is in the table, and where it goes */
	bgp_policy_object_make(&match, dest, path, path->peer, NULL, path->attr);
	match.sent_to = to;
	bgp_policy_object_over(&set, dest, path, to, from, attr);
	accept = chain_accepts(chain, afi, safi, bgp_dest_get_prefix(dest), &match, &set, NULL);
	bgp_policy_object_drop(&match);
	return accept;
}

bool bgp_policy_ask_shown(const struct policy_chain *chain, afi_t afi, safi_t safi,
			  struct peer *to, const struct prefix *p, struct attr *attr)
{
	struct bgp_policy_object asked;

	bgp_policy_object_over(&asked, NULL, NULL, to, NULL, attr);
	return chain_accepts(chain, afi, safi, p, &asked, &asked, NULL);
}

bool bgp_policy_ask_path(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 struct bgp_dest *dest, const struct bgp_path_info *path)
{
	struct bgp_policy_object asked;

	bgp_policy_object_make(&asked, dest, path, path->peer, NULL, path->attr);
	return chain_decides(chain, afi, safi, bgp_dest_get_prefix(dest), &asked);
}

bool bgp_policy_ask_rib(const struct policy_chain *chain, afi_t afi, safi_t safi,
			const struct bgp_path_info *path, struct attr *told)
{
	struct bgp_policy_object asked;
	bool accept;

	bgp_policy_object_make(&asked, path->net, path, path->peer, path->from, path->attr);
	accept = chain_accepts(chain, afi, safi, bgp_dest_get_prefix(path->net), &asked, &asked,
			       NULL);
	*told = *path->attr;
	bgp_attr_next_hop_copy(told, &asked.attr);
	if (bgp_attr_exists(&asked.attr, BGP_ATTR_MULTI_EXIT_DISC))
		bgp_attr_set_med(told, asked.attr.med);
	told->tag = asked.attr.tag;
	bgp_policy_object_drop(&asked);
	return accept;
}

bool bgp_policy_ask_made(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 const struct bgp *instance, const struct prefix *p, uint8_t type,
			 struct attr *attr, uint32_t *color)
{
	struct bgp_policy_object asked;

	bgp_policy_object_make(&asked, NULL, NULL, instance->peer_self, NULL, attr);
	asked.path.type = type;
	if (!chain_accepts(chain, afi, safi, p, &asked, &asked, NULL)) {
		bgp_policy_object_drop(&asked);
		return false;
	}
	if (color)
		*color = asked.extra.srte_color;
	bgp_policy_object_take(&asked, attr);
	return true;
}

bool bgp_policy_ask_default(const struct policy_chain *chain, afi_t afi, safi_t safi,
			    const struct bgp *instance, struct bgp_dest *dest,
			    const struct bgp_path_info *path, const struct attr *attr,
			    struct attr *made, struct policy_result *result)
{
	struct bgp_policy_object match, set;
	bool accept;

	bgp_policy_object_make(&match, dest, path, path->peer, NULL, path->attr);
	bgp_policy_object_make(&set, NULL, NULL, instance->peer_self, NULL, attr);
	accept = chain_accepts(chain, afi, safi, bgp_dest_get_prefix(dest), &match, &set, result);
	bgp_policy_object_drop(&match);
	if (accept)
		*made = set.attr;
	else
		bgp_policy_object_drop(&set);
	return accept;
}

bool bgp_policy_ask_suppress(const struct policy_chain *chain, afi_t afi, safi_t safi,
			     const struct bgp *instance, const struct bgp_path_info *path)
{
	struct aspath *aspath = aspath_empty(instance->asnotation);
	const struct attr nothing = { .aspath = aspath };
	struct bgp_policy_object asked;
	bool accept;

	bgp_policy_object_make(&asked, path->net, path, instance->peer_self, NULL, &nothing);
	accept = chain_decides(chain, afi, safi, bgp_dest_get_prefix(path->net), &asked);
	/* the reference is given back by this pointer: the policy may replace the copy's */
	aspath_unintern(&aspath);
	return accept;
}

bool bgp_policy_ask_srv6_sid(const struct policy_chain *chain, afi_t afi, safi_t safi,
			     const struct bgp *instance, struct bgp_dest *dest,
			     const struct bgp_path_info *path)
{
	struct bgp_policy_object asked;

	bgp_policy_object_make(&asked, dest, path, instance->peer_self, NULL, path->attr);
	return chain_decides(chain, afi, safi, bgp_dest_get_prefix(dest), &asked);
}

bool bgp_policy_ask_leak(const struct policy_chain *chain, afi_t afi, safi_t safi,
			 struct peer *peer, const struct bgp_path_info *path, struct attr *attr,
			 struct prefix *hop, uint32_t *color)
{
	const struct prefix *p = bgp_dest_get_prefix(path->net);
	struct bgp_policy_object asked;
	struct attr before = {};
	bool accept;

	bgp_attr_next_hop_copy(&before, attr);
	/* not the others: that a neighbor's policy accepts GRE is read at the import */
	UNSET_FLAG(attr->rmap_change_flags, BATTR_RMAP_OF_A_NEXT_HOP);
	bgp_policy_object_over(&asked, path->net, path, peer, NULL, attr);
	accept = chain_accepts(chain, afi, safi, p, &asked, &asked, NULL);
	*color = asked.extra.srte_color;

	memset(hop, 0, sizeof(*hop));
	if (!accept)
		return false;
	bgp_attr_next_hop_given(attr, p->family, hop);
	if (hop->family == AF_UNSPEC)
		bgp_attr_next_hop_copy(attr, &before);
	else
		bgp_attr_next_hop_set(attr, hop, p->family);
	return true;
}

bool bgp_policy_ask_tenant_export(const struct policy_chain *chain, afi_t afi, safi_t safi,
				  const struct bgp *tenant, const struct prefix *p,
				  struct bgp_dest *dest, const struct bgp_path_info *path,
				  const struct attr *attr, struct attr **mapped)
{
	struct bgp_path_info_extra_type5 made = { .from_path = path != NULL };
	struct bgp_policy_object asked;

	bgp_policy_object_make(&asked, dest, path, path ? path->peer : tenant->peer_self, NULL,
			       attr);
	bgp_attr_evpn_disown(&asked.attr);
	if (!path) {
		asked.path.type = ZEBRA_ROUTE_BGP;
		asked.path.sub_type = BGP_ROUTE_STATIC;
	}
	/* to the actions the path is an ip-prefix route */
	asked.evpn.type5 = &made;
	asked.extra.evpn = &asked.evpn;
	RESET_FLAG(asked.attr.rmap_change_flags);
	if (!chain_accepts(chain, afi, safi, p, &asked, &asked, NULL)) {
		bgp_policy_object_drop(&asked);
		return false;
	}
	/* the interned attribute takes over what the policy made */
	*mapped = bgp_attr_intern(&asked.attr);
	return true;
}

bool bgp_policy_answers(const struct policy_chain *chain, enum policy_question question, afi_t afi,
			safi_t safi)
{
	return policy_chain_contains(chain, question, family_of(afi, safi));
}
