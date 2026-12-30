// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of bgpd for the statements of
 * lib/policy_statement.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "policy_prefix_set.h"
#include "policy_value_set.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_attr_evpn.h"
#include "bgpd/bgp_community.h"
#include "bgpd/bgp_ecommunity.h"
#include "bgpd/bgp_evpn_private.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_flowspec_util.h"
#include "bgpd/bgp_lcommunity.h"
#include "bgpd/bgp_membership.h"
#include "bgpd/bgp_memory.h"
#include "bgpd/bgp_mpath.h"
#include "bgpd/bgp_mplsvpn.h"
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_rpki.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_POLICY_VALUE, "BGP policy value");

/* The questions a row answers with yes. */
#define CONDITION (1U << POLICY_ASK_CONDITION)
#define RECEIVER  (1U << POLICY_ASK_RECEIVER)
#define CHANGE	  (1U << POLICY_ASK_CHANGES)
#define RPKI	  (1U << POLICY_ASK_RPKI)

void *bgp_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_BGP_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_BGP_POLICY_VALUE, value);
}

/*
 * What says the next hop of the route: the path in the table until an action
 * of the policy set another one.
 */
static const struct attr *next_hop_attr(const struct bgp_policy_object *obj)
{
	return obj->next_hop_set || !obj->stored ? obj->path.attr : obj->stored;
}

/* An address as the prefix of a host, an IPv4 address in the IPv6 form as IPv4. */
static void address_as_prefix(const struct ipaddr *address, struct prefix *host)
{
	struct ipaddr plain = *address;

	if (IS_IPADDR_V6(&plain) && IS_MAPPED_IPV6(&plain.ipaddr_v6)) {
		ipv4_mapped_ipv6_to_ipv4(&address->ipaddr_v6, &plain.ipaddr_v4);
		SET_IPADDR_V4(&plain);
	}
	memset(host, 0, sizeof(*host));
	host->family = ipaddr_family(&plain);
	host->prefixlen = ipaddr_family(&plain) == AF_INET ? IPV4_MAX_BITLEN : IPV6_MAX_BITLEN;
	if (IS_IPADDR_V4(&plain))
		host->u.prefix4 = plain.ipaddr_v4;
	else
		host->u.prefix6 = plain.ipaddr_v6;
}

/*
 * The next hops of the route, by their own family: a global and a link-local
 * address, or one IPv4 address. A route without a next hop has the address 0
 * of the family of its prefix.
 */
static unsigned int next_hops(const struct prefix *prefix, const struct bgp_policy_object *obj,
			      struct prefix hops[2])
{
	const struct attr *attr = next_hop_attr(obj);
	bool local = (attr->mp_nexthop_len == BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL ||
		      attr->mp_nexthop_len == BGP_ATTR_NHLEN_VPNV6_GLOBAL_AND_LL) &&
		     !IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_local);
	bool global = !IN6_IS_ADDR_UNSPECIFIED(&attr->mp_nexthop_global);
	struct ipaddr hop = {};
	unsigned int count = 0;

	/*
	 * An attribute that this router made has the length of an IPv6 next hop
	 * (bgp_attr_default_set()), also for an IPv4 route.
	 */
	if ((BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr) && (global || local)) ||
	    (prefix->family == AF_INET6 && attr->nexthop.s_addr == INADDR_ANY &&
	     attr->mp_nexthop_global_in.s_addr == INADDR_ANY)) {
		SET_IPADDR_V6(&hop);
		hop.ipaddr_v6 = attr->mp_nexthop_global;
		address_as_prefix(&hop, &hops[count++]);
		if (local) {
			hop.ipaddr_v6 = attr->mp_nexthop_local;
			address_as_prefix(&hop, &hops[count++]);
		}
		return count;
	}

	SET_IPADDR_V4(&hop);
	hop.ipaddr_v4 = attr->mp_nexthop_global_in.s_addr != INADDR_ANY
				? attr->mp_nexthop_global_in
				: attr->nexthop;
	address_as_prefix(&hop, &hops[0]);
	return 1;
}

static bool next_hop_address_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	struct prefix hops[2], asked;
	unsigned int count = next_hops(prefix, object, hops);

	address_as_prefix(value, &asked);
	while (count--)
		if (prefix_same(&hops[count], &asked))
			return true;
	return false;
}

static bool next_hop_prefix_list_holds(const void *value, const struct prefix *prefix,
				       const void *object)
{
	const struct policy_prefix_list *list = value;
	struct prefix hops[2];
	unsigned int count = next_hops(prefix, object, hops);

	while (list->set && count--)
		if (policy_prefix_set_match(list->set, &hops[count], false))
			return true;
	return false;
}

static bool next_hop_blackhole_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return next_hop_attr(object)->nh_type == NEXTHOP_TYPE_BLACKHOLE;
}

const struct policy_condition_type bgp_policy_next_hop_address = {
	.name = "next-hop/address",
	.holds = next_hop_address_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_next_hop_prefix_list = {
	.name = "next-hop/prefix-list",
	.holds = next_hop_prefix_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_next_hop_blackhole = {
	.name = "next-hop/type",
	.holds = next_hop_blackhole_holds,
	.answers = CONDITION,
};

/*
 * An action that sets the next hop begins with the one the route came with, so
 * nothing is left of what an earlier entry set. Returns the attribute.
 */
static struct attr *next_hop_begin(struct bgp_policy_object *obj)
{
	struct attr *attr = obj->path.attr;

	UNSET_FLAG(attr->rmap_change_flags, BATTR_RMAP_OF_A_NEXT_HOP | BATTR_RMAP_LABEL_RECEIVED);
	if (obj->next_hop_set) {
		bgp_attr_next_hop_copy(attr, &obj->came);
	} else {
		obj->came = (struct attr){};
		bgp_attr_next_hop_copy(&obj->came, attr);
	}
	obj->next_hop_set = true;
	return attr;
}

static void next_hop_clear(struct attr *attr)
{
	attr->nexthop.s_addr = INADDR_ANY;
	attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
	memset(&attr->mp_nexthop_global, 0, sizeof(attr->mp_nexthop_global));
	memset(&attr->mp_nexthop_local, 0, sizeof(attr->mp_nexthop_local));
}

/* The address is the one of the session, written into the packet of each neighbor. */
static void next_hop_self(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_object *obj = object;
	struct attr *attr = next_hop_begin(object);

	next_hop_clear(attr);
	/* the family is the session's, for all others the caller has set it */
	if (prefix->family == AF_EVPN && obj->sent_to)
		attr->mp_nexthop_len = bgp_evpn_self_nexthop_afi(obj->sent_to) == AFI_IP6
					       ? BGP_ATTR_NHLEN_IPV6_GLOBAL
					       : BGP_ATTR_NHLEN_IPV4;
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_PEER_ADDRESS);
}

static void next_hop_unchanged(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	struct attr *attr = next_hop_begin(obj);

	obj->next_hop_set = false;
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_UNCHANGED | BATTR_RMAP_LABEL_RECEIVED);
}

static void next_hop_keep_label(const void *value, const struct prefix *prefix, void *object)
{
	struct attr *attr = next_hop_begin(object);
	struct prefix hop;

	address_as_prefix(value, &hop);
	/* an IPv6 route is told an IPv4 next hop in its mapped form, all others as it is */
	bgp_attr_next_hop_set(attr, &hop, prefix->family == AF_INET6 ? AF_INET6 : hop.family);
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_LABEL_RECEIVED);
	if (BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED);
	else
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED);
}

const struct policy_action_type bgp_policy_set_next_hop_self = {
	.name = "next-hop/self",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = next_hop_self,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_next_hop_unchanged = {
	.name = "next-hop/unchanged",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = next_hop_unchanged,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_next_hop_keep_label = {
	.name = "next-hop/override-keep-label",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = next_hop_keep_label,
	.value_free = value_free,
	.answers = CHANGE,
};

static bool is_ip_prefix_route(const struct prefix *prefix)
{
	return prefix->family == AF_EVPN &&
	       prefix->u.prefix_evpn.route_type == BGP_EVPN_IP_PREFIX_ROUTE;
}

/* The gateway IP of an ip-prefix route. False for a route without one. */
static bool gateway_ip_of(const struct prefix *prefix, const struct bgp_policy_object *obj,
			  struct prefix *gateway)
{
	const struct bgp_route_evpn *overlay = bgp_attr_get_evpn_overlay(obj->path.attr);

	if (!is_ip_prefix_route(prefix) || !overlay || overlay->type != OVERLAY_INDEX_GATEWAY_IP ||
	    ipaddr_is_zero(&overlay->gw_ip))
		return false;
	address_as_prefix(&overlay->gw_ip, gateway);
	return true;
}

static bool gateway_ip_address_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	struct prefix gateway, asked;

	address_as_prefix(value, &asked);
	return gateway_ip_of(prefix, object, &gateway) && prefix_same(&gateway, &asked);
}

static bool gateway_ip_prefix_list_holds(const void *value, const struct prefix *prefix,
					 const void *object)
{
	const struct policy_prefix_list *list = value;
	struct prefix gateway;

	return list->set && gateway_ip_of(prefix, object, &gateway) &&
	       policy_prefix_set_match(list->set, &gateway, false);
}

static bool gateway_ip_none_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	struct prefix gateway;

	return is_ip_prefix_route(prefix) && !gateway_ip_of(prefix, object, &gateway);
}

/* Of the prefix of an ip-prefix route, or of the address of a mac-ip route that has one. */
static bool ip_family_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const uint32_t *family = value;
	struct prefix ip;

	return prefix->family == AF_EVPN && evpn_prefix2prefix(prefix, &ip) == 0 &&
	       ip.family == *family;
}

/*
 * The family of an ip-prefix route, AF_UNSPEC for any other. The export of a
 * tenant asks about the prefix as the tenant has it, with a path that says
 * that such a route is made of it.
 */
static int ip_prefix_route_family(const struct prefix *prefix, const struct bgp_policy_object *obj)
{
	if (is_ip_prefix_route(prefix))
		return is_evpn_prefix_ipaddr_v4((const struct prefix_evpn *)prefix) ? AF_INET
										    : AF_INET6;
	if ((prefix->family == AF_INET || prefix->family == AF_INET6) && obj->extra.evpn &&
	    obj->extra.evpn->type5)
		return prefix->family;
	return AF_UNSPEC;
}

/* It takes the router MAC off (bgp_attr_evpn_gateway_set()). router-mac runs behind it. */
static void gateway_ip_set(const void *value, const struct prefix *prefix, void *object)
{
	const struct ipaddr *gateway = value;
	struct bgp_policy_object *obj = object;

	if (ip_prefix_route_family(prefix, obj) == ipaddr_family(gateway))
		bgp_attr_evpn_gateway_set(obj->path.attr, gateway);
}

static void router_mac_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	struct ecommunity *old = bgp_attr_get_ecommunity(obj->path.attr);
	struct ecommunity *made;
	struct ecommunity_val octets;
	struct ethaddr mac = *(const struct ethaddr *)value;

	if (prefix->family != AF_EVPN ||
	    (prefix->u.prefix_evpn.route_type != BGP_EVPN_MAC_IP_ROUTE &&
	     prefix->u.prefix_evpn.route_type != BGP_EVPN_IP_PREFIX_ROUTE))
		return;

	made = old ? ecommunity_dup(old) : ecommunity_new();
	ecommunity_strip(made, ECOMMUNITY_ENCODE_EVPN, ECOMMUNITY_EVPN_SUBTYPE_ROUTERMAC);
	encode_rmac_extcomm(&octets, &mac);
	ecommunity_add_val(made, &octets, true, true);
	bgp_attr_set_ecommunity(obj->path.attr, made);
	/* a part that is not interned belongs to the attribute */
	if (old && !old->refcnt)
		ecommunity_free(&old);
	bgp_attr_set_rmac(obj->path.attr, &mac);
}

const struct policy_condition_type bgp_policy_gateway_ip_address = {
	.name = "evpn/gateway-ip/address",
	.holds = gateway_ip_address_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_gateway_ip_prefix_list = {
	.name = "evpn/gateway-ip/prefix-list",
	.holds = gateway_ip_prefix_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_gateway_ip_none = {
	.name = "evpn/gateway-ip/none",
	.holds = gateway_ip_none_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_ip_family = {
	.name = "evpn/ip-family",
	.holds = ip_family_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_action_type bgp_policy_set_gateway_ip = {
	.name = "evpn/gateway-ip",
	.rank = BGP_POLICY_RANK_GATEWAY_IP,
	.change = gateway_ip_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_router_mac = {
	.name = "evpn/router-mac",
	.rank = BGP_POLICY_RANK_ROUTER_MAC,
	.change = router_mac_set,
	.value_free = value_free,
	.answers = CHANGE,
};

/* The text of one value, as the patterns of an operator read it. */
static void extended_community_text(const void *value, char *buf, size_t len)
{
	struct ecommunity one = {
		.unit_size = ECOMMUNITY_SIZE,
		.size = 1,
		.val = (uint8_t *)value,
	};
	char *text = ecommunity_ecom2str(&one, ECOMMUNITY_FORMAT_DISPLAY, 0);

	strlcpy(buf, text, len);
	ecommunity_strfree(&text);
}

static void community_text(const void *value, char *buf, size_t len)
{
	struct community one = { .size = 1, .val = (uint32_t *)value };

	strlcpy(buf, community_str(&one, false), len);
	XFREE(MTYPE_COMMUNITY_STR, one.str);
}

static void large_community_text(const void *value, char *buf, size_t len)
{
	struct lcommunity one = { .size = 1, .val = (uint8_t *)value };

	strlcpy(buf, lcommunity_str(&one, false), len);
	XFREE(MTYPE_LCOMMUNITY_STR, one.str);
}

/* The count values of a route, each of size octets. */
static bool values_hold(const struct bgp_policy_community_value *asked, const void *values,
			size_t count, uint8_t size, policy_community_text text)
{
	struct policy_community_condition condition = {
		.match = asked->match,
		.min_count = asked->min_count,
		.max_count = asked->max_count,
		.has_max = asked->has_max,
	};

	if (asked->list) {
		condition.values = asked->list->values;
		condition.patterns = asked->list->patterns;
		/* a list without content has no member */
		if (!condition.values && !condition.patterns)
			return false;
	}
	return policy_community_condition_true(&condition, values, count, size, text);
}

static bool community_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct community *com = bgp_attr_get_community(obj->path.attr);

	return values_hold(value, com ? com->val : NULL, com ? com->size : 0,
			   POLICY_COMMUNITY_SIZE, community_text);
}

static bool large_community_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct lcommunity *com = bgp_attr_get_lcommunity(obj->path.attr);

	return values_hold(value, com ? com->val : NULL, com ? com->size : 0,
			   POLICY_LARGE_COMMUNITY_SIZE, large_community_text);
}

static bool extended_community_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct ecommunity *com = bgp_attr_get_ecommunity(obj->path.attr);

	return values_hold(value, com ? com->val : NULL, com ? com->size : 0,
			   POLICY_EXT_COMMUNITY_SIZE, extended_community_text);
}

static unsigned int as_path_length(const struct bgp_policy_object *obj)
{
	return obj->path.attr->aspath ? aspath_count_hops(obj->path.attr->aspath) : 0;
}

static bool as_path_min_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return as_path_length(object) >= *(const uint32_t *)value;
}

static bool as_path_max_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return as_path_length(object) <= *(const uint32_t *)value;
}

const struct policy_condition_type bgp_policy_community = {
	.name = "community",
	.holds = community_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_large_community = {
	.name = "large-community",
	.holds = large_community_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_extended_community = {
	.name = "extended-community",
	.holds = extended_community_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_min_length = {
	.name = "as-path/min-length",
	.holds = as_path_min_length_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_max_length = {
	.name = "as-path/max-length",
	.holds = as_path_max_length_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

/*
 * The IP prefix that the route is about: its own, that of an ip-prefix route,
 * the address of a mac-ip route, the destination of a FlowSpec route or else
 * its source. False for a route that is about none.
 */
static bool ip_prefix_of(const struct prefix *prefix, struct prefix *ip)
{
	struct bgp_pbr_entry_main rules = {};

	switch (prefix->family) {
	case AF_INET:
	case AF_INET6:
		prefix_copy(ip, prefix);
		return true;
	case AF_EVPN:
		return evpn_prefix2prefix(prefix, ip) == 0;
	case AF_FLOWSPEC:
		if (bgp_flowspec_match_rules_fill((uint8_t *)prefix->u.prefix_flowspec.ptr,
						  prefix->u.prefix_flowspec.prefixlen, &rules,
						  family2afi(prefix->u.prefix_flowspec.family)) < 0)
			return false;
		if (CHECK_FLAG(rules.match_bitmask | rules.match_bitmask_iprule,
			       PREFIX_DST_PRESENT))
			prefix_copy(ip, &rules.dst_prefix);
		else if (CHECK_FLAG(rules.match_bitmask | rules.match_bitmask_iprule,
				    PREFIX_SRC_PRESENT))
			prefix_copy(ip, &rules.src_prefix);
		else
			return false;
		return true;
	default:
		return false;
	}
}

static bool ip_prefix_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_prefix_list *list = value;
	struct prefix ip;

	return list->set && ip_prefix_of(prefix, &ip) &&
	       policy_prefix_set_match(list->set, &ip, false);
}

static bool prefix_length_is(const uint32_t *length, const struct prefix *prefix, uint8_t family)
{
	struct prefix ip;

	return ip_prefix_of(prefix, &ip) && ip.family == family && ip.prefixlen == *length;
}

static bool ipv4_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return prefix_length_is(value, prefix, AF_INET);
}

static bool ipv6_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return prefix_length_is(value, prefix, AF_INET6);
}

const struct policy_condition_type bgp_policy_prefix_list = {
	.name = "prefix-list",
	.holds = ip_prefix_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_ipv4_prefix_length = {
	.name = "ipv4-prefix-length",
	.holds = ipv4_prefix_length_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_ipv6_prefix_length = {
	.name = "ipv6-prefix-length",
	.holds = ipv6_prefix_length_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

static void community_change_free(void *value)
{
	struct bgp_policy_community_change *change = value;

	policy_value_set_free(change->values);
	value_free(change);
}

/* The octets of a member that can be written. An open one is no value: NULL. */
static const uint8_t *written_member(const struct policy_value_set *set, uint32_t index)
{
	bool open;
	const uint8_t *octets = policy_value_set_member(set, index, &open);

	return open ? NULL : octets;
}

static bool is_route_target(const uint8_t *octets)
{
	return octets[0] <= ECOMMUNITY_ENCODE_AS4 && octets[1] == ECOMMUNITY_ROUTE_TARGET;
}

static bool writes_route_target(const struct policy_value_set *set)
{
	uint32_t count = set ? policy_value_set_count(set) : 0;
	const uint8_t *octets;

	for (uint32_t i = 0; i < count; i++) {
		octets = written_member(set, i);
		if (octets && is_route_target(octets))
			return true;
	}
	return false;
}

/* An open member takes off every value of its type. */
static bool removes_route_target(const struct policy_value_set *set)
{
	uint32_t count = set ? policy_value_set_count(set) : 0;
	bool open;

	for (uint32_t i = 0; i < count; i++)
		if (is_route_target(policy_value_set_member(set, i, &open)))
			return true;
	return false;
}

/* set and add: whether a route target is among the values, by its octets */
static unsigned int written_answers(const void *value)
{
	const struct bgp_policy_community_change *change = value;

	if (writes_route_target(change->values) ||
	    (change->list && writes_route_target(change->list->values)))
		return 1U << POLICY_ASK_ROUTE_TARGET;
	return 0;
}

/* Any list and any pattern can take one off. */
static unsigned int removed_answers(const void *value)
{
	const struct bgp_policy_community_change *change = value;

	if (change->all || change->list || change->regex_list ||
	    removes_route_target(change->values))
		return 1U << POLICY_ASK_ROUTE_TARGET;
	return 0;
}

/* made becomes the extended communities of the route, and what was read from them is read anew. */
static void extended_communities_put(struct bgp_policy_object *obj, struct ecommunity *made)
{
	struct attr *attr = obj->path.attr;
	struct ecommunity *old = bgp_attr_get_ecommunity(attr);

	if (!made->size)
		ecommunity_free(&made);
	bgp_attr_set_ecommunity(attr, made);
	bgp_attr_ecommunity_changed(attr, old);
	/* a part that is not interned belongs to the attribute */
	if (old && !old->refcnt)
		ecommunity_free(&old);
}

/* An open member is no value, none can be written of it. */
static void values_add(struct ecommunity *made, const struct policy_value_set *set)
{
	uint32_t count = set ? policy_value_set_count(set) : 0;
	struct ecommunity_val value;
	const uint8_t *octets;

	for (uint32_t i = 0; i < count; i++) {
		octets = written_member(set, i);
		if (!octets)
			continue;
		memcpy(value.val, octets, sizeof(value.val));
		ecommunity_add_val(made, &value, false, false);
	}
}

static void extended_communities_write(const struct bgp_policy_community_change *change,
				       struct bgp_policy_object *obj, struct ecommunity *made)
{
	values_add(made, change->values);
	if (change->list)
		values_add(made, change->list->values);
	extended_communities_put(obj, made);
}

static void extended_community_set(const void *value, const struct prefix *prefix, void *object)
{
	extended_communities_write(value, object, ecommunity_new());
}

static void extended_community_add(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	struct ecommunity *old = bgp_attr_get_ecommunity(obj->path.attr);

	extended_communities_write(value, obj, old ? ecommunity_dup(old) : ecommunity_new());
}

static bool is_removed(const struct bgp_policy_community_change *change, const uint8_t *octets)
{
	char text[BUFSIZ];

	if (change->all || policy_value_set_find(change->values, octets) != POLICY_VALUE_NONE)
		return true;
	if (change->list &&
	    policy_value_set_find(change->list->values, octets) != POLICY_VALUE_NONE)
		return true;
	if (!change->regex_list || !change->regex_list->patterns)
		return false;
	extended_community_text(octets, text, sizeof(text));
	return policy_pattern_set_match(change->regex_list->patterns, text);
}

static void extended_community_remove(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	const struct ecommunity *old = bgp_attr_get_ecommunity(obj->path.attr);
	struct ecommunity *made;
	struct ecommunity_val octets;

	if (!old)
		return;
	made = ecommunity_new();
	made->disable_ieee_floating = old->disable_ieee_floating;
	for (uint32_t i = 0; i < old->size; i++) {
		memcpy(octets.val, old->val + i * ECOMMUNITY_SIZE, ECOMMUNITY_SIZE);
		if (!is_removed(value, octets.val))
			ecommunity_add_val(made, &octets, false, false);
	}
	extended_communities_put(obj, made);
}

const struct policy_action_type bgp_policy_set_extended_community = {
	.name = "extended-community/set",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = extended_community_set,
	.value_free = community_change_free,
	.answers = CHANGE,
	.answers_of = written_answers,
};

const struct policy_action_type bgp_policy_remove_extended_community = {
	.name = "extended-community/remove",
	.rank = BGP_POLICY_RANK_COMMUNITY_REMOVE,
	.change = extended_community_remove,
	.value_free = community_change_free,
	.answers = CHANGE,
	.answers_of = removed_answers,
};

const struct policy_action_type bgp_policy_add_extended_community = {
	.name = "extended-community/add",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = extended_community_add,
	.value_free = community_change_free,
	.answers = CHANGE,
	.answers_of = written_answers,
};

static void aigp_metric_set(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_aigp_value *set = value;
	const struct bgp_policy_object *obj = object;
	uint64_t metric = set->metric;

	/* without an IGP metric of the next hop it is the metric of the route */
	if (set->igp)
		metric = bgp_path_igp_entry(&obj->path) ? bgp_path_igp_metric(&obj->path)
							: obj->path.attr->med;
	bgp_attr_set_aigp_metric(obj->path.attr, metric);
}

static void aigp_metric_add(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_object *obj = object;

	/* a route without the attribute has 0 */
	bgp_attr_set_aigp_metric(obj->path.attr,
				 bgp_aigp_metric_add(bgp_attr_get_aigp_metric(obj->path.attr),
						     *(const uint64_t *)value));
}

static void aigp_metric_remove(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_object *obj = object;

	if (bgp_attr_exists(obj->path.attr, BGP_ATTR_AIGP))
		bgp_attr_unset_aigp_metric(obj->path.attr);
}

const struct policy_action_type bgp_policy_set_aigp_metric = {
	.name = "aigp-metric/set",
	.rank = BGP_POLICY_RANK_AIGP_METRIC,
	.change = aigp_metric_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_add_aigp_metric = {
	.name = "aigp-metric/add",
	.rank = BGP_POLICY_RANK_AIGP_METRIC,
	.change = aigp_metric_add,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_remove_aigp_metric = {
	.name = "aigp-metric/remove",
	.rank = BGP_POLICY_RANK_AIGP_METRIC,
	.change = aigp_metric_remove,
	.answers = CHANGE,
};

/* The address of the session with the neighbor, false where there is none. */
static bool neighbor_address(const struct peer *peer, struct prefix *address)
{
	const union sockunion *su = peer && peer->connection ? &peer->connection->su : NULL;

	if (!su || (sockunion_family(su) != AF_INET && sockunion_family(su) != AF_INET6))
		return false;
	return sockunion2hostprefix(su, address);
}

static bool neighbor_has_address(const struct peer *peer, const struct ipaddr *asked)
{
	struct prefix address, host;

	address_as_prefix(asked, &host);
	return neighbor_address(peer, &address) && prefix_same(&address, &host);
}

static bool neighbor_on_interface(const struct peer *peer, const char *name)
{
	return peer && peer->conf_if && strmatch(peer->conf_if, name);
}

static bool neighbor_in_group(const struct peer *peer, const char *name)
{
	const char *group = peer ? peer_group_name(peer) : NULL;

	return group && strmatch(group, name);
}

static bool received_from_address_holds(const void *value, const struct prefix *prefix,
					const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_has_address(obj->received_from, value);
}

static bool received_from_interface_holds(const void *value, const struct prefix *prefix,
					  const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_on_interface(obj->received_from, value);
}

static bool received_from_group_holds(const void *value, const struct prefix *prefix,
				      const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_in_group(obj->received_from, value);
}

static bool received_from_prefix_list_holds(const void *value, const struct prefix *prefix,
					    const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct policy_prefix_list *list = value;
	struct prefix address;

	return list->set && neighbor_address(obj->received_from, &address) &&
	       policy_prefix_set_match(list->set, &address, false);
}

static bool received_from_this_router_holds(const void *value, const struct prefix *prefix,
					    const void *object)
{
	const struct bgp_policy_object *obj = object;

	return obj->received_from && obj->received_from == obj->received_from->bgp->peer_self;
}

static bool sent_to_address_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_has_address(obj->sent_to, value);
}

static bool sent_to_interface_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_on_interface(obj->sent_to, value);
}

static bool sent_to_group_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return neighbor_in_group(obj->sent_to, value);
}

const struct policy_condition_type bgp_policy_received_from_address = {
	.name = "received-from/address",
	.holds = received_from_address_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_received_from_interface = {
	.name = "received-from/interface",
	.holds = received_from_interface_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_received_from_group = {
	.name = "received-from/group",
	.holds = received_from_group_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_received_from_prefix_list = {
	.name = "received-from/prefix-list",
	.holds = received_from_prefix_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_received_from_this_router = {
	.name = "received-from/this-router",
	.holds = received_from_this_router_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_sent_to_address = {
	.name = "sent-to/address",
	.holds = sent_to_address_holds,
	.value_free = value_free,
	.answers = CONDITION | RECEIVER,
};

const struct policy_condition_type bgp_policy_sent_to_interface = {
	.name = "sent-to/interface",
	.holds = sent_to_interface_holds,
	.value_free = value_free,
	.answers = CONDITION | RECEIVER,
};

const struct policy_condition_type bgp_policy_sent_to_group = {
	.name = "sent-to/group",
	.holds = sent_to_group_holds,
	.value_free = value_free,
	.answers = CONDITION | RECEIVER,
};

static void as_path_exclude_free(void *value)
{
	struct bgp_policy_as_path_exclude *exclude = value;

	if (exclude->as_numbers)
		aspath_free(exclude->as_numbers);
	value_free(exclude);
}

/* The AS path of the route to change: its own, or a copy of an interned one. */
static struct aspath *as_path_own(const struct attr *attr)
{
	return attr->aspath->refcnt ? aspath_dup(attr->aspath) : attr->aspath;
}

static void as_path_exclude(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_as_path_exclude *exclude = value;
	struct bgp_policy_object *obj = object;
	struct attr *attr = obj->path.attr;

	if (!attr->aspath)
		return;
	/* each of them frees the path it is given, and a list not there has no entry */
	if (exclude->all)
		attr->aspath = aspath_filter_exclude_all(as_path_own(attr));
	else if (exclude->list)
		attr->aspath = aspath_filter_exclude_acl(as_path_own(attr), exclude->list);
	else if (exclude->as_numbers)
		attr->aspath = aspath_filter_exclude(as_path_own(attr), exclude->as_numbers);
}

static void as_path_replace(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_as_path_replace *replace = value;
	struct bgp_policy_object *obj = object;
	const struct peer *peer = obj->path.peer;
	struct attr *attr = obj->path.attr;
	struct aspath *path;
	as_t with = replace->with;

	if (!attr->aspath)
		return;
	if (!with)
		with = peer->change_local_as ? peer->change_local_as : peer->local_as;
	path = as_path_own(attr);
	/* each of them makes a path and leaves the one it is given */
	if (replace->any)
		attr->aspath = aspath_replace_all_asn(path, with);
	else if (replace->list)
		attr->aspath = aspath_replace_regex_asn(path, replace->list, with);
	else
		attr->aspath = aspath_replace_specific_asn(path, replace->as_number, with);
	aspath_free(path);
}

const struct policy_action_type bgp_policy_exclude_as_path = {
	.name = "as-path/exclude",
	.rank = BGP_POLICY_RANK_AS_PATH_EXCLUDE,
	.change = as_path_exclude,
	.value_free = as_path_exclude_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_replace_as_path = {
	.name = "as-path/replace",
	.rank = BGP_POLICY_RANK_AS_PATH_REPLACE,
	.change = as_path_replace,
	.value_free = value_free,
	.answers = CHANGE,
};

/* Whether a row that has an uint32_t says the number. */
static bool number_is(const void *value, uint32_t number)
{
	return *(const uint32_t *)value == number;
}

static bool metric_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, obj->path.attr->med);
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, obj->path.attr->tag);
}

static bool local_preference_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, obj->path.attr->local_pref);
}

static bool origin_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, obj->path.attr->origin);
}

static bool protocol_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, obj->path.type);
}

/* A leaked route has the instance that it came from. */
static bool source_vrf_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_vrf *vrf = value;
	const struct bgp_policy_object *obj = object;
	const struct bgp *from = obj->extra.vrfleak ? obj->extra.vrfleak->bgp_orig : NULL;

	return from && vrf->linux_name && strmatch(from->name ?: VRF_DEFAULT_NAME, vrf->linux_name);
}

static bool next_hop_interface_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct attr *attr = next_hop_attr(obj);
	const struct interface *ifp;

	if (!attr->nh_ifindex)
		return false;
	ifp = if_lookup_by_name(value, obj->path.peer->bgp->vrf_id);
	return ifp && ifp->ifindex == attr->nh_ifindex;
}

/* A list without content denies. */
static bool as_path_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return as_list_apply((struct as_list *)value, obj->path.attr->aspath) == AS_FILTER_PERMIT;
}

static bool mac_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct policy_value_list *list = value;

	return prefix->family == AF_EVPN &&
	       prefix->u.prefix_evpn.route_type == BGP_EVPN_MAC_IP_ROUTE &&
	       policy_mac_set_has(list->values, &prefix->u.prefix_evpn.macip_addr.mac);
}

/* An alias is a list of one value. */
static bool community_alias_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	const struct policy_value_list *alias = value;
	const struct bgp_policy_object *obj = object;
	const struct community *com = bgp_attr_get_community(obj->path.attr);

	return com && policy_value_set_any(alias->values, com->val, com->size);
}

static bool large_community_alias_holds(const void *value, const struct prefix *prefix,
					const void *object)
{
	const struct policy_value_list *alias = value;
	const struct bgp_policy_object *obj = object;
	const struct lcommunity *com = bgp_attr_get_lcommunity(obj->path.attr);

	return com && policy_value_set_any(alias->values, com->val, com->size);
}

static bool route_type_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const uint32_t *types = value;

	return prefix->family == AF_EVPN &&
	       CHECK_FLAG(*types, 1U << prefix->u.prefix_evpn.route_type);
}

static bool route_distinguisher_holds(const void *value, const struct prefix *prefix,
				      const void *object)
{
	const struct prefix_rd *asked = value;
	const struct bgp_policy_object *obj = object;
	const struct prefix_rd *rd = bgp_dest_rd(obj->path.net);

	return prefix->family == AF_EVPN && rd && !memcmp(rd->val, asked->val, sizeof(rd->val));
}

/* The leaves that name a label field of an EVPN route. The first two are for VXLAN alone. */
enum evpn_field {
	EVPN_L2VNI,
	EVPN_L3VNI,
	EVPN_RT2_LABEL1,
	EVPN_RT2_LABEL2,
	EVPN_RT5_LABEL,
};

static bool is_vxlan(const struct attr *attr)
{
	return attr->encap_tunneltype == BGP_ENCAP_TYPE_VXLAN;
}

/* The place of the field among the labels of the route, -1 for a route without it. */
static int evpn_field_place(enum evpn_field field, const struct prefix *prefix, bool vxlan)
{
	bool mac_ip, ip_prefix;

	if (prefix->family != AF_EVPN)
		return -1;
	mac_ip = prefix->u.prefix_evpn.route_type == BGP_EVPN_MAC_IP_ROUTE;
	ip_prefix = prefix->u.prefix_evpn.route_type == BGP_EVPN_IP_PREFIX_ROUTE;
	switch (field) {
	case EVPN_L2VNI:
		return vxlan && mac_ip ? 0 : -1;
	case EVPN_L3VNI:
		if (vxlan && mac_ip)
			return 1;
		return vxlan && ip_prefix ? 0 : -1;
	case EVPN_RT2_LABEL1:
		return mac_ip ? 0 : -1;
	case EVPN_RT2_LABEL2:
		return mac_ip ? 1 : -1;
	case EVPN_RT5_LABEL:
		return ip_prefix ? 0 : -1;
	}
	return -1;
}

/* The labels of the route as the actions so far left them. */
static uint8_t evpn_labels(const struct bgp_policy_object *obj, mpls_label_t labels[BGP_MAX_LABELS])
{
	uint8_t count = MIN(BGP_PATH_INFO_NUM_LABELS(&obj->path), BGP_MAX_LABELS);

	if (count)
		memcpy(labels, obj->extra.labels->label, count * sizeof(*labels));
	bgp_attr_evpn_labels_apply(obj->path.attr, labels, &count);
	return count;
}

static bool evpn_field_holds(enum evpn_field field, const struct bgp_policy_evpn_label *asked,
			     const struct prefix *prefix, const struct bgp_policy_object *obj)
{
	const bool vxlan = is_vxlan(obj->path.attr);
	int place = evpn_field_place(field, prefix, vxlan);
	mpls_label_t labels[BGP_MAX_LABELS];
	uint8_t count = evpn_labels(obj, labels);

	if (asked->none)
		return place >= 0 && place >= count;
	if (place < 0 || place >= count)
		return false;
	return asked->value == (vxlan ? label2vni(&labels[place]) : decode_label(&labels[place]));
}

/* An ethernet-ad per EVI has it as its label, an inclusive-multicast route in the tunnel. */
static bool l2vni_of_a_segment_or_a_tunnel(uint32_t vni, const struct prefix *prefix,
					   const struct bgp_policy_object *obj)
{
	const struct prefix_evpn *evpn = (const struct prefix_evpn *)prefix;
	const struct attr *attr = obj->path.attr;
	mpls_label_t labels[BGP_MAX_LABELS];

	if (prefix->family != AF_EVPN || !is_vxlan(attr))
		return false;
	if (evpn->prefix.route_type == BGP_EVPN_AD_ROUTE)
		return evpn->prefix.ead_addr.eth_tag != MAX_ET && evpn_labels(obj, labels) &&
		       label2vni(&labels[0]) == vni;
	return evpn->prefix.route_type == BGP_EVPN_IMET_ROUTE &&
	       bgp_attr_exists(attr, BGP_ATTR_PMSI_TUNNEL) && label2vni(&attr->label) == vni;
}

static bool l2vni_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_evpn_label *asked = value;

	return evpn_field_holds(EVPN_L2VNI, asked, prefix, object) ||
	       l2vni_of_a_segment_or_a_tunnel(asked->value, prefix, object);
}

static bool l3vni_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return evpn_field_holds(EVPN_L3VNI, value, prefix, object);
}

static bool rt2_label1_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return evpn_field_holds(EVPN_RT2_LABEL1, value, prefix, object);
}

static bool rt2_label2_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return evpn_field_holds(EVPN_RT2_LABEL2, value, prefix, object);
}

static bool rt5_label_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return evpn_field_holds(EVPN_RT5_LABEL, value, prefix, object);
}

/* The path of a VPN or EVPN table. A route of any other has no such dataplane. */
static bool vpn_dataplane_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const uint32_t *asked = value;
	const struct bgp_policy_object *obj = object;
	const struct attr *attr = obj->path.attr;
	const struct bgp_table *table = obj->path.net ? bgp_dest_table(obj->path.net) : NULL;

	if (table && table->safi == SAFI_EVPN)
		return attr->encap_tunneltype == *asked;
	if (!table || table->safi != SAFI_MPLS_VPN)
		return false;
	if (*asked == BGP_ENCAP_TYPE_MPLS)
		return bgp_mplsvpn_path_uses_valid_mpls_label((struct bgp_path_info *)&obj->path);
	return *asked == BGP_ENCAP_TYPE_SRV6 &&
	       (bgp_attr_get_srv6_l3service(attr) || bgp_attr_get_srv6_vpn(attr));
}

/* Without the module nobody answers, and no state holds. */
static bool rpki_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return number_is(value, bgp_prefix_rpki_state(obj->path.peer, obj->path.attr, prefix));
}

static bool aspa_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_aspa_value *asked = value;
	const struct bgp_policy_object *obj = object;

	return bgp_path_aspa_state(obj->path.peer, obj->path.attr, asked->direction) ==
	       (int)asked->state;
}

/* The state is the last octet (RFC 8097, 2). */
static bool rpki_extended_community_holds(const void *value, const struct prefix *prefix,
					  const void *object)
{
	const struct bgp_policy_object *obj = object;
	const struct ecommunity *com = bgp_attr_get_ecommunity(obj->path.attr);
	const struct ecommunity_val *state;

	state = com ? ecommunity_lookup(com, ECOMMUNITY_ENCODE_OPAQUE_NON_TRANS,
					ECOMMUNITY_ORIGIN_VALIDATION_STATE)
		    : NULL;
	if (!state)
		return false;
	switch (state->val[7]) {
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_VALID:
		return number_is(value, RPKI_VALID);
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_NOTFOUND:
		return number_is(value, RPKI_NOTFOUND);
	case ECOMMUNITY_ORIGIN_VALIDATION_STATE_INVALID:
		return number_is(value, RPKI_INVALID);
	default:
		return false;
	}
}

static void metric_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_subtract(const void *value, const struct prefix *prefix, void *object)
{
}

static void local_preference_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void local_preference_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void local_preference_subtract(const void *value, const struct prefix *prefix, void *object)
{
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
}

/* The path has an extra part that is made for the question. */
static void color_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void weight_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void distance_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void table_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void origin_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void originator_id_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void label_index_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void atomic_aggregate_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void aggregator_set(const void *value, const struct prefix *prefix, void *object)
{
}

/* One tunnel, the last entry that names one decides. */
static void l3vpn_encapsulation_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void l2vni_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void l3vni_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void rt2_label1_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void rt2_label2_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void rt5_label_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void next_hop_addresses(const void *value, const struct prefix *prefix, void *object)
{
}

/* The address of the session with the neighbor that sent the route. */
static void next_hop_peer_address(const void *value, const struct prefix *prefix, void *object)
{
}

/* For the neighbors of the VPN table. What this router does with the route stays. */
static void vpn_export_next_hop(const void *value, const struct prefix *prefix, void *object)
{
}

static void community_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void community_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void community_remove(const void *value, const struct prefix *prefix, void *object)
{
}

static void large_community_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void large_community_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void large_community_remove(const void *value, const struct prefix *prefix, void *object)
{
}

static void as_path_prepend_free(void *value)
{
	struct bgp_policy_as_path_prepend *prepend = value;

	aspath_free(prepend->as_numbers);
	value_free(prepend);
}

static void as_path_prepend(const void *value, const struct prefix *prefix, void *object)
{
}

/*
 * It takes the place of the one that the route has. The AS is this router's
 * towards the neighbor, the packet for another one gets that one's.
 */
static void link_bandwidth_set(const void *value, const struct prefix *prefix, void *object)
{
}

const struct policy_condition_type bgp_policy_protocol = {
	.name = "protocol",
	.holds = protocol_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_source_vrf = {
	.name = "source-vrf",
	.holds = source_vrf_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_next_hop_interface = {
	.name = "next-hop/interface",
	.holds = next_hop_interface_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_metric = {
	.name = "metric",
	.holds = metric_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_tag = {
	.name = "tag",
	.holds = tag_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_local_preference = {
	.name = "local-preference",
	.holds = local_preference_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_origin = {
	.name = "origin",
	.holds = origin_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_list = {
	.name = "as-path/list",
	.holds = as_path_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_mac_list = {
	.name = "mac-list",
	.holds = mac_list_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_community_alias = {
	.name = "community-alias",
	.holds = community_alias_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_large_community_alias = {
	.name = "large-community-alias",
	.holds = large_community_alias_holds,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_route_type = {
	.name = "evpn/route-type",
	.holds = route_type_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_route_distinguisher = {
	.name = "evpn/route-distinguisher",
	.holds = route_distinguisher_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_l2vni = {
	.name = "evpn/l2vni",
	.holds = l2vni_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_l3vni = {
	.name = "evpn/l3vni",
	.holds = l3vni_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_rt2_label1 = {
	.name = "evpn/rt2-mpls-label1",
	.holds = rt2_label1_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_rt2_label2 = {
	.name = "evpn/rt2-mpls-label2",
	.holds = rt2_label2_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_rt5_label = {
	.name = "evpn/rt5-mpls-label",
	.holds = rt5_label_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_vpn_dataplane = {
	.name = "vpn-dataplane",
	.holds = vpn_dataplane_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_rpki = {
	.name = "rpki",
	.holds = rpki_holds,
	.value_free = value_free,
	.answers = CONDITION | RPKI,
};

const struct policy_condition_type bgp_policy_aspa = {
	.name = "aspa",
	.holds = aspa_holds,
	.value_free = value_free,
	.answers = CONDITION | RPKI,
};

const struct policy_condition_type bgp_policy_rpki_extended_community = {
	.name = "rpki-extended-community",
	.holds = rpki_extended_community_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_action_type bgp_policy_set_metric = {
	.name = "metric/set",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = metric_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_add_metric = {
	.name = "metric/add",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = metric_add,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_subtract_metric = {
	.name = "metric/subtract",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = metric_subtract,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_local_preference = {
	.name = "local-preference/set",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = local_preference_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_add_local_preference = {
	.name = "local-preference/add",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = local_preference_add,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_subtract_local_preference = {
	.name = "local-preference/subtract",
	.rank = BGP_POLICY_RANK_METRIC,
	.change = local_preference_subtract,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_tag = {
	.name = "tag",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = tag_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_color = {
	.name = "color",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = color_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_weight = {
	.name = "weight",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = weight_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_distance = {
	.name = "distance",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = distance_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_table = {
	.name = "table",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = table_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_origin = {
	.name = "origin",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = origin_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_originator_id = {
	.name = "originator-id",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = originator_id_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_label_index = {
	.name = "label-index",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = label_index_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_atomic_aggregate = {
	.name = "atomic-aggregate",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = atomic_aggregate_set,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_aggregator = {
	.name = "aggregator",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = aggregator_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_l3vpn_encapsulation = {
	.name = "l3vpn-encapsulation",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = l3vpn_encapsulation_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_l2vni = {
	.name = "evpn/l2vni",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = l2vni_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_l3vni = {
	.name = "evpn/l3vni",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = l3vni_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_rt2_label1 = {
	.name = "evpn/rt2-mpls-label1",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = rt2_label1_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_rt2_label2 = {
	.name = "evpn/rt2-mpls-label2",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = rt2_label2_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_rt5_label = {
	.name = "evpn/rt5-mpls-label",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = rt5_label_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_next_hop = {
	.name = "next-hop",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = next_hop_addresses,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_next_hop_peer_address = {
	.name = "next-hop/peer-address",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = next_hop_peer_address,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_vpn_export_next_hop = {
	.name = "vpn-export-next-hop",
	.rank = BGP_POLICY_RANK_NEXT_HOP,
	.change = vpn_export_next_hop,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_community = {
	.name = "community/set",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = community_set,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_remove_community = {
	.name = "community/remove",
	.rank = BGP_POLICY_RANK_COMMUNITY_REMOVE,
	.change = community_remove,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_add_community = {
	.name = "community/add",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = community_add,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_large_community = {
	.name = "large-community/set",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = large_community_set,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_remove_large_community = {
	.name = "large-community/remove",
	.rank = BGP_POLICY_RANK_COMMUNITY_REMOVE,
	.change = large_community_remove,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_add_large_community = {
	.name = "large-community/add",
	.rank = BGP_POLICY_RANK_COMMUNITY_ADD,
	.change = large_community_add,
	.value_free = community_change_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_prepend_as_path = {
	.name = "as-path/prepend",
	.rank = BGP_POLICY_RANK_AS_PATH_PREPEND,
	.change = as_path_prepend,
	.value_free = as_path_prepend_free,
	.answers = CHANGE,
};

const struct policy_action_type bgp_policy_set_link_bandwidth = {
	.name = "extended-community/link-bandwidth",
	.rank = BGP_POLICY_RANK_LINK_BANDWIDTH,
	.change = link_bandwidth_set,
	.value_free = value_free,
	.answers = CHANGE,
};

const struct policy_condition_type *const bgp_policy_condition_types[] = {
	&bgp_policy_prefix_list,
	&bgp_policy_ipv4_prefix_length,
	&bgp_policy_ipv6_prefix_length,
	&bgp_policy_next_hop_address,
	&bgp_policy_next_hop_prefix_list,
	&bgp_policy_next_hop_blackhole,
	&bgp_policy_gateway_ip_address,
	&bgp_policy_gateway_ip_prefix_list,
	&bgp_policy_gateway_ip_none,
	&bgp_policy_ip_family,
	&bgp_policy_community,
	&bgp_policy_large_community,
	&bgp_policy_extended_community,
	&bgp_policy_as_path_min_length,
	&bgp_policy_as_path_max_length,
	&bgp_policy_received_from_address,
	&bgp_policy_received_from_interface,
	&bgp_policy_received_from_group,
	&bgp_policy_received_from_prefix_list,
	&bgp_policy_received_from_this_router,
	&bgp_policy_sent_to_address,
	&bgp_policy_sent_to_interface,
	&bgp_policy_sent_to_group,
	&bgp_policy_protocol,
	&bgp_policy_source_vrf,
	&bgp_policy_next_hop_interface,
	&bgp_policy_metric,
	&bgp_policy_tag,
	&bgp_policy_local_preference,
	&bgp_policy_origin,
	&bgp_policy_as_path_list,
	&bgp_policy_mac_list,
	&bgp_policy_community_alias,
	&bgp_policy_large_community_alias,
	&bgp_policy_route_type,
	&bgp_policy_route_distinguisher,
	&bgp_policy_l2vni,
	&bgp_policy_l3vni,
	&bgp_policy_rt2_label1,
	&bgp_policy_rt2_label2,
	&bgp_policy_rt5_label,
	&bgp_policy_vpn_dataplane,
	&bgp_policy_rpki,
	&bgp_policy_aspa,
	&bgp_policy_rpki_extended_community,
	NULL,
};

const struct policy_action_type *const bgp_policy_action_types[] = {
	&bgp_policy_exclude_as_path,
	&bgp_policy_replace_as_path,
	&bgp_policy_set_gateway_ip,
	&bgp_policy_set_router_mac,
	&bgp_policy_set_extended_community,
	&bgp_policy_remove_extended_community,
	&bgp_policy_add_extended_community,
	&bgp_policy_set_next_hop_self,
	&bgp_policy_set_next_hop_unchanged,
	&bgp_policy_set_next_hop_keep_label,
	&bgp_policy_set_aigp_metric,
	&bgp_policy_add_aigp_metric,
	&bgp_policy_remove_aigp_metric,
	&bgp_policy_set_metric,
	&bgp_policy_add_metric,
	&bgp_policy_subtract_metric,
	&bgp_policy_set_local_preference,
	&bgp_policy_add_local_preference,
	&bgp_policy_subtract_local_preference,
	&bgp_policy_set_tag,
	&bgp_policy_set_color,
	&bgp_policy_set_weight,
	&bgp_policy_set_distance,
	&bgp_policy_set_table,
	&bgp_policy_set_origin,
	&bgp_policy_set_originator_id,
	&bgp_policy_set_label_index,
	&bgp_policy_set_atomic_aggregate,
	&bgp_policy_set_aggregator,
	&bgp_policy_set_l3vpn_encapsulation,
	&bgp_policy_set_l2vni,
	&bgp_policy_set_l3vni,
	&bgp_policy_set_rt2_label1,
	&bgp_policy_set_rt2_label2,
	&bgp_policy_set_rt5_label,
	&bgp_policy_set_next_hop,
	&bgp_policy_set_next_hop_peer_address,
	&bgp_policy_set_vpn_export_next_hop,
	&bgp_policy_set_community,
	&bgp_policy_remove_community,
	&bgp_policy_add_community,
	&bgp_policy_set_large_community,
	&bgp_policy_remove_large_community,
	&bgp_policy_add_large_community,
	&bgp_policy_prepend_as_path,
	&bgp_policy_set_link_bandwidth,
	NULL,
};
