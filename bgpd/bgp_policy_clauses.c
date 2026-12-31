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
#include "bgpd/bgp_own_as_grant.h"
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
#define TARGET	  (1U << POLICY_ASK_ROUTE_TARGET)
#define UNLIMITED (1U << POLICY_ASK_OWN_AS_UNLIMITED)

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
 * The neighbor of the route, or the instance's own one: with it goes the
 * instance, its AS and its defaults. Every path of a table has one. Without one
 * a condition does not hold and an action changes nothing, as the rules of a
 * route-map have it that look first (match interface).
 */
static struct peer *neighbor_of(const struct bgp_policy_object *obj)
{
	return obj->path.peer;
}

/* The family of the addresses that a route is about. A flowspec rule has that of its packets. */
static uint8_t address_family(const struct prefix *prefix)
{
	return prefix->family == AF_FLOWSPEC ? prefix->u.prefix_flowspec.family : prefix->family;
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
	    (address_family(prefix) == AF_INET6 && attr->nexthop.s_addr == INADDR_ANY &&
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
 * Each word of the next hop begins here, with the one the route came with: what
 * an earlier word left is over, its addresses, their length and what it said of
 * them. Returns the attribute.
 */
static struct attr *next_hop_begin(struct bgp_policy_object *obj)
{
	struct attr *attr = obj->path.attr;

	UNSET_FLAG(attr->rmap_change_flags, BATTR_RMAP_OF_A_NEXT_HOP);
	if (obj->came_known) {
		bgp_attr_next_hop_copy(attr, &obj->came);
	} else {
		obj->came = (struct attr){};
		bgp_attr_next_hop_copy(&obj->came, attr);
	}
	obj->came_known = true;
	obj->next_hop_set = true;
	obj->next_hop_addresses = false;
	return attr;
}

static void next_hop_clear(struct attr *attr)
{
	attr->nexthop.s_addr = INADDR_ANY;
	attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
	memset(&attr->mp_nexthop_global, 0, sizeof(attr->mp_nexthop_global));
	memset(&attr->mp_nexthop_local, 0, sizeof(attr->mp_nexthop_local));
}

/*
 * The next hop is an address that the policy gives, in the form that a route
 * with a prefix of the family has it, and the attribute says so to who reads it
 * behind the policy.
 */
static void next_hop_give(struct attr *attr, const struct prefix *hop, uint8_t family)
{
	bgp_attr_next_hop_set(attr, hop, family);
	if (BGP_ATTR_MP_NEXTHOP_LEN_IP6(attr))
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED);
	else
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED);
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
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_NEXTHOP_UNCHANGED);
}

static void next_hop_keep_label(const void *value, const struct prefix *prefix, void *object)
{
	struct attr *attr = next_hop_begin(object);
	struct prefix hop;

	address_as_prefix(value, &hop);
	/* an IPv6 route is told an IPv4 next hop in its mapped form, all others as it is */
	next_hop_give(attr, &hop, address_family(prefix) == AF_INET6 ? AF_INET6 : hop.family);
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

struct policy_config *bgp_policy_community_list_find(const char *name, bool large, bool exact)
{
	struct policy_config *list =
		policy_config_find(large ? POLICY_LARGE_COMMUNITIES : POLICY_COMMUNITIES, name);

	if (list || exact)
		return list;
	return policy_config_find(large ? POLICY_LARGE_COMMUNITY_PATTERNS
					: POLICY_COMMUNITY_PATTERNS,
				  name);
}

bool bgp_policy_community_list_has(const struct policy_config *list, const struct attr *attr,
				   bool exact)
{
	const bool large = list->obj.kind == POLICY_LARGE_COMMUNITIES ||
			   list->obj.kind == POLICY_LARGE_COMMUNITY_PATTERNS;
	const struct lcommunity *lcom = bgp_attr_get_lcommunity(attr);
	const struct community *com = bgp_attr_get_community(attr);
	const struct bgp_policy_community_value asked = {
		.list = &list->values,
		.match = exact ? POLICY_COMMUNITY_EXACTLY_THESE : POLICY_COMMUNITY_ANY_MEMBER,
	};

	if (large)
		return values_hold(&asked, lcom ? lcom->val : NULL, lcom ? lcom->size : 0,
				   POLICY_LARGE_COMMUNITY_SIZE, large_community_text);
	return values_hold(&asked, com ? com->val : NULL, com ? com->size : 0,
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

static bool as_path_min_without_prepends_holds(const void *value, const struct prefix *prefix,
					       const void *object)
{
	const struct bgp_policy_object *obj = object;

	return aspath_length_without_prepends(obj->path.attr->aspath) >= *(const uint32_t *)value;
}

static bool as_path_max_without_prepends_holds(const void *value, const struct prefix *prefix,
					       const void *object)
{
	const struct bgp_policy_object *obj = object;

	return aspath_length_without_prepends(obj->path.attr->aspath) <= *(const uint32_t *)value;
}

const struct policy_condition_type bgp_policy_as_path_min_length_without_prepends = {
	.name = "as-path/min-length-without-prepends",
	.holds = as_path_min_without_prepends_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_max_length_without_prepends = {
	.name = "as-path/max-length-without-prepends",
	.holds = as_path_max_without_prepends_holds,
	.value_free = value_free,
	.answers = CONDITION,
};

/* The set of the entry itself, or the one that the list has now. */
static const struct policy_number_set *as_numbers_of(const struct bgp_policy_as_numbers *ases)
{
	return ases->list ? ases->list->set : ases->own;
}

static void as_numbers_free(void *value)
{
	struct bgp_policy_as_numbers *ases = value;

	policy_number_set_release(ases->own);
	value_free(ases);
}

static bool as_path_has_at(const void *value, const void *object, enum aspath_place place)
{
	const struct bgp_policy_object *obj = object;

	return aspath_has_at(obj->path.attr->aspath, place, as_numbers_of(value));
}

static bool as_path_neighbor_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	return as_path_has_at(value, object, ASPATH_PLACE_NEIGHBOR);
}

static bool as_path_transit_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	return as_path_has_at(value, object, ASPATH_PLACE_TRANSIT);
}

static bool as_path_origin_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return as_path_has_at(value, object, ASPATH_PLACE_ORIGIN);
}

static bool as_path_anywhere_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	return as_path_has_at(value, object, ASPATH_PLACE_ANYWHERE);
}

static void as_occurrences_free(void *value)
{
	struct bgp_policy_as_occurrences *asked = value;

	policy_number_set_release(asked->ases.own);
	value_free(asked);
}

static bool as_path_occurrences_holds(const void *value, const struct prefix *prefix,
				      const void *object)
{
	const struct bgp_policy_as_occurrences *asked = value;
	const struct bgp_policy_object *obj = object;
	const uint32_t count = aspath_occurrences(obj->path.attr->aspath, asked->counting,
						  as_numbers_of(&asked->ases));

	return count >= asked->min_count && (!asked->has_max || count <= asked->max_count);
}

static bool as_path_as_set_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_object *obj = object;

	return aspath_check_as_sets(obj->path.attr->aspath);
}

const struct policy_condition_type bgp_policy_as_path_neighbor = {
	.name = "as-path/neighbor",
	.holds = as_path_neighbor_holds,
	.value_free = as_numbers_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_transit = {
	.name = "as-path/transit",
	.holds = as_path_transit_holds,
	.value_free = as_numbers_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_origin = {
	.name = "as-path/origin",
	.holds = as_path_origin_holds,
	.value_free = as_numbers_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_anywhere = {
	.name = "as-path/anywhere",
	.holds = as_path_anywhere_holds,
	.value_free = as_numbers_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_occurrences = {
	.name = "as-path/occurrences",
	.holds = as_path_occurrences_holds,
	.value_free = as_occurrences_free,
	.answers = CONDITION,
};

const struct policy_condition_type bgp_policy_as_path_as_set = {
	.name = "as-path/as-set",
	.holds = as_path_as_set_holds,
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

/* set and add: whether a route target is among the values, by its octets */
static unsigned int written_answers(const void *value)
{
	const struct bgp_policy_community_change *change = value;

	if (writes_route_target(change->values) ||
	    (change->list && writes_route_target(change->list->values)))
		return TARGET;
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

static bool is_removed(const struct bgp_policy_community_change *change, const uint8_t *octets,
		       policy_community_text text_of)
{
	char text[BUFSIZ];

	if (change->all || policy_value_set_find(change->values, octets) != POLICY_VALUE_NONE)
		return true;
	if (change->list &&
	    policy_value_set_find(change->list->values, octets) != POLICY_VALUE_NONE)
		return true;
	if (!change->regex_list || !change->regex_list->patterns)
		return false;
	text_of(octets, text, sizeof(text));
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
		if (!is_removed(value, octets.val, extended_community_text))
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
	else if (exclude->as_number_list)
		attr->aspath = aspath_filter_exclude_numbers(as_path_own(attr),
							     exclude->as_number_list->set);
	else if (exclude->as_numbers)
		attr->aspath = aspath_filter_exclude(as_path_own(attr), exclude->as_numbers);
}

static void as_path_replace(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_as_path_replace *replace = value;
	struct bgp_policy_object *obj = object;
	const struct peer *peer = neighbor_of(obj);
	struct attr *attr = obj->path.attr;
	struct aspath *path;
	as_t with = replace->with;

	if (!attr->aspath || (!with && !peer))
		return;
	if (!with)
		with = peer->change_local_as ? peer->change_local_as : peer->local_as;
	path = as_path_own(attr);
	/* each of them makes a path and leaves the one it is given */
	if (replace->any)
		attr->aspath = aspath_replace_all_asn(path, with);
	else if (replace->list)
		attr->aspath = aspath_replace_regex_asn(path, replace->list, with);
	else if (replace->as_number_list)
		attr->aspath = aspath_replace_numbers(path, replace->as_number_list->set, with);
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
	const struct peer *peer = neighbor_of(obj);
	const struct interface *ifp;

	if (!attr->nh_ifindex || !peer)
		return false;
	ifp = if_lookup_by_name(value, peer->bgp->vrf_id);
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
	struct peer *peer = neighbor_of(obj);

	return peer && number_is(value, bgp_prefix_rpki_state(peer, obj->path.attr, prefix));
}

static bool aspa_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct bgp_policy_aspa_value *asked = value;
	const struct bgp_policy_object *obj = object;
	struct peer *peer = neighbor_of(obj);

	return peer &&
	       bgp_path_aspa_state(peer, obj->path.attr, asked->direction) == (int)asked->state;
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

/* The number that an action of a metric or a preference works with. False: there is none. */
static bool number_of(const struct bgp_policy_number *number, struct bgp_policy_object *obj,
		      uint32_t *is)
{
	const struct peer *peer = neighbor_of(obj);

	switch (number->source) {
	case BGP_POLICY_NUMBER_FIXED:
		*is = number->number;
		return true;
	case BGP_POLICY_NUMBER_ROUND_TRIP_TIME:
		*is = peer ? peer->rtt : 0;
		return peer;
	case BGP_POLICY_NUMBER_IGP:
		*is = bgp_path_igp_metric(&obj->path);
		return true;
	case BGP_POLICY_NUMBER_AIGP:
		*is = MIN(bgp_attr_get_aigp_metric(obj->path.attr), UINT32_MAX);
		return true;
	}
	return false;
}

static uint32_t sum_of(uint32_t a, uint32_t b)
{
	return a > UINT32_MAX - b ? UINT32_MAX : a + b;
}

static uint32_t difference_of(uint32_t a, uint32_t b)
{
	return a < b ? 0 : a - b;
}

static uint32_t metric_of(const struct attr *attr)
{
	return bgp_attr_exists(attr, BGP_ATTR_MULTI_EXIT_DISC) ? attr->med : 0;
}

/*
 * A route without the attribute has the preference that this router gives such
 * a one. False: no router is there to give it.
 */
static bool local_preference_of(const struct bgp_policy_object *obj, uint32_t *preference)
{
	const struct attr *attr = obj->path.attr;
	const struct peer *peer = neighbor_of(obj);
	const bool own = attr->local_pref || bgp_attr_exists(attr, BGP_ATTR_LOCAL_PREF);

	if (!own && !peer)
		return false;
	*preference = own ? attr->local_pref : peer->bgp->default_local_pref;
	return true;
}

static void local_preference_put(struct attr *attr, uint32_t preference)
{
	bgp_attr_set(attr, BGP_ATTR_LOCAL_PREF);
	attr->local_pref = preference;
}

static void metric_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number;

	if (number_of(value, obj, &number))
		bgp_attr_set_med(obj->path.attr, number);
}

static void metric_add(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number;

	if (number_of(value, obj, &number))
		bgp_attr_set_med(obj->path.attr, sum_of(metric_of(obj->path.attr), number));
}

static void metric_subtract(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number;

	if (number_of(value, obj, &number))
		bgp_attr_set_med(obj->path.attr, difference_of(metric_of(obj->path.attr), number));
}

static void local_preference_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number;

	if (number_of(value, obj, &number))
		local_preference_put(obj->path.attr, number);
}

static void local_preference_add(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number, preference;

	if (number_of(value, obj, &number) && local_preference_of(obj, &preference))
		local_preference_put(obj->path.attr, sum_of(preference, number));
}

static void local_preference_subtract(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	uint32_t number, preference;

	if (number_of(value, obj, &number) && local_preference_of(obj, &preference))
		local_preference_put(obj->path.attr, difference_of(preference, number));
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->path.attr->tag = *(const uint32_t *)value;
}

/* The path has an extra part that is made for the question. */
static void color_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->extra.srte_color = *(const uint32_t *)value;
}

static void weight_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->path.attr->weight = *(const uint32_t *)value;
}

static void distance_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->path.attr->distance = *(const uint32_t *)value;
}

static void table_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	obj->path.attr->rmap_table_id = *(const uint32_t *)value;
}

static void origin_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	bgp_attr_set(obj->path.attr, BGP_ATTR_ORIGIN);
	obj->path.attr->origin = *(const uint32_t *)value;
}

static void originator_id_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	bgp_attr_set(obj->path.attr, BGP_ATTR_ORIGINATOR_ID);
	obj->path.attr->originator_id = *(const struct in_addr *)value;
}

static void label_index_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	bgp_attr_set(obj->path.attr, BGP_ATTR_PREFIX_SID);
	obj->path.attr->label_index = *(const uint32_t *)value;
}

static void atomic_aggregate_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;

	bgp_attr_set(obj->path.attr, BGP_ATTR_ATOMIC_AGGREGATE);
}

static void aggregator_set(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_aggregator *aggregator = value;
	struct bgp_policy_object *obj = object;

	bgp_attr_set(obj->path.attr, BGP_ATTR_AGGREGATOR);
	obj->path.attr->aggregator_as = aggregator->as_number;
	obj->path.attr->aggregator_addr = aggregator->address;
}

/* One tunnel, the last entry that names one decides. */
static void l3vpn_encapsulation_set(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	struct attr *attr = obj->path.attr;

	UNSET_FLAG(attr->rmap_change_flags,
		   BATTR_RMAP_L3VPN_ACCEPT_GRE | BATTR_RMAP_L3VPN_ACCEPT_GRETAP);
	SET_FLAG(attr->rmap_change_flags, number_is(value, ZEBRA_IF_GRETAP)
						  ? BATTR_RMAP_L3VPN_ACCEPT_GRETAP
						  : BATTR_RMAP_L3VPN_ACCEPT_GRE);
}

/* A route whose type or tunnel has no such field stays as it is. */
static void evpn_field_set(enum evpn_field field, const struct bgp_policy_evpn_label *set,
			   const struct prefix *prefix, struct bgp_policy_object *obj)
{
	struct attr *attr = obj->path.attr;
	const bool vxlan = is_vxlan(attr);
	int place = evpn_field_place(field, prefix, vxlan);
	mpls_label_t label = 0;

	if (place < 0)
		return;
	if (set->none) {
		bgp_attr_set_evpn_label2_none(attr);
		return;
	}
	/* the field has 24 bits, an MPLS label 20 of them: a larger one would become another label */
	if (!vxlan && set->value > MPLS_LABEL_MAX)
		return;
	if (vxlan)
		vni2label(set->value, &label);
	else
		encode_label(set->value, &label);
	bgp_attr_set_evpn_label(attr, place, label);
}

static void l2vni_set(const void *value, const struct prefix *prefix, void *object)
{
	evpn_field_set(EVPN_L2VNI, value, prefix, object);
}

static void l3vni_set(const void *value, const struct prefix *prefix, void *object)
{
	evpn_field_set(EVPN_L3VNI, value, prefix, object);
}

static void rt2_label1_set(const void *value, const struct prefix *prefix, void *object)
{
	evpn_field_set(EVPN_RT2_LABEL1, value, prefix, object);
}

static void rt2_label2_set(const void *value, const struct prefix *prefix, void *object)
{
	evpn_field_set(EVPN_RT2_LABEL2, value, prefix, object);
}

static void rt5_label_set(const void *value, const struct prefix *prefix, void *object)
{
	evpn_field_set(EVPN_RT5_LABEL, value, prefix, object);
}

/* An IPv4 next hop is over, an IPv6 one stays with the link-local address beside it. */
static void next_hop_to_ipv6(struct attr *attr)
{
	if (attr->mp_nexthop_len != BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL) {
		memset(&attr->mp_nexthop_local, 0, sizeof(attr->mp_nexthop_local));
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
	}
	bgp_attr_unset(attr, BGP_ATTR_NEXT_HOP);
	attr->nexthop.s_addr = INADDR_ANY;
	attr->mp_nexthop_global_in.s_addr = INADDR_ANY;
}

/*
 * On a flowspec rule the address of each family has its own field beside the
 * other one. bgp_pbr.c redirects to the one of the family of the rule, so an
 * address of the other family leaves it as it is. An IPv4 address has the length
 * 4 with it, by which bgp_pbr.c takes an IPv6 rule for one without a next hop:
 * none is set there.
 */
static void rule_next_hop_ipv4(struct attr *attr, struct in_addr hop)
{
	bgp_attr_set(attr, BGP_ATTR_NEXT_HOP);
	attr->nexthop = hop;
}

static void rule_next_hop_global(struct attr *attr, const struct in6_addr *hop)
{
	attr->mp_nexthop_global = *hop;
	if (!attr->mp_nexthop_len)
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL;
}

static void rule_next_hop_local(struct attr *attr, const struct in6_addr *hop)
{
	attr->mp_nexthop_local = *hop;
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
}

static void rule_next_hop_addresses(struct attr *attr, bool ipv4,
				    const struct bgp_policy_next_hop_value *set)
{
	if (ipv4) {
		rule_next_hop_ipv4(attr, set->ipv4);
		attr->mp_nexthop_global_in = set->ipv4;
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED);
	}
	if (set->has_ipv6_global) {
		rule_next_hop_global(attr, &set->ipv6_global);
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED);
	}
	if (set->has_ipv6_link_local) {
		rule_next_hop_local(attr, &set->ipv6_link_local);
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_LL_NHOP_CHANGED);
	}
	if (set->ipv6_prefer_global) {
		SET_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED);
	}
}

/*
 * The leaves with an address add up over the entries: one says the global
 * address and a later one the link-local one. An address of the other family
 * ends those before it, as any other word does. An IPv4 address says nothing
 * of IPv6: it takes no preference from its own entry or from one before it.
 */
static void next_hop_addresses(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_next_hop_value *set = value;
	const bool ipv4 = address_family(prefix) == AF_INET && set->has_ipv4;
	const bool ipv6 = !ipv4 && (set->has_ipv6_global || set->has_ipv6_link_local);
	struct bgp_policy_object *obj = object;
	struct attr *attr = obj->path.attr;
	struct prefix hop = { .family = AF_INET, .prefixlen = IPV4_MAX_BITLEN };
	const bool prefer_global = !ipv4 && (set->ipv6_prefer_global ||
					     (obj->next_hop_addresses &&
					      CHECK_FLAG(attr->rmap_change_flags,
							 BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED)));

	/* an IPv4 address alone says nothing about an IPv6 route */
	if (!ipv4 && !ipv6 && !set->ipv6_prefer_global)
		return;
	if (prefix->family == AF_FLOWSPEC) {
		if (!obj->next_hop_addresses)
			next_hop_begin(obj);
		obj->next_hop_addresses = true;
		rule_next_hop_addresses(attr, ipv4, set);
		return;
	}
	if (!obj->next_hop_addresses || ipv4 ||
	    (ipv6 && CHECK_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV4_NHOP_CHANGED)))
		next_hop_begin(obj);
	obj->next_hop_addresses = true;

	if (ipv4) {
		hop.u.prefix4 = set->ipv4;
		next_hop_give(attr, &hop, AF_INET);
	} else if (ipv6) {
		next_hop_to_ipv6(attr);
	}
	if (ipv6 && set->has_ipv6_global) {
		attr->mp_nexthop_global = set->ipv6_global;
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_GLOBAL_NHOP_CHANGED);
	}
	if (ipv6 && set->has_ipv6_link_local) {
		attr->mp_nexthop_local = set->ipv6_link_local;
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_LL_NHOP_CHANGED);
	}
	if (prefer_global) {
		SET_FLAG(attr->nh_flags, BGP_ATTR_NH_MP_PREFER_GLOBAL);
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_PREFER_GLOBAL_CHANGED);
	}
}

/* The address of the session with the neighbor that sent the route. */
static void next_hop_peer_address(const void *value, const struct prefix *prefix, void *object)
{
	struct bgp_policy_object *obj = object;
	const struct peer *peer = obj->received_from;
	const struct peer_connection *connection = peer ? peer->connection : NULL;
	const union sockunion *remote = connection ? connection->su_remote : NULL;
	struct prefix hop = {};
	struct attr *attr;

	/* no IPv6 route is reached over an IPv4 address */
	if (!remote || (sockunion_family(remote) == AF_INET && address_family(prefix) == AF_INET6))
		return;
	if (prefix->family == AF_FLOWSPEC) {
		attr = next_hop_begin(obj);
		if (sockunion_family(remote) == AF_INET)
			rule_next_hop_ipv4(attr, remote->sin.sin_addr);
		else if (IN6_IS_ADDR_LINKLOCAL(&remote->sin6.sin6_addr))
			rule_next_hop_local(attr, &remote->sin6.sin6_addr);
		else
			rule_next_hop_global(attr, &remote->sin6.sin6_addr);
		return;
	}
	attr = next_hop_begin(obj);
	if (sockunion_family(remote) == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&remote->sin6.sin6_addr)) {
		next_hop_to_ipv6(attr);
		attr->mp_nexthop_local = remote->sin6.sin6_addr;
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV6_GLOBAL_AND_LL;
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_IPV6_LL_NHOP_CHANGED);
		return;
	}
	sockunion2hostprefix(remote, &hop);
	next_hop_give(attr, &hop, hop.family);
}

/* For the neighbors of the VPN table. What this router does with the route stays. */
static void vpn_export_next_hop(const void *value, const struct prefix *prefix, void *object)
{
	const struct ipaddr *hop = value;
	struct bgp_policy_object *obj = object;
	struct attr *attr = next_hop_begin(obj);

	obj->next_hop_set = false;
	if (IS_IPADDR_V4(hop)) {
		attr->mp_nexthop_global_in = hop->ipaddr_v4;
		attr->mp_nexthop_len = BGP_ATTR_NHLEN_IPV4;
		SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_VPNV4_NHOP_CHANGED);
		return;
	}
	attr->mp_nexthop_global = hop->ipaddr_v6;
	attr->mp_nexthop_len = BGP_ATTR_NHLEN_VPNV6_GLOBAL;
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_VPNV6_GLOBAL_NHOP_CHANGED);
}

/* The values of one kind of communities that an action makes of those of a route. */
struct community_values {
	uint8_t size;
	policy_community_text text;
	size_t count;
	/* an array of the kind's own type */
	void *octets;
};

/* old: those that stay or are removed from. room for all that the change names as well */
static void community_values_begin(struct community_values *made,
				   const struct bgp_policy_community_change *change, size_t old)
{
	if (change->values)
		old += policy_value_set_count(change->values);
	if (change->list && change->list->values)
		old += policy_value_set_count(change->list->values);
	made->octets = XCALLOC(MTYPE_TMP, (old + 1) * made->size);
}

static void community_values_add(struct community_values *made, const void *octets, size_t count)
{
	if (count)
		memcpy((uint8_t *)made->octets + made->count * made->size, octets,
		       count * made->size);
	made->count += count;
}

static void community_values_add_set(struct community_values *made,
				     const struct policy_value_set *set)
{
	uint32_t count = set ? policy_value_set_count(set) : 0;
	const uint8_t *octets;
	bool open;

	for (uint32_t i = 0; i < count; i++) {
		octets = policy_value_set_member(set, i, &open);
		community_values_add(made, octets, 1);
	}
}

/* set (old is NULL), and add */
static void community_values_write(struct community_values *made,
				   const struct bgp_policy_community_change *change,
				   const void *old, size_t count)
{
	community_values_begin(made, change, count);
	community_values_add(made, old, count);
	community_values_add_set(made, change->values);
	if (change->list)
		community_values_add_set(made, change->list->values);
}

static void community_values_remove(struct community_values *made,
				    const struct bgp_policy_community_change *change,
				    const void *old, size_t count)
{
	const uint8_t *octets = old;

	community_values_begin(made, change, count);
	for (size_t i = 0; i < count; i++, octets += made->size)
		if (!is_removed(change, octets, made->text))
			community_values_add(made, octets, 1);
}

/* They become the attribute, each value once and in order. */
static void communities_put(struct attr *attr, struct community_values *made)
{
	struct community *old = bgp_attr_get_community(attr);
	struct community all = { .size = made->count, .val = made->octets };

	bgp_attr_set_community(attr, made->count ? community_uniq_sort(&all) : NULL);
	if (old && !old->refcnt)
		community_free(&old);
	XFREE(MTYPE_TMP, made->octets);
}

static void large_communities_put(struct attr *attr, struct community_values *made)
{
	struct lcommunity *old = bgp_attr_get_lcommunity(attr);
	struct lcommunity all = { .size = made->count, .val = made->octets };

	bgp_attr_set_lcommunity(attr, made->count ? lcommunity_uniq_sort(&all) : NULL);
	if (old && !old->refcnt)
		lcommunity_free(&old);
	XFREE(MTYPE_TMP, made->octets);
}

static void community_set(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_COMMUNITY_SIZE };
	struct bgp_policy_object *obj = object;

	community_values_write(&made, value, NULL, 0);
	communities_put(obj->path.attr, &made);
}

static void community_add(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_COMMUNITY_SIZE };
	struct bgp_policy_object *obj = object;
	const struct community *old = bgp_attr_get_community(obj->path.attr);

	community_values_write(&made, value, old ? old->val : NULL, old ? old->size : 0);
	communities_put(obj->path.attr, &made);
}

static void community_remove(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_COMMUNITY_SIZE, .text = community_text };
	struct bgp_policy_object *obj = object;
	const struct community *old = bgp_attr_get_community(obj->path.attr);

	if (!old)
		return;
	community_values_remove(&made, value, old->val, old->size);
	communities_put(obj->path.attr, &made);
}

static void large_community_set(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_LARGE_COMMUNITY_SIZE };
	struct bgp_policy_object *obj = object;

	community_values_write(&made, value, NULL, 0);
	large_communities_put(obj->path.attr, &made);
}

static void large_community_add(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_LARGE_COMMUNITY_SIZE };
	struct bgp_policy_object *obj = object;
	const struct lcommunity *old = bgp_attr_get_lcommunity(obj->path.attr);

	community_values_write(&made, value, old ? old->val : NULL, old ? old->size : 0);
	large_communities_put(obj->path.attr, &made);
}

static void large_community_remove(const void *value, const struct prefix *prefix, void *object)
{
	struct community_values made = { .size = POLICY_LARGE_COMMUNITY_SIZE,
					 .text = large_community_text };
	struct bgp_policy_object *obj = object;
	const struct lcommunity *old = bgp_attr_get_lcommunity(obj->path.attr);

	if (!old)
		return;
	community_values_remove(&made, value, old->val, old->size);
	large_communities_put(obj->path.attr, &made);
}

static void as_path_prepend_free(void *value)
{
	struct bgp_policy_as_path_prepend *prepend = value;

	aspath_free(prepend->as_numbers);
	value_free(prepend);
}

static void as_path_prepend(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_as_path_prepend *prepend = value;
	struct bgp_policy_object *obj = object;
	struct attr *attr = obj->path.attr;
	as_t last;

	if (!attr->aspath)
		return;
	attr->aspath = as_path_own(attr);
	if (prepend->as_numbers) {
		attr->aspath = aspath_prepend(prepend->as_numbers, attr->aspath);
		return;
	}
	/* an empty path has none */
	last = aspath_leftmost(attr->aspath);
	if (last)
		attr->aspath = aspath_add_seq_n(attr->aspath, last, prepend->last_as);
}

/* In octets for each second. 0: the route is not the best one, or nothing is known. */
static uint64_t link_bandwidth_of(const struct bgp_policy_link_bandwidth *set,
				  struct bgp_policy_object *obj)
{
	const uint64_t megabit = 1000 * 1000 / 8;

	if (set->type == BGP_POLICY_BANDWIDTH_VALUE)
		return set->bandwidth * megabit;
	if (!bgp_path_is_selected(&obj->path))
		return 0;
	if (set->type == BGP_POLICY_BANDWIDTH_CUMULATIVE)
		return bgp_path_info_mpath_cumbw(obj->path.net);
	return neighbor_of(obj)->bgp->lb_ref_bw * megabit *
	       bgp_path_info_mpath_count(obj->path.net);
}

/*
 * It takes the place of the one that the route has. The AS is this router's
 * towards the neighbor, the packet for another one gets that one's.
 */
static void link_bandwidth_set(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_link_bandwidth *set = value;
	struct bgp_policy_object *obj = object;
	struct peer *peer = neighbor_of(obj);
	const bool no_ieee = peer &&
			     CHECK_FLAG(peer->flags, PEER_FLAG_DISABLE_LINK_BW_ENCODING_IEEE);
	const bool extended = peer && CHECK_FLAG(peer->flags, PEER_FLAG_EXTENDED_LINK_BANDWIDTH);
	const as_t as = peer ? bgp_local_as_for_peer(peer) : 0;
	const uint64_t bandwidth = peer ? link_bandwidth_of(set, obj) : 0;
	struct attr *attr = obj->path.attr;
	struct ecommunity *old, *made;
	struct ecommunity_val_ipv6 wide;
	struct ecommunity_val octets;

	if (!bandwidth)
		return;
	old = extended ? bgp_attr_get_ipv6_ecommunity(attr) : bgp_attr_get_ecommunity(attr);
	made = old ? ecommunity_dup(old) : ecommunity_new();
	if (extended) {
		made->unit_size = IPV6_ECOMMUNITY_SIZE;
		encode_lb_extended_extcomm(as, bandwidth, set->non_transitive, &wide);
		ecommunity_add_val_ipv6(made, &wide, true, true);
		bgp_attr_set_ipv6_ecommunity(attr, made);
	} else {
		made->disable_ieee_floating = no_ieee;
		encode_lb_extcomm(as > BGP_AS_MAX ? BGP_AS_TRANS : as, bandwidth,
				  set->non_transitive, &octets, no_ieee);
		ecommunity_add_val(made, &octets, true, true);
		bgp_attr_set_ecommunity(attr, made);
	}
	if (old && !old->refcnt)
		ecommunity_free(&old);
	SET_FLAG(attr->rmap_change_flags, BATTR_RMAP_LINK_BW_SET);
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

static void own_as_allow(const void *value, const struct prefix *prefix, void *object)
{
	const struct bgp_policy_own_as *own_as = value;
	struct bgp_policy_object *obj = object;

	obj->own_as_grant = own_as->grant;
}

/* The paths that have the one before keep it. */
static void own_as_lists_changed(void *value)
{
	struct bgp_policy_own_as *own_as = value;
	struct bgp_own_as_grant *before = own_as->grant;

	if (!own_as->list || own_as->list->set == before->ases)
		return;
	own_as->grant = bgp_own_as_grant_new(&before->grant.allowance, &before->by,
					     own_as->list->set);
	bgp_own_as_grant_release(before);
}

static unsigned int own_as_answers(const void *value)
{
	const struct bgp_policy_own_as *own_as = value;

	return own_as->grant->grant.allowance.kind == OWN_AS_UNLIMITED ? UNLIMITED : 0;
}

static void own_as_free(void *value)
{
	struct bgp_policy_own_as *own_as = value;

	bgp_own_as_grant_release(own_as->grant);
	value_free(own_as);
}

const struct policy_action_type bgp_policy_allow_own_as = {
	.name = "allow-own-as",
	.rank = BGP_POLICY_RANK_OTHER,
	.change = own_as_allow,
	.value_free = own_as_free,
	.answers = CHANGE,
	.answers_of = own_as_answers,
	.lists_changed = own_as_lists_changed,
};

const struct policy_action_type bgp_policy_set_link_bandwidth = {
	.name = "extended-community/link-bandwidth",
	.rank = BGP_POLICY_RANK_LINK_BANDWIDTH,
	.change = link_bandwidth_set,
	.value_free = value_free,
	.answers = CHANGE,
};
