// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows of bgpd for the policies of the configuration: for each condition
 * and action of bgp_policy_clauses.h the function that makes its value from the
 * tree, and the AS path lists.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "ipaddr.h"
#include "vxlan.h"

#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_render.h"
#include "bgpd/bgp_rd.h"

static uint32_t number_of(const char *text)
{
	return strtoul(text, NULL, 10);
}

/* The number of the leaf of the name below node, 0 for none. */
static uint32_t leaf_number(const struct lyd_node *node, const char *name)
{
	const char *text = policy_render_leaf(node, name);

	return text ? number_of(text) : 0;
}

/* The number that stands for the word of a leaf. */
struct word {
	const char *word;
	uint32_t number;
};

static bool word_find(const struct word *words, const char *text, uint32_t *number)
{
	for (; words->word; words++) {
		if (!strmatch(words->word, text))
			continue;
		*number = words->number;
		return true;
	}
	return false;
}

static bool make_word(struct policy_render *render, const struct lyd_node *node,
		      const struct word *words, void **value)
{
	uint32_t number;

	if (!word_find(words, lyd_get_value(node), &number))
		return false;
	*value = policy_render_value(render, sizeof(number));
	*(uint32_t *)*value = number;
	return true;
}

static bool make_origin(struct policy_render *render, const struct lyd_node *node, void **value)
{
	static const struct word words[] = { { "igp", BGP_ORIGIN_IGP },
					     { "egp", BGP_ORIGIN_EGP },
					     { "incomplete", BGP_ORIGIN_INCOMPLETE },
					     {} };

	return make_word(render, node, words, value);
}

static bool make_ip_family(struct policy_render *render, const struct lyd_node *node, void **value)
{
	static const struct word words[] = { { "ipv4", AF_INET }, { "ipv6", AF_INET6 }, {} };

	return make_word(render, node, words, value);
}

static bool make_vpn_dataplane(struct policy_render *render, const struct lyd_node *node,
			       void **value)
{
	static const struct word words[] = { { "mpls", BGP_ENCAP_TYPE_MPLS },
					     { "srv6", BGP_ENCAP_TYPE_SRV6 },
					     { "vxlan", BGP_ENCAP_TYPE_VXLAN },
					     {} };

	return make_word(render, node, words, value);
}

static bool make_encapsulation(struct policy_render *render, const struct lyd_node *node,
			       void **value)
{
	static const struct word words[] = { { "gre", ZEBRA_IF_GRE },
					     { "gretap", ZEBRA_IF_GRETAP },
					     {} };

	return make_word(render, node, words, value);
}

static bool make_rpki_ext_community(struct policy_render *render, const struct lyd_node *node,
				    void **value)
{
	static const struct word words[] = { { "valid", RPKI_VALID },
					     { "invalid", RPKI_INVALID },
					     { "notfound", RPKI_NOTFOUND },
					     {} };

	return make_word(render, node, words, value);
}

static bool make_rpki(struct policy_render *render, const struct lyd_node *node, void **value)
{
	if (!hook_have_hooks(bgp_rpki_prefix_status)) {
		policy_render_cannot(render, node, "needs the module rpki");
		return false;
	}
	return make_rpki_ext_community(render, node, value);
}

static bool make_aspa(struct policy_render *render, const struct lyd_node *node, void **value)
{
	static const struct word states[] = { { "valid", ASPA_VALID },
					      { "invalid", ASPA_INVALID },
					      { "unknown", ASPA_UNKNOWN },
					      {} };
	struct bgp_policy_aspa_value *aspa;
	uint32_t state;

	if (!hook_have_hooks(bgp_aspa_path_status)) {
		policy_render_cannot(render, node, "needs the module rpki");
		return false;
	}
	if (!word_find(states, policy_render_leaf(node, "state"), &state))
		return false;
	aspa = policy_render_value(render, sizeof(*aspa));
	aspa->state = state;
	aspa->direction = strmatch(policy_render_leaf(node, "direction"), "upstream")
				  ? BGP_ASPA_UPSTREAM
				  : BGP_ASPA_DOWNSTREAM;
	*value = aspa;
	return true;
}

/* The leaf-list as a mask, its first instance is node. */
static bool make_route_type(struct policy_render *render, const struct lyd_node *node, void **value)
{
	static const struct word words[] = { { "ethernet-ad", BGP_EVPN_AD_ROUTE },
					     { "mac-ip", BGP_EVPN_MAC_IP_ROUTE },
					     { "inclusive-multicast", BGP_EVPN_IMET_ROUTE },
					     { "ethernet-segment", BGP_EVPN_ES_ROUTE },
					     { "ip-prefix", BGP_EVPN_IP_PREFIX_ROUTE },
					     {} };
	const struct lyd_node *one;
	uint32_t mask = 0, type;

	LY_LIST_FOR (node, one) {
		if (one->schema != node->schema)
			continue;
		if (!word_find(words, lyd_get_value(one), &type))
			return false;
		mask |= 1U << type;
	}
	*value = policy_render_value(render, sizeof(mask));
	*(uint32_t *)*value = mask;
	return true;
}

static bool make_route_distinguisher(struct policy_render *render, const struct lyd_node *node,
				     void **value)
{
	const struct lyd_node *as2 = policy_render_child(node, "as2");
	const struct lyd_node *as4 = policy_render_child(node, "as4");
	const struct lyd_node *form = as2 ?: as4 ?: policy_render_child(node, "ipv4");
	const uint16_t type = htons(as2 ? RD_TYPE_AS : as4 ? RD_TYPE_AS4 : RD_TYPE_IP);
	struct prefix_rd *rd;
	struct in_addr address;
	uint32_t assigned, administrator;

	if (!form)
		return false;
	rd = policy_render_value(render, sizeof(*rd));
	rd->family = AF_UNSPEC;
	rd->prefixlen = 64;
	assigned = leaf_number(form, "assigned-number");
	administrator = leaf_number(form, "administrator");
	if (form != as2 && form != as4) {
		(void)inet_pton(AF_INET, policy_render_leaf(form, "administrator"), &address);
		administrator = ntohl(address.s_addr);
	}
	memcpy(rd->val, &type, sizeof(type));
	/* two octets and four, or four and two */
	if (as2) {
		rd->val[2] = administrator >> 8;
		rd->val[3] = administrator;
		assigned = htonl(assigned);
		memcpy(rd->val + 4, &assigned, sizeof(assigned));
	} else {
		administrator = htonl(administrator);
		memcpy(rd->val + 2, &administrator, sizeof(administrator));
		rd->val[6] = assigned >> 8;
		rd->val[7] = assigned;
	}
	*value = rd;
	return true;
}

/* A VNI or a label, or none. */
static bool make_label(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const char *text = lyd_get_value(node);
	struct bgp_policy_evpn_label *label = policy_render_value(render, sizeof(*label));

	label->none = strmatch(text, "none");
	if (!label->none)
		label->value = number_of(text);
	*value = label;
	return true;
}

/* metric, local-preference: a number, or the word for where it comes from */
static bool make_number(struct policy_render *render, const struct lyd_node *node, void **value)
{
	static const struct word words[] = { { "round-trip-time",
					       BGP_POLICY_NUMBER_ROUND_TRIP_TIME },
					     { "igp", BGP_POLICY_NUMBER_IGP },
					     { "aigp", BGP_POLICY_NUMBER_AIGP },
					     {} };
	const char *text = lyd_get_value(node);
	struct bgp_policy_number *number;
	uint32_t source = BGP_POLICY_NUMBER_FIXED;

	if (!isdigit((unsigned char)*text) && !word_find(words, text, &source))
		return false;
	number = policy_render_value(render, sizeof(*number));
	number->source = source;
	if (source == BGP_POLICY_NUMBER_FIXED)
		number->number = number_of(text);
	*value = number;
	return true;
}

static bool make_uint64(struct policy_render *render, const struct lyd_node *node, void **value)
{
	*value = policy_render_value(render, sizeof(uint64_t));
	*(uint64_t *)*value = strtoull(lyd_get_value(node), NULL, 10);
	return true;
}

static bool make_aigp_metric(struct policy_render *render, const struct lyd_node *node,
			     void **value)
{
	const char *text = lyd_get_value(node);
	struct bgp_policy_aigp_value *metric = policy_render_value(render, sizeof(*metric));

	metric->igp = strmatch(text, "igp");
	if (!metric->igp)
		metric->metric = strtoull(text, NULL, 10);
	*value = metric;
	return true;
}

static bool make_mac(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct ethaddr mac;

	if (!prefix_str2mac(lyd_get_value(node), &mac))
		return false;
	*value = policy_render_value(render, sizeof(mac));
	*(struct ethaddr *)*value = mac;
	return true;
}

static bool make_ipv4(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct in_addr address;

	if (inet_pton(AF_INET, lyd_get_value(node), &address) != 1)
		return false;
	*value = policy_render_value(render, sizeof(address));
	*(struct in_addr *)*value = address;
	return true;
}

static bool make_aggregator(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct bgp_policy_aggregator *aggregator = policy_render_value(render, sizeof(*aggregator));

	aggregator->as_number = leaf_number(node, "as-number");
	(void)inet_pton(AF_INET, policy_render_leaf(node, "address"), &aggregator->address);
	*value = aggregator;
	return true;
}

static bool make_next_hop(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const char *ipv4 = policy_render_leaf(node, "ipv4-address");
	const char *ipv6_global = policy_render_leaf(node, "ipv6-global");
	const char *ipv6_link_local = policy_render_leaf(node, "ipv6-link-local");
	struct bgp_policy_next_hop_value *next_hop = policy_render_value(render, sizeof(*next_hop));

	next_hop->has_ipv4 = ipv4 && inet_pton(AF_INET, ipv4, &next_hop->ipv4) == 1;
	next_hop->has_ipv6_global = ipv6_global &&
				    inet_pton(AF_INET6, ipv6_global, &next_hop->ipv6_global) == 1;
	next_hop->has_ipv6_link_local = ipv6_link_local &&
					inet_pton(AF_INET6, ipv6_link_local,
						  &next_hop->ipv6_link_local) == 1;
	next_hop->ipv6_prefer_global = policy_render_child(node, "ipv6-prefer-global");
	*value = next_hop;
	return true;
}

static bool make_link_bandwidth(struct policy_render *render, const struct lyd_node *node,
				void **value)
{
	static const struct word types[] = { { "value", BGP_POLICY_BANDWIDTH_VALUE },
					     { "cumulative", BGP_POLICY_BANDWIDTH_CUMULATIVE },
					     { "number-of-multipaths",
					       BGP_POLICY_BANDWIDTH_MULTIPATHS },
					     {} };
	struct bgp_policy_link_bandwidth *set;
	const char *text = policy_render_leaf(node, "type");
	uint32_t type;

	if (!text || !word_find(types, text, &type))
		return false;
	set = policy_render_value(render, sizeof(*set));
	set->type = type;
	set->bandwidth = leaf_number(node, "bandwidth");
	set->non_transitive = policy_render_child(node, "non-transitive");
	*value = set;
	return true;
}

/* ---- communities ---- */

/* The thing of the list that the leaf names, NULL for a leaf that is not there. */
static const struct policy_value_list *list_named(struct policy_render *render,
						  const struct lyd_node *node, const char *leaf,
						  enum policy_kind kind)
{
	const char *name = policy_render_leaf(node, leaf);

	return name ? &policy_render_name(render, kind, name)->values : NULL;
}

/* values: the kind of the lists, patterns: that of the lists of expressions */
static bool make_condition(struct policy_render *render, const struct lyd_node *node,
			   enum policy_kind values, enum policy_kind patterns, void **value)
{
	static const struct word words[] = { { "any-member", POLICY_COMMUNITY_ANY_MEMBER },
					     { "all-members", POLICY_COMMUNITY_ALL_MEMBERS },
					     { "exactly-these", POLICY_COMMUNITY_EXACTLY_THESE },
					     { "all-patterns", POLICY_COMMUNITY_ALL_PATTERNS },
					     {} };
	const char *match = policy_render_leaf(node, "match");
	struct bgp_policy_community_value *made;
	uint32_t how = POLICY_COMMUNITY_ANY_MEMBER;

	if (match && !word_find(words, match, &how))
		return false;
	made = policy_render_value(render, sizeof(*made));
	made->match = how;
	made->list = list_named(render, node, "list", values);
	if (!made->list)
		made->list = list_named(render, node, "regex-list", patterns);
	made->min_count = leaf_number(node, "min-count");
	made->max_count = leaf_number(node, "max-count");
	made->has_max = policy_render_leaf(node, "max-count");
	*value = made;
	return true;
}

static bool make_community(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return make_condition(render, node, POLICY_COMMUNITIES, POLICY_COMMUNITY_PATTERNS, value);
}

static bool make_large_community(struct policy_render *render, const struct lyd_node *node,
				 void **value)
{
	return make_condition(render, node, POLICY_LARGE_COMMUNITIES,
			      POLICY_LARGE_COMMUNITY_PATTERNS, value);
}

static bool make_ext_community(struct policy_render *render, const struct lyd_node *node,
			       void **value)
{
	return make_condition(render, node, POLICY_EXT_COMMUNITIES, POLICY_EXT_COMMUNITY_PATTERNS,
			      value);
}

static bool make_change(struct policy_render *render, const struct lyd_node *node,
			enum policy_kind values, enum policy_kind patterns, void **value)
{
	struct bgp_policy_community_change *change = policy_render_value(render, sizeof(*change));

	change->all = policy_render_child(node, "all");
	change->values = policy_render_communities(node, values);
	change->list = list_named(render, node, "list", values);
	change->regex_list = list_named(render, node, "regex-list", patterns);
	*value = change;
	return true;
}

static bool make_community_change(struct policy_render *render, const struct lyd_node *node,
				  void **value)
{
	return make_change(render, node, POLICY_COMMUNITIES, POLICY_COMMUNITY_PATTERNS, value);
}

static bool make_large_community_change(struct policy_render *render, const struct lyd_node *node,
					void **value)
{
	return make_change(render, node, POLICY_LARGE_COMMUNITIES, POLICY_LARGE_COMMUNITY_PATTERNS,
			   value);
}

static bool make_ext_community_change(struct policy_render *render, const struct lyd_node *node,
				      void **value)
{
	return make_change(render, node, POLICY_EXT_COMMUNITIES, POLICY_EXT_COMMUNITY_PATTERNS,
			   value);
}

/* ---- AS paths ---- */

static struct as_list *as_list_named(struct policy_render *render, const char *name)
{
	struct as_list *list = bgp_policy_as_path_list_hold(name);

	policy_render_held(render, &list->obj);
	return list;
}

static bool make_as_path_list(struct policy_render *render, const struct lyd_node *node,
			      void **value)
{
	*value = as_list_named(render, lyd_get_value(node));
	return true;
}

/* The thing of the list that the leaf as-number-list names, NULL where there is none. */
static const struct policy_number_list *number_list_named(struct policy_render *render,
							  const struct lyd_node *node)
{
	const char *name = policy_render_leaf(node, "as-number-list");

	return name ? &policy_render_name(render, POLICY_AS_NUMBERS, name)->numbers : NULL;
}

static bool make_as_numbers(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct bgp_policy_as_numbers *ases = policy_render_value(render, sizeof(*ases));

	ases->list = number_list_named(render, node);
	ases->own = policy_render_as_numbers(node);
	*value = ases;
	return true;
}

static struct policy_number_set *every_as(void)
{
	struct policy_number_builder *builder = policy_number_builder_new();

	(void)policy_number_builder_add(builder, 0, UINT32_MAX);
	return policy_number_builder_finish(builder);
}

static bool make_as_occurrences(struct policy_render *render, const struct lyd_node *node,
				void **value)
{
	static const struct word words[] = { { "total", ASPATH_COUNTING_TOTAL },
					     { "separate", ASPATH_COUNTING_SEPARATE },
					     { "consecutive", ASPATH_COUNTING_CONSECUTIVE },
					     {} };
	struct bgp_policy_as_occurrences *asked;
	uint32_t counting;

	if (!word_find(words, policy_render_leaf(node, "counting"), &counting))
		return false;
	asked = policy_render_value(render, sizeof(*asked));
	asked->counting = counting;
	asked->ases.list = number_list_named(render, node);
	asked->ases.own = policy_render_as_numbers(node);
	if (!asked->ases.list && !asked->ases.own)
		asked->ases.own = every_as();
	asked->min_count = leaf_number(node, "min-count");
	asked->max_count = leaf_number(node, "max-count");
	asked->has_max = policy_render_leaf(node, "max-count");
	*value = asked;
	return true;
}

static bool make_exclude(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct bgp_policy_as_path_exclude *exclude = policy_render_value(render, sizeof(*exclude));
	const char *list = policy_render_leaf(node, "list");
	const struct lyd_node *one;

	exclude->all = policy_render_child(node, "all");
	if (list)
		exclude->list = as_list_named(render, list);
	exclude->as_number_list = number_list_named(render, node);
	LY_LIST_FOR (lyd_child(node), one) {
		if (!strmatch(one->schema->name, "as-number"))
			continue;
		if (!exclude->as_numbers)
			exclude->as_numbers = aspath_empty_get();
		aspath_add_seq(exclude->as_numbers, number_of(lyd_get_value(one)));
	}
	*value = exclude;
	return true;
}

static bool make_replace(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct bgp_policy_as_path_replace *replace = policy_render_value(render, sizeof(*replace));
	const char *list = policy_render_leaf(node, "list");

	replace->any = policy_render_child(node, "any");
	if (list)
		replace->list = as_list_named(render, list);
	replace->as_number_list = number_list_named(render, node);
	replace->as_number = leaf_number(node, "as-number");
	/* the word local-as is no number, and 0 stands for it */
	replace->with = leaf_number(node, "with");
	*value = replace;
	return true;
}

static bool make_prepend(struct policy_render *render, const struct lyd_node *node, void **value)
{
	struct bgp_policy_as_path_prepend *prepend = policy_render_value(render, sizeof(*prepend));
	const uint32_t as_number = leaf_number(node, "as-number");
	const struct lyd_node *const first = lyd_child(node);
	const struct lyd_node *step = first;

	*value = prepend;
	if (policy_render_child(node, "last-as")) {
		prepend->last_as = leaf_number(node, "repeat");
		return true;
	}
	prepend->as_numbers = aspath_empty_get();
	if (as_number)
		aspath_add_seq_n(prepend->as_numbers, as_number, leaf_number(node, "repeat"));
	/* each goes in front of the others, and the first step is the leftmost */
	do {
		step = step->prev;
		if (strmatch(step->schema->name, "sequence"))
			aspath_add_seq_n(prepend->as_numbers, leaf_number(step, "as-number"),
					 leaf_number(step, "repeat"));
	} while (step != first);
	return true;
}

static bool make_own_as(struct policy_render *render, const struct lyd_node *node, void **value)
{
	const struct lyd_node *action = lyd_parent(node), *above = lyd_parent(action);
	const bool fallback = strmatch(LYD_NAME(action), "default-action");
	const struct bgp_own_as_giver by = {
		.policy = policy_render_leaf(fallback ? above : lyd_parent(above), "name"),
		.entry = fallback ? NULL : policy_render_leaf(above, "name"),
		.list = policy_render_leaf(node, "as-number-list"),
	};
	const char *occurrences = policy_render_leaf(node, "occurrences");
	const char *only_consecutive = policy_render_leaf(node, "only-consecutive");
	struct own_as_allowance allowance = {};
	struct bgp_policy_own_as *own_as;

	if (!occurrences)
		return false;
	if (strmatch(occurrences, "unlimited")) {
		allowance.kind = OWN_AS_UNLIMITED;
	} else {
		allowance.kind = OWN_AS_COUNT;
		allowance.number = number_of(occurrences);
	}
	allowance.only_consecutive = only_consecutive && strmatch(only_consecutive, "true");

	own_as = policy_render_value(render, sizeof(*own_as));
	own_as->list = number_list_named(render, node);
	own_as->grant = bgp_own_as_grant_new(&allowance, &by,
					     own_as->list ? own_as->list->set : NULL);
	*value = own_as;
	return true;
}

static void as_path_list_set(const char *name, const struct lyd_node *list)
{
	struct bgp_as_path_entry *entries = NULL, *entry;
	const struct lyd_node *node;

	if (!list) {
		bgp_policy_as_path_list_unset(name);
		return;
	}
	LY_LIST_FOR (lyd_child(list), node) {
		if (!strmatch(node->schema->name, "entry"))
			continue;
		entry = darr_appendz(entries);
		entry->type = strmatch(policy_render_leaf(node, "action"), "permit")
				      ? AS_FILTER_PERMIT
				      : AS_FILTER_DENY;
		entry->regstr = policy_render_leaf(node, "regular-expression");
		entry->name = policy_render_leaf(node, "name");
	}
	bgp_policy_as_path_list_set(name, entries, darr_len(entries));
	darr_free(entries);
}

#define AS_NUMBERS	"as-number as-number-list"
#define LIST_AND_COUNTS "list regex-list match min-count max-count"
#define EXT_COMMUNITIES                                                                           \
	"route-target/as2 route-target/ipv4 route-target/as4 "                                    \
	"route-origin/as2 route-origin/ipv4 route-origin/as4 node-target/router-id color raw list"

static const struct policy_render_row rows[] = {
	{ .condition = &bgp_policy_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &bgp_policy_ipv4_prefix_length, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_ipv6_prefix_length, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_next_hop_address, .make = policy_make_address },
	{ .condition = &bgp_policy_next_hop_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &bgp_policy_next_hop_blackhole, .make = policy_make_none },
	{ .condition = &bgp_policy_gateway_ip_address, .make = policy_make_address },
	{ .condition = &bgp_policy_gateway_ip_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &bgp_policy_gateway_ip_none, .make = policy_make_none },
	{ .condition = &bgp_policy_ip_family, .make = make_ip_family },
	{ .condition = &bgp_policy_community, .make = make_community, .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_large_community,
	  .make = make_large_community,
	  .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_extended_community,
	  .make = make_ext_community,
	  .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_as_path_min_length, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_as_path_max_length, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_as_path_min_length_without_prepends,
	  .make = policy_make_uint32 },
	{ .condition = &bgp_policy_as_path_max_length_without_prepends,
	  .make = policy_make_uint32 },
	{ .condition = &bgp_policy_as_path_neighbor, .make = make_as_numbers, .leaves = AS_NUMBERS },
	{ .condition = &bgp_policy_as_path_transit, .make = make_as_numbers, .leaves = AS_NUMBERS },
	{ .condition = &bgp_policy_as_path_origin, .make = make_as_numbers, .leaves = AS_NUMBERS },
	{ .condition = &bgp_policy_as_path_anywhere, .make = make_as_numbers, .leaves = AS_NUMBERS },
	{ .condition = &bgp_policy_as_path_occurrences,
	  .make = make_as_occurrences,
	  .leaves = AS_NUMBERS " counting min-count max-count" },
	{ .condition = &bgp_policy_as_path_as_set, .make = policy_make_none },
	{ .condition = &bgp_policy_received_from_address, .make = policy_make_address },
	{ .condition = &bgp_policy_received_from_interface, .make = policy_make_text },
	{ .condition = &bgp_policy_received_from_group, .make = policy_make_text },
	{ .condition = &bgp_policy_received_from_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &bgp_policy_received_from_this_router, .make = policy_make_none },
	{ .condition = &bgp_policy_sent_to_address, .make = policy_make_address },
	{ .condition = &bgp_policy_sent_to_interface, .make = policy_make_text },
	{ .condition = &bgp_policy_sent_to_group, .make = policy_make_text },
	{ .condition = &bgp_policy_protocol, .make = policy_make_protocol },
	{ .condition = &bgp_policy_source_vrf, .make = policy_make_vrf },
	{ .condition = &bgp_policy_next_hop_interface, .make = policy_make_text },
	{ .condition = &bgp_policy_metric, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_tag, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_local_preference, .make = policy_make_uint32 },
	{ .condition = &bgp_policy_origin, .make = make_origin },
	{ .condition = &bgp_policy_as_path_list, .make = make_as_path_list },
	{ .condition = &bgp_policy_mac_list, .make = policy_make_mac_list },
	{ .condition = &bgp_policy_community_alias, .make = policy_make_community_alias },
	{ .condition = &bgp_policy_large_community_alias,
	  .make = policy_make_large_community_alias },
	{ .condition = &bgp_policy_route_type, .make = make_route_type },
	{ .condition = &bgp_policy_route_distinguisher,
	  .make = make_route_distinguisher,
	  .leaves =
		  "as2/administrator as2/assigned-number ipv4/administrator ipv4/assigned-number as4/administrator as4/assigned-number" },
	{ .condition = &bgp_policy_l2vni, .make = make_label },
	{ .condition = &bgp_policy_l3vni, .make = make_label },
	{ .condition = &bgp_policy_rt2_label1, .make = make_label },
	{ .condition = &bgp_policy_rt2_label2, .make = make_label },
	{ .condition = &bgp_policy_rt5_label, .make = make_label },
	{ .condition = &bgp_policy_vpn_dataplane, .make = make_vpn_dataplane },
	{ .condition = &bgp_policy_rpki, .make = make_rpki },
	{ .condition = &bgp_policy_aspa, .make = make_aspa, .leaves = "direction state" },
	{ .condition = &bgp_policy_rpki_extended_community, .make = make_rpki_ext_community },
	{ .action = &bgp_policy_exclude_as_path,
	  .make = make_exclude,
	  .leaves = "all as-number as-number-list list" },
	{ .action = &bgp_policy_replace_as_path,
	  .make = make_replace,
	  .leaves = "any as-number as-number-list list with" },
	{ .action = &bgp_policy_prepend_as_path,
	  .make = make_prepend,
	  .leaves = "as-number last-as sequence repeat" },
	{ .action = &bgp_policy_allow_own_as,
	  .make = make_own_as,
	  .leaves = "occurrences only-consecutive as-number-list" },
	{ .action = &bgp_policy_set_gateway_ip, .make = policy_make_address },
	{ .action = &bgp_policy_set_router_mac, .make = make_mac },
	{ .action = &bgp_policy_set_community,
	  .make = make_community_change,
	  .leaves = "community well-known list" },
	{ .action = &bgp_policy_remove_community,
	  .make = make_community_change,
	  .leaves = "all community well-known list regex-list" },
	{ .action = &bgp_policy_add_community,
	  .make = make_community_change,
	  .leaves = "community well-known list" },
	{ .action = &bgp_policy_set_large_community,
	  .make = make_large_community_change,
	  .leaves = "large-community list" },
	{ .action = &bgp_policy_remove_large_community,
	  .make = make_large_community_change,
	  .leaves = "all large-community list regex-list" },
	{ .action = &bgp_policy_add_large_community,
	  .make = make_large_community_change,
	  .leaves = "large-community list" },
	{ .action = &bgp_policy_set_extended_community,
	  .make = make_ext_community_change,
	  .leaves = EXT_COMMUNITIES },
	{ .action = &bgp_policy_remove_extended_community,
	  .make = make_ext_community_change,
	  .leaves = "all regex-list " EXT_COMMUNITIES },
	{ .action = &bgp_policy_add_extended_community,
	  .make = make_ext_community_change,
	  .leaves = EXT_COMMUNITIES },
	{ .action = &bgp_policy_set_link_bandwidth,
	  .make = make_link_bandwidth,
	  .leaves = "type bandwidth non-transitive" },
	{ .action = &bgp_policy_set_next_hop,
	  .make = make_next_hop,
	  .leaves = "ipv4-address ipv6-global ipv6-link-local ipv6-prefer-global" },
	{ .action = &bgp_policy_set_next_hop_self, .make = policy_make_none },
	{ .action = &bgp_policy_set_next_hop_unchanged, .make = policy_make_none },
	{ .action = &bgp_policy_set_next_hop_peer_address, .make = policy_make_none },
	{ .action = &bgp_policy_set_next_hop_keep_label, .make = policy_make_address },
	{ .action = &bgp_policy_set_vpn_export_next_hop, .make = policy_make_address },
	{ .action = &bgp_policy_set_aigp_metric, .make = make_aigp_metric },
	{ .action = &bgp_policy_add_aigp_metric, .make = make_uint64 },
	{ .action = &bgp_policy_remove_aigp_metric, .make = policy_make_none },
	{ .action = &bgp_policy_set_metric, .make = make_number },
	{ .action = &bgp_policy_add_metric, .make = make_number },
	{ .action = &bgp_policy_subtract_metric, .make = make_number },
	{ .action = &bgp_policy_set_local_preference, .make = make_number },
	{ .action = &bgp_policy_add_local_preference, .make = make_number },
	{ .action = &bgp_policy_subtract_local_preference, .make = make_number },
	{ .action = &bgp_policy_set_tag, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_color, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_weight, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_distance, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_table, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_origin, .make = make_origin },
	{ .action = &bgp_policy_set_originator_id, .make = make_ipv4 },
	{ .action = &bgp_policy_set_label_index, .make = policy_make_uint32 },
	{ .action = &bgp_policy_set_atomic_aggregate, .make = policy_make_none },
	{ .action = &bgp_policy_set_aggregator,
	  .make = make_aggregator,
	  .leaves = "as-number address" },
	{ .action = &bgp_policy_set_l3vpn_encapsulation, .make = make_encapsulation },
	{ .action = &bgp_policy_set_l2vni, .make = make_label },
	{ .action = &bgp_policy_set_l3vni, .make = make_label },
	{ .action = &bgp_policy_set_rt2_label1, .make = make_label },
	{ .action = &bgp_policy_set_rt2_label2, .make = make_label },
	{ .action = &bgp_policy_set_rt5_label, .make = make_label },
	{},
};

const struct policy_daemon bgp_policy_daemon = {
	.rows = rows,
	.value_new = bgp_policy_value_new,
	.as_path_list_set = as_path_list_set,
};
