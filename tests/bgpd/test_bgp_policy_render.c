// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of the configuration in bgpd: every row of the daemon, from the
 * tree, with the module rpki and without it, and the AS path lists.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_encap_types.h"
#include "bgpd/bgp_evpn.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_render.h"

#include "tests/lib/policy_render_cases.h"

struct zebra_privs_t bgpd_privs = {};
struct event_loop *master;

/* The word at the number in words, which NULL ends. */
static void read_word(struct lines *lines, const char *path, const char *const *words,
		      uint32_t number)
{
	for (uint32_t i = 0; words[i]; i++)
		if (i == number) {
			line_add(lines, "%s=%s", path, words[i]);
			return;
		}
	line_add(lines, "%s=%u has no word", path, number);
}

static void read_origin(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "igp", "egp", "incomplete", NULL };

	read_word(lines, path, words, *(const uint32_t *)value);
}

static void read_ip_family(struct lines *lines, const char *path, const void *value)
{
	const uint32_t family = *(const uint32_t *)value;

	line_add(lines, "%s=%s", path,
		 family == AF_INET    ? "ipv4"
		 : family == AF_INET6 ? "ipv6"
				      : "?");
}

static void read_dataplane(struct lines *lines, const char *path, const void *value)
{
	const uint32_t type = *(const uint32_t *)value;

	line_add(lines, "%s=%s", path,
		 type == BGP_ENCAP_TYPE_MPLS	? "mpls"
		 : type == BGP_ENCAP_TYPE_SRV6	? "srv6"
		 : type == BGP_ENCAP_TYPE_VXLAN ? "vxlan"
						: "?");
}

static void read_encapsulation(struct lines *lines, const char *path, const void *value)
{
	const uint32_t type = *(const uint32_t *)value;

	line_add(lines, "%s=%s", path,
		 type == ZEBRA_IF_GRE	   ? "gre"
		 : type == ZEBRA_IF_GRETAP ? "gretap"
					   : "?");
}

static void read_rpki(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "?", "valid", "notfound", "invalid", NULL };

	read_word(lines, path, words, *(const uint32_t *)value);
}

static void read_aspa(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "?", "valid", "invalid", "unknown", NULL };
	const struct bgp_policy_aspa_value *aspa = value;
	char below[256];

	line_add(lines, "%s/direction=%s", path,
		 aspa->direction == BGP_ASPA_UPSTREAM ? "upstream" : "downstream");
	snprintfrr(below, sizeof(below), "%s/state", path);
	read_word(lines, below, words, aspa->state);
}

/* The numbers of RFC 7432 and RFC 9136 */
static void read_route_type(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = {
		"?",	     "ethernet-ad", "mac-ip", "inclusive-multicast", "ethernet-segment",
		"ip-prefix", NULL
	};

	for (uint32_t type = 0; type < 32; type++)
		if (CHECK_FLAG(*(const uint32_t *)value, 1U << type))
			read_word(lines, path, words, type);
}

/* The types of RFC 4364, 4.2 */
static void read_route_distinguisher(struct lines *lines, const char *path, const void *value)
{
	const uint8_t *octets = ((const struct prefix_rd *)value)->val;
	const char *form = octets[1] == 0 ? "as2" : octets[1] == 1 ? "ipv4" : "as4";
	const uint32_t two_first = octets[2] << 8 | octets[3];
	const uint32_t four_last = (uint32_t)octets[4] << 24 | octets[5] << 16 | octets[6] << 8 |
				   octets[7];
	const uint32_t two_last = octets[6] << 8 | octets[7];
	const uint32_t four_first = two_first << 16 | octets[4] << 8 | octets[5];

	if (octets[1] == 1)
		line_add(lines, "%s/%s/administrator=%u.%u.%u.%u", path, form, octets[2],
			 octets[3], octets[4], octets[5]);
	else
		line_add(lines, "%s/%s/administrator=%u", path, form,
			 octets[1] ? four_first : two_first);
	line_add(lines, "%s/%s/assigned-number=%u", path, form, octets[1] ? two_last : four_last);
}

static void read_label(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_evpn_label *label = value;

	if (label->none)
		line_add(lines, "%s=none", path);
	else
		read_number(lines, path, &label->value);
}

static void read_source(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "?", "round-trip-time", "igp", "aigp", NULL };
	const struct bgp_policy_number *number = value;

	if (number->source == BGP_POLICY_NUMBER_FIXED)
		read_number(lines, path, &number->number);
	else
		read_word(lines, path, words, number->source);
}

static void read_number64(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%" PRIu64, path, *(const uint64_t *)value);
}

static void read_aigp(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_aigp_value *metric = value;

	if (metric->igp)
		line_add(lines, "%s=igp", path);
	else
		read_number64(lines, path, &metric->metric);
}

static void read_mac(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%pEA", path, (const struct ethaddr *)value);
}

static void read_ipv4(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%pI4", path, (const struct in_addr *)value);
}

static void read_aggregator(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_aggregator *aggregator = value;

	line_add(lines, "%s/as-number=%u", path, aggregator->as_number);
	line_add(lines, "%s/address=%pI4", path, &aggregator->address);
}

static void read_next_hop(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_next_hop_value *next_hop = value;

	if (next_hop->has_ipv4)
		line_add(lines, "%s/ipv4-address=%pI4", path, &next_hop->ipv4);
	if (next_hop->has_ipv6_global)
		line_add(lines, "%s/ipv6-global=%pI6", path, &next_hop->ipv6_global);
	if (next_hop->has_ipv6_link_local)
		line_add(lines, "%s/ipv6-link-local=%pI6", path, &next_hop->ipv6_link_local);
	if (next_hop->ipv6_prefer_global)
		line_add(lines, "%s/ipv6-prefer-global=", path);
}

static void read_bandwidth(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "value", "cumulative", "number-of-multipaths", NULL };
	const struct bgp_policy_link_bandwidth *set = value;
	char below[256];

	snprintfrr(below, sizeof(below), "%s/type", path);
	read_word(lines, below, words, set->type);
	if (set->bandwidth)
		line_add(lines, "%s/bandwidth=%u", path, set->bandwidth);
	if (set->non_transitive)
		line_add(lines, "%s/non-transitive=", path);
}

/* The name of a list, in the leaf that has a list of its kind. */
static void read_list(struct lines *lines, const char *path, const struct policy_value_list *list)
{
	const struct policy_config *config;
	bool patterns;

	if (!list)
		return;
	config = container_of(list, const struct policy_config, values);
	patterns = config->obj.kind == POLICY_COMMUNITY_PATTERNS ||
		   config->obj.kind == POLICY_LARGE_COMMUNITY_PATTERNS ||
		   config->obj.kind == POLICY_EXT_COMMUNITY_PATTERNS;
	line_add(lines, "%s/%s=%s", path, patterns ? "regex-list" : "list", config->obj.name);
}

/* Without a list the match says nothing, and the tree has none. */
static void read_condition_value(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "any-member", "all-members", "exactly-these",
					     "all-patterns", NULL };
	const struct bgp_policy_community_value *condition = value;
	char below[256];

	read_list(lines, path, condition->list);
	snprintfrr(below, sizeof(below), "%s/match", path);
	if (condition->list)
		read_word(lines, below, words, condition->match);
	if (condition->min_count)
		line_add(lines, "%s/min-count=%u", path, condition->min_count);
	if (condition->has_max)
		line_add(lines, "%s/max-count=%u", path, condition->max_count);
}

static void read_change(struct lines *lines, const char *path, const void *value, unsigned int size)
{
	const struct bgp_policy_community_change *change = value;

	if (change->all)
		line_add(lines, "%s/all=", path);
	read_members(lines, path, change->values, size);
	read_list(lines, path, change->list);
	read_list(lines, path, change->regex_list);
}

static void read_communities(struct lines *lines, const char *path, const void *value)
{
	read_change(lines, path, value, POLICY_COMMUNITY_SIZE);
}

static void read_large_communities(struct lines *lines, const char *path, const void *value)
{
	read_change(lines, path, value, POLICY_LARGE_COMMUNITY_SIZE);
}

static void read_ext_communities(struct lines *lines, const char *path, const void *value)
{
	read_change(lines, path, value, POLICY_EXT_COMMUNITY_SIZE);
}

static void read_as_path_list(struct lines *lines, const char *path, const void *value)
{
	line_add(lines, "%s=%s", path, ((const struct as_list *)value)->name);
}

static void read_as_number_list(struct lines *lines, const char *path,
				const struct policy_number_list *list)
{
	if (list)
		line_add(lines, "%s/as-number-list=%s", path,
			 THING_NAME(list, policy_number_list, numbers));
}

/* An entry without a word of ASes asks for each of them. */
static void read_as_numbers(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_as_numbers *ases = value;
	struct policy_number_range range;

	read_as_number_list(lines, path, ases->list);
	if (!ases->list && !ases->own)
		line_add(lines, "%s asks for no AS", path);
	for (uint32_t i = 0; i < policy_number_set_count(ases->own); i++) {
		range = policy_number_set_range(ases->own, i);
		if (!range.first && range.last == UINT32_MAX)
			return;
		for (uint64_t as = range.first; as <= range.last; as++)
			line_add(lines, "%s/as-number=%" PRIu64, path, as);
	}
}

static void read_as_occurrences(struct lines *lines, const char *path, const void *value)
{
	static const char *const words[] = { "total", "separate", "consecutive", NULL };
	const struct bgp_policy_as_occurrences *asked = value;
	char below[256];

	read_as_numbers(lines, path, &asked->ases);
	snprintfrr(below, sizeof(below), "%s/counting", path);
	read_word(lines, below, words, asked->counting);
	if (asked->min_count)
		line_add(lines, "%s/min-count=%u", path, asked->min_count);
	if (asked->has_max)
		line_add(lines, "%s/max-count=%u", path, asked->max_count);
}

static void read_exclude(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_as_path_exclude *exclude = value;
	char *text, *word, *save = NULL;

	if (exclude->all)
		line_add(lines, "%s/all=", path);
	if (exclude->list)
		line_add(lines, "%s/list=%s", path, exclude->list->name);
	read_as_number_list(lines, path, exclude->as_number_list);
	if (!exclude->as_numbers)
		return;
	text = strdup(aspath_print(exclude->as_numbers));
	for (word = strtok_r(text, " ", &save); word; word = strtok_r(NULL, " ", &save))
		line_add(lines, "%s/as-number=%s", path, word);
	free(text);
}

static void read_replace(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_as_path_replace *replace = value;

	if (replace->any)
		line_add(lines, "%s/any=", path);
	if (replace->list)
		line_add(lines, "%s/list=%s", path, replace->list->name);
	read_as_number_list(lines, path, replace->as_number_list);
	if (replace->as_number)
		line_add(lines, "%s/as-number=%u", path, replace->as_number);
	if (replace->with)
		line_add(lines, "%s/with=%u", path, replace->with);
	else
		line_add(lines, "%s/with=local-as", path);
}

static void read_prepend(struct lines *lines, const char *path, const void *value)
{
	const struct bgp_policy_as_path_prepend *prepend = value;

	if (prepend->as_numbers)
		line_add(lines, "%s= %s", path, aspath_print(prepend->as_numbers));
	else
		line_add(lines, "%s=last-as %u", path, prepend->last_as);
}

/* The AS path lists of the daemon, and those of the tree. */
static void read_as_path_lists(struct lines *lines)
{
	const struct policy_object *obj = NULL;
	const struct as_filter *entry;
	const struct as_list *list;
	unsigned int number;

	while ((obj = policy_object_next(POLICY_AS_PATH_LIST, 0, POLICY_SPACE_POLICY, obj))) {
		if (!obj->present)
			continue;
		line_add(lines, "as-path-list %s", obj->name);
		list = container_of(obj, const struct as_list, obj);
		number = 0;
		for (entry = list->head; entry; entry = entry->next)
			line_add(lines, "as-path-list %s/%03u %s %s", obj->name, ++number,
				 entry->type == AS_FILTER_PERMIT ? "permit" : "deny",
				 entry->reg_str);
	}
}

static void tell_as_path_lists(struct lines *lines, const struct lyd_node *tree)
{
	const struct lyd_node *top, *list, *entry;
	unsigned int number;

	LY_LIST_FOR (lyd_first_sibling(tree), top)
		LY_LIST_FOR (strmatch(LYD_NAME(top), "policy") ? lyd_child(top) : NULL, list) {
			if (!strmatch(LYD_NAME(list), "as-path-list"))
				continue;
			line_add(lines, "as-path-list %s", tree_value(list, "name"));
			number = 0;
			LY_LIST_FOR (lyd_child(list), entry)
				if (strmatch(LYD_NAME(entry), "entry"))
					line_add(lines, "as-path-list %s/%03u %s %s",
						 tree_value(list, "name"), ++number,
						 tree_value(entry, "action"),
						 tree_value(entry, "regular-expression"));
		}
}

static const struct row_reader readers[] = {
	{ "from/prefix-list", read_prefix_list },
	{ "from/ipv4-prefix-length", read_number },
	{ "from/ipv6-prefix-length", read_number },
	{ "from/next-hop/address", read_address },
	{ "from/next-hop/prefix-list", read_prefix_list },
	{ "from/next-hop/type", NULL, "blackhole" },
	{ "from/next-hop/interface", read_text },
	{ "from/evpn/gateway-ip/address", read_address },
	{ "from/evpn/gateway-ip/prefix-list", read_prefix_list },
	{ "from/evpn/gateway-ip/none", NULL, "" },
	{ "from/evpn/ip-family", read_ip_family },
	{ "from/evpn/route-type", read_route_type },
	{ "from/evpn/route-distinguisher", read_route_distinguisher },
	{ "from/evpn/l2vni", read_label },
	{ "from/evpn/l3vni", read_label },
	{ "from/evpn/rt2-mpls-label1", read_label },
	{ "from/evpn/rt2-mpls-label2", read_label },
	{ "from/evpn/rt5-mpls-label", read_label },
	{ "from/community", read_condition_value },
	{ "from/large-community", read_condition_value },
	{ "from/extended-community", read_condition_value },
	{ "from/as-path/list", read_as_path_list },
	{ "from/as-path/min-length", read_number },
	{ "from/as-path/max-length", read_number },
	{ "from/as-path/min-length-without-prepends", read_number },
	{ "from/as-path/max-length-without-prepends", read_number },
	{ "from/as-path/neighbor", read_as_numbers },
	{ "from/as-path/transit", read_as_numbers },
	{ "from/as-path/origin", read_as_numbers },
	{ "from/as-path/anywhere", read_as_numbers },
	{ "from/as-path/occurrences", read_as_occurrences },
	{ "from/as-path/as-set", NULL, "" },
	{ "from/received-from/address", read_address },
	{ "from/received-from/interface", read_text },
	{ "from/received-from/group", read_text },
	{ "from/received-from/prefix-list", read_prefix_list },
	{ "from/received-from/this-router", NULL, "" },
	{ "from/sent-to/address", read_address },
	{ "from/sent-to/interface", read_text },
	{ "from/sent-to/group", read_text },
	{ "from/protocol", read_protocol },
	{ "from/source-vrf", read_vrf },
	{ "from/metric", read_number },
	{ "from/tag", read_number },
	{ "from/local-preference", read_number },
	{ "from/origin", read_origin },
	{ "from/mac-list", read_value_list },
	{ "from/community-alias", read_value_list },
	{ "from/large-community-alias", read_value_list },
	{ "from/vpn-dataplane", read_dataplane },
	{ "from/rpki", read_rpki },
	{ "from/rpki-extended-community", read_rpki },
	{ "from/aspa", read_aspa },
	{ "action/as-path/exclude", read_exclude },
	{ "action/as-path/replace", read_replace },
	{ "action/as-path/prepend", read_prepend },
	{ "action/evpn/gateway-ip", read_address },
	{ "action/evpn/router-mac", read_mac },
	{ "action/evpn/l2vni", read_label },
	{ "action/evpn/l3vni", read_label },
	{ "action/evpn/rt2-mpls-label1", read_label },
	{ "action/evpn/rt2-mpls-label2", read_label },
	{ "action/evpn/rt5-mpls-label", read_label },
	{ "action/community/set", read_communities },
	{ "action/community/remove", read_communities },
	{ "action/community/add", read_communities },
	{ "action/large-community/set", read_large_communities },
	{ "action/large-community/remove", read_large_communities },
	{ "action/large-community/add", read_large_communities },
	{ "action/extended-community/set", read_ext_communities },
	{ "action/extended-community/remove", read_ext_communities },
	{ "action/extended-community/add", read_ext_communities },
	{ "action/extended-community/link-bandwidth", read_bandwidth },
	{ "action/next-hop", read_next_hop },
	{ "action/next-hop/self", NULL, "" },
	{ "action/next-hop/unchanged", NULL, "" },
	{ "action/next-hop/peer-address", NULL, "" },
	{ "action/next-hop/override-keep-label", read_address },
	{ "action/vpn-export-next-hop", read_address },
	{ "action/aigp-metric/set", read_aigp },
	{ "action/aigp-metric/add", read_number64 },
	{ "action/aigp-metric/remove", NULL, "" },
	{ "action/metric/set", read_source },
	{ "action/metric/add", read_source },
	{ "action/metric/subtract", read_source },
	{ "action/local-preference/set", read_source },
	{ "action/local-preference/add", read_source },
	{ "action/local-preference/subtract", read_source },
	{ "action/tag", read_number },
	{ "action/color", read_number },
	{ "action/weight", read_number },
	{ "action/distance", read_number },
	{ "action/table", read_number },
	{ "action/origin", read_origin },
	{ "action/originator-id", read_ipv4 },
	{ "action/label-index", read_number },
	{ "action/atomic-aggregate", NULL, "" },
	{ "action/aggregator", read_aggregator },
	{ "action/l3vpn-encapsulation", read_encapsulation },
	{},
};

static int rpki_status(struct peer *peer, struct attr *attr, const struct prefix *prefix)
{
	return RPKI_VALID;
}

static int aspa_status(struct peer *peer, struct attr *attr, int direction)
{
	return ASPA_VALID;
}

/* The conditions that ask the module rpki. The one of the community asks the route. */
static bool runs_alone(const char *path, const struct lyd_node *leaf)
{
	return !strmatch(path, "from/rpki") && strncmp(path, "from/aspa/", strlen("from/aspa/"));
}

/* The defaults that bgpd registers name leaves of it. */
static const struct frr_yang_module_info bgp_schema = {
	.name = "frr-bgp",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

int main(int argc, char **argv)
{
	enum policy_place places[POLICY_PLACE_END];
	struct render_program program = { .daemon = &bgp_policy_daemon,
					  .readers = readers,
					  .places = places,
					  .runs = runs_alone,
					  .read_lists = read_as_path_lists,
					  .tell_lists = tell_as_path_lists };

	for (enum policy_place place = 0; place < POLICY_PLACE_INSTALL_FILTER; place++)
		places[program.count++] = place;
	master = event_master_create(NULL);
	qobj_init();
	aspath_init();
	render_begin(master, program.daemon, &bgp_schema);
	render_cases(&program, "alone: ", "rpki aspa");

	hook_register(bgp_rpki_prefix_status, rpki_status);
	hook_register(bgp_aspa_path_status, aspa_status);
	program.runs = NULL;
	render_cases(&program, "with rpki: ", "");
	render_end();
	check("no memory is left", !memory_is_left());
	aspath_finish();
	event_master_free(master);
	return rows_failed;
}
