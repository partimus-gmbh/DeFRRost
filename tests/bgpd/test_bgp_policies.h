// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Policies for a program that runs the places of bgpd that ask one.
 *
 * policy_put() writes a policy from a text of entries, which stand in their
 * order and have the names 10, 20, 30. An entry begins with its action type,
 * accept, reject, next-entry or next-policy, and goes on with conditions and
 * actions, each a word of policy_words[] and its value:
 *
 *	"reject metric 10 accept set-metric 77 set-tag 5"
 *
 * "call NAME" asks the policy NAME, which is there.
 *
 * There is no default action: what no entry decides is rejected at the end of
 * the chain. policy_gone() takes the policy away. Nobody is asked again for
 * either. policy_changed() writes a policy as a commit does, behind which bgpd
 * asks again what names it (bgp_policy_step()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_POLICIES_H
#define _TEST_BGP_POLICIES_H

#include "darr.h"
#include "ipaddr.h"
#include "policy_config.h"
#include "policy_release.h"

#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_attr.h"
#include "bgpd/bgp_filter.h"
#include "bgpd/bgp_own_as_grant.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_release.h"
#include "bgpd/bgp_rd.h"

static inline void *policy_word_number(const char *text)
{
	uint32_t *new = bgp_policy_value_new(sizeof(*new));

	*new = strtoul(text, NULL, 10);
	return new;
}

/* A number, or igp. */
static inline void *policy_word_sourced(const char *text)
{
	struct bgp_policy_number *new = bgp_policy_value_new(sizeof(*new));

	new->source = strmatch(text, "igp") ? BGP_POLICY_NUMBER_IGP : BGP_POLICY_NUMBER_FIXED;
	new->number = strtoul(text, NULL, 10);
	return new;
}

static inline void *policy_word_aigp(const char *text)
{
	struct bgp_policy_aigp_value *new = bgp_policy_value_new(sizeof(*new));

	new->igp = strmatch(text, "igp");
	new->metric = strtoull(text, NULL, 10);
	return new;
}

static inline void *policy_word_origin(const char *text)
{
	uint32_t *new = bgp_policy_value_new(sizeof(*new));

	*new = strmatch(text, "igp")   ? BGP_ORIGIN_IGP
	       : strmatch(text, "egp") ? BGP_ORIGIN_EGP
				       : BGP_ORIGIN_INCOMPLETE;
	return new;
}

static inline void *policy_word_text(const char *text)
{
	size_t size = strlen(text) + 1;
	char *new = bgp_policy_value_new(size);

	strlcpy(new, text, size);
	return new;
}

static inline void *policy_word_address(const char *text)
{
	struct ipaddr *new = bgp_policy_value_new(sizeof(*new));

	assert(str2ipaddr(text, new) == 0);
	return new;
}

static inline void *policy_word_mac(const char *text)
{
	struct ethaddr *new = bgp_policy_value_new(sizeof(*new));

	assert(prefix_str2mac(text, new));
	return new;
}

static inline void *policy_word_rd(const char *text)
{
	struct prefix_rd *new = bgp_policy_value_new(sizeof(*new));

	assert(str2prefix_rd(text, new));
	return new;
}

/* The VNI or the label of an EVPN route. */
static inline void *policy_word_label(const char *text)
{
	struct bgp_policy_evpn_label *new = bgp_policy_value_new(sizeof(*new));

	new->none = strmatch(text, "none");
	new->value = strtoul(text, NULL, 10);
	return new;
}

/* An IPv4 address, a global one of IPv6, or both with a comma between them. */
static inline void *policy_word_next_hop(const char *text)
{
	struct bgp_policy_next_hop_value *new = bgp_policy_value_new(sizeof(*new));
	char *copy = XSTRDUP(MTYPE_TMP, text), *rest = copy, *one;

	while ((one = strsep(&rest, ","))) {
		if (inet_pton(AF_INET, one, &new->ipv4) == 1)
			new->has_ipv4 = true;
		else if (inet_pton(AF_INET6, one, &new->ipv6_global) == 1)
			new->has_ipv6_global = true;
		else
			assert(!"no address");
	}
	XFREE(MTYPE_TMP, copy);
	return new;
}

static inline void *policy_word_ext_community_none(const char *text)
{
	assert(strmatch(text, "none"));
	return bgp_policy_value_new(sizeof(struct bgp_policy_community_change));
}

/*
 * The bandwidth of a link: its Mbps, not transitive with an n behind them, or
 * multipaths or cumulative.
 */
static inline void *policy_word_bandwidth(const char *text)
{
	struct bgp_policy_link_bandwidth *new = bgp_policy_value_new(sizeof(*new));
	char *end;

	new->type = strmatch(text, "multipaths")   ? BGP_POLICY_BANDWIDTH_MULTIPATHS
		    : strmatch(text, "cumulative") ? BGP_POLICY_BANDWIDTH_CUMULATIVE
						   : BGP_POLICY_BANDWIDTH_VALUE;
	new->bandwidth = strtoul(text, &end, 10);
	new->non_transitive = *end == 'n';
	return new;
}

/* Extended communities of one type, with commas between them. */
static inline void *policy_ext_community(const char *text, int type)
{
	struct bgp_policy_community_change *new = bgp_policy_value_new(sizeof(*new));
	struct policy_value_builder *builder = policy_ext_community_builder_new();
	char *copy = XSTRDUP(MTYPE_TMP, text), *rest = copy, *one;

	while ((one = strsep(&rest, ","))) {
		struct ecommunity *ecom = ecommunity_str2com(one, type, 0);

		assert(ecom);
		policy_value_builder_add(builder, ecom->val);
		ecommunity_free(&ecom);
	}
	XFREE(MTYPE_TMP, copy);
	new->values = policy_value_builder_finish(builder);
	return new;
}

/* One community, as two numbers. */
static inline void *policy_word_community(const char *text)
{
	struct bgp_policy_community_change *new = bgp_policy_value_new(sizeof(*new));
	struct policy_value_builder *builder = policy_community_builder_new();
	char *end;
	unsigned long admin = strtoul(text, &end, 10);

	policy_community_add(builder, admin, strtoul(end + 1, NULL, 10));
	new->values = policy_value_builder_finish(builder);
	return new;
}

static inline void *policy_word_rt(const char *text)
{
	return policy_ext_community(text, ECOMMUNITY_ROUTE_TARGET);
}

static inline void *policy_word_soo(const char *text)
{
	return policy_ext_community(text, ECOMMUNITY_SITE_ORIGIN);
}

/* At most so many extended communities. */
static inline void *policy_word_ext_communities(const char *text)
{
	struct bgp_policy_community_value *new = bgp_policy_value_new(sizeof(*new));

	new->has_max = true;
	new->max_count = strtoul(text, NULL, 10);
	return new;
}

/* The communities of a set that policy_put_communities() made. */
static inline void *policy_word_communities(const char *text)
{
	struct bgp_policy_community_value *new = bgp_policy_value_new(sizeof(*new));

	new->list = &policy_config_find(POLICY_COMMUNITIES, text)->values;
	new->match = POLICY_COMMUNITY_ANY_MEMBER;
	return new;
}

/* The ASes that an AS path list names, which need not be there. */
static inline void *policy_word_exclude_list(const char *text)
{
	struct bgp_policy_as_path_exclude *new = bgp_policy_value_new(sizeof(*new));

	new->list = bgp_policy_as_path_list_hold(text);
	return new;
}

/* One AS. */
static inline void *policy_word_prepend(const char *text)
{
	struct bgp_policy_as_path_prepend *new = bgp_policy_value_new(sizeof(*new));

	new->as_numbers = aspath_add_seq(aspath_str2aspath("", ASNOTATION_PLAIN),
					 strtoul(text, NULL, 10));
	return new;
}

/* How often an AS of this router may stand in the path, a number or unlimited. */
static inline void *policy_word_allow_own_as(const char *text)
{
	const struct own_as_allowance allowance = {
		.kind = strmatch(text, "unlimited") ? OWN_AS_UNLIMITED : OWN_AS_COUNT,
		.number = strtoul(text, NULL, 10),
	};
	const struct bgp_own_as_giver by = { .policy = "a policy of the test", .entry = "10" };
	struct bgp_policy_own_as *new = bgp_policy_value_new(sizeof(*new));

	new->grant = bgp_own_as_grant_new(&allowance, &by, NULL);
	return new;
}

static const struct policy_word {
	const char *word;
	const struct policy_condition_type *condition;
	const struct policy_action_type *action;
	void *(*make)(const char *text);
} policy_words[] = {
	{ "metric", &bgp_policy_metric, .make = policy_word_number },
	{ "tag", &bgp_policy_tag, .make = policy_word_number },
	{ "protocol", &bgp_policy_protocol, .make = policy_word_number },
	{ "origin", &bgp_policy_origin, .make = policy_word_origin },
	{ "rpki", &bgp_policy_rpki, .make = policy_word_number },
	{ "group", &bgp_policy_received_from_group, .make = policy_word_text },
	{ "max-extended-communities", &bgp_policy_extended_community,
	  .make = policy_word_ext_communities },
	{ "communities", &bgp_policy_community, .make = policy_word_communities },
	{ "to-address", &bgp_policy_sent_to_address, .make = policy_word_address },
	{ "to-group", &bgp_policy_sent_to_group, .make = policy_word_text },
	{ "rd", &bgp_policy_route_distinguisher, .make = policy_word_rd },
	{ "l2vni", &bgp_policy_l2vni, .make = policy_word_label },
	{ "l3vni", &bgp_policy_l3vni, .make = policy_word_label },
	{ "neighbor", &bgp_policy_received_from_address, .make = policy_word_address },
	{ "set-metric", .action = &bgp_policy_set_metric, policy_word_sourced },
	{ "set-aigp", .action = &bgp_policy_set_aigp_metric, policy_word_aigp },
	{ "set-local-preference", .action = &bgp_policy_set_local_preference, policy_word_sourced },
	{ "add-local-preference", .action = &bgp_policy_add_local_preference, policy_word_sourced },
	{ "set-weight", .action = &bgp_policy_set_weight, policy_word_number },
	{ "set-tag", .action = &bgp_policy_set_tag, policy_word_number },
	{ "set-color", .action = &bgp_policy_set_color, policy_word_number },
	{ "set-next-hop", .action = &bgp_policy_set_next_hop, policy_word_next_hop },
	{ "next-hop-and-label", .action = &bgp_policy_set_next_hop_keep_label,
	  policy_word_address },
	{ "set-gateway-ip", .action = &bgp_policy_set_gateway_ip, policy_word_address },
	{ "set-router-mac", .action = &bgp_policy_set_router_mac, policy_word_mac },
	{ "set-l3vni", .action = &bgp_policy_set_l3vni, policy_word_label },
	{ "set-extended-community", .action = &bgp_policy_set_extended_community,
	  policy_word_ext_community_none },
	{ "set-community", .action = &bgp_policy_set_community, policy_word_community },
	{ "add-community", .action = &bgp_policy_add_community, policy_word_community },
	{ "add-soo", .action = &bgp_policy_add_extended_community, policy_word_soo },
	{ "remove-rt", .action = &bgp_policy_remove_extended_community, policy_word_rt },
	{ "set-rt", .action = &bgp_policy_set_extended_community, policy_word_rt },
	{ "set-rt2-label2", .action = &bgp_policy_set_rt2_label2, policy_word_label },
	{ "set-bandwidth", .action = &bgp_policy_set_link_bandwidth, policy_word_bandwidth },
	{ "exclude-list", .action = &bgp_policy_exclude_as_path, policy_word_exclude_list },
	{ "prepend", .action = &bgp_policy_prepend_as_path, policy_word_prepend },
	{ "allow-own-as", .action = &bgp_policy_allow_own_as, policy_word_allow_own_as },
};

static inline bool policy_entry_begins(const char *word, enum policy_type *type)
{
	static const struct {
		const char *word;
		enum policy_type type;
	} types[] = {
		{ "accept", POLICY_ACCEPT },
		{ "reject", POLICY_REJECT },
		{ "next-entry", POLICY_NEXT_ENTRY },
		{ "next-policy", POLICY_NEXT_POLICY },
	};
	size_t i;

	for (i = 0; i < array_size(types); i++)
		if (strmatch(types[i].word, word)) {
			*type = types[i].type;
			return true;
		}
	return false;
}

static inline void policy_unnoticed(void)
{
}

/* The end of an edit: step acts on what it changed. */
static inline void policy_edited(void (*step)(void))
{
	policy_config_settle();
	policy_release_run(step);
	policy_release_over();
}

static inline void policy_make(const char *name, const char *text, void (*step)(void))
{
	struct policy_builder *builder = policy_builder_new();
	char *copy = XSTRDUP(MTYPE_TMP, text), *rest = copy, *word;
	enum policy_type type;
	unsigned int entry = 0;
	char entry_name[16];

	while ((word = strsep(&rest, " "))) {
		const struct policy_word *row = policy_words;

		if (policy_entry_begins(word, &type)) {
			snprintfrr(entry_name, sizeof(entry_name), "%u", entry += 10);
			policy_builder_entry(builder, entry_name, type);
			continue;
		}
		if (strmatch(word, "call")) {
			word = strsep(&rest, " ");
			policy_builder_call(builder,
					    policy_config_find(POLICY_STATEMENT, word)->statement);
			continue;
		}
		while (row < policy_words + array_size(policy_words) && !strmatch(row->word, word))
			row++;
		assert(entry && rest && row < policy_words + array_size(policy_words));
		word = strsep(&rest, " ");
		if (row->condition)
			policy_builder_condition(builder, row->condition, row->make(word));
		else
			assert(policy_builder_action(builder, row->action, row->make(word)));
	}
	XFREE(MTYPE_TMP, copy);
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_edited(step);
}

static inline void policy_put(const char *name, const char *text)
{
	policy_make(name, text, policy_unnoticed);
}

static inline void policy_changed(const char *name, const char *text)
{
	policy_make(name, text, bgp_policy_step);
}

static inline void policy_gone(const char *name)
{
	policy_config_undefine(policy_config_find(POLICY_STATEMENT, name));
	policy_edited(policy_unnoticed);
}

/* As policy_gone(), and what named it is asked again. */
static inline void policy_ends(const char *name)
{
	policy_config_undefine(policy_config_find(POLICY_STATEMENT, name));
	policy_edited(bgp_policy_step);
}

/* The set name with one well-known community. */
static inline void policy_put_communities(const char *name, const char *community)
{
	struct policy_value_builder *builder = policy_community_builder_new();

	assert(policy_community_add_well_known(builder, community));
	policy_config_values_set(policy_config_define(POLICY_COMMUNITIES, name),
				 policy_value_builder_finish(builder));
	policy_edited(policy_unnoticed);
}

#endif /* _TEST_BGP_POLICIES_H */
