// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of bgpd for the statements of
 * lib/policy_statement.h, one row for each word of the schema (frr-policy).
 *
 * The object of each function is a struct bgp_policy_object. A condition reads
 * it, an action writes the attribute that its path names. Neither reads the
 * configuration nor a mark that a caller left on a neighbor.
 *
 * A value belongs to the content of the statement and is freed with it. What a
 * value names (a list, an AS path list) is the stable thing of a name and
 * outlives the content.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_POLICY_CLAUSES_H
#define _FRR_BGP_POLICY_CLAUSES_H

#include "ipaddr.h"
#include "policy_community_set.h"
#include "policy_statement.h"

#include "bgpd/bgp_policy_object.h"

struct as_list;
struct aspath;

/* The order of the actions of one entry. */
enum bgp_policy_rank {
	BGP_POLICY_RANK_AS_PATH_EXCLUDE,
	BGP_POLICY_RANK_AS_PATH_REPLACE,
	BGP_POLICY_RANK_AS_PATH_PREPEND,
	/* takes the router MAC off, so it runs before all that can put one on */
	BGP_POLICY_RANK_GATEWAY_IP,
	BGP_POLICY_RANK_COMMUNITY_REMOVE,
	BGP_POLICY_RANK_COMMUNITY_ADD,
	BGP_POLICY_RANK_LINK_BANDWIDTH,
	BGP_POLICY_RANK_ROUTER_MAC,
	BGP_POLICY_RANK_NEXT_HOP,
	BGP_POLICY_RANK_METRIC,
	/* reads the metric that the same entry set */
	BGP_POLICY_RANK_AIGP_METRIC,
};

/*
 * The stable thing of a list of communities of one kind: its values or its
 * patterns, and neither of the two while it has no content.
 */
struct bgp_policy_community_list {
	const struct policy_value_set *values;
	const struct policy_pattern_set *patterns;
};

/* from community, large-community, extended-community */
struct bgp_policy_community_value {
	/* NULL: the counts alone are asked */
	const struct bgp_policy_community_list *list;
	enum policy_community_match match;
	uint16_t min_count;
	uint16_t max_count;
	bool has_max;
};

/* action extended-community { set, remove, add } */
struct bgp_policy_community_change {
	/* remove alone: every value */
	bool all;
	/* the values that the entry has itself, NULL for none. Freed with the value */
	struct policy_value_set *values;
	/* NULL for none */
	const struct bgp_policy_community_list *list;
	/* remove alone, NULL for none */
	const struct bgp_policy_community_list *regex_list;
};

/* action aigp-metric set */
struct bgp_policy_aigp_value {
	/* the metric of the next hop, else metric */
	bool igp;
	uint64_t metric;
};

/* action as-path exclude: one of the three */
struct bgp_policy_as_path_exclude {
	bool all;
	struct as_list *list;
	/* the ASes as a path, freed with the value */
	struct aspath *as_numbers;
};

/* action as-path replace: one of any, list and as_number */
struct bgp_policy_as_path_replace {
	bool any;
	struct as_list *list;
	as_t as_number;
	/* 0: the AS that this router uses towards the neighbor */
	as_t with;
};

/* Room for a value of a row, all octets 0. The row frees it (value_free). */
extern void *bgp_policy_value_new(size_t size);

/* The value is a struct ipaddr. */
extern const struct policy_condition_type bgp_policy_next_hop_address;
extern const struct policy_condition_type bgp_policy_gateway_ip_address;
extern const struct policy_condition_type bgp_policy_received_from_address;
extern const struct policy_condition_type bgp_policy_sent_to_address;
/* The value is a struct policy_prefix_list, which is not freed. */
extern const struct policy_condition_type bgp_policy_prefix_list;
extern const struct policy_condition_type bgp_policy_next_hop_prefix_list;
extern const struct policy_condition_type bgp_policy_gateway_ip_prefix_list;
extern const struct policy_condition_type bgp_policy_received_from_prefix_list;
/* The value is a string. */
extern const struct policy_condition_type bgp_policy_received_from_interface;
extern const struct policy_condition_type bgp_policy_received_from_group;
extern const struct policy_condition_type bgp_policy_sent_to_interface;
extern const struct policy_condition_type bgp_policy_sent_to_group;
/* The value is an uint32_t, for ip-family it is AF_INET or AF_INET6. */
extern const struct policy_condition_type bgp_policy_ipv4_prefix_length;
extern const struct policy_condition_type bgp_policy_ipv6_prefix_length;
extern const struct policy_condition_type bgp_policy_as_path_min_length;
extern const struct policy_condition_type bgp_policy_as_path_max_length;
extern const struct policy_condition_type bgp_policy_ip_family;
/* The value is a struct bgp_policy_community_value. */
extern const struct policy_condition_type bgp_policy_community;
extern const struct policy_condition_type bgp_policy_large_community;
extern const struct policy_condition_type bgp_policy_extended_community;
/* No value. */
extern const struct policy_condition_type bgp_policy_next_hop_blackhole;
extern const struct policy_condition_type bgp_policy_gateway_ip_none;
extern const struct policy_condition_type bgp_policy_received_from_this_router;

/* No value. */
extern const struct policy_action_type bgp_policy_set_next_hop_self;
extern const struct policy_action_type bgp_policy_set_next_hop_unchanged;
extern const struct policy_action_type bgp_policy_remove_aigp_metric;
/* The value is a struct ipaddr. */
extern const struct policy_action_type bgp_policy_set_next_hop_keep_label;
extern const struct policy_action_type bgp_policy_set_gateway_ip;
/* The value is a struct ethaddr. */
extern const struct policy_action_type bgp_policy_set_router_mac;
/* The value is a struct bgp_policy_community_change. */
extern const struct policy_action_type bgp_policy_set_extended_community;
extern const struct policy_action_type bgp_policy_remove_extended_community;
extern const struct policy_action_type bgp_policy_add_extended_community;
/* The value is a struct bgp_policy_aigp_value, and an uint64_t to add. */
extern const struct policy_action_type bgp_policy_set_aigp_metric;
extern const struct policy_action_type bgp_policy_add_aigp_metric;
/* The value is a struct bgp_policy_as_path_exclude, a struct bgp_policy_as_path_replace. */
extern const struct policy_action_type bgp_policy_exclude_as_path;
extern const struct policy_action_type bgp_policy_replace_as_path;

/* All rows, by the words of the schema below `from` and `action`. NULL ends them. */
extern const struct policy_condition_type *const bgp_policy_condition_types[];
extern const struct policy_action_type *const bgp_policy_action_types[];

#endif /* _FRR_BGP_POLICY_CLAUSES_H */
