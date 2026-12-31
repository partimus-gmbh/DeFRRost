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
#include "policy_number_set.h"
#include "policy_statement.h"

#include "bgpd/bgp_aspath_ask.h"
#include "bgpd/bgp_policy_object.h"
#include "bgpd/bgp_rpki.h"

struct as_list;
struct aspath;
struct bgp_own_as_grant;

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
	/* each has a field of its own */
	BGP_POLICY_RANK_OTHER,
};

/* from community, large-community, extended-community */
struct bgp_policy_community_value {
	/* NULL: the counts alone are asked */
	const struct policy_value_list *list;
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
	const struct policy_value_list *list;
	/* remove alone, NULL for none */
	const struct policy_value_list *regex_list;
};

/* action aigp-metric set */
struct bgp_policy_aigp_value {
	/* the metric of the next hop, else metric */
	bool igp;
	uint64_t metric;
};

/* from as-path neighbor, transit, origin, anywhere and occurrences: one of the two */
struct bgp_policy_as_numbers {
	/* the ASes that the entry has itself, freed with the value */
	struct policy_number_set *own;
	const struct policy_number_list *list;
};

/* from as-path occurrences */
struct bgp_policy_as_occurrences {
	/* every AS there is where the entry names none */
	struct bgp_policy_as_numbers ases;
	enum aspath_counting counting;
	uint16_t min_count;
	uint16_t max_count;
	bool has_max;
};

/* action as-path exclude: one of the four */
struct bgp_policy_as_path_exclude {
	bool all;
	struct as_list *list;
	const struct policy_number_list *as_number_list;
	/* the ASes as a path, freed with the value */
	struct aspath *as_numbers;
};

/* action as-path replace: one of any, list, as_number_list and as_number */
struct bgp_policy_as_path_replace {
	bool any;
	struct as_list *list;
	const struct policy_number_list *as_number_list;
	as_t as_number;
	/* 0: the AS that this router uses towards the neighbor */
	as_t with;
};

/* action allow-own-as */
struct bgp_policy_own_as {
	/* the ASes that it is for, NULL: every one */
	const struct policy_number_list *list;
	/* what it gives now, held. Another list of ASes makes another one */
	struct bgp_own_as_grant *grant;
};

/* from aspa */
struct bgp_policy_aspa_value {
	/* BGP_ASPA_UPSTREAM or BGP_ASPA_DOWNSTREAM */
	int direction;
	enum aspa_states state;
};

/* from evpn and action evpn: a VNI or a label, or that the route has none (label 2) */
struct bgp_policy_evpn_label {
	uint32_t value;
	bool none;
};

/* action metric, local-preference: where the number comes from */
enum bgp_policy_number_source {
	BGP_POLICY_NUMBER_FIXED,
	BGP_POLICY_NUMBER_ROUND_TRIP_TIME,
	BGP_POLICY_NUMBER_IGP,
	BGP_POLICY_NUMBER_AIGP,
};

struct bgp_policy_number {
	enum bgp_policy_number_source source;
	uint32_t number;
};

/* action aggregator */
struct bgp_policy_aggregator {
	as_t as_number;
	struct in_addr address;
};

/* action next-hop: the leaves that hold an address, and what goes with them */
struct bgp_policy_next_hop_value {
	bool has_ipv4;
	bool has_ipv6_global;
	bool has_ipv6_link_local;
	bool ipv6_prefer_global;
	struct in_addr ipv4;
	struct in6_addr ipv6_global;
	struct in6_addr ipv6_link_local;
};

/* action as-path prepend: one of the two */
struct bgp_policy_as_path_prepend {
	/* the ASes as a path, freed with the value */
	struct aspath *as_numbers;
	/* the first AS of the path so often */
	unsigned int last_as;
};

/* action extended-community link-bandwidth */
enum bgp_policy_bandwidth_type {
	BGP_POLICY_BANDWIDTH_VALUE,
	BGP_POLICY_BANDWIDTH_CUMULATIVE,
	BGP_POLICY_BANDWIDTH_MULTIPATHS,
};

struct bgp_policy_link_bandwidth {
	enum bgp_policy_bandwidth_type type;
	/* Mbps */
	uint32_t bandwidth;
	bool non_transitive;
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
extern const struct policy_condition_type bgp_policy_next_hop_interface;
extern const struct policy_condition_type bgp_policy_received_from_group;
extern const struct policy_condition_type bgp_policy_sent_to_interface;
extern const struct policy_condition_type bgp_policy_sent_to_group;
/* The value is an uint32_t, for ip-family it is AF_INET or AF_INET6. */
extern const struct policy_condition_type bgp_policy_ipv4_prefix_length;
extern const struct policy_condition_type bgp_policy_ipv6_prefix_length;
extern const struct policy_condition_type bgp_policy_as_path_min_length;
extern const struct policy_condition_type bgp_policy_as_path_max_length;
extern const struct policy_condition_type bgp_policy_as_path_min_length_without_prepends;
extern const struct policy_condition_type bgp_policy_as_path_max_length_without_prepends;
extern const struct policy_condition_type bgp_policy_ip_family;
/* The value is a struct bgp_policy_community_value. */
extern const struct policy_condition_type bgp_policy_community;
extern const struct policy_condition_type bgp_policy_large_community;
extern const struct policy_condition_type bgp_policy_extended_community;
/* No value. */
extern const struct policy_condition_type bgp_policy_next_hop_blackhole;
extern const struct policy_condition_type bgp_policy_gateway_ip_none;
extern const struct policy_condition_type bgp_policy_received_from_this_router;
/* The value is an uint32_t: a number, a ZEBRA_ROUTE_, BGP_ORIGIN_, BGP_ENCAP_TYPE_ or RPKI_ value. */
extern const struct policy_condition_type bgp_policy_protocol;
extern const struct policy_condition_type bgp_policy_metric;
extern const struct policy_condition_type bgp_policy_tag;
extern const struct policy_condition_type bgp_policy_local_preference;
extern const struct policy_condition_type bgp_policy_origin;
extern const struct policy_condition_type bgp_policy_vpn_dataplane;
extern const struct policy_condition_type bgp_policy_rpki;
extern const struct policy_condition_type bgp_policy_rpki_extended_community;
/* The value is a mask of route types (1U << BGP_EVPN_MAC_IP_ROUTE), a struct prefix_rd. */
extern const struct policy_condition_type bgp_policy_route_type;
extern const struct policy_condition_type bgp_policy_route_distinguisher;
/* The value is a struct policy_vrf, a struct as_list. Neither is freed. */
extern const struct policy_condition_type bgp_policy_source_vrf;
extern const struct policy_condition_type bgp_policy_as_path_list;
/* The value is a struct bgp_policy_as_numbers, a struct bgp_policy_as_occurrences, none. */
extern const struct policy_condition_type bgp_policy_as_path_neighbor;
extern const struct policy_condition_type bgp_policy_as_path_transit;
extern const struct policy_condition_type bgp_policy_as_path_origin;
extern const struct policy_condition_type bgp_policy_as_path_anywhere;
extern const struct policy_condition_type bgp_policy_as_path_occurrences;
extern const struct policy_condition_type bgp_policy_as_path_as_set;
/* The value is a struct policy_value_list, which is not freed. */
extern const struct policy_condition_type bgp_policy_mac_list;
extern const struct policy_condition_type bgp_policy_community_alias;
extern const struct policy_condition_type bgp_policy_large_community_alias;
/* The value is a struct bgp_policy_evpn_label. */
extern const struct policy_condition_type bgp_policy_l2vni;
extern const struct policy_condition_type bgp_policy_l3vni;
extern const struct policy_condition_type bgp_policy_rt2_label1;
extern const struct policy_condition_type bgp_policy_rt2_label2;
extern const struct policy_condition_type bgp_policy_rt5_label;
/* The value is a struct bgp_policy_aspa_value. */
extern const struct policy_condition_type bgp_policy_aspa;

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
/* The value is a struct bgp_policy_number. */
extern const struct policy_action_type bgp_policy_set_metric;
extern const struct policy_action_type bgp_policy_add_metric;
extern const struct policy_action_type bgp_policy_subtract_metric;
extern const struct policy_action_type bgp_policy_set_local_preference;
extern const struct policy_action_type bgp_policy_add_local_preference;
extern const struct policy_action_type bgp_policy_subtract_local_preference;
/* The value is an uint32_t, for the encapsulation ZEBRA_IF_GRE or ZEBRA_IF_GRETAP. */
extern const struct policy_action_type bgp_policy_set_tag;
extern const struct policy_action_type bgp_policy_set_color;
extern const struct policy_action_type bgp_policy_set_weight;
extern const struct policy_action_type bgp_policy_set_distance;
extern const struct policy_action_type bgp_policy_set_table;
extern const struct policy_action_type bgp_policy_set_origin;
extern const struct policy_action_type bgp_policy_set_label_index;
extern const struct policy_action_type bgp_policy_set_l3vpn_encapsulation;
/* No value. */
extern const struct policy_action_type bgp_policy_set_atomic_aggregate;
extern const struct policy_action_type bgp_policy_set_next_hop_peer_address;
/* The value is a struct in_addr, a struct bgp_policy_aggregator. */
extern const struct policy_action_type bgp_policy_set_originator_id;
extern const struct policy_action_type bgp_policy_set_aggregator;
/* The value is a struct bgp_policy_evpn_label. */
extern const struct policy_action_type bgp_policy_set_l2vni;
extern const struct policy_action_type bgp_policy_set_l3vni;
extern const struct policy_action_type bgp_policy_set_rt2_label1;
extern const struct policy_action_type bgp_policy_set_rt2_label2;
extern const struct policy_action_type bgp_policy_set_rt5_label;
/* The value is a struct bgp_policy_next_hop_value, a struct ipaddr. */
extern const struct policy_action_type bgp_policy_set_next_hop;
extern const struct policy_action_type bgp_policy_set_vpn_export_next_hop;
/* The value is a struct bgp_policy_community_change. */
extern const struct policy_action_type bgp_policy_set_community;
extern const struct policy_action_type bgp_policy_remove_community;
extern const struct policy_action_type bgp_policy_add_community;
extern const struct policy_action_type bgp_policy_set_large_community;
extern const struct policy_action_type bgp_policy_remove_large_community;
extern const struct policy_action_type bgp_policy_add_large_community;
/* The value is a struct bgp_policy_as_path_prepend, a struct bgp_policy_link_bandwidth. */
extern const struct policy_action_type bgp_policy_prepend_as_path;
/* The value is a struct bgp_policy_own_as. The route itself stays as it is. */
extern const struct policy_action_type bgp_policy_allow_own_as;
extern const struct policy_action_type bgp_policy_set_link_bandwidth;

/*
 * A list of communities that a show names, of large ones, NULL for none: one of
 * values, or one of patterns, which can not be asked for exactly these.
 */
extern struct policy_config *bgp_policy_community_list_find(const char *name, bool large,
							    bool exact);
/* Whether attr has a community of the list, exact: all of them and no other. */
extern bool bgp_policy_community_list_has(const struct policy_config *list,
					  const struct attr *attr, bool exact);

#endif /* _FRR_BGP_POLICY_CLAUSES_H */
