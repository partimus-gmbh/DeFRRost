// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of bgpd for the statements of
 * lib/policy_statement.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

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
#include "bgpd/bgp_nht.h"
#include "bgpd/bgp_pbr.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_table.h"

DEFINE_MTYPE_STATIC(BGPD, BGP_POLICY_VALUE, "BGP policy value");

/* The questions a row answers with yes. */
#define CONDITION (1U << POLICY_ASK_CONDITION)
#define RECEIVER  (1U << POLICY_ASK_RECEIVER)
#define CHANGE	  (1U << POLICY_ASK_CHANGES)

void *bgp_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_BGP_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_BGP_POLICY_VALUE, value);
}

static bool next_hop_address_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	return false;
}

static bool next_hop_prefix_list_holds(const void *value, const struct prefix *prefix,
				       const void *object)
{
	return false;
}

static bool next_hop_blackhole_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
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

static void next_hop_self(const void *value, const struct prefix *prefix, void *object)
{
}

static void next_hop_unchanged(const void *value, const struct prefix *prefix, void *object)
{
}

static void next_hop_keep_label(const void *value, const struct prefix *prefix, void *object)
{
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

static bool gateway_ip_address_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool gateway_ip_prefix_list_holds(const void *value, const struct prefix *prefix,
					 const void *object)
{
	return false;
}

static bool gateway_ip_none_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	return false;
}

static bool ip_family_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static void gateway_ip_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void router_mac_set(const void *value, const struct prefix *prefix, void *object)
{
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

static bool community_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool large_community_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	return false;
}

static bool extended_community_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool as_path_min_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool as_path_max_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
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

static bool ip_prefix_list_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool ipv4_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool ipv6_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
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

static unsigned int written_answers(const void *value)
{
	return 0;
}

static unsigned int removed_answers(const void *value)
{
	return 0;
}

static void extended_community_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void extended_community_remove(const void *value, const struct prefix *prefix, void *object)
{
}

static void extended_community_add(const void *value, const struct prefix *prefix, void *object)
{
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
}

static void aigp_metric_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void aigp_metric_remove(const void *value, const struct prefix *prefix, void *object)
{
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

static bool received_from_address_holds(const void *value, const struct prefix *prefix,
					const void *object)
{
	return false;
}

static bool received_from_interface_holds(const void *value, const struct prefix *prefix,
					  const void *object)
{
	return false;
}

static bool received_from_group_holds(const void *value, const struct prefix *prefix,
				      const void *object)
{
	return false;
}

static bool received_from_prefix_list_holds(const void *value, const struct prefix *prefix,
					    const void *object)
{
	return false;
}

static bool received_from_this_router_holds(const void *value, const struct prefix *prefix,
					    const void *object)
{
	return false;
}

static bool sent_to_address_holds(const void *value, const struct prefix *prefix,
				  const void *object)
{
	return false;
}

static bool sent_to_interface_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	return false;
}

static bool sent_to_group_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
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

static void as_path_exclude(const void *value, const struct prefix *prefix, void *object)
{
}

static void as_path_replace(const void *value, const struct prefix *prefix, void *object)
{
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
	NULL,
};

const struct policy_action_type *const bgp_policy_action_types[] = {
	&bgp_policy_exclude_as_path,	    &bgp_policy_replace_as_path,
	&bgp_policy_set_gateway_ip,	    &bgp_policy_set_router_mac,
	&bgp_policy_set_extended_community, &bgp_policy_remove_extended_community,
	&bgp_policy_add_extended_community, &bgp_policy_set_next_hop_self,
	&bgp_policy_set_next_hop_unchanged, &bgp_policy_set_next_hop_keep_label,
	&bgp_policy_set_aigp_metric,	    &bgp_policy_add_aigp_metric,
	&bgp_policy_remove_aigp_metric,	    NULL,
};
