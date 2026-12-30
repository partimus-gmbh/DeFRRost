// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rows of bgpd for the policies of the configuration: for each condition
 * and action of bgp_policy_clauses.h the function that makes its value from the
 * tree, and the AS path lists.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgpd.h"
#include "bgpd/bgp_policy_clauses.h"
#include "bgpd/bgp_policy_render.h"

/* No value is made yet: an entry with one of them never matches. */
static bool make_none_yet(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

#define LIST_AND_COUNTS "list regex-list match min-count max-count"
#define EXT_COMMUNITIES                                                                           \
	"route-target/as2 route-target/ipv4 route-target/as4 "                                    \
	"route-origin/as2 route-origin/ipv4 route-origin/as4 node-target/router-id color raw list"

static const struct policy_render_row rows[] = {
	{ .condition = &bgp_policy_prefix_list, .make = make_none_yet },
	{ .condition = &bgp_policy_ipv4_prefix_length, .make = make_none_yet },
	{ .condition = &bgp_policy_ipv6_prefix_length, .make = make_none_yet },
	{ .condition = &bgp_policy_next_hop_address, .make = make_none_yet },
	{ .condition = &bgp_policy_next_hop_prefix_list, .make = make_none_yet },
	{ .condition = &bgp_policy_next_hop_blackhole, .make = make_none_yet },
	{ .condition = &bgp_policy_gateway_ip_address, .make = make_none_yet },
	{ .condition = &bgp_policy_gateway_ip_prefix_list, .make = make_none_yet },
	{ .condition = &bgp_policy_gateway_ip_none, .make = make_none_yet },
	{ .condition = &bgp_policy_ip_family, .make = make_none_yet },
	{ .condition = &bgp_policy_community, .make = make_none_yet, .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_large_community,
	  .make = make_none_yet,
	  .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_extended_community,
	  .make = make_none_yet,
	  .leaves = LIST_AND_COUNTS },
	{ .condition = &bgp_policy_as_path_min_length, .make = make_none_yet },
	{ .condition = &bgp_policy_as_path_max_length, .make = make_none_yet },
	{ .condition = &bgp_policy_received_from_address, .make = make_none_yet },
	{ .condition = &bgp_policy_received_from_interface, .make = make_none_yet },
	{ .condition = &bgp_policy_received_from_group, .make = make_none_yet },
	{ .condition = &bgp_policy_received_from_prefix_list, .make = make_none_yet },
	{ .condition = &bgp_policy_received_from_this_router, .make = make_none_yet },
	{ .condition = &bgp_policy_sent_to_address, .make = make_none_yet },
	{ .condition = &bgp_policy_sent_to_interface, .make = make_none_yet },
	{ .condition = &bgp_policy_sent_to_group, .make = make_none_yet },
	{ .condition = &bgp_policy_protocol, .make = make_none_yet },
	{ .condition = &bgp_policy_source_vrf, .make = make_none_yet },
	{ .condition = &bgp_policy_next_hop_interface, .make = make_none_yet },
	{ .condition = &bgp_policy_metric, .make = make_none_yet },
	{ .condition = &bgp_policy_tag, .make = make_none_yet },
	{ .condition = &bgp_policy_local_preference, .make = make_none_yet },
	{ .condition = &bgp_policy_origin, .make = make_none_yet },
	{ .condition = &bgp_policy_as_path_list, .make = make_none_yet },
	{ .condition = &bgp_policy_mac_list, .make = make_none_yet },
	{ .condition = &bgp_policy_community_alias, .make = make_none_yet },
	{ .condition = &bgp_policy_large_community_alias, .make = make_none_yet },
	{ .condition = &bgp_policy_route_type, .make = make_none_yet },
	{ .condition = &bgp_policy_route_distinguisher,
	  .make = make_none_yet,
	  .leaves =
		  "as2/administrator as2/assigned-number ipv4/administrator ipv4/assigned-number as4/administrator as4/assigned-number" },
	{ .condition = &bgp_policy_l2vni, .make = make_none_yet },
	{ .condition = &bgp_policy_l3vni, .make = make_none_yet },
	{ .condition = &bgp_policy_rt2_label1, .make = make_none_yet },
	{ .condition = &bgp_policy_rt2_label2, .make = make_none_yet },
	{ .condition = &bgp_policy_rt5_label, .make = make_none_yet },
	{ .condition = &bgp_policy_vpn_dataplane, .make = make_none_yet },
	{ .condition = &bgp_policy_rpki, .make = make_none_yet },
	{ .condition = &bgp_policy_aspa, .make = make_none_yet, .leaves = "direction state" },
	{ .condition = &bgp_policy_rpki_extended_community, .make = make_none_yet },
	{ .action = &bgp_policy_exclude_as_path,
	  .make = make_none_yet,
	  .leaves = "all as-number list" },
	{ .action = &bgp_policy_replace_as_path,
	  .make = make_none_yet,
	  .leaves = "any as-number list with" },
	{ .action = &bgp_policy_prepend_as_path,
	  .make = make_none_yet,
	  .leaves = "as-number last-as sequence repeat" },
	{ .action = &bgp_policy_set_gateway_ip, .make = make_none_yet },
	{ .action = &bgp_policy_set_router_mac, .make = make_none_yet },
	{ .action = &bgp_policy_set_community,
	  .make = make_none_yet,
	  .leaves = "community well-known list" },
	{ .action = &bgp_policy_remove_community,
	  .make = make_none_yet,
	  .leaves = "all community well-known list regex-list" },
	{ .action = &bgp_policy_add_community,
	  .make = make_none_yet,
	  .leaves = "community well-known list" },
	{ .action = &bgp_policy_set_large_community,
	  .make = make_none_yet,
	  .leaves = "large-community list" },
	{ .action = &bgp_policy_remove_large_community,
	  .make = make_none_yet,
	  .leaves = "all large-community list regex-list" },
	{ .action = &bgp_policy_add_large_community,
	  .make = make_none_yet,
	  .leaves = "large-community list" },
	{ .action = &bgp_policy_set_extended_community,
	  .make = make_none_yet,
	  .leaves = EXT_COMMUNITIES },
	{ .action = &bgp_policy_remove_extended_community,
	  .make = make_none_yet,
	  .leaves = "all regex-list " EXT_COMMUNITIES },
	{ .action = &bgp_policy_add_extended_community,
	  .make = make_none_yet,
	  .leaves = EXT_COMMUNITIES },
	{ .action = &bgp_policy_set_link_bandwidth,
	  .make = make_none_yet,
	  .leaves = "type bandwidth non-transitive" },
	{ .action = &bgp_policy_set_next_hop,
	  .make = make_none_yet,
	  .leaves = "ipv4-address ipv6-global ipv6-link-local ipv6-prefer-global" },
	{ .action = &bgp_policy_set_next_hop_self, .make = make_none_yet },
	{ .action = &bgp_policy_set_next_hop_unchanged, .make = make_none_yet },
	{ .action = &bgp_policy_set_next_hop_peer_address, .make = make_none_yet },
	{ .action = &bgp_policy_set_next_hop_keep_label, .make = make_none_yet },
	{ .action = &bgp_policy_set_vpn_export_next_hop, .make = make_none_yet },
	{ .action = &bgp_policy_set_aigp_metric, .make = make_none_yet },
	{ .action = &bgp_policy_add_aigp_metric, .make = make_none_yet },
	{ .action = &bgp_policy_remove_aigp_metric, .make = make_none_yet },
	{ .action = &bgp_policy_set_metric, .make = make_none_yet },
	{ .action = &bgp_policy_add_metric, .make = make_none_yet },
	{ .action = &bgp_policy_subtract_metric, .make = make_none_yet },
	{ .action = &bgp_policy_set_local_preference, .make = make_none_yet },
	{ .action = &bgp_policy_add_local_preference, .make = make_none_yet },
	{ .action = &bgp_policy_subtract_local_preference, .make = make_none_yet },
	{ .action = &bgp_policy_set_tag, .make = make_none_yet },
	{ .action = &bgp_policy_set_color, .make = make_none_yet },
	{ .action = &bgp_policy_set_weight, .make = make_none_yet },
	{ .action = &bgp_policy_set_distance, .make = make_none_yet },
	{ .action = &bgp_policy_set_table, .make = make_none_yet },
	{ .action = &bgp_policy_set_origin, .make = make_none_yet },
	{ .action = &bgp_policy_set_originator_id, .make = make_none_yet },
	{ .action = &bgp_policy_set_label_index, .make = make_none_yet },
	{ .action = &bgp_policy_set_atomic_aggregate, .make = make_none_yet },
	{ .action = &bgp_policy_set_aggregator,
	  .make = make_none_yet,
	  .leaves = "as-number address" },
	{ .action = &bgp_policy_set_l3vpn_encapsulation, .make = make_none_yet },
	{ .action = &bgp_policy_set_l2vni, .make = make_none_yet },
	{ .action = &bgp_policy_set_l3vni, .make = make_none_yet },
	{ .action = &bgp_policy_set_rt2_label1, .make = make_none_yet },
	{ .action = &bgp_policy_set_rt2_label2, .make = make_none_yet },
	{ .action = &bgp_policy_set_rt5_label, .make = make_none_yet },
	{},
};

const struct policy_daemon bgp_policy_daemon = {
	.rows = rows,
	.value_new = bgp_policy_value_new,
};
