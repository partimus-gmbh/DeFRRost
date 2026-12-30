// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of ospfd for the statements of
 * lib/policy_statement.h, one row for each word of the schema (frr-policy).
 *
 * The object of each function is a struct ospf_policy_object. A condition reads
 * it, an action writes it, and neither reads the configuration.
 * The name of an interface is looked up in the VRF of the instance.
 *
 * A value belongs to the content of the statement and is freed with it. A
 * prefix list is the stable thing of a name and outlives the content.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _OSPF_POLICY_CLAUSES_H
#define _OSPF_POLICY_CLAUSES_H

#include "ipaddr.h"
#include "policy_statement.h"
#include "vrf.h"

/*
 * A route that is redistributed. The first part is what zebra said and what is
 * configured without a policy, the second what an action writes.
 */
struct ospf_policy_object {
	vrf_id_t vrf_id;
	/* of the next hop, 0 for none */
	ifindex_t ifindex;
	/* IPADDR_NONE for a route without one */
	struct ipaddr next_hop;
	bool blackhole;
	/* the metric that the route has in the routing table */
	uint32_t table_metric;
	/* the metric that the route is advertised with when no action sets one */
	uint32_t default_metric;

	/* that of the route until an action sets another */
	route_tag_t tag;
	/* whether an action set the metric */
	bool has_metric;
	uint32_t metric;
	/* 1 or 2, 0 when no action set it */
	uint8_t metric_type;
};

/* Room for a value of a row, all octets 0. The row frees it (value_free). */
extern void *ospf_policy_value_new(size_t size);

/* The value is a struct ipaddr. */
extern const struct policy_condition_type ospf_policy_next_hop_address;
/* The value is a struct policy_prefix_list, which is not freed. */
extern const struct policy_condition_type ospf_policy_next_hop_prefix_list;
/* No value. */
extern const struct policy_condition_type ospf_policy_next_hop_blackhole;
/* The value is a string. */
extern const struct policy_condition_type ospf_policy_next_hop_interface;
/* The value is an uint32_t. */
extern const struct policy_condition_type ospf_policy_tag;

/* The value is an uint32_t, for metric-type it is 1 or 2. */
extern const struct policy_action_type ospf_policy_set_metric;
extern const struct policy_action_type ospf_policy_add_metric;
extern const struct policy_action_type ospf_policy_subtract_metric;
extern const struct policy_action_type ospf_policy_minimum_metric;
extern const struct policy_action_type ospf_policy_maximum_metric;
extern const struct policy_action_type ospf_policy_set_metric_type;
extern const struct policy_action_type ospf_policy_set_tag;

/* Every row that the daemon has, NULL behind the last. */
extern const struct policy_condition_type *const ospf_policy_condition_types[];
extern const struct policy_action_type *const ospf_policy_action_types[];

extern const struct policy_route_ops ospf_policy_route_ops;

#endif /* _OSPF_POLICY_CLAUSES_H */
