// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of zebra for the statements of
 * lib/policy_statement.h, one row for each word of the schema (frr-policy).
 *
 * The object of each function is a struct zebra_policy_object. A condition reads
 * it, an action writes it, and neither reads the configuration.
 * The name of an interface is looked up in the VRF of the next hop.
 *
 * A value belongs to the content of the statement and is freed with it. A
 * prefix list is the stable thing of a name and outlives the content.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_POLICY_CLAUSES_H
#define _ZEBRA_POLICY_CLAUSES_H

#include "ipaddr.h"
#include "policy_statement.h"

#include "zebra/rib.h"

struct zebra_policy_object {
	const struct route_entry *re;
	/* the one next hop of the route that is asked about, NULL for a route without */
	const struct nexthop *nexthop;
	/* the source address that an action set, IPADDR_NONE without one */
	struct ipaddr src;
};

/* Room for a value of a row, all octets 0. The row frees it (value_free). */
extern void *zebra_policy_value_new(size_t size);

/* The value is a struct ipaddr. */
extern const struct policy_condition_type zebra_policy_next_hop_address;
/* The value is a struct policy_prefix_list, which is not freed. */
extern const struct policy_condition_type zebra_policy_next_hop_prefix_list;
/* No value. */
extern const struct policy_condition_type zebra_policy_next_hop_blackhole;
/* The value is a string. */
extern const struct policy_condition_type zebra_policy_next_hop_interface;
/* The value is an uint32_t, for protocol it is ZEBRA_ROUTE_BGP and the like. */
extern const struct policy_condition_type zebra_policy_ipv4_prefix_length;
extern const struct policy_condition_type zebra_policy_ipv6_prefix_length;
extern const struct policy_condition_type zebra_policy_protocol;
extern const struct policy_condition_type zebra_policy_protocol_instance;
extern const struct policy_condition_type zebra_policy_tag;

/* The value is a struct ipaddr. */
extern const struct policy_action_type zebra_policy_set_source_address;

/* Every row that the daemon has, NULL behind the last. */
extern const struct policy_condition_type *const zebra_policy_condition_types[];
extern const struct policy_action_type *const zebra_policy_action_types[];

extern const struct policy_route_ops zebra_policy_route_ops;

#endif /* _ZEBRA_POLICY_CLAUSES_H */
