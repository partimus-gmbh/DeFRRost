// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of ospfd for the statements of a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "libospf.h"
#include "memory.h"
#include "policy_prefix_set.h"

#include "ospfd/ospf_memory.h"
#include "ospfd/ospf_policy_clauses.h"

DEFINE_MTYPE_STATIC(OSPFD, OSPF_POLICY_VALUE, "OSPF policy clause value");

/* The order of the actions of one entry. */
enum {
	RANK_CHANGE,
	RANK_MINIMUM,
	RANK_MAXIMUM,
};

void *ospf_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_OSPF_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_OSPF_POLICY_VALUE, value);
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

static bool next_hop_interface_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static void metric_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_add(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_subtract(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_minimum(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_maximum(const void *value, const struct prefix *prefix, void *object)
{
}

static void metric_type_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
}

const struct policy_condition_type ospf_policy_next_hop_address = {
	.name = "next-hop/address",
	.holds = next_hop_address_holds,
	.value_free = value_free,
};

const struct policy_condition_type ospf_policy_next_hop_prefix_list = {
	.name = "next-hop/prefix-list",
	.holds = next_hop_prefix_list_holds,
};

const struct policy_condition_type ospf_policy_next_hop_blackhole = {
	.name = "next-hop/type",
	.holds = next_hop_blackhole_holds,
};

const struct policy_condition_type ospf_policy_next_hop_interface = {
	.name = "next-hop/interface",
	.holds = next_hop_interface_holds,
	.value_free = value_free,
};

const struct policy_condition_type ospf_policy_tag = {
	.name = "tag",
	.holds = tag_holds,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_set_metric = {
	.name = "metric/set",
	.rank = RANK_CHANGE,
	.change = metric_set,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_add_metric = {
	.name = "metric/add",
	.rank = RANK_CHANGE,
	.change = metric_add,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_subtract_metric = {
	.name = "metric/subtract",
	.rank = RANK_CHANGE,
	.change = metric_subtract,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_minimum_metric = {
	.name = "metric/minimum",
	.rank = RANK_MINIMUM,
	.change = metric_minimum,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_maximum_metric = {
	.name = "metric/maximum",
	.rank = RANK_MAXIMUM,
	.change = metric_maximum,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_set_metric_type = {
	.name = "metric-type",
	.rank = RANK_CHANGE,
	.change = metric_type_set,
	.value_free = value_free,
};

const struct policy_action_type ospf_policy_set_tag = {
	.name = "tag",
	.rank = RANK_CHANGE,
	.change = tag_set,
	.value_free = value_free,
};

const struct policy_condition_type *const ospf_policy_condition_types[] = {
	&policy_condition_prefix_list,
	&ospf_policy_next_hop_address,
	&ospf_policy_next_hop_prefix_list,
	&ospf_policy_next_hop_blackhole,
	&ospf_policy_next_hop_interface,
	&ospf_policy_tag,
	NULL,
};

const struct policy_action_type *const ospf_policy_action_types[] = {
	&ospf_policy_set_metric,      &ospf_policy_add_metric,
	&ospf_policy_subtract_metric, &ospf_policy_minimum_metric,
	&ospf_policy_maximum_metric,  &ospf_policy_set_metric_type,
	&ospf_policy_set_tag,	      NULL,
};

static void *object_copy(const void *object)
{
	struct ospf_policy_object *copy = XMALLOC(MTYPE_OSPF_POLICY_VALUE, sizeof(*copy));

	*copy = *(const struct ospf_policy_object *)object;
	return copy;
}

static void object_take(void *object, void *copy)
{
	*(struct ospf_policy_object *)object = *(const struct ospf_policy_object *)copy;
	XFREE(MTYPE_OSPF_POLICY_VALUE, copy);
}

const struct policy_route_ops ospf_policy_route_ops = {
	.copy = object_copy,
	.take = object_take,
	.drop = value_free,
};
