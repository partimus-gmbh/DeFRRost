// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of ospf6d for the statements of a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "libospf.h"
#include "memory.h"

#include "ospf6d/ospf6_policy_clauses.h"
#include "ospf6d/ospf6d.h"

DEFINE_MTYPE_STATIC(OSPF6D, OSPF6_POLICY_VALUE, "OSPF6 policy clause value");

void *ospf6_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_OSPF6_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_OSPF6_POLICY_VALUE, value);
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

static void metric_type_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
}

static void forwarding_address_set(const void *value, const struct prefix *prefix, void *object)
{
}

const struct policy_condition_type ospf6_policy_next_hop_interface = {
	.name = "next-hop/interface",
	.holds = next_hop_interface_holds,
	.value_free = value_free,
};

const struct policy_condition_type ospf6_policy_tag = {
	.name = "tag",
	.holds = tag_holds,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_set_metric = {
	.name = "metric/set",
	.change = metric_set,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_add_metric = {
	.name = "metric/add",
	.change = metric_add,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_subtract_metric = {
	.name = "metric/subtract",
	.change = metric_subtract,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_set_metric_type = {
	.name = "metric-type",
	.change = metric_type_set,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_set_tag = {
	.name = "tag",
	.change = tag_set,
	.value_free = value_free,
};

const struct policy_action_type ospf6_policy_set_forwarding_address = {
	.name = "forwarding-address",
	.change = forwarding_address_set,
	.value_free = value_free,
};

const struct policy_condition_type *const ospf6_policy_condition_types[] = {
	&policy_condition_prefix_list,
	&ospf6_policy_next_hop_interface,
	&ospf6_policy_tag,
	NULL,
};

const struct policy_action_type *const ospf6_policy_action_types[] = {
	&ospf6_policy_set_metric,
	&ospf6_policy_add_metric,
	&ospf6_policy_subtract_metric,
	&ospf6_policy_set_metric_type,
	&ospf6_policy_set_tag,
	&ospf6_policy_set_forwarding_address,
	NULL,
};

static void *object_copy(const void *object)
{
	struct ospf6_policy_object *copy = XMALLOC(MTYPE_OSPF6_POLICY_VALUE, sizeof(*copy));

	*copy = *(const struct ospf6_policy_object *)object;
	return copy;
}

static void object_take(void *object, void *copy)
{
	*(struct ospf6_policy_object *)object = *(const struct ospf6_policy_object *)copy;
	XFREE(MTYPE_OSPF6_POLICY_VALUE, copy);
}

const struct policy_route_ops ospf6_policy_route_ops = {
	.copy = object_copy,
	.take = object_take,
	.drop = value_free,
};
