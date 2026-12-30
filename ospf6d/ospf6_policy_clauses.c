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
#include "policy_render.h"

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
	const struct ospf6_policy_object *obj = object;
	const struct interface *ifp;

	if (obj->ifindex == IFINDEX_INTERNAL)
		return false;
	ifp = if_lookup_by_name(value, obj->vrf_id);
	return ifp && ifp->ifindex == obj->ifindex;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct ospf6_policy_object *obj = object;

	return obj->tag == *(const uint32_t *)value;
}

/* What an action starts from: the metric of an earlier one, else that of the routing table. */
static uint32_t metric_now(const struct ospf6_policy_object *obj)
{
	return obj->has_metric ? obj->metric : obj->table_metric;
}

/* The field of an external route has 24 bits. */
static void metric_put(struct ospf6_policy_object *obj, uint64_t metric)
{
	obj->metric = MIN(metric, OSPF_LS_INFINITY);
	obj->has_metric = true;
}

static void metric_set(const void *value, const struct prefix *prefix, void *object)
{
	metric_put(object, *(const uint32_t *)value);
}

static void metric_add(const void *value, const struct prefix *prefix, void *object)
{
	metric_put(object, (uint64_t)metric_now(object) + *(const uint32_t *)value);
}

static void metric_subtract(const void *value, const struct prefix *prefix, void *object)
{
	const uint32_t metric = metric_now(object), less = *(const uint32_t *)value;

	metric_put(object, metric > less ? metric - less : 0);
}

static void metric_type_set(const void *value, const struct prefix *prefix, void *object)
{
	struct ospf6_policy_object *obj = object;

	obj->metric_type = *(const uint32_t *)value;
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
	struct ospf6_policy_object *obj = object;

	obj->tag = *(const uint32_t *)value;
}

static void forwarding_address_set(const void *value, const struct prefix *prefix, void *object)
{
	struct ospf6_policy_object *obj = object;

	obj->forwarding = *(const struct in6_addr *)value;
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

static bool make_forwarding_address(struct policy_render *render, const struct lyd_node *node,
				    void **value)
{
	struct in6_addr address;

	if (inet_pton(AF_INET6, lyd_get_value(node), &address) != 1)
		return false;
	*value = policy_render_value(render, sizeof(address));
	*(struct in6_addr *)*value = address;
	return true;
}

static const struct policy_render_row rows[] = {
	{ .condition = &policy_condition_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &ospf6_policy_next_hop_interface, .make = policy_make_text },
	{ .condition = &ospf6_policy_tag, .make = policy_make_uint32 },
	{ .action = &ospf6_policy_set_metric, .make = policy_make_uint32 },
	{ .action = &ospf6_policy_add_metric, .make = policy_make_uint32 },
	{ .action = &ospf6_policy_subtract_metric, .make = policy_make_uint32 },
	{ .action = &ospf6_policy_set_metric_type, .make = policy_make_metric_type },
	{ .action = &ospf6_policy_set_tag, .make = policy_make_uint32 },
	{ .action = &ospf6_policy_set_forwarding_address, .make = make_forwarding_address },
	{},
};

const struct policy_daemon ospf6_policy_daemon = {
	.rows = rows,
	.value_new = ospf6_policy_value_new,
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
