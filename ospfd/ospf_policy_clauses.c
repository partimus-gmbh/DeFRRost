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
#include "policy_render.h"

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

/* The next hop, one in the IPv6 form ::ffff:192.0.2.1 as IPv4. */
static struct ipaddr next_hop_address(const struct ospf_policy_object *obj)
{
	struct ipaddr address = obj->next_hop;

	if (IS_IPADDR_V6(&address) && IS_MAPPED_IPV6(&address.ipaddr_v6)) {
		SET_IPADDR_V4(&address);
		ipv4_mapped_ipv6_to_ipv4(&obj->next_hop.ipaddr_v6, &address.ipaddr_v4);
	}
	return address;
}

/* address as a prefix of full length, false for none */
static bool host_prefix(const struct ipaddr *address, struct prefix *host)
{
	memset(host, 0, sizeof(*host));
	host->family = ipaddr_family(address);
	if (IS_IPADDR_V4(address)) {
		host->prefixlen = IPV4_MAX_BITLEN;
		host->u.prefix4 = address->ipaddr_v4;
	} else if (IS_IPADDR_V6(address)) {
		host->prefixlen = IPV6_MAX_BITLEN;
		host->u.prefix6 = address->ipaddr_v6;
	}
	return !IS_IPADDR_NONE(address);
}

static bool next_hop_address_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	const struct ipaddr address = next_hop_address(object);

	return ipaddr_is_same(&address, value);
}

static bool next_hop_prefix_list_holds(const void *value, const struct prefix *prefix,
				       const void *object)
{
	const struct ipaddr address = next_hop_address(object);
	const struct policy_prefix_list *list = value;
	struct prefix host;

	return host_prefix(&address, &host) && policy_prefix_set_match(list->set, &host, false);
}

static bool next_hop_blackhole_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct ospf_policy_object *obj = object;

	return obj->blackhole;
}

static bool next_hop_interface_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct ospf_policy_object *obj = object;
	const struct interface *ifp;

	if (obj->ifindex == IFINDEX_INTERNAL)
		return false;
	ifp = if_lookup_by_name(value, obj->vrf_id);
	return ifp && ifp->ifindex == obj->ifindex;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct ospf_policy_object *obj = object;

	return obj->tag == *(const uint32_t *)value;
}

/* What an action starts from: the metric of an earlier one, else that of the routing table. */
static uint32_t metric_now(const struct ospf_policy_object *obj)
{
	return obj->has_metric ? obj->metric : obj->table_metric;
}

/* The field of an external route has 24 bits. */
static void metric_put(struct ospf_policy_object *obj, uint64_t metric)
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

/* A bound that nothing changed the metric before holds for the one of the configuration. */
static uint32_t metric_bounded(const struct ospf_policy_object *obj)
{
	return obj->has_metric ? obj->metric : obj->default_metric;
}

static void metric_minimum(const void *value, const struct prefix *prefix, void *object)
{
	const uint32_t minimum = *(const uint32_t *)value;

	if (metric_bounded(object) < minimum)
		metric_put(object, minimum);
}

static void metric_maximum(const void *value, const struct prefix *prefix, void *object)
{
	const uint32_t maximum = *(const uint32_t *)value;

	if (metric_bounded(object) > maximum)
		metric_put(object, maximum);
}

static void metric_type_set(const void *value, const struct prefix *prefix, void *object)
{
	struct ospf_policy_object *obj = object;

	obj->metric_type = *(const uint32_t *)value;
}

static void tag_set(const void *value, const struct prefix *prefix, void *object)
{
	struct ospf_policy_object *obj = object;

	obj->tag = *(const uint32_t *)value;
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

/* No value is made yet: an entry with one of them never matches. */
static bool make_none_yet(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

static const struct policy_render_row rows[] = {
	{ .condition = &policy_condition_prefix_list, .make = make_none_yet },
	{ .condition = &ospf_policy_next_hop_address, .make = make_none_yet },
	{ .condition = &ospf_policy_next_hop_prefix_list, .make = make_none_yet },
	{ .condition = &ospf_policy_next_hop_blackhole, .make = make_none_yet },
	{ .condition = &ospf_policy_next_hop_interface, .make = make_none_yet },
	{ .condition = &ospf_policy_tag, .make = make_none_yet },
	{ .action = &ospf_policy_set_metric, .make = make_none_yet },
	{ .action = &ospf_policy_add_metric, .make = make_none_yet },
	{ .action = &ospf_policy_subtract_metric, .make = make_none_yet },
	{ .action = &ospf_policy_minimum_metric, .make = make_none_yet },
	{ .action = &ospf_policy_maximum_metric, .make = make_none_yet },
	{ .action = &ospf_policy_set_metric_type, .make = make_none_yet },
	{ .action = &ospf_policy_set_tag, .make = make_none_yet },
	{},
};

const struct policy_daemon ospf_policy_daemon = {
	.rows = rows,
	.value_new = ospf_policy_value_new,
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
