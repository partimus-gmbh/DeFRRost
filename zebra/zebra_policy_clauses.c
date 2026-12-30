// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of zebra for the statements of a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "nexthop.h"
#include "policy_prefix_set.h"

#include "zebra/zebra_policy_clauses.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_POLICY_VALUE, "zebra policy clause value");

void *zebra_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_ZEBRA_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_ZEBRA_POLICY_VALUE, value);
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

static bool protocol_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool protocol_instance_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	return false;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static void source_address_set(const void *value, const struct prefix *prefix, void *object)
{
}

const struct policy_condition_type zebra_policy_next_hop_address = {
	.name = "next-hop/address",
	.holds = next_hop_address_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_next_hop_prefix_list = {
	.name = "next-hop/prefix-list",
	.holds = next_hop_prefix_list_holds,
};

const struct policy_condition_type zebra_policy_next_hop_blackhole = {
	.name = "next-hop/type",
	.holds = next_hop_blackhole_holds,
};

const struct policy_condition_type zebra_policy_next_hop_interface = {
	.name = "next-hop/interface",
	.holds = next_hop_interface_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_ipv4_prefix_length = {
	.name = "ipv4-prefix-length",
	.holds = ipv4_prefix_length_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_ipv6_prefix_length = {
	.name = "ipv6-prefix-length",
	.holds = ipv6_prefix_length_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_protocol = {
	.name = "protocol",
	.holds = protocol_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_protocol_instance = {
	.name = "protocol-instance",
	.holds = protocol_instance_holds,
	.value_free = value_free,
};

const struct policy_condition_type zebra_policy_tag = {
	.name = "tag",
	.holds = tag_holds,
	.value_free = value_free,
};

const struct policy_action_type zebra_policy_set_source_address = {
	.name = "source-address",
	.change = source_address_set,
	.value_free = value_free,
};

const struct policy_condition_type *const zebra_policy_condition_types[] = {
	&policy_condition_prefix_list,
	&zebra_policy_next_hop_address,
	&zebra_policy_next_hop_prefix_list,
	&zebra_policy_next_hop_blackhole,
	&zebra_policy_next_hop_interface,
	&zebra_policy_ipv4_prefix_length,
	&zebra_policy_ipv6_prefix_length,
	&zebra_policy_protocol,
	&zebra_policy_protocol_instance,
	&zebra_policy_tag,
	NULL,
};

const struct policy_action_type *const zebra_policy_action_types[] = {
	&zebra_policy_set_source_address,
	NULL,
};

static void *object_copy(const void *object)
{
	struct zebra_policy_object *copy = XMALLOC(MTYPE_ZEBRA_POLICY_VALUE, sizeof(*copy));

	*copy = *(const struct zebra_policy_object *)object;
	return copy;
}

static void object_take(void *object, void *copy)
{
	*(struct zebra_policy_object *)object = *(const struct zebra_policy_object *)copy;
	XFREE(MTYPE_ZEBRA_POLICY_VALUE, copy);
}

const struct policy_route_ops zebra_policy_route_ops = {
	.copy = object_copy,
	.take = object_take,
	.drop = value_free,
};
