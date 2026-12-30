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
#include "policy_render.h"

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

/* The address of the next hop, one in the IPv6 form ::ffff:192.0.2.1 as IPv4. */
static struct ipaddr next_hop_address(const struct zebra_policy_object *obj)
{
	struct ipaddr address = {};

	if (!obj->nexthop)
		return address;
	switch (obj->nexthop->type) {
	case NEXTHOP_TYPE_IPV4:
	case NEXTHOP_TYPE_IPV4_IFINDEX:
		SET_IPADDR_V4(&address);
		address.ipaddr_v4 = obj->nexthop->gate.ipv4;
		break;
	case NEXTHOP_TYPE_IPV6:
	case NEXTHOP_TYPE_IPV6_IFINDEX:
		if (IS_MAPPED_IPV6(&obj->nexthop->gate.ipv6)) {
			SET_IPADDR_V4(&address);
			ipv4_mapped_ipv6_to_ipv4(&obj->nexthop->gate.ipv6, &address.ipaddr_v4);
			break;
		}
		SET_IPADDR_V6(&address);
		address.ipaddr_v6 = obj->nexthop->gate.ipv6;
		break;
	case NEXTHOP_TYPE_IFINDEX:
	case NEXTHOP_TYPE_BLACKHOLE:
		break;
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
	const struct zebra_policy_object *obj = object;

	return obj->nexthop && obj->nexthop->type == NEXTHOP_TYPE_BLACKHOLE;
}

static bool next_hop_interface_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct zebra_policy_object *obj = object;
	const struct interface *ifp;

	if (!obj->nexthop || obj->nexthop->ifindex == IFINDEX_INTERNAL)
		return false;
	ifp = if_lookup_by_name(value, obj->nexthop->vrf_id);
	return ifp && ifp->ifindex == obj->nexthop->ifindex;
}

static bool ipv4_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return prefix->family == AF_INET && prefix->prefixlen == *(const uint32_t *)value;
}

static bool ipv6_prefix_length_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return prefix->family == AF_INET6 && prefix->prefixlen == *(const uint32_t *)value;
}

static bool protocol_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct zebra_policy_object *obj = object;

	return (uint32_t)obj->re->type == *(const uint32_t *)value;
}

static bool protocol_instance_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	const struct zebra_policy_object *obj = object;

	return obj->re->instance == *(const uint32_t *)value;
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct zebra_policy_object *obj = object;

	return obj->re->tag == *(const uint32_t *)value;
}

static void source_address_set(const void *value, const struct prefix *prefix, void *object)
{
	struct zebra_policy_object *obj = object;

	obj->src = *(const struct ipaddr *)value;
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

/* No value is made yet: an entry with one of them never matches. */
static bool make_none_yet(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

static const struct policy_render_row rows[] = {
	{ .condition = &policy_condition_prefix_list, .make = make_none_yet },
	{ .condition = &zebra_policy_next_hop_address, .make = make_none_yet },
	{ .condition = &zebra_policy_next_hop_prefix_list, .make = make_none_yet },
	{ .condition = &zebra_policy_next_hop_blackhole, .make = make_none_yet },
	{ .condition = &zebra_policy_next_hop_interface, .make = make_none_yet },
	{ .condition = &zebra_policy_ipv4_prefix_length, .make = make_none_yet },
	{ .condition = &zebra_policy_ipv6_prefix_length, .make = make_none_yet },
	{ .condition = &zebra_policy_protocol, .make = make_none_yet },
	{ .condition = &zebra_policy_protocol_instance, .make = make_none_yet },
	{ .condition = &zebra_policy_tag, .make = make_none_yet },
	{ .action = &zebra_policy_set_source_address, .make = make_none_yet },
	{},
};

const struct policy_daemon zebra_policy_daemon = {
	.rows = rows,
	.value_new = zebra_policy_value_new,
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
