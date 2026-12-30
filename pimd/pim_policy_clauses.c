// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions of pimd and pim6d for the statements of a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "if.h"
#include "memory.h"
#include "policy_prefix_set.h"
#include "policy_render.h"

#include "pimd/pim_memory.h"
#include "pimd/pim_policy_clauses.h"

DEFINE_MTYPE_STATIC(PIMD, PIM_POLICY_VALUE, "PIM policy clause value");

void *pim_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_PIM_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_PIM_POLICY_VALUE, value);
}

/* An entry of the list takes the address whatever its lengths are. */
static bool list_takes(const struct policy_prefix_list *list, const struct ipaddr *address)
{
	struct prefix host = { .family = ipaddr_family(address) };

	if (IS_IPADDR_V4(address)) {
		host.prefixlen = IPV4_MAX_BITLEN;
		host.u.prefix4 = address->ipaddr_v4;
	} else {
		host.prefixlen = IPV6_MAX_BITLEN;
		host.u.prefix6 = address->ipaddr_v6;
	}
	return policy_prefix_set_match(list->set, &host, true);
}

static bool source_address_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct pim_policy_object *obj = object;

	return ipaddr_is_same(&obj->sg->src, value);
}

static bool group_address_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct pim_policy_object *obj = object;

	return ipaddr_is_same(&obj->sg->grp, value);
}

static bool source_prefix_list_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	const struct pim_policy_object *obj = object;

	return list_takes(value, &obj->sg->src);
}

static bool group_prefix_list_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	const struct pim_policy_object *obj = object;

	return list_takes(value, &obj->sg->grp);
}

static bool interface_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct pim_policy_object *obj = object;

	return obj->interface && strmatch(obj->interface->name, value);
}

static bool source_interface_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	const struct pim_policy_object *obj = object;

	return obj->source_interface && strmatch(obj->source_interface->name, value);
}

const struct policy_condition_type pim_policy_source_address = {
	.name = "multicast/source-address",
	.holds = source_address_holds,
	.value_free = value_free,
};

const struct policy_condition_type pim_policy_group_address = {
	.name = "multicast/group-address",
	.holds = group_address_holds,
	.value_free = value_free,
};

const struct policy_condition_type pim_policy_source_prefix_list = {
	.name = "multicast/source-prefix-list",
	.holds = source_prefix_list_holds,
};

const struct policy_condition_type pim_policy_group_prefix_list = {
	.name = "multicast/group-prefix-list",
	.holds = group_prefix_list_holds,
};

const struct policy_condition_type pim_policy_interface = {
	.name = "multicast/interface",
	.holds = interface_holds,
	.value_free = value_free,
};

const struct policy_condition_type pim_policy_source_interface = {
	.name = "multicast/source-interface",
	.holds = source_interface_holds,
	.value_free = value_free,
};

/* No value is made yet: an entry with one of them never matches. */
static bool make_none_yet(struct policy_render *render, const struct lyd_node *node, void **value)
{
	return false;
}

static const struct policy_render_row rows[] = {
	{ .condition = &pim_policy_source_address, .make = make_none_yet },
	{ .condition = &pim_policy_group_address, .make = make_none_yet },
	{ .condition = &pim_policy_source_prefix_list, .make = make_none_yet },
	{ .condition = &pim_policy_group_prefix_list, .make = make_none_yet },
	{ .condition = &pim_policy_interface, .make = make_none_yet },
	{ .condition = &pim_policy_source_interface, .make = make_none_yet },
	{},
};

const struct policy_daemon pim_policy_daemon = {
	.rows = rows,
	.value_new = pim_policy_value_new,
};
