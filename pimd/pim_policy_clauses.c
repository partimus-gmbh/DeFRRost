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

static bool source_address_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool group_address_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool source_prefix_list_holds(const void *value, const struct prefix *prefix,
				     const void *object)
{
	return false;
}

static bool group_prefix_list_holds(const void *value, const struct prefix *prefix,
				    const void *object)
{
	return false;
}

static bool interface_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return false;
}

static bool source_interface_holds(const void *value, const struct prefix *prefix,
				   const void *object)
{
	return false;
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

const struct policy_condition_type *const pim_policy_condition_types[] = {
	&pim_policy_source_address,
	&pim_policy_group_address,
	&pim_policy_source_prefix_list,
	&pim_policy_group_prefix_list,
	&pim_policy_interface,
	&pim_policy_source_interface,
	NULL,
};
