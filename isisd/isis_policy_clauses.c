// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The conditions and actions of isisd for the statements of a policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_render.h"

#include "isisd/isisd.h"
#include "isisd/isis_policy_clauses.h"
#include "isisd/isis_redist.h"

DEFINE_MTYPE_STATIC(ISISD, ISIS_POLICY_VALUE, "ISIS policy clause value");

void *isis_policy_value_new(size_t size)
{
	return XCALLOC(MTYPE_ISIS_POLICY_VALUE, size);
}

static void value_free(void *value)
{
	XFREE(MTYPE_ISIS_POLICY_VALUE, value);
}

static bool tag_holds(const void *value, const struct prefix *prefix, const void *object)
{
	const struct isis_ext_info *info = object;

	return info->tag == *(const uint32_t *)value;
}

static void metric_set(const void *value, const struct prefix *prefix, void *object)
{
	struct isis_ext_info *info = object;

	info->metric = *(const uint32_t *)value;
}

const struct policy_condition_type isis_policy_tag = {
	.name = "tag",
	.holds = tag_holds,
	.value_free = value_free,
};

const struct policy_action_type isis_policy_set_metric = {
	.name = "metric/set",
	.change = metric_set,
	.value_free = value_free,
};

static const struct policy_render_row rows[] = {
	{ .condition = &policy_condition_prefix_list, .make = policy_make_prefix_list },
	{ .condition = &isis_policy_tag, .make = policy_make_uint32 },
	{ .action = &isis_policy_set_metric, .make = policy_make_uint32 },
	{},
};

const struct policy_daemon isis_policy_daemon = {
	.rows = rows,
	.value_new = isis_policy_value_new,
};

static void *object_copy(const void *object)
{
	struct isis_ext_info *copy = XMALLOC(MTYPE_ISIS_POLICY_VALUE, sizeof(*copy));

	*copy = *(const struct isis_ext_info *)object;
	return copy;
}

static void object_take(void *object, void *copy)
{
	*(struct isis_ext_info *)object = *(const struct isis_ext_info *)copy;
	XFREE(MTYPE_ISIS_POLICY_VALUE, copy);
}

const struct policy_route_ops isis_policy_route_ops = {
	.copy = object_copy,
	.take = object_take,
	.drop = value_free,
};
