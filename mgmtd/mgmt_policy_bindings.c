// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that a configuration binds, see mgmt_policy_bindings.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmtd/mgmt_policy_bindings.h"

bool mgmt_policy_is_binding(const struct lysc_node *snode)
{
	return false;
}

bool mgmt_policy_site_of(const struct lysc_node *snode, struct policy_binding *binding)
{
	return false;
}

bool mgmt_policy_binding_of(const struct lyd_node *node, struct policy_binding *binding,
			    const char **why)
{
	*why = "No place that binds a policy.";
	return false;
}

bool mgmt_policy_bindings_check(const struct lyd_node *tree, char *errmsg, size_t errmsg_len)
{
	return true;
}
