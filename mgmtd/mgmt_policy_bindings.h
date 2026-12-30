// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The policies that a configuration binds, each checked for its place.
 *
 * A leaf outside of /policy that names a policy statement is a binding. Its
 * place and its address family come from where it stands, and policy_check.h
 * says what the place refuses. The modules are those that mgmtd holds the
 * configuration of. A daemon that reads a file of its own checks its lines
 * itself.
 */

#ifndef _FRR_MGMTD_MGMT_POLICY_BINDINGS_H
#define _FRR_MGMTD_MGMT_POLICY_BINDINGS_H

#include "policy_check.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Whether snode is a leaf or a leaf-list that binds policies. */
extern bool mgmt_policy_is_binding(const struct lysc_node *snode);

/*
 * The place and the family of the leaf snode into binding. False where the
 * place has no routes of that family. The entry of a kernel table names its
 * family by a value, so its leaf counts as one for IPv4 here.
 */
extern bool mgmt_policy_site_of(const struct lysc_node *snode, struct policy_binding *binding);

/*
 * The place and the family of the binding node into binding. False with the
 * reason in why where no place is described: a family without routes there.
 */
extern bool mgmt_policy_binding_of(const struct lyd_node *node, struct policy_binding *binding,
				   const char **why);

/*
 * Check every chain that tree binds against the policies of tree. A chain that
 * a neighbor of another AS takes, from its group as well, is checked as one
 * toward such a neighbor. False with the path of the binding and
 * the reason in errmsg.
 */
extern bool mgmt_policy_bindings_check(const struct lyd_node *tree, char *errmsg,
				       size_t errmsg_len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MGMTD_MGMT_POLICY_BINDINGS_H */
