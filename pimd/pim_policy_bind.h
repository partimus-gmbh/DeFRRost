// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies that the filters of pimd and pim6d name: that of the joins, and
 * those of the reports and of the proxy of an interface. Their configuration is
 * the daemon's own, so the check of the process that holds /policy does not know
 * them: the daemon says itself whether each filter can apply its policy.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _PIM_POLICY_BIND_H
#define _PIM_POLICY_BIND_H

#include <stdbool.h>
#include <stddef.h>

struct lyd_node;

/*
 * Whether the filter of leaf, which names a policy, can apply it as the tree of
 * leaf has it. False with the leaf, the entry and the reason in errmsg. A policy
 * that is not in the tree is taken: it accepts nothing until it arrives.
 */
extern bool pim_policy_binding_check(const struct lyd_node *leaf, char *errmsg, size_t errmsg_len);

/* The same for every filter that names a policy in tree (policy_module_start()). */
extern bool pim_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);

#if PIM_IPV == 4
/*
 * Whether the candidate RPs of a container auto-rp fit into one announcement as its
 * tree has them and their prefix lists. False with the count that does not in errmsg.
 */
extern bool pim_autorp_candidates_check(const struct lyd_node *autorp, char *errmsg,
					size_t errmsg_len);
#endif

#endif /* _PIM_POLICY_BIND_H */
