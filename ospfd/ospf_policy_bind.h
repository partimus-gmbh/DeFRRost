// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies and prefix lists of the configuration that the lines of ospfd
 * name. ospfd reads these lines itself, so the check of the process that holds
 * /policy does not know them: ospfd says by ospf_policy_vote() whether each of
 * its places can apply the policy that it names.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _OSPF_POLICY_BIND_H
#define _OSPF_POLICY_BIND_H

#include <stdbool.h>
#include <stddef.h>

struct lyd_node;
struct ospf;
struct policy_chain;
struct policy_config;

/*
 * Hold the policy or the prefix list of the name, NULL for none, in place of
 * the one that is held. A name that nothing defines is held as well.
 */
extern void ospf_policy_bind(struct policy_chain **policy, const char *name);
extern void ospf_prefixes_bind(struct policy_config **prefixes, const char *name);

/*
 * Whether the redistribution of a type and an instance, DEFAULT_ROUTE for the
 * default route, can apply the policy of the name as tree has it. False with
 * the place, the entry and the reason in errmsg. A policy that is not in tree
 * is taken: it rejects every route until it arrives.
 */
extern bool ospf_policy_binding_check(const struct lyd_node *tree, const struct ospf *ospf,
				      int type, unsigned short instance, const char *name,
				      char *errmsg, size_t errmsg_len);

/* The same for every redistribution that names a policy (policy_module_start()). */
extern bool ospf_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);

#endif /* _OSPF_POLICY_BIND_H */
