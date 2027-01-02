// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the configuration of isisd and of fabricd names in /policy: the policy
 * of a redistribution and the prefix list of the remote LFAs.
 *
 * The process that holds /policy checks the names of isisd, whose configuration
 * it holds too. fabricd reads its own lines, so fabricd itself says by
 * isis_policy_vote() whether each of them can apply the policy that it names.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ISIS_POLICY_BIND_H
#define _ISIS_POLICY_BIND_H

#include <stdbool.h>
#include <stddef.h>

struct isis_area;
struct lyd_node;
struct policy_chain;
struct policy_config;

/*
 * Hold the policy or the prefix list of the name, NULL for none, in place of
 * the one that is held. A name that nothing defines is held as well.
 */
extern void isis_policy_bind(struct policy_chain **policy, const char *name);
extern void isis_prefixes_bind(struct policy_config **prefixes, const char *name);

#ifdef FABRICD
/*
 * Whether the redistribution of a type, DEFAULT_ROUTE for the default route,
 * can apply the policy of the name as tree has it. False with the place, the
 * entry and the reason in errmsg. A policy that is not in tree is taken: it
 * rejects every route until it arrives.
 */
extern bool isis_policy_binding_check(const struct lyd_node *tree, const struct isis_area *area,
				      int family, int type, const char *name, char *errmsg,
				      size_t errmsg_len);

/* The same for every redistribution that names a policy (policy_module_start()). */
extern bool isis_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);
#endif /* FABRICD */

#endif /* _ISIS_POLICY_BIND_H */
