// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra refuses of a configuration with policies, beside the check of the
 * process that holds it (policy_check.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_POLICY_VOTE_H
#define _ZEBRA_POLICY_VOTE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;

/*
 * The vote of zebra (policy_module_start()): no policy gives a route a source
 * address of 127.0.0.0/8 or 224.0.0.0/4, unless the tree sets
 * allow-reserved-ranges. Also for a policy that no filter names yet.
 */
extern bool zebra_policy_vote(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_POLICY_VOTE_H */
