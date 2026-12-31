// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The module frr-policy in a daemon: what a daemon lists beside its own modules
 * to have the policies of the configuration. Each commit that changes /policy
 * builds them before the first callback of any module runs, so a callback finds
 * every policy whole (policy_render.h).
 *
 * A daemon does three things for it, before it loads its modules:
 * policy_module_start(), policy_hold_step_set() (policy_hold.h) for what it
 * does about a policy that changed, and frr_policy_info in its list of modules.
 * When it ends and nothing of it asks a policy any more, it calls
 * policy_config_end() (policy_config.h).
 */

#ifndef _FRR_POLICY_MODULE_H
#define _FRR_POLICY_MODULE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct frr_yang_module_info;
struct lyd_node;
struct policy_daemon;

/*
 * What a daemon has to say about tree, a configuration that is not applied yet,
 * beside the check of the process that holds the configuration
 * (policy_check.h): a setting that it alone knows, a line of its own file that
 * binds a policy. False with the reason in errmsg refuses the commit.
 */
typedef bool (*policy_module_vote)(const struct lyd_node *tree, char *errmsg, size_t errmsg_len);

/*
 * What of a policy the daemon applies, and how it builds it, which outlives the
 * module. vote is NULL for a daemon that takes every policy, else it is asked
 * for each commit that changes /policy, the name of a VRF in Linux or
 * allow-reserved-ranges.
 */
extern void policy_module_start(const struct policy_daemon *daemon, policy_module_vote vote);

extern const struct frr_yang_module_info frr_policy_info;

#ifdef __cplusplus
}
#endif

#endif /* _FRR_POLICY_MODULE_H */
