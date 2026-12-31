// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The module frr-policy in a daemon, see policy_module.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "libfrr.h"
#include "northbound.h"
#include "policy_hold.h"
#include "policy_module.h"
#include "policy_render.h"
#include "policy_vty.h"

static const struct policy_daemon *module_daemon;
static policy_module_vote module_vote;

/* The commands can be installed now, and no configuration is read yet. */
static int module_late_init(struct event_loop *loop)
{
	policy_vty_init();
	return 0;
}

void policy_module_start(const struct policy_daemon *daemon, policy_module_vote vote)
{
	if (!module_daemon)
		hook_register(frr_late_init, module_late_init);
	module_daemon = daemon;
	module_vote = vote;
}

static int module_validate(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			   char *errmsg, size_t errmsg_len)
{
	if (module_vote && !module_vote(candidate->dnode, errmsg, errmsg_len))
		return NB_ERR_VALIDATION;
	return NB_OK;
}

static void module_apply_ahead(const struct nb_config_cbs *changes, const struct lyd_node *tree)
{
	/* without a step what changed is held for a release that never comes */
	assert(module_daemon && policy_hold_has_step());
	policy_render_commit(module_daemon, changes, tree);
}

static const char *const module_validate_on[] = {
	/* a policy names a VRF by its entry, and the daemon knows it by the name in Linux */
	"/frr-vrf:vrf/linux-vrf",
	/* whether 127/8 and 224/4 can be a source address: the vote of a daemon reads it */
	"/frr-system:system/allow-reserved-ranges",
	NULL,
};

const struct frr_yang_module_info frr_policy_info = {
	.name = "frr-policy",
	.ignore_cfg_cbs = true,
	.validate_candidate = module_validate,
	.validate_on = module_validate_on,
	.apply_ahead = module_apply_ahead,
	.nodes = { { .xpath = NULL } },
};
