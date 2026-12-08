// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A process that gets its policy objects from mgmtd, see mgmt_be_policy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "mgmt_be_client.h"
#include "mgmt_be_policy.h"
#include "printfrr.h"

static const char *const policy_config_xpaths[] = {
	"/frr-filter:lib",
	"/frr-route-map:lib",
};

static struct mgmt_be_client_cbs policy_client_cbs = {
	.config_first = true,
	.config_xpaths = policy_config_xpaths,
	.nconfig_xpaths = array_size(policy_config_xpaths),
	/* mgmtd owns the policy roots: its snapshot replaces them */
	.replace_xpaths = policy_config_xpaths,
	.nreplace_xpaths = array_size(policy_config_xpaths),
	/* the daemon's own modules are not in mgmtd's schema */
	.no_notifications = true,
};

static struct mgmt_be_client *policy_client;

void mgmt_be_policy_client_create(struct event_loop *loop, const char *daemon,
				  unsigned short instance)
{
	char name[64];

	if (instance)
		snprintfrr(name, sizeof(name), "%s-%u", daemon, instance);
	else
		snprintfrr(name, sizeof(name), "%s", daemon);
	policy_client = mgmt_be_client_create(name, &policy_client_cbs, 0, loop);
}

void mgmt_be_policy_client_destroy(void)
{
	if (!policy_client)
		return;
	mgmt_be_client_destroy(policy_client);
	policy_client = NULL;
}
