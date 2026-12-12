// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A process that gets its policy objects from mgmtd, see mgmt_be_policy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "defaults_nb.h"
#include "mgmt_be_client.h"
#include "mgmt_be_policy.h"
#include "printfrr.h"
#include "yang.h"

/*
 * The roots a process takes from mgmtd when it has no client of its own.
 * The profile of defaults is one (defaults_nb.h): a daemon that outlives
 * mgmtd takes the profile of the new mgmtd, also when it is unset there.
 */
static const struct {
	const char *module;
	const char *xpath;
} policy_roots[] = {
	{ "frr-filter", "/frr-filter:lib" },
	{ "frr-route-map", "/frr-route-map:lib" },
	{ "frr-defaults", FRR_DEFAULTS_XPATH },
};

/* the roots of policy_roots whose module the process loaded */
static const char *policy_config_xpaths[array_size(policy_roots)];

static struct mgmt_be_client_cbs policy_client_cbs = {
	.config_first = true,
	.config_xpaths = policy_config_xpaths,
	/* the daemon's own modules are not in mgmtd's schema */
	.no_notifications = true,
};

static struct mgmt_be_client *policy_client;

void mgmt_be_policy_client_create(struct event_loop *loop, const char *daemon,
				  unsigned short instance)
{
	char name[64];
	uint n = 0;

	/*
	 * A process that applies no route-map does not load frr-route-map: it
	 * subscribes to the lists alone, as it could not hold a route-map.
	 */
	for (uint i = 0; i < array_size(policy_roots); i++)
		if (yang_module_find(policy_roots[i].module))
			policy_config_xpaths[n++] = policy_roots[i].xpath;
	policy_client_cbs.nconfig_xpaths = n;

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
