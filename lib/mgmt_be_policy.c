// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A process that gets its policy objects from mgmtd, see mgmt_be_policy.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "defaults_nb.h"
#include "mgmt_be_client.h"
#include "mgmt_be_policy.h"
#include "printfrr.h"
#include "yang.h"

/*
 * The roots mgmtd alone owns: no daemon has another source for them, so
 * what a backend holds there is replaced by mgmtd's on every connection.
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

/* xpath is path or below it */
static bool xpath_at_or_below(const char *xpath, const char *path)
{
	size_t len = strlen(path);

	if (!strcmp(path, "/"))
		return true;
	return !strncmp(xpath, path, len) && (xpath[len] == '\0' || xpath[len] == '/');
}

const char **mgmt_be_policy_replace_roots(const char *const *xpaths, uint nxpaths)
{
	const char **roots = NULL;

	for (uint i = 0; i < nxpaths; i++)
		for (uint k = 0; k < array_size(policy_roots); k++) {
			if (xpath_at_or_below(xpaths[i], policy_roots[k].xpath))
				*darr_append(roots) = xpaths[i];
			else if (xpath_at_or_below(policy_roots[k].xpath, xpaths[i]) &&
				 yang_module_find(policy_roots[k].module))
				*darr_append(roots) = policy_roots[k].xpath;
		}
	return roots;
}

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
