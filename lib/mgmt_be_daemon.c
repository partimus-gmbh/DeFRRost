// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one client of mgmtd of a daemon's process, see mgmt_be_daemon.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "defaults_nb.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "printfrr.h"
#include "yang.h"

/*
 * The roots every client of a daemon takes from mgmtd where the process
 * loaded their module. The profile of defaults is one (defaults_nb.h): a
 * daemon that outlives mgmtd takes the profile of the new mgmtd, also when
 * it is unset there.
 */
static const struct {
	const char *module;
	const char *xpath;
} policy_roots[] = {
	{ "frr-filter", "/frr-filter:lib" },
	{ "frr-route-map", "/frr-route-map:lib" },
	{ "frr-defaults", FRR_DEFAULTS_XPATH },
};

/* The description of a daemon with no paths of its own */
static const struct mgmt_be_client_cbs no_own_paths = {
	.config_first = true,
	/* the daemon's own modules are not in mgmtd's schema */
	.no_notifications = true,
};

static struct mgmt_be_client *daemon_client;

static bool config_xpath_has(const char **xpaths, const char *xpath)
{
	const char **have;

	darr_foreach_p (xpaths, have)
		if (!strcmp(*have, xpath))
			return true;
	return false;
}

struct mgmt_be_client *mgmt_be_daemon_client_create(struct event_loop *loop, const char *daemon,
						    unsigned short instance,
						    const struct mgmt_be_client_cbs *own)
{
	struct mgmt_be_client_cbs cbs = own ? *own : no_own_paths;
	/* the policy roots whose module the process loaded, then own's */
	const char **xpaths = NULL;
	char name[64];

	if (daemon_client)
		return NULL;

	/*
	 * A process that applies no route-map does not load frr-route-map: it
	 * subscribes to the lists alone, as it could not hold a route-map.
	 */
	for (uint i = 0; i < array_size(policy_roots); i++)
		if (yang_module_find(policy_roots[i].module))
			darr_push(xpaths, policy_roots[i].xpath);
	for (uint i = 0; i < cbs.nconfig_xpaths; i++)
		if (!config_xpath_has(xpaths, cbs.config_xpaths[i]))
			darr_push(xpaths, cbs.config_xpaths[i]);
	cbs.config_xpaths = xpaths;
	cbs.nconfig_xpaths = darr_len(xpaths);

	if (instance)
		snprintfrr(name, sizeof(name), "%s-%u", daemon, instance);
	else
		snprintfrr(name, sizeof(name), "%s", daemon);
	/* the client keeps a copy of the paths */
	daemon_client = mgmt_be_client_create(name, &cbs, 0, loop);
	darr_free(xpaths);
	return daemon_client;
}

void mgmt_be_daemon_client_destroy(void)
{
	if (!daemon_client)
		return;
	mgmt_be_client_destroy(daemon_client);
	daemon_client = NULL;
}
