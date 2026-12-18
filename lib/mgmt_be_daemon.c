// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The one client of mgmtd of a daemon's process, see mgmt_be_daemon.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "lib/mgmt_backends.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "printfrr.h"
#include "yang.h"

struct client_root {
	const char *module;
	const char *xpath;
};

/*
 * The roots every client takes from mgmtd where its process loaded their
 * module, and its RPCs (python/mgmt_backends.py). Host and logging are in
 * every process (nb_init()), so is the profile of defaults
 * (defaults_nb.h): a daemon that outlives mgmtd takes the profile of the
 * new mgmtd, also when it is unset there.
 */
static const struct client_root client_config[] = { MGMT_CLIENT_CONFIG };
static const struct client_root client_rpc[] = { MGMT_CLIENT_RPC };

/* The description of a daemon with no paths of its own */
static const struct mgmt_be_client_cbs no_own_paths = {
	.config_first = true,
	/* the daemon's own modules are not in mgmtd's schema */
	.no_notifications = true,
};

static struct mgmt_be_client *daemon_client;
/* the client's RPC paths when the library adds some, it keeps no copy */
static const char **daemon_rpcs;

static bool config_xpath_has(const char **xpaths, const char *xpath)
{
	const char **have;

	darr_foreach_p (xpaths, have)
		if (!strcmp(*have, xpath))
			return true;
	return false;
}

/* Append those of add that xpaths does not hold yet. */
static void xpaths_add(const char ***xpaths, const char *const *add, uint nadd)
{
	for (uint i = 0; i < nadd; i++)
		if (!config_xpath_has(*xpaths, add[i]))
			darr_push(*xpaths, add[i]);
}

/* Append the roots of the table whose module the process loaded. */
static void roots_add(const char ***xpaths, const struct client_root *roots, uint nroots)
{
	for (uint i = 0; i < nroots; i++)
		if (yang_module_find(roots[i].module))
			darr_push(*xpaths, roots[i].xpath);
}

struct mgmt_be_client *mgmt_be_daemon_client_create(struct event_loop *loop, const char *daemon,
						    unsigned short instance,
						    const struct mgmt_be_client_cbs *own)
{
	struct mgmt_be_client_cbs cbs = own ? *own : no_own_paths;
	/* the roots of the table whose module the process loaded, then own's */
	const char **xpaths = NULL;
	char name[64];

	if (daemon_client)
		return NULL;

	/*
	 * A process that applies no route-map does not load frr-route-map: it
	 * subscribes to the lists alone, as it could not hold a route-map. One
	 * that uses no key chain does not load ietf-key-chain.
	 */
	roots_add(&xpaths, client_config, array_size(client_config));
	xpaths_add(&xpaths, cbs.config_xpaths, cbs.nconfig_xpaths);
	cbs.config_xpaths = xpaths;
	cbs.nconfig_xpaths = darr_len(xpaths);
	roots_add(&daemon_rpcs, client_rpc, array_size(client_rpc));
	xpaths_add(&daemon_rpcs, cbs.rpc_xpaths, cbs.nrpc_xpaths);
	cbs.rpc_xpaths = daemon_rpcs;
	cbs.nrpc_xpaths = darr_len(daemon_rpcs);
	/* vtysh sends the client's debug command to it (VTYSH_MGMT_CLIENT) */
	mgmt_be_client_lib_vty_init();

	if (instance)
		snprintfrr(name, sizeof(name), "%s-%u", daemon, instance);
	else
		snprintfrr(name, sizeof(name), "%s", daemon);
	/* the client keeps a copy of the config paths */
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
	darr_free(daemon_rpcs);
}
