// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * staticd's YANG modules and callback tables as the daemon loads them
 * (STATICD_YANG_MODULES), and the paths it takes from mgmtd
 * (staticd_mgmt_backend):
 * - the tables fit the modules: no callback is missing and none is given
 *   twice (nb_validate_callbacks_count());
 * - every configuration and operational path names a node of the schema,
 *   and so does every node of another module whose change runs a
 *   module's rules (validate_on): a path that names nothing takes or runs
 *   nothing;
 * - the configuration paths with the roots every client takes are closed
 *   under their required references, musts and whens
 *   (mgmt_be_roots_unreached()), else the daemon does not start.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "lib/mgmt_backends.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "privs.h"
#include "yang.h"

#include "staticd/static_model.h"

/* the daemon's globals that its library reads */
struct event_loop *master;
struct zebra_privs_t static_privs;

static const struct frr_yang_module_info *const modules[] = {
	STATICD_YANG_MODULES,
};

static const struct {
	const char *module;
	const char *xpath;
} client_roots[] = { MGMT_CLIENT_CONFIG };

static int failed;

/* One case: its name and whether it held. */
static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Whether each of the n xpaths names a node of the schema. */
static bool name_nodes(const char *what, const char *const *xpaths, size_t n)
{
	bool ok = true;

	for (size_t i = 0; i < n; i++)
		if (!yang_find_snode(ly_native_ctx, xpaths[i], 0)) {
			printf("   %s %s names no node\n", what, xpaths[i]);
			ok = false;
		}
	return ok;
}

static bool validate_on_names_nodes(void)
{
	bool ok = true;

	for (size_t i = 0; i < array_size(modules); i++)
		for (const char *const *on = modules[i]->validate_on; on && *on; on++)
			ok &= name_nodes(modules[i]->name, on, 1);
	return ok;
}

static void unreached(const char *from, const char *target, void *arg)
{
	printf("   %s needs %s\n", from, target);
}

/* The roots whose module the process loaded, then the daemon's own paths. */
static bool closed(void)
{
	const struct mgmt_be_client_cbs *own = &staticd_mgmt_backend;
	const char **xpaths = NULL;
	unsigned int count;

	for (size_t i = 0; i < array_size(client_roots); i++)
		if (yang_module_find(client_roots[i].module))
			darr_push(xpaths, client_roots[i].xpath);
	for (size_t i = 0; i < own->nconfig_xpaths; i++)
		darr_push(xpaths, own->config_xpaths[i]);
	count = mgmt_be_roots_unreached(xpaths, darr_len(xpaths), unreached, NULL);
	darr_free(xpaths);
	printf("   %u unreached\n", count);
	return count == 0;
}

int main(int argc, char **argv)
{
	const struct mgmt_be_client_cbs *own = &staticd_mgmt_backend;
	unsigned int errors;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_load_modules(modules, array_size(modules), false);

	errors = nb_validate_callbacks_count();
	printf("   %u callback error(s)\n", errors);
	check("staticd: the callback tables fit the modules", errors == 0);
	check("staticd: every configuration path names a node",
	      name_nodes("config", own->config_xpaths, own->nconfig_xpaths));
	check("staticd: every operational path names a node",
	      name_nodes("oper", own->oper_xpaths, own->noper_xpaths));
	check("staticd: every node that runs a module's rules exists", validate_on_names_nodes());
	check("staticd: the configuration paths are closed", closed());

	nb_nodes_delete();
	cmd_terminate();
	vty_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
