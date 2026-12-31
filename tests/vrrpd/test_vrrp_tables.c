// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vrrpd's YANG modules, callback tables and mgmtd paths
 * (vrrpd/vrrp_backend.h) as the process loads them:
 * - every entry of the tables, every path of their validate_on and every
 *   configuration path names a node
 *   of the schema: the northbound skips an unknown entry with a warning and
 *   mgmtd sends nothing for an unknown path;
 * - the tables fit the schema: no missing, misplaced or doubled callback
 *   (nb_validate_callbacks_count());
 * - the configuration paths, with the policy roots every client takes, hold
 *   every node a required leafref, a must or a when below them reads
 *   (mgmt_be_roots_unreached()).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "darr.h"
#include "memory.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "lib/mgmt_backends.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "privs.h"
#include "yang.h"

#include "vrrpd/vrrp.h"
#include "vrrpd/vrrp_backend.h"

/* what vrrpd/vrrp_main.c has for the rest of vrrpd */
DEFINE_MGROUP(VRRPD, "vrrpd");
struct zebra_privs_t vrrp_privs;
struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = { VRRP_YANG_MODULES };
static const char *const config_xpaths[] = { VRRP_CONFIG_XPATHS };

struct client_root {
	const char *module;
	const char *xpath;
};

static const struct client_root client_config[] = { MGMT_CLIENT_CONFIG };

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void report_unreached(const char *from, const char *target, void *arg)
{
	fprintf(stderr, "unreached: %s needs %s\n", from, target);
}

/* The entries of the tables and the paths that name no node: counted. */
static uint unknown_paths(void)
{
	uint count = 0;

	for (size_t i = 0; i < array_size(modules); i++) {
		for (size_t j = 0; modules[i]->nodes[j].xpath; j++)
			if (!yang_find_snode(ly_native_ctx, modules[i]->nodes[j].xpath, 0)) {
				fprintf(stderr, "unknown entry: %s\n", modules[i]->nodes[j].xpath);
				count++;
			}
		for (size_t j = 0; modules[i]->validate_on && modules[i]->validate_on[j]; j++)
			if (!yang_find_snode(ly_native_ctx, modules[i]->validate_on[j], 0)) {
				fprintf(stderr, "unknown validate_on: %s\n",
					modules[i]->validate_on[j]);
				count++;
			}
	}
	for (size_t i = 0; i < array_size(config_xpaths); i++)
		if (!yang_find_snode(ly_native_ctx, config_xpaths[i], 0)) {
			fprintf(stderr, "unknown path: %s\n", config_xpaths[i]);
			count++;
		}
	return count;
}

int main(int argc, char **argv)
{
	const char **xpaths = NULL;
	uint count;

	master = event_master_create("test");
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_load_modules(modules, array_size(modules), false);

	check("every entry and path names a node", unknown_paths() == 0);

	count = nb_validate_callbacks_count();
	fprintf(stderr, "%u callback error(s)\n", count);
	check("the tables fit the schema", count == 0);

	for (size_t i = 0; i < array_size(client_config); i++)
		if (yang_module_find(client_config[i].module))
			darr_push(xpaths, client_config[i].xpath);
	for (size_t i = 0; i < array_size(config_xpaths); i++)
		darr_push(xpaths, config_xpaths[i]);
	count = mgmt_be_roots_unreached(xpaths, darr_len(xpaths), report_unreached, NULL);
	check("the configuration paths hold what they need", count == 0);
	darr_free(xpaths);

	printf("end.\n");
	return failed;
}
