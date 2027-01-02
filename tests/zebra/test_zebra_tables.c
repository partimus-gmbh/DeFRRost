// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's YANG modules, callback tables and mgmtd paths
 * (zebra/zebra_backend.h) as the process loads them:
 * - every entry of the tables, every path of their validate_on and every
 *   configuration path names a node
 *   of the schema: the northbound skips an unknown entry with a warning and
 *   mgmtd sends nothing for an unknown path;
 * - the tables fit the schema: no missing, misplaced or doubled callback
 *   (nb_validate_callbacks_count());
 * - the configuration paths, with the policy roots every client takes, hold
 *   every node a required leafref, a must or a when below them reads
 *   (mgmt_be_roots_unreached());
 * - every node of the root list and of frr-services that zebra answers
 *   state for is below an operational path: a read that mgmtd sends to no
 *   one does not reach it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <linux/rtnetlink.h>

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

#include "zebra/zebra_backend.h"
#include "zebra/zebra_router.h"

/* what zebra/main.c has for the rest of zebra */
struct zebra_privs_t zserv_privs;
uint32_t rt_table_main_id = RT_TABLE_MAIN;
uint32_t rcvbufsize = 128 * 1024;

void zebra_main_router_started(void)
{
}

void zebra_finalize(struct event *event)
{
	_exit(1);
}

static const struct frr_yang_module_info *const modules[] = { ZEBRA_YANG_MODULES };
static const char *const config_xpaths[] = { ZEBRA_CONFIG_XPATHS };
static const char *const oper_xpaths[] = { ZEBRA_OPER_XPATHS };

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

/* Whether xpath is path or below it, in the schema's paths. */
static bool below(const char *xpath, const char *path)
{
	size_t len = strlen(path);

	return !strncmp(xpath, path, len) && (xpath[len] == '\0' || xpath[len] == '/');
}

/* the parts of the tree whose state zebra answers alone */
static const char *const answered[] = { "/frr-vrf:vrf", "/frr-services:services" };

/* A node zebra answers state for that no operational path holds: counted. */
static int unread_state(const struct lysc_node *snode, void *arg)
{
	const struct nb_node *nn = snode->priv;
	uint *count = arg;
	bool mine = false;

	if (!nn || !(nn->cbs.get_elem || nn->cbs.get_next || nn->cbs.get))
		return YANG_ITER_CONTINUE;
	for (size_t i = 0; i < array_size(answered); i++)
		mine = mine || below(nn->xpath, answered[i]);
	if (!mine)
		return YANG_ITER_CONTINUE;
	for (size_t i = 0; i < array_size(oper_xpaths); i++)
		if (below(nn->xpath, oper_xpaths[i]))
			return YANG_ITER_CONTINUE;
	fprintf(stderr, "no read reaches %s\n", nn->xpath);
	(*count)++;
	return YANG_ITER_CONTINUE;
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
	struct event_loop *master = event_master_create("test");
	const char **xpaths = NULL;
	uint count;

	zrouter.master = master;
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

	count = 0;
	yang_snodes_iterate(NULL, unread_state, 0, &count);
	check("every state of the root list and of frr-services zebra answers is read", count == 0);

	printf("end.\n");
	return failed;
}
