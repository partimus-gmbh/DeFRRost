// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A configuration's tree is held by its first top-level node: a copy, a
 * diff and a walk start there and go forward. An edit that adds the node
 * of a module that sorts before the one the tree is held by (libyang
 * keeps the top-level nodes in the order of their module names) must
 * leave the tree held by the new first node, or every later copy of it
 * loses that module without a callback.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "routemap.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_info,
	&frr_route_map_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static void edit(struct nb_config *config, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(config, op, xpath, value, false) != NB_CHANGE_OK)
		printf("   failed: %s\n", xpath);
}

static bool held_first(const struct nb_config *config)
{
	return config->dnode && config->dnode == lyd_first_sibling(config->dnode);
}

static bool has(const struct lyd_node *tree, const char *xpath)
{
	return tree && yang_dnode_exists(tree, xpath);
}

/* Take the top-level node of a module out of the tree, as a backend does
 * with the subtrees mgmtd's snapshot replaces.
 */
static void drop_top(struct nb_config *config, const char *module)
{
	struct lyd_node *node, *next;

	for (node = lyd_first_sibling(config->dnode); node; node = next) {
		next = node->next;
		if (strcmp(lyd_owner_module(node)->name, module))
			continue;
		if (node == config->dnode)
			config->dnode = next;
		lyd_free_tree(node);
	}
}

static bool diff_has(struct nb_config_cbs *changes, const char *module)
{
	struct nb_config_cb *cb;

	RB_FOREACH (cb, nb_config_cbs, changes)
		if (!strcmp(lyd_owner_module(cb->dnode)->name, module))
			return true;
	return false;
}

#define PL "/frr-filter:lib/prefix-list[type='ipv4'][name='PL']"
#define RM "/frr-route-map:lib/route-map[name='RM']"

int main(int argc, char **argv)
{
	struct nb_config *config, *copy;
	struct nb_config_cbs changes = RB_INITIALIZER(&changes);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	config = nb_config_dup(running_config);
	edit(config, NB_OP_MODIFY, RM "/entry[sequence='5']/action", "permit");
	edit(config, NB_OP_MODIFY, PL "/entry[sequence='5']/action", "permit");
	edit(config, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "10.0.0.0/8");

	drop_top(config, "frr-filter");
	drop_top(config, "frr-route-map");
	edit(config, NB_OP_MODIFY, RM "/entry[sequence='5']/action", "permit");
	edit(config, NB_OP_MODIFY, PL "/entry[sequence='5']/action", "permit");
	edit(config, NB_OP_MODIFY, PL "/entry[sequence='5']/ipv4-prefix", "10.0.0.0/8");
	check("first node: an edit that adds a module sorting first holds the tree by it",
	      held_first(config));

	copy = nb_config_dup(config);
	check("first node: a copy holds every module of the tree",
	      has(copy->dnode, PL) && has(copy->dnode, RM));
	nb_config_free(copy);

	copy = nb_config_dup(running_config);
	nb_config_replace(copy, config, true);
	check("first node: a replace holds every module of the tree",
	      has(copy->dnode, PL) && has(copy->dnode, RM));

	nb_config_diff(running_config, config, &changes);
	check("first node: a diff against the tree sees every module",
	      diff_has(&changes, "frr-filter") && diff_has(&changes, "frr-route-map"));
	nb_config_diff_del_changes(&changes);

	nb_config_free(copy);
	nb_config_free(config);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
