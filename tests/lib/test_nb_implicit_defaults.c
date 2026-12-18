// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A candidate between two edits has the shape validation gives it: every
 * leaf with a schema default and every container without presence is in
 * the tree, also before the candidate is validated. A command that
 * computes its changes from the candidate reads it there, and a getter of
 * an absent leaf aborts.
 *
 * An edit whose path creates a chain of nodes fills the defaults below the
 * first node it created, not only below the last. An edit that destroys a
 * leaf with a default or a container without presence puts the defaults
 * back. An existing node an edit does not create stays as it is, a list
 * entry's keys are untouched and no state node is made.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

static const struct frr_yang_module_info frr_interface_test_info = {
	.name = "frr-interface",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info frr_isisd_test_info = {
	.name = "frr-isisd",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

static const struct frr_yang_module_info *const modules[] = {
	&frr_interface_test_info,
	&frr_isisd_test_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("implicit defaults: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static bool edit(struct nb_config *config, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(config, op, xpath, value, false) == NB_CHANGE_OK)
		return true;
	printf("   not edited: %s\n", xpath);
	return false;
}

static const struct lyd_node *get(const struct nb_config *config, const char *xpath)
{
	return config->dnode ? yang_dnode_get(config->dnode, xpath) : NULL;
}

/* The leaf is there, holds value and is marked as a default */
static bool has_default(const struct nb_config *config, const char *xpath, const char *value)
{
	const struct lyd_node *node = get(config, xpath);

	if (!node) {
		printf("   absent: %s\n", xpath);
		return false;
	}
	if (!(node->flags & LYD_DEFAULT) || strcmp(lyd_get_value(node), value)) {
		printf("   %s: \"%s\"%s, expected the default \"%s\"\n", xpath,
		       lyd_get_value(node), node->flags & LYD_DEFAULT ? "" : " (set)", value);
		return false;
	}
	return true;
}

static bool absent(const struct nb_config *config, const char *xpath)
{
	if (!get(config, xpath))
		return true;
	printf("   present: %s\n", xpath);
	return false;
}

/* Take a node out of the tree without an edit, as a tree another way made */
static void drop(struct nb_config *config, const char *xpath)
{
	struct lyd_node *node = (struct lyd_node *)get(config, xpath);

	if (node)
		lyd_free_tree(node);
}

static unsigned int count_children(const struct lyd_node *node, const char *name)
{
	const struct lyd_node *child;
	unsigned int n = 0;

	LY_LIST_FOR (lyd_child(node), child)
		if (!strcmp(child->schema->name, name))
			n++;
	return n;
}

#define IF    "/frr-interface:lib/interface[name='eth0']"
#define ISIS  IF "/frr-isisd:isis"
#define IF2   "/frr-interface:lib/interface[name='eth1']"
#define ISIS2 IF2 "/frr-isisd:isis"

int main(int argc, char **argv)
{
	struct nb_config *config;
	const struct lyd_node *node;
	bool ok;

	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	config = nb_config_new(NULL);

	/* the interface, its IS-IS container and the leaf in one path */
	ok = edit(config, NB_OP_MODIFY, ISIS "/passive", "true");
	ok = has_default(config, ISIS "/ipv4-routing", "false") && ok;
	ok = has_default(config, ISIS "/ipv6-routing", "false") && ok;
	ok = has_default(config, ISIS "/network-type", "broadcast") && ok;
	ok = has_default(config, ISIS "/csnp-interval/level-1", "10") && ok;
	ok = has_default(config, ISIS "/bfd-monitoring/enabled", "false") && ok;
	check("a path fills the defaults below the first node it created", ok);

	node = get(config, IF);
	ok = node && count_children(node, "name") == 1 &&
	     !strcmp(yang_dnode_get_string(node, "name"), "eth0") &&
	     !(yang_dnode_get(node, "name")->flags & LYD_DEFAULT);
	check("a created list entry keeps its key as given", ok);

	check("no state node is made", absent(config, IF "/state"));

	/* an existing container that lacks a default stays as it is */
	ok = edit(config, NB_OP_MODIFY, ISIS2 "/passive", "true");
	drop(config, ISIS2 "/ipv6-routing");
	drop(config, ISIS2 "/csnp-interval");
	ok = edit(config, NB_OP_MODIFY, ISIS2 "/csnp-interval/level-1", "20") && ok;
	ok = absent(config, ISIS2 "/ipv6-routing") && ok;
	ok = has_default(config, ISIS2 "/csnp-interval/level-2", "10") && ok;
	check("an existing node is not touched, a created one is filled", ok);

	ok = edit(config, NB_OP_MODIFY, ISIS "/network-type", "point-to-point");
	ok = edit(config, NB_OP_DESTROY, ISIS "/network-type", NULL) && ok;
	ok = has_default(config, ISIS "/network-type", "broadcast") && ok;
	check("a destroyed leaf holds its default again", ok);

	ok = edit(config, NB_OP_MODIFY, ISIS "/csnp-interval/level-1", "20");
	ok = edit(config, NB_OP_DESTROY, ISIS "/csnp-interval", NULL) && ok;
	ok = has_default(config, ISIS "/csnp-interval/level-1", "10") && ok;
	ok = has_default(config, ISIS "/csnp-interval/level-2", "10") && ok;
	check("a destroyed container without presence holds its defaults again", ok);

	ok = edit(config, NB_OP_DESTROY, ISIS, NULL);
	ok = absent(config, ISIS) && absent(config, ISIS "/ipv6-routing") && ok;
	ok = get(config, IF) != NULL && ok;
	check("a destroyed container with presence stays destroyed", ok);

	nb_config_free(config);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
