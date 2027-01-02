// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A delete or a remove by nb_candidate_edit_tree() frees the one node its
 * XPath names, with its subtree, or nothing. It tells which: NB_OK when it
 * freed the node, NB_ERR_NOT_FOUND for a delete that found nothing to
 * free, NB_ERR_NO_CHANGES for a remove that found nothing. Nothing to
 * free is a missing node, an implicit default, and an XPath that names
 * more than one node. The root is the whole tree.
 *
 * Each case prints the candidate before, the result, and the candidate
 * after it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-del {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-del\";\n"
	"  prefix d;\n"
	"  container a {\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf d {\n"
	"      type uint8;\n"
	"      default 5;\n"
	"    }\n"
	"  }\n"
	"  list t {\n"
	"    key name;\n"
	"    leaf name {\n"
	"      type string;\n"
	"    }\n"
	"    leaf v {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-del",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_del_info = {
	.name = "frr-test-del",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_del_info,
};

/* NULL: no data tree at all, not even implicit nodes */
static struct nb_config *config_parse(const char *json)
{
	struct lyd_node *dnode = NULL;
	struct nb_config *config;

	if (json && lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
				       LYD_VALIDATE_NO_STATE, &dnode)) {
		fprintf(stderr, "cannot parse %s: %s\n", json, ly_last_errmsg());
		exit(1);
	}
	config = nb_config_new(dnode);
	if (!json) {
		lyd_free_all(config->dnode);
		config->dnode = NULL;
	}
	return config;
}

/* What the tree holds of frr-test-del, implicit defaults marked. */
static char *config_print(const struct nb_config *config)
{
	char all[4096] = "", *out = NULL;
	const struct lyd_node *top;

	if (!config->dnode)
		return strdup("(no tree)");
	LY_LIST_FOR (config->dnode, top) {
		if (strcmp(lyd_owner_module(top)->name, "frr-test-del"))
			continue;
		lyd_print_mem(&out, top, LYD_JSON, LYD_PRINT_SHRINK | LYD_PRINT_WD_ALL_TAG);
		strlcat(all, out, sizeof(all));
		free(out);
	}
	return strdup(all);
}

static void run(const char *name, const char *from, enum nb_operation op, const char *xpath)
{
	struct nb_config *candidate = config_parse(from);
	char errmsg[BUFSIZ] = "";
	char xpath_created[XPATH_MAXLEN];
	bool created = false;
	char *before, *after;
	int ret;

	before = config_print(candidate);
	printf("== %s: %s %s\n   before %s\n", name, nb_operation_name(op), xpath, before);
	ret = nb_candidate_edit_tree(candidate, op, LYD_JSON, xpath, NULL, &created, xpath_created,
				     errmsg, sizeof(errmsg));
	after = config_print(candidate);
	printf("   %s%s%s\n", nb_err_name(ret), errmsg[0] ? ": " : "", errmsg);
	if (strcmp(before, after))
		printf("   after  %s\n", after);
	else
		printf("   after  unchanged\n");
	free(before);
	free(after);
	nb_config_free(candidate);
}

#define TWO                                                                                       \
	"{\"frr-test-del:a\":{\"n\":1},\"frr-test-del:t\":[{\"name\":\"x\",\"v\":1},"             \
	"{\"name\":\"y\",\"v\":2}]}"

int main(int argc, char **argv)
{
	static const enum nb_operation ops[] = { NB_OP_DESTROY, NB_OP_DELETE };

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	for (size_t i = 0; i < array_size(ops); i++) {
		run("a list entry that is there", TWO, ops[i], "/frr-test-del:t[name='y']");
		run("a list entry that is not there", TWO, ops[i], "/frr-test-del:t[name='z']");
		run("a leaf that is there", TWO, ops[i], "/frr-test-del:a/n");
		run("a leaf that holds its implicit default", TWO, ops[i], "/frr-test-del:a/d");
		run("the first top-level node", TWO, ops[i], "/frr-test-del:a");
		run("an xpath that names two nodes", TWO, ops[i], "/frr-test-del:t");
		run("a module that is not loaded", TWO, ops[i], "/frr-test-none:a");
		run("the root of a tree", TWO, ops[i], "/");
		run("the root of an empty tree", NULL, ops[i], "/");
		run("a node of an empty tree", NULL, ops[i], "/frr-test-del:a/n");
	}

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
