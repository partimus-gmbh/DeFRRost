// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A whole tree put into a configuration (yang_config_insert_tree()), where the
 * roots of a module are the cases of a choice.
 *
 * A daemon puts the trees that mgmtd owns into the candidate of its own lines
 * after each commit, beside what a vty has staged there. Each set of staged
 * roots gets each set of trees, those that are implicit too: the result is
 * that of yang_config_merge(), and it validates. Then the whole story: the vty
 * stages one case, mgmtd commits another one, the vty commits. The case of
 * mgmtd stays, the staged one is gone.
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

/* clang-format off */
static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-insert",
	.format = LYS_IN_YANG,
	.data =
	"module frr-test-insert {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-insert\";\n"
	"  prefix i;\n"
	"  container beside { leaf v { type uint8; } }\n"
	"  choice way {\n"
	"    default d;\n"
	"    container a { presence \"a\"; leaf v { type uint8; } }\n"
	"    list b { key n; leaf n { type string; } leaf v { type uint8; } }\n"
	"    case c { leaf c1 { type uint8; } leaf-list c2 { type uint8; } }\n"
	"    container d { leaf v { type uint8; default 3; } }\n"
	"  }\n"
	"}\n",
};

static const struct frr_yang_module_info frr_test_insert_info = {
	.name = "frr-test-insert",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};

/* The roots, one case of the choice in each, or none. */
static const char *const roots[] = {
	"{}",
	"{\"frr-test-insert:beside\":{\"v\":1}}",
	"{\"frr-test-insert:a\":{\"v\":1}}",
	"{\"frr-test-insert:a\":{\"v\":2},\"frr-test-insert:beside\":{\"v\":1}}",
	"{\"frr-test-insert:b\":[{\"n\":\"x\"},{\"n\":\"y\",\"v\":1}]}",
	"{\"frr-test-insert:c1\":1,\"frr-test-insert:c2\":[1,2]}",
	"{\"frr-test-insert:d\":{\"v\":4}}",
	"{\"frr-test-insert:d\":{\"v\":4},\"frr-test-insert:beside\":{\"v\":2}}",
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_insert_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("insert: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* json as a datastore has it: with its implicit nodes */
static struct lyd_node *tree_of(const char *json)
{
	struct lyd_node *tree = NULL;

	if (lyd_parse_data_mem(ly_native_ctx, json, LYD_JSON, LYD_PARSE_STRICT,
			       LYD_VALIDATE_NO_STATE, &tree)) {
		printf("   not parsed: %s\n", json);
		exit(1);
	}
	return tree;
}

static void drop(struct lyd_node **tree, const struct lysc_node *snode)
{
	struct lyd_node *node, *next;

	for (node = *tree; node; node = next) {
		next = node->next;
		if (node->schema != snode)
			continue;
		if (node == *tree)
			*tree = next;
		lyd_free_tree(node);
	}
}

/* The roots of from into those of json: each by the insert, or by a merge. */
static struct lyd_node *joined(const char *json, const struct lyd_node *from, bool merge)
{
	struct lyd_node *tree = tree_of(json), *dup;
	const struct lyd_node *node;

	LY_LIST_FOR (from, node)
		drop(&tree, node->schema);
	LY_LIST_FOR (from, node) {
		if (lyd_dup_single(node, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &dup))
			exit(1);
		if (merge) {
			yang_config_merge(&tree, dup, 0);
			lyd_free_all(dup);
		} else {
			yang_config_insert_tree(&tree, dup);
		}
	}
	return tree;
}

static void test_pairs(void)
{
	struct lyd_node *from, *got, *want;
	bool same = true, valid = true, first = true;

	for (size_t a = 0; a < array_size(roots); a++) {
		for (size_t b = 0; b < array_size(roots); b++) {
			from = tree_of(roots[b]);
			got = joined(roots[a], from, false);
			want = joined(roots[a], from, true);
			first = first && got == lyd_first_sibling(got);
			if (lyd_compare_siblings(got, want,
						 LYD_COMPARE_FULL_RECURSION |
							 LYD_COMPARE_DEFAULTS)) {
				printf("   %s into %s\n", roots[b], roots[a]);
				same = false;
			}
			if (lyd_validate_all(&got, ly_native_ctx, LYD_VALIDATE_NO_STATE, NULL))
				valid = false;
			ly_err_clean(ly_native_ctx, NULL);
			lyd_free_all(from);
			lyd_free_all(got);
			lyd_free_all(want);
		}
	}
	check("the result is that of a merge, for every pair", same);
	check("it validates", valid);
	check("the root is the first node", first);
}

static bool commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	char errmsg[BUFSIZ] = "";
	int ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));

	if (ret != NB_OK && ret != NB_ERR_NO_CHANGES)
		printf("   not committed: %s\n", errmsg);
	return ret == NB_OK || ret == NB_ERR_NO_CHANGES;
}

static void test_story(void)
{
	struct nb_config *staged = nb_config_dup(running_config);
	struct nb_config *mgmtd = nb_config_dup(running_config);
	const struct lyd_node *b;
	struct lyd_node *dup;
	bool ok;

	ok = nb_candidate_edit_config_change(staged, NB_OP_MODIFY, "/frr-test-insert:a/v", "1",
					     false) == NB_CHANGE_OK &&
	     nb_candidate_edit_config_change(mgmtd, NB_OP_MODIFY, "/frr-test-insert:b[n='x']/v",
					     "1", false) == NB_CHANGE_OK &&
	     commit(mgmtd);
	b = ok ? yang_dnode_get(running_config->dnode, "/frr-test-insert:b[n='x']") : NULL;
	ok = b && !lyd_dup_single(b, NULL, LYD_DUP_RECURSIVE | LYD_DUP_WITH_FLAGS, &dup) &&
	     !yang_config_insert_tree(&staged->dnode, dup) && commit(staged);
	check("the vty commits after mgmtd took another case", ok);
	check("the case of mgmtd stays and the staged one is gone",
	      yang_dnode_exists(running_config->dnode, "/frr-test-insert:b[n='x']/v") &&
		      !yang_dnode_exists(running_config->dnode, "/frr-test-insert:a"));
	nb_config_free(staged);
	nb_config_free(mgmtd);
}

int main(int argc, char **argv)
{
	struct event_loop *master;

	setvbuf(stdout, NULL, _IOLBF, 0);
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	test_pairs();
	test_story();

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
