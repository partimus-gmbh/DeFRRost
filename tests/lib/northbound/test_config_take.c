// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has a configuration tree after a commit (nb_config_take(),
 * nb_candidate_commit_apply_take()).
 *
 * The tree itself moves, no copy of it: the receiver has it, the giver has
 * none and is still its owner's to free. Everything but an apply leaves the
 * tree with the candidate, and nb_candidate_commit_apply() leaves it too. Each
 * case frees all that it has where it ends, so a tree with two owners or
 * without one ends the program under the sanitizer.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

#define TOP    "/frr-test-take:top"
#define OBJ(n) TOP "/obj[name='" n "']"

/* clang-format off */
static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-take",
	.format = LYS_IN_YANG,
	.data =
	"module frr-test-take {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-take\";\n"
	"  prefix t;\n"
	"  container top {\n"
	"    list obj {\n"
	"      key \"name\";\n"
	"      leaf name { type string; }\n"
	"      leaf v { type uint8; must \". != 9\"; }\n"
	"    }\n"
	"  }\n"
	"}\n",
};

static const struct frr_yang_module_info frr_test_take_info = {
	.name = "frr-test-take",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_take_info,
};

static int failed;

static void check(const char *name, bool ok)
{
	printf("take: %s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* running with v of the object name at value */
static struct nb_config *next(const char *name, const char *value)
{
	struct nb_config *config = nb_config_dup(running_config);
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), TOP "/obj[name=%pSX]/v", name);
	if (nb_candidate_edit_config_change(config, NB_OP_MODIFY, xpath, value, false) !=
	    NB_CHANGE_OK) {
		printf("   not edited: %s\n", xpath);
		exit(1);
	}
	return config;
}

static bool has(const struct nb_config *config, const char *xpath, const char *value)
{
	const struct lyd_node *node = config->dnode ? yang_dnode_get(config->dnode, xpath) : NULL;

	return node && !strcmp(lyd_get_value(node), value);
}

/* The object a itself, not one like it */
static const struct lyd_node *entry_a(const struct nb_config *config)
{
	return config->dnode ? yang_dnode_get(config->dnode, OBJ("a")) : NULL;
}

static struct nb_transaction *prepared(struct nb_config *config)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_transaction *transaction = NULL;
	char errmsg[BUFSIZ] = "";

	if (nb_candidate_commit_prepare(context, config, &transaction, false, false, errmsg,
					sizeof(errmsg)) != NB_OK) {
		printf("   not prepared: %s\n", errmsg);
		return NULL;
	}
	return transaction;
}

/* what the hook of an applied transaction saw */
static struct nb_config *applying;
static bool seen_with_candidate, seen_old_whole;

static int on_applied(const struct nb_transaction_applied_args *args)
{
	seen_with_candidate = applying && args->new_tree == applying->dnode &&
			      args->old_tree == running_config->dnode &&
			      args->old_tree != args->new_tree;
	seen_old_whole = !args->old_tree || lyd_first_sibling(args->old_tree);
	return 0;
}

static void test_configs(void)
{
	struct nb_config *from = next("a", "1"), *to = next("b", "2");
	const struct lyd_node *entry = entry_a(from);
	uint32_t version;

	from->version = 7;
	nb_config_take(to, from);
	check("the receiver has the tree itself and its version",
	      entry && entry_a(to) == entry && to->version == 7);
	check("the giver has no tree", !from->dnode);
	nb_config_free(from);
	check("the tree outlives the giver", has(to, OBJ("a") "/v", "1"));
	nb_config_free(to);

	from = next("a", "1");
	to = nb_config_new(NULL);
	from->version = 0;
	to->version = version = 5;
	nb_config_take(to, from);
	check("a giver without a version leaves that of the receiver",
	      to->version == version && has(to, OBJ("a") "/v", "1"));
	nb_config_free(to);
	nb_config_free(from);

	from = next("a", "1");
	to = nb_config_new(NULL);
	nb_config_replace(to, from, true);
	check("a replace that preserves the source copies it",
	      entry_a(from) && entry_a(to) && entry_a(from) != entry_a(to));
	nb_config_free(from);
	nb_config_free(to);
}

static void test_commits(void)
{
	struct nb_transaction *transaction;
	const struct lyd_node *entry;
	struct nb_config *config;
	char errmsg[BUFSIZ] = "";
	uint32_t version;

	config = next("a", "1");
	transaction = prepared(config);
	entry = entry_a(config);
	version = config->version;
	applying = config;
	nb_candidate_commit_apply_take(transaction, errmsg, sizeof(errmsg));
	applying = NULL;
	check("the hooks see the old tree in running and the new one in the candidate",
	      seen_with_candidate && seen_old_whole);
	check("running has the tree of the candidate itself",
	      entry && entry_a(running_config) == entry && running_config->version == version + 1);
	check("the candidate has no tree", !config->dnode);
	nb_config_free(config);
	check("running outlives the candidate", has(running_config, OBJ("a") "/v", "1"));

	config = next("a", "2");
	transaction = prepared(config);
	nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	check("an abort leaves both trees where they were",
	      has(config, OBJ("a") "/v", "2") && has(running_config, OBJ("a") "/v", "1"));
	nb_config_free(config);

	config = next("a", "9");
	transaction = prepared(config);
	check("so does a candidate that is refused",
	      !transaction && has(config, OBJ("a") "/v", "9") &&
		      has(running_config, OBJ("a") "/v", "1"));
	nb_config_free(config);

	config = next("a", "3");
	transaction = prepared(config);
	nb_candidate_commit_apply(transaction, errmsg, sizeof(errmsg));
	check("the other apply leaves the candidate its tree",
	      entry_a(config) && entry_a(running_config) &&
		      entry_a(config) != entry_a(running_config) &&
		      has(config, OBJ("a") "/v", "3") && has(running_config, OBJ("a") "/v", "3"));
	nb_config_free(config);

	config = next("b", "4");
	transaction = prepared(config);
	nb_candidate_commit_apply_take(transaction, errmsg, sizeof(errmsg));
	nb_config_free(config);
	config = next("b", "5");
	check("the next candidate starts from the tree that moved",
	      has(running_config, OBJ("b") "/v", "4") && has(config, OBJ("b") "/v", "5") &&
		      has(config, OBJ("a") "/v", "3"));
	nb_config_free(config);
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
	hook_register(nb_transaction_applied, on_applied);

	test_configs();
	test_commits();

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return failed;
}
