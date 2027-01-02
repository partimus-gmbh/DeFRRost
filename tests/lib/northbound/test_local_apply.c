// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The tree the callbacks of a transaction read: its own target, whoever
 * committed and whatever another session holds in the shared candidate
 * (vty_mgmt_candidate_config, mgmtd's candidate datastore).
 *
 * - mgmtd's part of a commit (nb_changes_commit_prepare()): the finish
 *   of a made object, of an object with a deleted and a changed child
 *   (finished once), of a deleted object, and nb_transaction_applied
 *   read the target; running stays as it was until the caller replaces
 *   it.
 * - A process's own commit (nb_candidate_commit()): the same callbacks
 *   read the candidate committed, running becomes it.
 *
 * In each case the shared candidate holds a staged leaf outside the
 * objects, a staged value of a leaf the commit changes, and a staged
 * object: none of them reaches a callback.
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
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;
/* the target of the transaction under way, to name the tree a callback reads */
static struct nb_config *target;

#define TOP    "/frr-test-local:top"
#define STAGED TOP "/staged"
#define OBJ(n) TOP "/obj[name='" n "']"

/* clang-format off */
static const char test_module[] =
	"module frr-test-local {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-local\";\n"
	"  prefix l;\n"
	"  container top {\n"
	"    leaf staged {\n"
	"      type uint8;\n"
	"    }\n"
	"    list obj {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"      leaf w {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-local",
	.data = test_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

static const char *tree_name(const struct lyd_node *tree)
{
	if (!tree)
		return "none";
	if (target && tree == target->dnode)
		return "target";
	if (vty_mgmt_candidate_config && tree == vty_mgmt_candidate_config->dnode)
		return "shared candidate";
	if (tree == running_config->dnode)
		return "running";
	return "another";
}

static void print_staged(const struct lyd_node *tree)
{
	printf("staged %s", tree && yang_dnode_exists(tree, STAGED) ? "seen" : "unseen");
}

static void obj_finish(struct nb_cb_apply_finish_args *args)
{
	char xpath[XPATH_MAXLEN];

	yang_dnode_get_path(args->dnode, xpath, sizeof(xpath));
	printf("   finish %s: %s, tree %s, ", xpath, args->deleted ? "deleted" : "changed",
	       tree_name(args->tree));
	print_staged(args->tree);
	if (args->tree && yang_dnode_existsf(args->tree, "%s/v", xpath))
		printf(", v %u", yang_dnode_get_uint8(args->tree, "%s/v", xpath));
	printf("\n");
}

static int on_applied(const struct nb_transaction_applied_args *args)
{
	printf("   applied: new tree %s, ", tree_name(args->new_tree));
	print_staged(args->new_tree);
	printf("\n");
	return 0;
}

/* clang-format off */
static const struct frr_yang_module_info frr_test_local_info = {
	.name = "frr-test-local",
	.ignore_cfg_cbs = true,
	.nodes = {
		{
			.xpath = TOP "/obj",
			.cbs.apply_finish = obj_finish,
			.cbs.flags = F_NB_CB_FINISH_OBJECT,
		},
		{
			.xpath = NULL,
		},
	}
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_local_info,
};

static void config_edit(struct nb_config *config, enum nb_operation operation, const char *xpath,
			const char *value)
{
	if (nb_candidate_edit(config, nb_node_find(xpath), operation, xpath, value)) {
		printf("   cannot edit %s\n", xpath);
		exit(1);
	}
}

static void print_running(void)
{
	static const char *const names[] = { "a", "b", "c", "d", "e" };

	printf("   running:");
	for (size_t i = 0; i < array_size(names); i++)
		if (yang_dnode_existsf(running_config->dnode, TOP "/obj[name=%pSX]", names[i]))
			printf(" %s v %u", names[i],
			       yang_dnode_get_uint8(running_config->dnode, TOP "/obj[name=%pSX]/v",
						    names[i]));
	printf(", ");
	print_staged(running_config->dnode);
	printf("\n");
}

/*
 * What another session stages in the shared candidate: the leaf staged,
 * a's v at 7, and the object c.
 */
static void stage_elsewhere(void)
{
	nb_config_replace(vty_mgmt_candidate_config, running_config, true);
	config_edit(vty_mgmt_candidate_config, NB_OP_MODIFY, STAGED, "9");
	config_edit(vty_mgmt_candidate_config, NB_OP_MODIFY, OBJ("a") "/v", "7");
	config_edit(vty_mgmt_candidate_config, NB_OP_MODIFY, OBJ("c") "/v", "1");
}

/* running with a's v at v and w deleted, the object gone deleted, the object made created */
static struct nb_config *next_tree(const char *v, const char *gone, const char *made)
{
	struct nb_config *config = nb_config_dup(running_config);
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_exists(config->dnode, OBJ("a") "/w"))
		config_edit(config, NB_OP_DESTROY, OBJ("a") "/w", NULL);
	config_edit(config, NB_OP_MODIFY, OBJ("a") "/v", v);
	snprintfrr(xpath, sizeof(xpath), TOP "/obj[name=%pSX]", gone);
	config_edit(config, NB_OP_DESTROY, xpath, NULL);
	snprintfrr(xpath, sizeof(xpath), TOP "/obj[name=%pSX]/v", made);
	config_edit(config, NB_OP_MODIFY, xpath, "1");
	return config;
}

/* mgmtd's part of a commit: the changes of the target, prepared and applied */
static void mgmtd_commit(struct nb_config *config)
{
	struct nb_context context = { .client = NB_CLIENT_MGMTD_SERVER };
	struct nb_transaction *transaction = NULL;
	struct nb_config_cbs changes = {}, copies = {};
	struct nb_config_cb *cb;
	char errmsg[BUFSIZ] = {};
	int ret;

	nb_config_diff(running_config, config, &changes);
	RB_FOREACH (cb, nb_config_cbs, &changes)
		nb_config_diff_copy_change(&copies, cb);
	nb_config_diff_del_changes(&changes);
	target = config;
	ret = nb_changes_commit_prepare(context, copies, config, &transaction, errmsg,
					sizeof(errmsg));
	printf("   prepare: %s\n", nb_err_name(ret));
	if (ret == NB_OK)
		nb_candidate_commit_apply(transaction, errmsg, sizeof(errmsg));
	else if (transaction)
		nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	target = NULL;
}

static void own_commit(struct nb_config *config)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	char errmsg[BUFSIZ] = {};
	int ret;

	target = config;
	ret = nb_candidate_commit(context, config, errmsg, sizeof(errmsg));
	target = NULL;
	printf("   commit: %s%s%s\n", nb_err_name(ret), errmsg[0] ? ": " : "", errmsg);
}

int main(int argc, char **argv)
{
	struct nb_config *config;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);
	hook_register(nb_transaction_applied, on_applied);
	vty_mgmt_candidate_config = nb_config_new(NULL);

	printf("== running made: a with v and w, b\n");
	config = nb_config_dup(running_config);
	config_edit(config, NB_OP_MODIFY, OBJ("a") "/v", "1");
	config_edit(config, NB_OP_MODIFY, OBJ("a") "/w", "1");
	config_edit(config, NB_OP_MODIFY, OBJ("b") "/v", "1");
	own_commit(config);
	nb_config_free(config);
	print_running();

	printf("== mgmtd's part of a commit, another session's edit staged\n");
	stage_elsewhere();
	config = next_tree("2", "b", "d");
	mgmtd_commit(config);
	print_running();
	printf("   running replaced by the caller\n");
	nb_config_replace(running_config, config, true);
	nb_config_free(config);
	print_running();

	printf("== a process's own commit, another session's edit staged\n");
	stage_elsewhere();
	config = next_tree("3", "d", "e");
	own_commit(config);
	nb_config_free(config);
	print_running();

	printf("end.\n");

	nb_config_free(vty_mgmt_candidate_config);
	vty_mgmt_candidate_config = NULL;
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
