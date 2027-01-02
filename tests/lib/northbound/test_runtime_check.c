// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A check that depends on the process (a module it loaded, an option it
 * was started with) refuses a proposed configuration the process cannot
 * apply, and takes mgmtd's snapshot of what is committed, which leaves
 * that part inactive (nb_runtime_check()):
 *
 * - the verdict for every context and outcome of the check;
 * - a node's validate callback (args->context) and a module's
 *   validate_candidate hook (nb_validate_candidate_context()) both get
 *   the transaction's context, proposed or snapshot, and the hook's
 *   context is gone once the hooks ran.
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

#define TOP "/frr-test-runtime:top"

/* clang-format off */
static const char test_module[] =
	"module frr-test-runtime {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-runtime\";\n"
	"  prefix r;\n"
	"  container top {\n"
	"    leaf by-module {\n"
	"      type uint8;\n"
	"    }\n"
	"    leaf by-node {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-runtime",
	.data = test_module,
	.format = LYS_IN_YANG,
};
/* clang-format on */

static const char *const verdicts[] = {
	[NB_RUNTIME_APPLY] = "apply",
	[NB_RUNTIME_REFUSE] = "refuse",
	[NB_RUNTIME_INACTIVE] = "inactive",
};

/* the process cannot apply a by-module leaf the module hook sees */
static int validate_module(const struct nb_config *candidate, const struct nb_config_cbs *changes,
			   char *errmsg, size_t errmsg_len)
{
	enum nb_runtime verdict;

	if (!yang_dnode_exists(candidate->dnode, TOP "/by-module"))
		return NB_OK;
	verdict = nb_runtime_check(nb_validate_candidate_context(), false);
	printf("   module hook: %s\n", verdicts[verdict]);
	if (verdict != NB_RUNTIME_REFUSE)
		return NB_OK;
	snprintfrr(errmsg, errmsg_len, "by-module: the process cannot apply it");
	return NB_ERR_VALIDATION;
}

/* the process cannot apply the by-node leaf */
static int by_node_modify(struct nb_cb_modify_args *args)
{
	enum nb_runtime verdict;

	if (args->event != NB_EV_VALIDATE)
		return NB_OK;
	verdict = nb_runtime_check(args->context, false);
	printf("   node callback: %s\n", verdicts[verdict]);
	if (verdict != NB_RUNTIME_REFUSE)
		return NB_OK;
	snprintfrr(args->errmsg, args->errmsg_len, "by-node: the process cannot apply it");
	return NB_ERR_VALIDATION;
}

static int leaf_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

static int leaf_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/* clang-format off */
static const struct frr_yang_module_info frr_test_runtime_info = {
	.name = "frr-test-runtime",
	.validate_candidate = validate_module,
	.nodes = {
		{
			.xpath = TOP "/by-module",
			.cbs = {
				.modify = leaf_modify,
				.destroy = leaf_destroy,
			},
		},
		{
			.xpath = TOP "/by-node",
			.cbs = {
				.modify = by_node_modify,
				.destroy = leaf_destroy,
			},
		},
		{
			.xpath = NULL,
		},
	},
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_runtime_info,
};

/* A commit of value at xpath, proposed or mgmtd's snapshot. */
static void transaction(bool snapshot, const char *xpath, const char *value)
{
	struct nb_context context = { .client = NB_CLIENT_CLI, .snapshot = snapshot };
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	int ret;

	if (nb_candidate_edit(candidate, nb_node_find(xpath), NB_OP_MODIFY, xpath, value)) {
		printf("   cannot edit the candidate\n");
		exit(1);
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	printf("   commit: %s%s%s\n", nb_err_name(ret), errmsg[0] ? ": " : "", errmsg);
	printf("   hook context after: %s\n", nb_validate_candidate_context() ? "set" : "none");
	nb_config_free(candidate);
}

int main(int argc, char **argv)
{
	const struct nb_context proposed = { .client = NB_CLIENT_CLI };
	const struct nb_context snapshot = { .client = NB_CLIENT_CLI, .snapshot = true };
	const struct {
		const char *name;
		const struct nb_context *context;
	} contexts[] = {
		{ "no context", NULL },
		{ "proposed", &proposed },
		{ "snapshot", &snapshot },
	};

	printf("== the verdicts\n");
	for (size_t i = 0; i < array_size(contexts); i++)
		for (int ok = 1; ok >= 0; ok--)
			printf("   %s, %s: %s\n", contexts[i].name,
			       ok ? "can apply" : "cannot apply",
			       verdicts[nb_runtime_check(contexts[i].context, ok)]);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	printf("== the node callback, proposed\n");
	transaction(false, TOP "/by-node", "1");
	printf("== the node callback, mgmtd's snapshot\n");
	transaction(true, TOP "/by-node", "1");
	printf("== the module hook, proposed\n");
	transaction(false, TOP "/by-module", "1");
	printf("== the module hook, mgmtd's snapshot\n");
	transaction(true, TOP "/by-module", "1");
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
