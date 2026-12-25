// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_cli_apply_changes() on the vty of a classic daemon: a command whose
 * changes did not reach the candidate does not return success.
 *
 * The commands below are those of a daemon: "test-item NAME" creates a list
 * entry and enters its node when nb_cli_apply_changes() says the entry is
 * there, as "router isis" does. Each line goes through cmd_execute() on a
 * vty in the configuration node. After it the test prints the status, the
 * node, whether a commit is pending, the candidate and running.
 *
 * The ways a command's changes are refused:
 * - the copy of the undo snapshot fails (lyd_dup_single() below, which takes
 *   the place of libyang's for libfrr), alone and behind a valid command
 *   that waits for its commit (XFRR_start_configuration)
 * - a change does not fit the schema
 * - the command has more changes than a vty holds
 * - the commit of a full batch of pending commands fails
 *
 * A batch that is not full is committed by the command that ends it: the
 * end marker, a command that is no YANG command, a command that leaves the
 * configuration node. When the commit of a batch fails, whichever command
 * commits it, the command that ends the batch mode fails, also when another
 * batch was committed in between.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <dlfcn.h>

#include "buffer.h"
#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-apply {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-apply\";\n"
	"  prefix a;\n"
	"  container c {\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"      must \". != 13\";\n"
	"    }\n"
	"    list item {\n"
	"      key \"name\";\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-apply",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_apply_info = {
	.name = "frr-test-apply",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_apply_info,
};

#define ROOT "/frr-test-apply:c"

/* The next copy of a node of the test module fails: the undo snapshot is
 * the first copy a command makes when it changes a node that exists.
 */
static bool dup_fail;

LY_ERR lyd_dup_single(const struct lyd_node *node, struct lyd_node *parent, uint32_t options,
		      struct lyd_node **dup)
{
	static LY_ERR (*real)(const struct lyd_node *, struct lyd_node *, uint32_t,
			      struct lyd_node **);

	if (!real)
		real = dlsym(RTLD_NEXT, "lyd_dup_single");
	if (dup_fail && !strcmp(node->schema->module->name, "frr-test-apply")) {
		dup_fail = false;
		if (dup)
			*dup = NULL;
		return LY_EMEM;
	}
	return real(node, parent, options, dup);
}

/* The node of a list entry, the test has no daemon whose node it could be. */
#define TEST_ITEM_NODE LDP_NODE

static struct cmd_node test_item_node = {
	.name = "test-item",
	.node = TEST_ITEM_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-item)# ",
};

DEFUN_YANG_NOSH (test_item,
		 test_item_cmd,
		 "test-item NAME",
		 "Create a list entry and enter it\n"
		 "Its name\n")
{
	char xpath[XPATH_MAXLEN];
	int ret;

	snprintfrr(xpath, sizeof(xpath), ROOT "/item[name=%pSX]", argv[1]->arg);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	ret = nb_cli_apply_changes(vty, NULL);
	if (ret == CMD_SUCCESS)
		VTY_PUSH_XPATH(TEST_ITEM_NODE, xpath);
	return ret;
}

DEFUN_YANG (test_value,
	    test_value_cmd,
	    "test-value VALUE",
	    "Set the value of the entry\n"
	    "The value\n")
{
	nb_cli_enqueue_change(vty, "./v", NB_OP_MODIFY, argv[1]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (test_string,
	    test_string_cmd,
	    "test-string VALUE",
	    "Set the string\n"
	    "The string\n")
{
	nb_cli_enqueue_change(vty, ROOT "/s", NB_OP_MODIFY, argv[1]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (test_number,
	    test_number_cmd,
	    "test-number VALUE",
	    "Set the number\n"
	    "The number\n")
{
	nb_cli_enqueue_change(vty, ROOT "/n", NB_OP_MODIFY, argv[1]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (test_many,
	    test_many_cmd,
	    "test-many (1-100)",
	    "Create list entries in one command\n"
	    "How many\n")
{
	static char xpath[100][64];
	int count = atoi(argv[1]->arg);

	for (int i = 0; i < count; i++) {
		snprintfrr(xpath[i], sizeof(xpath[i]), ROOT "/item[name='m%d']", i);
		nb_cli_enqueue_change(vty, xpath[i], NB_OP_CREATE, NULL);
	}
	return nb_cli_apply_changes(vty, NULL);
}

/* A command that is no YANG command: pending commands are committed first. */
DEFUN (test_plain,
       test_plain_cmd,
       "test-plain",
       "A command that changes no configuration\n")
{
	return CMD_SUCCESS;
}

/* What is configured explicitly, without implicit defaults. */
static void config_print(const char *name, const struct nb_config *config)
{
	char *out = NULL;

	/* outside the configuration node a vty has no candidate */
	if (!config) {
		printf("   %s none\n", name);
		return;
	}
	lyd_print_mem(&out, config->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	printf("   %s %s\n", name, out ? out : "{}");
	free(out);
}

static const char *status_name(int ret)
{
	switch (ret) {
	case CMD_SUCCESS:
		return "CMD_SUCCESS";
	case CMD_WARNING:
		return "CMD_WARNING";
	case CMD_WARNING_CONFIG_FAILED:
		return "CMD_WARNING_CONFIG_FAILED";
	case CMD_ERR_NO_MATCH:
		return "CMD_ERR_NO_MATCH";
	default:
		return "another status";
	}
}

static const char *node_name(const struct vty *vty)
{
	switch (vty->node) {
	case ENABLE_NODE:
		return "enable";
	case CONFIG_NODE:
		return "config";
	case TEST_ITEM_NODE:
		return "test-item";
	default:
		return "another node";
	}
}

static int execute(struct vty *vty, const char *line)
{
	int ret;

	/* the pending commands are kept by their text */
	strlcpy(vty->buf, line, VTY_BUFSIZ);
	ret = cmd_execute(vty, line, NULL, 0);
	return ret;
}

enum run_mode {
	RUN,
	/* the copy of the undo snapshot fails */
	RUN_COPY_FAILS,
	/* the vty's output is not printed (a list of 5000 commands) */
	RUN_QUIET,
};

static void run(struct vty *vty, const char *line, enum run_mode mode)
{
	int ret;

	printf("> %s%s\n", line, mode == RUN_COPY_FAILS ? " (the copy fails)" : "");
	fflush(stdout);

	dup_fail = mode == RUN_COPY_FAILS;
	ret = execute(vty, line);
	dup_fail = false;

	if (mode == RUN_QUIET)
		buffer_reset(vty->obuf);
	else
		buffer_flush_all(vty->obuf, STDOUT_FILENO);
	printf("   %s, node %s, %s\n", status_name(ret), node_name(vty),
	       vty->pending_commit ? "a commit is pending" : "no commit pending");
	config_print("candidate", vty->candidate_config);
	config_print("running  ", running_config);
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct vty *vty;
	int ret = CMD_SUCCESS;
	int failed = 0;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	install_node(&test_item_node);
	install_default(TEST_ITEM_NODE);
	install_element(CONFIG_NODE, &test_item_cmd);
	install_element(CONFIG_NODE, &test_string_cmd);
	install_element(CONFIG_NODE, &test_number_cmd);
	install_element(CONFIG_NODE, &test_many_cmd);
	install_element(CONFIG_NODE, &test_plain_cmd);
	install_element(TEST_ITEM_NODE, &test_value_cmd);

	vty = vty_new();
	vty->wfd = STDOUT_FILENO;
	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	vty->candidate_config = vty_shared_candidate_config;

	run(vty, "configure terminal", RUN);

	printf("\n== commands that work: each is committed, the entry's node is entered\n");
	run(vty, "test-string old", RUN);
	run(vty, "test-item one", RUN);
	run(vty, "test-value 1", RUN);
	run(vty, "exit", RUN);

	printf("\n== the undo copy fails: refused, no node entered, nothing changed\n");
	run(vty, "test-item one", RUN_COPY_FAILS);
	run(vty, "test-string new", RUN_COPY_FAILS);

	printf("\n== a change that does not fit the schema: refused the same way\n");
	run(vty, "test-number typo", RUN);

	printf("\n== a valid command waits for its commit, the next ones are refused\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-string pending", RUN);
	run(vty, "test-item one", RUN_COPY_FAILS);
	run(vty, "test-number typo", RUN);
	run(vty, "XFRR_end_configuration", RUN);

	printf("\n== the commit of a full batch fails: its command and the end marker say so\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	for (int i = 2; i < NB_CMD_BATCH_SIZE && ret == CMD_SUCCESS; i++)
		ret = execute(vty, "test-string batch");
	buffer_reset(vty->obuf);
	printf("> test-string batch (%d times)\n   %s\n", NB_CMD_BATCH_SIZE - 2, status_name(ret));
	run(vty, "test-string last", RUN_QUIET);
	for (int i = 0; i < 3; i++)
		failed += execute(vty, "test-string after") != CMD_SUCCESS;
	printf("> test-string after (3 times)\n   %d failed\n", failed);
	run(vty, "XFRR_end_configuration", RUN);

	printf("\n== the commit of the last batch fails: the end marker says so\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	run(vty, "XFRR_end_configuration", RUN);

	printf("\n== a batch that failed earlier fails the end marker, a later one stays\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	run(vty, "test-plain", RUN);
	run(vty, "test-string later", RUN);
	run(vty, "test-plain", RUN);
	run(vty, "XFRR_end_configuration", RUN);

	printf("\n== the failure is reported once: the next load works\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-string next", RUN);
	run(vty, "XFRR_end_configuration", RUN);

	printf("\n== the commit fails when the configuration node is left: end, exit\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	run(vty, "end", RUN);
	run(vty, "configure terminal", RUN);
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	run(vty, "exit", RUN);
	run(vty, "configure terminal", RUN);

	printf("\n== the node is left without a command: the next command works\n");
	run(vty, "XFRR_start_configuration", RUN);
	run(vty, "test-number 13", RUN);
	vty_config_exit(vty);
	vty->node = ENABLE_NODE;
	buffer_flush_all(vty->obuf, STDOUT_FILENO);
	printf("> (the configuration node is left as by ^Z)\n   %s\n",
	       vty->pending_commit ? "a commit is pending" : "no commit pending");
	config_print("running  ", running_config);
	run(vty, "configure terminal", RUN);

	printf("\n== more changes than a vty holds: the command is refused whole\n");
	run(vty, "test-many 17", RUN);
	run(vty, "test-many 16", RUN);

	printf("end.\n");

	vty_close(vty);
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
