// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * In a backend of mgmtd, what the backend takes from mgmtd is refused to
 * its own frontends: its vty (commands and its file) and the northbound
 * clients of the daemon (gRPC, sysrepo, PCEP).
 *
 * The backend client subscribes to /frr-test-owned:owned/item/v. Its first
 * configuration replaces the outermost list on that path, the entries of
 * owned/item, so those are the backend's from mgmtd: a command that creates
 * an entry or sets a leaf of one is refused. The leaf owned/s beside the
 * list and the container free are not: their commands are applied.
 *
 * Then the same changes as commits of the daemon's northbound clients:
 * gRPC is refused, the daemon itself (NB_CLIENT_NONE) is not.
 *
 * Last, which data paths the client owns, with predicates and quoted
 * values.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "buffer.h"
#include "command.h"
#include "debug.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "mgmt_be_client.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "printfrr.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-owned {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-owned\";\n"
	"  prefix o;\n"
	"  container owned {\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"    list item {\n"
	"      key name;\n"
	"      leaf name {\n"
	"        type string;\n"
	"      }\n"
	"      leaf v {\n"
	"        type uint8;\n"
	"      }\n"
	"    }\n"
	"  }\n"
	"  container free {\n"
	"    leaf s {\n"
	"      type string;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-owned",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_owned_info = {
	.name = "frr-test-owned",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_owned_info,
};

static const char *const config_xpaths[] = {
	"/frr-test-owned:owned/item/v",
};

static struct mgmt_be_client_cbs client_cbs = {
	.config_xpaths = config_xpaths,
	.nconfig_xpaths = array_size(config_xpaths),
	.no_notifications = true,
};

DEFUN_YANG (test_item,
	    test_item_cmd,
	    "test-item WORD",
	    "Set an entry of the owned list\n"
	    "Its name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintfrr(xpath, sizeof(xpath), "/frr-test-owned:owned/item[name='%s']/v", argv[1]->arg);
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, "1");
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (test_owned_string,
	    test_owned_string_cmd,
	    "test-owned-string WORD",
	    "Set the leaf beside the owned list\n"
	    "Its value\n")
{
	nb_cli_enqueue_change(vty, "/frr-test-owned:owned/s", NB_OP_MODIFY, argv[1]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

DEFUN_YANG (test_free_string,
	    test_free_string_cmd,
	    "test-free-string WORD",
	    "Set the leaf of the free container\n"
	    "Its value\n")
{
	nb_cli_enqueue_change(vty, "/frr-test-owned:free/s", NB_OP_MODIFY, argv[1]->arg);
	return nb_cli_apply_changes(vty, NULL);
}

static void config_print(const char *name, const struct nb_config *config)
{
	char *out = NULL;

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
	case CMD_WARNING_CONFIG_FAILED:
		return "CMD_WARNING_CONFIG_FAILED";
	default:
		return "another status";
	}
}

static void run(struct vty *vty, const char *line)
{
	int ret;

	printf("> %s\n", line);
	fflush(stdout);
	ret = cmd_execute(vty, line, NULL, 0);
	buffer_flush_all(vty->obuf, STDOUT_FILENO);
	printf("   %s\n", status_name(ret));
	config_print("running", running_config);
	fflush(stdout);
}

static const char *nb_result(int ret)
{
	switch (ret) {
	case NB_OK:
		return "NB_OK";
	case NB_ERR_VALIDATION:
		return "NB_ERR_VALIDATION";
	default:
		return "another result";
	}
}

/* A commit of client that sets xpath to value on top of running. */
static void client_commit(enum nb_client client, const char *name, const char *xpath,
			  const char *value)
{
	struct nb_context context = { .client = client };
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = "";
	int ret;

	printf("> %s commits: %s = %s\n", name, xpath, value);
	ret = nb_candidate_edit_config_change(candidate, NB_OP_MODIFY, xpath, value, true);
	assert(ret == NB_CHANGE_OK);
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	nb_config_free(candidate);
	printf("   %s%s%s\n", nb_result(ret), errmsg[0] ? ": " : "", errmsg);
	config_print("running", running_config);
	fflush(stdout);
}

static void owns(const char *xpath)
{
	printf("   %s %s\n", mgmt_be_client_owns_xpath(xpath) ? "owned" : "not owned", xpath);
}

int main(int argc, char **argv)
{
	struct mgmt_be_client *client;
	struct vty *vty;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	install_element(CONFIG_NODE, &test_item_cmd);
	install_element(CONFIG_NODE, &test_owned_string_cmd);
	install_element(CONFIG_NODE, &test_free_string_cmd);

	printf("== without a client of mgmtd, nothing is owned\n");
	owns("/frr-test-owned:owned/item[name='a']/v");

	/* it never connects: the event loop does not run */
	client = mgmt_be_client_create("test-owned", &client_cbs, 0, master);
	assert(client);

	vty = vty_new();
	vty->wfd = STDOUT_FILENO;
	vty->type = VTY_TERM;
	vty->node = ENABLE_NODE;
	vty->candidate_config = vty_shared_candidate_config;

	printf("\n== the vty: an entry of the list is refused, the rest is applied\n");
	run(vty, "configure terminal");
	run(vty, "test-item a");
	run(vty, "test-owned-string beside");
	run(vty, "test-free-string free");

	printf("\n== the daemon's northbound clients: gRPC is refused, the daemon is not\n");
	client_commit(NB_CLIENT_GRPC, "gRPC", "/frr-test-owned:owned/item[name='b']/v", "2");
	client_commit(NB_CLIENT_GRPC, "gRPC", "/frr-test-owned:free/s", "grpc");
	client_commit(NB_CLIENT_NONE, "the daemon", "/frr-test-owned:owned/item[name='c']/v", "3");

	printf("\n== the paths the client owns\n");
	owns("/frr-test-owned:owned/item");
	owns("/frr-test-owned:owned/item[name='a']");
	owns("/frr-test-owned:owned/item[name='a]b']/v");
	owns("/frr-test-owned:owned/item[name=\"x'y\"]/name");
	owns("/frr-test-owned:owned");
	owns("/frr-test-owned:owned/s");
	owns("/frr-test-owned:owned/items");
	owns("/frr-test-owned:free/s");

	printf("end.\n");

	vty_close(vty);
	mgmt_be_client_destroy(client);
	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
