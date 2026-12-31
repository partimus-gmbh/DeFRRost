// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The client of mgmtd that libfrr builds for a daemon from its description
 * (lib/mgmt_be_daemon.h), in five processes: a daemon with paths of its
 * own whose process loads no policy module, a daemon with no paths of its
 * own whose process loads the access lists and the policies, a daemon with
 * both whose process loads the lists only and names their root itself, a
 * daemon whose file mgmtd reads (zebra, python/mgmt_backends.py) with paths
 * of its own, and a daemon with no paths of its own whose process loads the
 * lists and the key chains.
 *
 * Each prints what the client subscribes to (the roots of the table of
 * python/mgmt_backends.py whose module is loaded first: the policy roots,
 * the profile of defaults, host and logging always, the key chains, then
 * the daemon's own paths), its options and callbacks, which data paths the
 * process owns, whether its first configuration is awaited (the late read
 * of its file follows that), and that a second client of the process is
 * refused. Every client takes the logging RPCs and has the client's debug
 * command, whoever reads its file.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include <sys/wait.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "keychain.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "mgmt_be_client.h"
#include "mgmt_be_daemon.h"
#include "northbound.h"
#include "policy_module.h"
#include "vty.h"
#include "yang.h"

#include "tests/helpers/c/fork_alone.h"

/* clang-format off */
static const char test_module[] =
	"module frr-test-daemon {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-daemon\";\n"
	"  prefix d;\n"
	"  container own {\n"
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
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-daemon",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_daemon_info = {
	.name = "frr-test-daemon",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static void connect_notify(struct mgmt_be_client *client, uintptr_t usr_data, bool connected)
{
}

static void config_init_done(struct mgmt_be_client *client, uintptr_t usr_data)
{
}

static const char *const own_config[] = {
	"/frr-test-daemon:own/item/v",
};

static const char *const own_oper[] = {
	"/frr-test-daemon:own",
};

static const char *const own_notify[] = {
	"/frr-test-daemon:own/item",
};

static const char *const own_rpc[] = {
	"/frr-test-daemon:reset",
};

/* paths of its own, callbacks, its notifications forwarded */
static const struct mgmt_be_client_cbs own_paths = {
	.client_connect_notify = connect_notify,
	.config_init_done = config_init_done,
	.config_xpaths = own_config,
	.nconfig_xpaths = array_size(own_config),
	.oper_xpaths = own_oper,
	.noper_xpaths = array_size(own_oper),
	.notify_xpaths = own_notify,
	.nnotify_xpaths = array_size(own_notify),
	.rpc_xpaths = own_rpc,
	.nrpc_xpaths = array_size(own_rpc),
};

static const char *const both_config[] = {
	"/frr-filter:lib",
	"/frr-test-daemon:own/item/v",
};

/* a policy root named by the daemon too, and paths of its own */
static const struct mgmt_be_client_cbs both = {
	.config_first = true,
	.config_xpaths = both_config,
	.nconfig_xpaths = array_size(both_config),
	.no_notifications = true,
};

static void print_paths(const char *kind, const char *const *xpaths, uint n)
{
	printf("   %s:", kind);
	if (!n)
		printf(" none");
	for (uint i = 0; i < n; i++)
		printf(" %s", xpaths[i]);
	printf("\n");
}

static void owns(const char *xpath)
{
	printf("   %s %s\n", mgmt_be_client_owns_xpath(xpath) ? "owned" : "not owned", xpath);
}

static void print_client(struct mgmt_be_client *client)
{
	const struct mgmt_be_client_cbs *cbs = mgmt_be_client_subscription(client);

	print_paths("config", cbs->config_xpaths, cbs->nconfig_xpaths);
	print_paths("oper", cbs->oper_xpaths, cbs->noper_xpaths);
	print_paths("notify", cbs->notify_xpaths, cbs->nnotify_xpaths);
	print_paths("rpc", cbs->rpc_xpaths, cbs->nrpc_xpaths);
	printf("   config first: %s, notifications: %s\n", cbs->config_first ? "yes" : "no",
	       cbs->no_notifications ? "not forwarded" : "forwarded");
	printf("   connect notify: %s, config init done: %s\n",
	       cbs->client_connect_notify == connect_notify ? "the daemon's" : "none",
	       cbs->config_init_done == config_init_done ? "the daemon's" : "none");
	printf("   first configuration awaited: %s\n",
	       mgmt_be_client_config_awaited(NULL) ? "yes" : "no");
	owns("/frr-test-daemon:own/item[name='a']/v");
	owns("/frr-filter:lib/access-list[type='ipv4'][name='x']");
	owns("/frr-policy:policy/policy-statement[name='m']");
	owns("/frr-vrf:vrf[name='red']/linux-vrf");
	owns("/frr-vrf:vrf[name='red']/type");
	owns("/frr-defaults:defaults/profile");
	owns("/frr-system:system/allow-reserved-ranges");
	owns("/frr-system:system/logging/file/path");
	owns("/frr-key-chain:key-chains/key-chain[name='k']");
}

/* Whether the process has the command line in ENABLE_NODE. */
static bool installed(const char *line)
{
	struct vty *vty = vty_new();
	int ret;

	vty->node = ENABLE_NODE;
	ret = cmd_execute(vty, line, NULL, 0);
	vty_close(vty);
	return ret != CMD_ERR_NO_MATCH;
}

/* One process: load modules, build the client of daemon from description own. */
static void process(const char *what, const char *daemon,
		    const struct frr_yang_module_info *const modules[], size_t nmodules,
		    const struct mgmt_be_client_cbs *own)
{
	struct event_loop *master;
	struct mgmt_be_client *client;

	printf("== %s\n", what);
	fflush(stdout);

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, nmodules, false);

	printf("   before the client, first configuration awaited: %s\n",
	       mgmt_be_client_config_awaited(NULL) ? "yes" : "no");
	/* it never connects: the event loop does not run */
	client = mgmt_be_daemon_client_create(master, daemon, 0, own);
	assert(client);
	print_client(client);
	printf("   the client's debug command: %s\n",
	       installed("debug mgmt client backend") ? "installed" : "not installed");
	printf("   a second client: %s\n",
	       mgmt_be_daemon_client_create(master, daemon, 0, own) ? "created" : "refused");

	mgmt_be_daemon_client_destroy();
	printf("   destroyed, first configuration awaited: %s\n",
	       mgmt_be_client_config_awaited(NULL) ? "yes" : "no");
	owns("/frr-test-daemon:own/item[name='a']/v");
	fflush(stdout);

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
}

static const struct frr_yang_module_info *const own_modules[] = {
	&frr_test_daemon_info,
};

static const struct frr_yang_module_info *const policy_modules[] = {
	&frr_filter_info,
	&frr_policy_info,
};

static const struct frr_yang_module_info *const key_chain_modules[] = {
	&frr_filter_info,
	&frr_key_chain_nb_info,
};

static const struct frr_yang_module_info *const both_modules[] = {
	&frr_filter_info,
	&frr_test_daemon_info,
};

/* Each case in a process of its own: a process loads its modules once. */
static void in_child(const char *what, const char *daemon,
		     const struct frr_yang_module_info *const modules[], size_t nmodules,
		     const struct mgmt_be_client_cbs *own)
{
	int status;
	pid_t pid;

	fflush(stdout);
	pid = fork_alone();
	assert(pid >= 0);
	if (pid == 0) {
		process(what, daemon, modules, nmodules, own);
		exit(0);
	}
	assert(waitpid(pid, &status, 0) == pid);
	assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	printf("\n");
}

int main(int argc, char **argv)
{
	in_child("paths of its own, no policy module loaded", "testd", own_modules,
		 array_size(own_modules), &own_paths);
	in_child("no paths of its own, the access lists and the policies loaded", "testd",
		 policy_modules, array_size(policy_modules), NULL);
	in_child("both, the lists loaded and named by the daemon too", "testd", both_modules,
		 array_size(both_modules), &both);
	in_child("its file read by mgmtd, paths of its own", "zebra", own_modules,
		 array_size(own_modules), &own_paths);
	in_child("no paths of its own, the lists and the key chains loaded", "testd",
		 key_chain_modules, array_size(key_chain_modules), NULL);
	printf("end.\n");
	return 0;
}
