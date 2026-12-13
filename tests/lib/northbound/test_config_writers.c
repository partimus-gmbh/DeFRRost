// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_config_writers_restrict(): a daemon whose configuration comes from mgmtd
 * alone (a model-mode bgpd) refuses every other writer of its running
 * configuration (PCEP) in a commit, with the daemon's text. Its own vty, mgmtd and the daemon itself still
 * commit. Without the restriction every client commits.
 *
 * A model-driven module (lib/model_driven.h), the profile of defaults here,
 * is written by mgmtd alone, restricted or not: a commit of it by PCEP is
 * refused, as the legacy CLI's is.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "defaults.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "log.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* clang-format off */
static const char test_module[] =
	"module frr-test-writers {\n"
	"  yang-version 1.1;\n"
	"  namespace \"urn:frr-test-writers\";\n"
	"  prefix w;\n"
	"  container c {\n"
	"    leaf n {\n"
	"      type uint8;\n"
	"    }\n"
	"  }\n"
	"}\n";

static struct yang_module_embed test_embed = {
	.mod_name = "frr-test-writers",
	.data = test_module,
	.format = LYS_IN_YANG,
};

static const struct frr_yang_module_info frr_test_writers_info = {
	.name = "frr-test-writers",
	.ignore_cfg_cbs = true,
	.nodes = { { .xpath = NULL } },
};
/* clang-format on */

static const struct frr_yang_module_info *const modules[] = {
	&frr_test_writers_info,
};

static uint8_t value = 1;

static char *running_print(void)
{
	char *out = NULL;

	lyd_print_mem(&out, running_config->dnode, LYD_JSON,
		      LYD_PRINT_SIBLINGS | LYD_PRINT_SHRINK | LYD_PRINT_WD_EXPLICIT);
	return out ? out : strdup("");
}

/* A commit by client that sets the leaf at xpath to val. */
static void commit_of(enum nb_client client, const char *xpath, const char *val)
{
	struct nb_context context = { .client = client };
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char *before, *after;
	int ret;

	if (nb_candidate_edit(candidate, nb_node_find(xpath), NB_OP_MODIFY, xpath, val)) {
		printf("   cannot edit the candidate\n");
		exit(1);
	}

	before = running_print();
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	after = running_print();

	printf("   commit by %s: %s%s%s, running %s\n", nb_client_name(client), nb_err_name(ret),
	       errmsg[0] ? ": " : "", errmsg, strcmp(before, after) ? "changed" : "unchanged");
	free(before);
	free(after);
	nb_config_free(candidate);
}

/* A commit by client that sets the test leaf to a new value. */
static void commit(enum nb_client client)
{
	char val[8];

	snprintfrr(val, sizeof(val), "%u", value++);
	commit_of(client, "/frr-test-writers:c/n", val);
}

/* A commit by client that changes the profile of defaults. */
static void profile_commit(enum nb_client client)
{
	bool datacenter = !strcmp(frr_defaults_profile(), "datacenter");

	commit_of(client, "/frr-defaults:defaults/profile",
		  datacenter ? "frr-defaults:traditional" : "frr-defaults:datacenter");
}

static const enum nb_client writers[] = {
	NB_CLIENT_NONE,
	NB_CLIENT_CLI,
	NB_CLIENT_MGMTD_BE,
	NB_CLIENT_PCEP,
};

static void all_clients(void)
{
	for (size_t i = 0; i < array_size(writers); i++)
		commit(writers[i]);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	yang_module_embed(&test_embed);
	nb_init(master, modules, array_size(modules), false);

	printf("== no restriction\n");
	all_clients();

	printf("== restricted\n");
	nb_config_writers_restrict("the daemon takes its configuration from mgmtd only");
	all_clients();

	printf("== the restriction lifted\n");
	nb_config_writers_restrict(NULL);
	commit(NB_CLIENT_PCEP);

	printf("== a model-driven module\n");
	for (size_t i = 0; i < array_size(writers); i++)
		profile_commit(writers[i]);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
