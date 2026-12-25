// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * nb_config_writers_restrict(): a daemon whose configuration comes from mgmtd
 * alone (a model-mode bgpd) refuses every other writer of its running
 * configuration (gRPC, sysrepo, PCEP), in a commit and in a lock of running,
 * with the daemon's text. Its own vty, mgmtd and the daemon itself still
 * commit. Without the restriction every client commits.
 *
 * A model-driven module (lib/model_driven.h), the profile of defaults here,
 * is written by mgmtd alone, restricted or not: a commit of it by gRPC,
 * sysrepo or PCEP is refused, as the legacy CLI's is.
 *
 * The test needs no gRPC client: the gRPC module commits through
 * nb_candidate_commit() and nb_candidate_commit_prepare() with the client
 * NB_CLIENT_GRPC and locks with nb_running_lock(NB_CLIENT_GRPC), and those
 * are called here as it calls them.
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

/* A commit by client that sets the leaf at xpath to val, in one call or in
 * two phases (prepare, apply) as the gRPC module can.
 */
static void commit_of(enum nb_client client, bool phased, const char *xpath, const char *val)
{
	struct nb_context context = { .client = client };
	struct nb_transaction *transaction = NULL;
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	char *before, *after;
	int ret;

	if (nb_candidate_edit(candidate, nb_node_find(xpath), NB_OP_MODIFY, xpath, val)) {
		printf("   cannot edit the candidate\n");
		exit(1);
	}

	before = running_print();
	if (phased) {
		ret = nb_candidate_commit_prepare(context, candidate, &transaction, false, false,
						  errmsg, sizeof(errmsg));
		if (ret == NB_OK)
			nb_candidate_commit_apply(transaction, errmsg, sizeof(errmsg));
		else if (transaction)
			nb_candidate_commit_abort(transaction, errmsg, sizeof(errmsg));
	} else
		ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	after = running_print();

	printf("   %s commit by %s: %s%s%s, running %s\n", phased ? "phased" : "whole",
	       nb_client_name(client), nb_err_name(ret), errmsg[0] ? ": " : "", errmsg,
	       strcmp(before, after) ? "changed" : "unchanged");
	free(before);
	free(after);
	nb_config_free(candidate);
}

/* A commit by client that sets the test leaf to a new value. */
static void commit(enum nb_client client, bool phased)
{
	char val[8];

	snprintfrr(val, sizeof(val), "%u", value++);
	commit_of(client, phased, "/frr-test-writers:c/n", val);
}

/* A commit by client that changes the profile of defaults. */
static void profile_commit(enum nb_client client, bool phased)
{
	bool datacenter = !strcmp(frr_defaults_profile(), "datacenter");

	commit_of(client, phased, "/frr-defaults:defaults/profile",
		  datacenter ? "frr-defaults:traditional" : "frr-defaults:datacenter");
}

static void lock(enum nb_client client)
{
	const char *refused = nb_config_writer_refused(client);

	if (nb_running_lock(client, NULL)) {
		printf("   lock by %s: refused%s%s\n", nb_client_name(client), refused ? ": " : "",
		       refused ? refused : "");
		return;
	}
	printf("   lock by %s: locked\n", nb_client_name(client));
	if (nb_running_unlock(client, NULL))
		printf("   unlock by %s failed\n", nb_client_name(client));
}

static const enum nb_client writers[] = {
	NB_CLIENT_NONE, NB_CLIENT_CLI,	   NB_CLIENT_MGMTD_BE,
	NB_CLIENT_GRPC, NB_CLIENT_SYSREPO, NB_CLIENT_PCEP,
};

static void all_clients(void)
{
	for (size_t i = 0; i < array_size(writers); i++) {
		commit(writers[i], false);
		if (writers[i] == NB_CLIENT_GRPC)
			commit(writers[i], true);
		lock(writers[i]);
	}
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
	commit(NB_CLIENT_GRPC, false);

	printf("== a model-driven module\n");
	for (size_t i = 0; i < array_size(writers); i++) {
		profile_commit(writers[i], false);
		if (writers[i] == NB_CLIENT_GRPC)
			profile_commit(writers[i], true);
	}

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
