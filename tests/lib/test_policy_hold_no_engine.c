// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policy hold in a process that loads frr-filter and frr-policy without
 * what they build, as mgmtd: transactions that make, edit and delete policies,
 * their lists and access lists apply, and the process has none of them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "command.h"
#include "debug.h"
#include "filter.h"
#include "frrevent.h"
#include "lib_vty.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

static struct event_loop *master;

/* a module that the process holds and does not apply */
#define HELD(var, module)                                                                         \
	static const struct frr_yang_module_info var = {                                          \
		.name = module,                                                                   \
		.ignore_cfg_cbs = true,                                                           \
		.nodes = { { .xpath = NULL } },                                                   \
	}

HELD(vrf_held, "frr-vrf");
HELD(policy_held, "frr-policy");

static const struct frr_yang_module_info *const modules[] = {
	&frr_filter_cli_info,
	&vrf_held,
	&policy_held,
};

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

static void edit(struct nb_config *candidate, enum nb_operation op, const char *xpath,
		 const char *value)
{
	if (nb_candidate_edit_config_change(candidate, op, xpath, value, false) != NB_CHANGE_OK)
		printf("   failed: %s\n", xpath);
}

static bool commit(struct nb_config *candidate)
{
	struct nb_context context = { .client = NB_CLIENT_NONE };
	char errmsg[BUFSIZ] = "";
	int ret;

	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	if (ret != NB_OK)
		printf("   refused (%d): %s\n", ret, errmsg);
	nb_config_free(candidate);
	return ret == NB_OK;
}

#define PL    "/frr-policy:policy/prefix-list[name='P']/prefix[ip-prefix='10.0.1.0/24'][type='exact']"
#define AL    "/frr-filter:lib/access-list[type='ipv4'][name='A']"
#define STATEMENT(name) "/frr-policy:policy/policy-statement[name='" name "']"

int main(int argc, char **argv)
{
	struct nb_config *candidate;
	bool made, edited, deleted;

	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_CREATE, PL, NULL);
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/action", "permit");
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/ipv4-prefix", "10.0.1.0/24");
	edit(candidate, NB_OP_MODIFY, STATEMENT("M") "/entry[name='a']/from/prefix-list", "P");
	edit(candidate, NB_OP_MODIFY, STATEMENT("M") "/entry[name='a']/action/type", "accept");
	edit(candidate, NB_OP_MODIFY, STATEMENT("C") "/entry[name='a']/from/policy", "M");
	edit(candidate, NB_OP_MODIFY, STATEMENT("C") "/entry[name='a']/action/type", "accept");
	made = commit(candidate);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_MODIFY, AL "/entry[sequence='5']/ipv4-prefix", "10.0.2.0/24");
	edit(candidate, NB_OP_MODIFY, STATEMENT("M") "/entry[name='a']/action/type", "reject");
	edited = commit(candidate);

	candidate = nb_config_dup(running_config);
	edit(candidate, NB_OP_DESTROY, "/frr-policy:policy/prefix-list[name='P']", NULL);
	edit(candidate, NB_OP_DESTROY, AL, NULL);
	edit(candidate, NB_OP_DESTROY, STATEMENT("M"), NULL);
	edit(candidate, NB_OP_DESTROY, STATEMENT("C"), NULL);
	deleted = commit(candidate);

	check("no engine: policies and lists made in one transaction apply", made);
	check("no engine: a list and a policy edited together apply", edited);
	check("no engine: the policies and lists deleted apply", deleted);
	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return !(made && edited && deleted);
}
