// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The name of an SR policy through pathd's northbound callbacks: set in the
 * commit that creates the policy, set in a later commit, and changed once
 * set (refused, the name is fixed).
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
#include "privs.h"
#include "vty.h"
#include "yang.h"

#include "pathd/pathd.h"
#include "pathd/path_nb.h"

struct event_loop *master;
struct zebra_privs_t pathd_privs = {};

#define POLICY(color) "/frr-pathd:pathd/srte/policy[color='" color "'][endpoint='192.0.2.1']"

static const struct frr_yang_module_info *const modules[] = {
	&frr_pathd_info,
};

struct edit {
	enum nb_operation operation;
	const char *xpath;
	const char *value;
};

/* One commit of a candidate edited with the edits. */
static void apply_edits(const struct edit *edits, size_t count)
{
	struct nb_context context = { .client = NB_CLIENT_CLI };
	struct nb_config *candidate = nb_config_dup(running_config);
	char errmsg[BUFSIZ] = {};
	int ret;

	for (size_t i = 0; i < count; i++) {
		if (nb_candidate_edit(candidate, nb_node_find(edits[i].xpath), edits[i].operation,
				      edits[i].xpath, edits[i].value)) {
			printf("   cannot edit the candidate\n");
			exit(1);
		}
	}
	ret = nb_candidate_commit(context, candidate, errmsg, sizeof(errmsg));
	printf("   commit: %s\n", nb_err_name(ret));
	nb_config_free(candidate);
}

static void show(uint32_t color)
{
	struct ipaddr endpoint = {};
	struct srte_policy *policy;

	str2ipaddr("192.0.2.1", &endpoint);
	policy = srte_policy_find(color, &endpoint);
	if (!policy)
		printf("   policy %u: none\n", color);
	else
		printf("   policy %u: name \"%s\"\n", color, policy->name);
}

int main(int argc, char **argv)
{
	master = event_master_create(NULL);
	cmd_init(1);
	cmd_hostname_set("test");
	vty_init(master, false);
	lib_cmd_init();
	debug_init();
	nb_init(master, modules, array_size(modules), false);

	printf("== a policy and its name in one commit\n");
	apply_edits((const struct edit[]){ { NB_OP_MODIFY, POLICY("1") "/name", "one" } }, 1);
	show(1);

	printf("== a policy without a name, the name in a later commit\n");
	apply_edits((const struct edit[]){ { NB_OP_CREATE, POLICY("2"), NULL } }, 1);
	show(2);
	apply_edits((const struct edit[]){ { NB_OP_MODIFY, POLICY("2") "/name", "two" } }, 1);
	show(2);

	printf("== two policies and their names in one commit\n");
	apply_edits((const struct edit[]){ { NB_OP_MODIFY, POLICY("3") "/name", "three" },
					   { NB_OP_MODIFY, POLICY("4") "/name", "four" } },
		    2);
	show(3);
	show(4);

	printf("== a name changed once set\n");
	apply_edits((const struct edit[]){ { NB_OP_MODIFY, POLICY("1") "/name", "other" } }, 1);
	show(1);

	printf("end.\n");

	cmd_terminate();
	vty_terminate();
	nb_terminate();
	yang_terminate();
	event_master_free(master);
	return 0;
}
