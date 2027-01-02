// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The schema of the virtual routers on interfaces (frr-vrrp): it accepts the cases
 * of test_vrrp_cases.tbl that a commit may say, and refuses each of the others for
 * its own reason. Every rule of the schema has a case that it refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "model_driven.h"

#include "vrrp_cases.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Whether the case comes out of the schema as it says. */
static bool case_holds(const struct vrrp_case *one)
{
	char reason[4096];
	struct lyd_node *tree = vrrp_tree(one->groups, one->sets, reason, sizeof(reason));
	bool accepted = tree != NULL;

	lyd_free_all(tree);
	if (one->schema ? !accepted && strstr(reason, one->schema) : accepted)
		return true;
	printf("  %s: %s\n", one->name, accepted ? "accepted" : reason);
	return false;
}

struct coverage {
	const struct vrrp_case *cases;
	unsigned int rules, bare;
};

/* Whether some case is refused with the text of the rule. */
static void rule_covered(struct coverage *coverage, const char *emsg)
{
	const struct vrrp_case *one;

	coverage->rules++;
	darr_foreach_p (coverage->cases, one)
		if (one->schema && emsg && strstr(emsg, one->schema))
			return;
	printf("  no case for: %s\n", emsg ? emsg : "(a rule without a text)");
	coverage->bare++;
}

static LY_ERR node_rules(struct lysc_node *node, void *arg, ly_bool *dfs_continue)
{
	const struct lysc_must *musts = lysc_node_musts(node);
	LYA_COUNT_T i;

	for (i = 0; i < LYA_COUNT(musts); i++)
		rule_covered(arg, musts[i].emsg);
	return LY_SUCCESS;
}

int main(int argc, char **argv)
{
	unsigned int accepted = 0, refused = 0, wrong = 0;
	struct vrrp_case *all, *one;
	struct coverage coverage = {};
	const struct lysc_node *top;

	setvbuf(stdout, NULL, _IOLBF, 0);
	check("the module loads", vrrp_schema_load());
	ly_log_options(LY_LOSTORE);
	top = lys_find_path(ly_native_ctx, NULL, "/frr-vrrp:vrrp", 0);
	check("the MD-CLI owns the tree", top && yang_snode_engine(top) == CLI_ENGINE_MD);

	all = vrrp_cases_read();
	darr_foreach_p (all, one) {
		if (!case_holds(one))
			wrong++;
		else if (one->schema)
			refused++;
		else
			accepted++;
	}
	printf("%u cases accepted, %u refused, %u wrong\n", accepted, refused, wrong);
	check("every case is accepted, or refused for its reason", accepted && refused && !wrong);

	coverage.cases = all;
	lysc_tree_dfs_full(top, node_rules, &coverage);
	printf("%u rules, %u without a case\n", coverage.rules, coverage.bare);
	check("every rule of the schema has a case", coverage.rules && !coverage.bare);
	vrrp_cases_free(all);
	yang_terminate();
	return failed;
}
