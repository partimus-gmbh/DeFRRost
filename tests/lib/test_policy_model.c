// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The schema of routing policy (frr-policy): it takes the cases of
 * test_policy_cases.tbl that a policy may say, and refuses each of the others
 * for its own reason. Every rule of the schema has a case that it refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_cases.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* Whether the case comes out as it says. */
static bool case_holds(const struct policy_case *one)
{
	char reason[8192];
	struct lyd_node *tree = policy_tree(one->data, reason, sizeof(reason));
	bool taken = tree != NULL;

	lyd_free_all(tree);
	if (one->schema ? !taken && strstr(reason, one->schema) : taken)
		return true;
	printf("  %s: %s\n", one->name, taken ? "taken" : reason);
	return false;
}

struct coverage {
	const struct policy_case *cases;
	unsigned int rules, bare;
};

/* A rule with the text emsg is one that a case is refused for. */
static void rule_covered(struct coverage *coverage, const char *emsg)
{
	const struct policy_case *one;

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
	const char *path = getenv("POLICY_CASES_TBL") ?: "test_policy_cases.tbl";
	struct policy_case *all, *one;
	unsigned int taken = 0, refused = 0, wrong = 0;
	struct coverage coverage = {};

	setvbuf(stdout, NULL, _IOLBF, 0);
	check("the module loads", policy_schema_load());
	ly_log_options(LY_LOSTORE);
	all = policy_cases_read(path);
	darr_foreach_p (all, one) {
		if (!case_holds(one))
			wrong++;
		else if (one->schema)
			refused++;
		else
			taken++;
	}
	printf("%u cases taken, %u refused, %u wrong\n", taken, refused, wrong);
	check("every case is taken, or refused for its reason", taken && refused && !wrong);
	coverage.cases = all;
	lysc_tree_dfs_full(lys_find_path(ly_native_ctx, NULL, "/frr-policy:policy", 0), node_rules,
			   &coverage);
	printf("%u rules, %u without a case\n", coverage.rules, coverage.bare);
	check("every rule of the schema has a case", coverage.rules && !coverage.bare);
	policy_cases_free(all);
	yang_terminate();
	return failed;
}
