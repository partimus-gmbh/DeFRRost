// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A chain of names asked about a route, and asked what it contains
 * (lib/policy_config.c): the statements in the order of the names, a content
 * that changes while the chain is held, a name that nothing defines, a chain of
 * the most names, and no chain.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "policy_config.h"
#include "prefix.h"
#include "printfrr.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

enum { V4, V6 };

static bool always(const void *value, const struct prefix *prefix, const void *object)
{
	return true;
}

static const struct policy_condition_type validator = {
	.name = "validator",
	.holds = always,
	.answers = (1U << POLICY_ASK_RPKI) | (1U << POLICY_ASK_CONDITION),
};

static void define(const char *name, struct policy_builder *builder)
{
	policy_commit_begin();
	policy_config_statement_set(policy_config_define(POLICY_STATEMENT, name),
				    policy_builder_finish(builder), NULL);
	policy_config_settle();
	policy_commit_end();
}

/* Decide the routes of one family by the entry e, and nothing about the others. */
static void define_one_family(const char *name, unsigned int family, enum policy_type type)
{
	struct policy_builder *builder = policy_builder_new();

	policy_builder_entry(builder, "e", type);
	policy_builder_families(builder, 1U << family);
	policy_builder_condition(builder, &validator, NULL);
	define(name, builder);
}

static void define_all(const char *name, enum policy_type type)
{
	struct policy_builder *builder = policy_builder_new();

	(void)policy_builder_default(builder, type);
	define(name, builder);
}

/* The chain of names answers accept for a route of family, by the statement at place. */
static bool answers(const struct policy_chain *chain, unsigned int family, bool accept,
		    enum policy_decider decider, unsigned int place)
{
	struct prefix prefix = { .family = family == V4 ? AF_INET : AF_INET6 };
	struct policy_route route = { .family = family, .prefix = &prefix };
	struct policy_result result = {};

	return policy_chain_apply(chain, &route, &result) == accept && result.accept == accept &&
	       result.decider == decider && result.statement == place &&
	       /* nobody reads the result */
	       policy_chain_apply(chain, &route, NULL) == accept;
}

static struct policy_chain *chain_of(const char *first, const char *second)
{
	const char *names[] = { first, second };

	return policy_chain_hold_names(POLICY_STATEMENT, names, second ? 2 : 1);
}

int main(int argc, char **argv)
{
	struct policy_chain *forth, *back, *gone, *behind, *most;
	const char *names[POLICY_CHAIN_MAX];
	char texts[POLICY_CHAIN_MAX][8];

	forth = chain_of("NO-V4", "ALL");
	back = chain_of("ALL", "NO-V4");
	gone = chain_of("GONE", "ALL");
	behind = chain_of("ALL", "GONE");
	check("a name that nothing defines yet rejects",
	      answers(forth, V4, false, POLICY_DECIDER_NONE, 0) &&
		      answers(forth, V6, false, POLICY_DECIDER_NONE, 0));

	define_one_family("NO-V4", V4, POLICY_REJECT);
	define_all("ALL", POLICY_ACCEPT);
	check("the first name decides", answers(forth, V4, false, POLICY_DECIDER_ENTRY, 0));
	check("the second name decides what the first one leaves open",
	      answers(forth, V6, true, POLICY_DECIDER_DEFAULT, 1));
	check("the order of the names is the order of the questions",
	      answers(back, V4, true, POLICY_DECIDER_DEFAULT, 0));
	check("a name that is gone ends the chain with a reject",
	      answers(gone, V4, false, POLICY_DECIDER_NONE, 0) &&
		      answers(behind, V4, true, POLICY_DECIDER_DEFAULT, 0));

	check("a chain contains what any of its names does",
	      policy_chain_contains(forth, POLICY_ASK_RPKI, V4) &&
		      policy_chain_contains(back, POLICY_ASK_RPKI, V4) &&
		      !policy_chain_contains(gone, POLICY_ASK_RPKI, V4));
	check("a chain contains it for the families of the entry alone",
	      !policy_chain_contains(forth, POLICY_ASK_RPKI, V6));
	check("another question has another answer",
	      policy_chain_contains(forth, POLICY_ASK_CONDITION, V4) &&
		      !policy_chain_contains(forth, POLICY_ASK_CHANGES, V4));

	define_one_family("NO-V4", V6, POLICY_REJECT);
	check("a chain that is held has the new content",
	      answers(forth, V4, true, POLICY_DECIDER_DEFAULT, 1) &&
		      answers(forth, V6, false, POLICY_DECIDER_ENTRY, 0) &&
		      policy_chain_contains(forth, POLICY_ASK_RPKI, V6) &&
		      !policy_chain_contains(forth, POLICY_ASK_RPKI, V4));

	for (unsigned int i = 0; i < POLICY_CHAIN_MAX; i++) {
		snprintfrr(texts[i], sizeof(texts[i]), "S%u", i);
		names[i] = i + 1 < POLICY_CHAIN_MAX ? texts[i] : "ALL";
		if (i + 1 < POLICY_CHAIN_MAX)
			define_one_family(texts[i], V6, POLICY_REJECT);
	}
	most = policy_chain_hold_names(POLICY_STATEMENT, names, POLICY_CHAIN_MAX);
	check("the last of the most names is asked",
	      answers(most, V4, true, POLICY_DECIDER_DEFAULT, POLICY_CHAIN_MAX - 1));

	check("no chain accepts nothing and contains nothing",
	      answers(NULL, V4, false, POLICY_DECIDER_NONE, 0) &&
		      !policy_chain_contains(NULL, POLICY_ASK_RPKI, V4));

	policy_chain_release(forth);
	policy_chain_release(back);
	policy_chain_release(gone);
	policy_chain_release(behind);
	policy_chain_release(most);
	policy_config_end();
	return failed;
}
