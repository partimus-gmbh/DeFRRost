// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the programs of the conditions and actions of a daemon share: a prefix
 * list, a row that is asked or run, a policy that another one asks, and the
 * comparison of the rows with the table of what a place refuses.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_POLICY_ROWS_H
#define _TEST_POLICY_ROWS_H

#include "policy_prefix_set.h"
#include "policy_statement.h"

static bool rows_failed;

/* An error of a case, said once with where it was. */
#define fault(fmt, ...) (printf("   " fmt "\n", ##__VA_ARGS__), false)

/* The line that frrtest reads. */
static inline void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		rows_failed = true;
}

/* A list of one prefix, NULL is a list without content. */
static inline struct policy_prefix_list list_of(const char *text, enum policy_prefix_type type)
{
	struct policy_prefix_builder *builder;
	struct policy_prefix_list list = {};
	struct prefix prefix;

	if (!text)
		return list;
	builder = policy_prefix_builder_new();
	assert(str2prefix(text, &prefix) &&
	       policy_prefix_builder_add(builder, &prefix, type, 0, 0));
	list.set = policy_prefix_builder_finish(builder, NULL);
	return list;
}

static inline void list_end(struct policy_prefix_list *list)
{
	if (list->set)
		policy_prefix_set_free(list->set);
}

static inline struct policy_statement *statement_of(const char *name,
						    struct policy_builder *builder)
{
	struct policy_statement *statement = policy_statement_new(name);

	policy_statement_exchange(statement, policy_builder_finish(builder));
	return statement;
}

/* A value for a row, which frees it. */
static inline void *number_new(void *(*value_new)(size_t size), uint32_t number)
{
	uint32_t *value = value_new(sizeof(*value));

	*value = number;
	return value;
}

/*
 * Ask a policy that runs the action and then decides as told, from an entry of
 * another one. What it changed stands in object after an accept alone, and a
 * condition behind it reads that.
 */
static inline bool asks_policy(void *object, const struct policy_route_ops *ops,
			       const struct policy_action_type *action, void *value, bool accept)
{
	struct prefix prefix = { .family = AF_INET };
	struct policy_route route = {
		.prefix = &prefix, .match = object, .set = object, .ops = ops
	};
	struct policy_builder *builder = policy_builder_new();
	struct policy_statement *statements[2];
	struct policy_result result;
	bool ok;

	policy_builder_entry(builder, "change", POLICY_NEXT_ENTRY);
	policy_builder_action(builder, action, value);
	policy_builder_entry(builder, "decide", accept ? POLICY_ACCEPT : POLICY_REJECT);
	statements[0] = statement_of("ASKED", builder);
	builder = policy_builder_new();
	policy_builder_entry(builder, "ask", POLICY_ACCEPT);
	policy_builder_call(builder, statements[0]);
	policy_builder_entry(builder, "rest", POLICY_ACCEPT);
	statements[1] = statement_of("ASKS", builder);
	policy_statements_answer(statements, 2);
	ok = policy_apply(&statements[1], 1, &route, &result) && result.entry == (accept ? 0 : 1);
	policy_statement_free(statements[1]);
	policy_statement_free(statements[0]);
	return ok || fault("the entry that asks a policy which %s", accept ? "accepts" : "rejects");
}

#endif /* _TEST_POLICY_ROWS_H */
