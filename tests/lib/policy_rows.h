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

#include "policy_check.h"
#include "policy_prefix_set.h"
#include "policy_render.h"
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

/* Whether one of the places takes the leaf for a family that it has routes of. */
static inline bool place_takes(const enum policy_place *places, unsigned int count,
			       const char *path)
{
	struct policy_binding binding = {};

	for (unsigned int i = 0; i < count; i++) {
		binding.place = places[i];
		for (binding.family = 0; binding.family < POLICY_FAMILY_END; binding.family++)
			if (policy_place_has_family(binding.place, binding.family) &&
			    !policy_check_leaf(&binding, path))
				return true;
	}
	return false;
}

/*
 * The daemon has one row for each leaf that the check takes at one of its
 * places, and none for any other. The leaves are those of
 * test_policy_places.tbl, where another program compares them with the schema.
 * The engine has the family, the policy that is asked and the type of the
 * action.
 */
static inline bool rows_as_checked(const enum policy_place *places, unsigned int count,
				   const struct policy_daemon *daemon)
{
	FILE *file = fopen(getenv("POLICY_PLACES_TBL") ?: "../lib/test_policy_places.tbl", "r");
	unsigned int leaves = 0, found;
	const struct policy_render_row *row;
	char *line = NULL;
	const char *path;
	/* whether the row has a leaf */
	bool used[256] = {};
	size_t size = 0;
	bool ok = true;

	while (file && getline(&line, &size, file) >= 0) {
		line[strcspn(line, "\n ")] = '\0';
		if (!strchr(line, '/') || strmatch(line, "from/family") ||
		    strmatch(line, "from/policy") || strmatch(line, "action/type"))
			continue;
		path = strchr(line, '/') + 1;
		found = 0;
		row = daemon->rows;
		while ((row = policy_render_row_of(row, !strncmp(line, "from/", 5), path))) {
			assert(row - daemon->rows < (ptrdiff_t)array_size(used));
			used[row - daemon->rows] = true;
			found++;
			row++;
		}
		if (found != place_takes(places, count, line))
			ok = fault("%s: the check %s it, the daemon has %u rows", line,
				   place_takes(places, count, line) ? "takes" : "refuses", found);
		leaves++;
	}
	free(line);
	if (file)
		fclose(file);
	for (row = daemon->rows; row->condition || row->action; row++) {
		if (!used[row - daemon->rows])
			ok = fault("%s has no leaf",
				   row->condition ? row->condition->name : row->action->name);
		if (!row->make)
			ok = fault("row %zu has no function", (size_t)(row - daemon->rows));
	}
	return (leaves && ok) || fault("%u leaves", leaves);
}

#endif /* _TEST_POLICY_ROWS_H */
