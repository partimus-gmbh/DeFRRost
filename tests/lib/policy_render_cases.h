// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The policies of test_policy_cases.tbl in one daemon: each that the schema
 * takes is committed from nothing, read back and taken away. What a daemon
 * applies is what the check of a binding says of its places.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_POLICY_RENDER_CASES_H
#define _TEST_POLICY_RENDER_CASES_H

#include "tests/lib/policy_render_test.h"
#include "tests/lib/policy_rows.h"

struct render_program {
	const struct policy_daemon *daemon;
	/* one for each row, ended by {} */
	const struct row_reader *readers;
	const enum policy_place *places;
	unsigned int count;
	/* false for a leaf that a place takes and this process cannot run, NULL for none */
	bool (*runs)(const char *path, const struct lyd_node *leaf);
	/* the lists of the daemon itself, NULL for none */
	void (*read_lists)(struct lines *lines);
	void (*tell_lists)(struct lines *lines, const struct lyd_node *tree);
};

static const struct render_program *render_program;
/* The rows that a case had, by their place in the table. */
static bool render_row_seen[256];

static inline bool render_leaf_applies(const char *path, const struct lyd_node *leaf)
{
	return place_takes(render_program->places, render_program->count, path) &&
	       (!render_program->runs || render_program->runs(path, leaf));
}

/* For a daemon in which a metric is a number: the words are those of bgpd. */
static inline bool metric_is_number(const char *path, const struct lyd_node *leaf)
{
	return strncmp(path, "action/metric/", strlen("action/metric/")) ||
	       isdigit((unsigned char)*lyd_get_value(leaf));
}

static inline void see_condition(void *arg, const struct policy_condition_type *type,
				 const void *value)
{
	for (size_t i = 0; render_program->daemon->rows[i].make; i++)
		if (render_program->daemon->rows[i].condition == type)
			render_row_seen[i] = true;
}

static inline void see_action(void *arg, const struct policy_action_type *type, const void *value)
{
	for (size_t i = 0; render_program->daemon->rows[i].make; i++)
		if (render_program->daemon->rows[i].action == type)
			render_row_seen[i] = true;
}

static inline void rows_see(void)
{
	static const struct policy_body_reader reader = { .condition = see_condition,
							  .action = see_action };
	const struct policy_content *content;
	struct policy_object *obj;

	for (obj = policy_object_next(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, NULL); obj;
	     obj = policy_object_next(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, obj)) {
		content = policy_config_of(obj)->content;
		policy_body_read(content->body, &reader, NULL);
	}
}

static inline bool case_is_rendered(const struct policy_case *one, const struct lyd_node *tree)
{
	struct lines made = {}, told = {};
	char *one_text, *two_text;
	bool same;

	read_objects(&made, render_program->readers);
	tell_tree(&told, tree, render_leaf_applies);
	if (render_program->read_lists) {
		render_program->read_lists(&made);
		render_program->tell_lists(&told, tree);
	}
	one_text = lines_end(&made);
	two_text = lines_end(&told);
	same = lines_same(one->name, one_text, two_text);
	darr_free(one_text);
	darr_free(two_text);
	return same;
}

/* Whether word is one of words. */
static inline bool is_among(const char *word, const char *words)
{
	const size_t length = strlen(word);

	for (const char *at = words; (at = strstr(at, word)); at += length)
		if ((at == words || at[-1] == ' ') && (!at[length] || at[length] == ' '))
			return true;
	return false;
}

/* Every row is in a case, but those that are told. */
static inline bool rows_seen(const char *but)
{
	const struct policy_render_row *row = render_program->daemon->rows;
	const char *name;
	bool ok = true;

	for (size_t i = 0; row[i].make; i++) {
		name = row[i].condition ? row[i].condition->name : row[i].action->name;
		if (!render_row_seen[i] && !is_among(name, but))
			ok = fault("no case has %s %s", row[i].condition ? "from" : "action", name);
	}
	return ok;
}

static inline void case_check(const char *when, const char *what, bool ok)
{
	char name[256];

	snprintfrr(name, sizeof(name), "%s%s", when, what);
	check(name, ok);
}

/*
 * All cases of a program that began. when stands before each line of the
 * result. but: the names of the rows that this process cannot run, with a space
 * between them.
 */
static inline void render_cases(const struct render_program *program, const char *when,
				const char *but)
{
	unsigned int count = 0, wrong = 0, left = 0, refused = 0;
	struct policy_case *all, *one;
	struct lyd_node *tree;
	char reason[8192];

	render_program = program;
	memset(render_row_seen, 0, sizeof(render_row_seen));
	all = policy_cases_read(getenv("POLICY_CASES_TBL") ?: "../lib/test_policy_cases.tbl");
	darr_foreach_p (all, one) {
		if (one->schema)
			continue;
		tree = policy_tree(one->data, reason, sizeof(reason));
		if (!tree || !render_commit(tree))
			refused += !fault("%s: %s", one->name, reason);
		wrong += !case_is_rendered(one, tree);
		rows_see();
		if (!render_commit(NULL))
			refused++;
		left += !nothing_is_there();
		lyd_free_all(tree);
		count++;
	}
	policy_cases_free(all);
	printf("%u cases\n", count);
	case_check(when, "every case is committed", count && !refused);
	case_check(when, "the policies of a case are those of the tree", !wrong);
	case_check(when, "nothing is left of a case that is taken away", !left);
	case_check(when, "every row is in a case", rows_seen(but));
}

/* The program of a daemon whose rows need no module. */
static inline int render_cases_main(const struct render_program *program)
{
	struct event_loop *loop = event_master_create(NULL);

	render_begin(loop, program->daemon, NULL);
	render_cases(program, "", "");
	render_end();
	check("no memory is left", !memory_is_left());
	event_master_free(loop);
	return rows_failed;
}

#endif /* _TEST_POLICY_RENDER_CASES_H */
