// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a chain of policy statements is asked without a route
 * (policy_chain_answer()): rows of statements by chance, of which one changes at a
 * time, against a plain search through the statements as they were written. And
 * what a content is built from.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_statement.h"

static bool failed;
static unsigned int wrong;

/* One line for the framework, and the count of what was wrong so far starts anew. */
static void result(const char *what)
{
	printf("%s: %s\n", what, wrong ? "failed!" : "OK");
	if (wrong)
		printf("  %u times\n", wrong);
	failed = failed || wrong;
	wrong = 0;
}

static void expect(bool ok, const char *what)
{
	if (ok)
		return;
	if (!wrong++)
		printf("  %s\n", what);
}

/* The same numbers in every run, others for another first argument. */
static uint64_t random_state = 88172645463325252ULL;
static uint32_t random_below(uint32_t limit)
{
	random_state ^= random_state << 13;
	random_state ^= random_state >> 7;
	random_state ^= random_state << 17;
	return (random_state >> 16) % limit;
}

#define STATEMENTS 5
#define ENTRIES	   3
#define FAMILIES   3

/* The values that are not freed yet. */
static int values;

static void *value_new(unsigned int number)
{
	unsigned int *value = malloc(sizeof(*value));

	*value = number;
	values++;
	return value;
}

static void value_free(void *value)
{
	free(value);
	values--;
}

static bool holds(const void *value, const struct prefix *prefix, const void *object)
{
	return true;
}

static void change(const void *value, const struct prefix *prefix, void *object)
{
}

/* A row of a daemon whose value decides whether a route target is among it. */
static unsigned int by_value(const void *value)
{
	return *(const unsigned int *)value ? 1U << POLICY_ASK_ROUTE_TARGET : 0;
}

/* The kinds of conditions and actions of the program, 0 is none. */
enum { CONDITION_PLAIN = 1, CONDITION_RPKI, CONDITION_LIST, CONDITIONS };
enum { ACTION_PLAIN = 1, ACTION_TARGET, ACTION_LIST_WITHOUT, ACTION_LIST_WITH, ACTIONS };

static const struct policy_condition_type condition_plain = { .name = "metric",
							      .holds = holds,
							      .value_free = value_free };
static const struct policy_condition_type condition_rpki = { .name = "rpki",
							     .holds = holds,
							     .value_free = value_free,
							     .answers = 1U << POLICY_ASK_RPKI };
static const struct policy_action_type action_plain = { .name = "metric",
							.change = change,
							.value_free = value_free };
static const struct policy_action_type action_target = {
	.name = "route-target",
	.change = change,
	.value_free = value_free,
	.answers = 1U << POLICY_ASK_ROUTE_TARGET,
};
static const struct policy_action_type action_list = {
	.name = "extended-community",
	.change = change,
	.value_free = value_free,
	.answers_of = by_value,
};

/* A statement as it is written. */
struct plain_entry {
	uint32_t families;
	unsigned int condition;
	unsigned int action;
	enum policy_type type;
	/* 0 for none, else the statement and 1 */
	unsigned int called;
	bool broken;
};

struct plain {
	bool present;
	unsigned int count;
	struct plain_entry entry[ENTRIES];
	bool has_fallback;
	struct plain_entry fallback;
};

static struct policy_statement *statements[STATEMENTS];
static struct policy_prefix_list list;

static void build_action(struct policy_builder *builder, const struct plain_entry *entry)
{
	static const struct policy_action_type *const types[ACTIONS] = {
		[ACTION_PLAIN] = &action_plain,
		[ACTION_TARGET] = &action_target,
		[ACTION_LIST_WITHOUT] = &action_list,
		[ACTION_LIST_WITH] = &action_list,
	};
	bool taken;

	if (!entry->action)
		return;
	taken = policy_builder_action(builder, types[entry->action],
				      value_new(entry->action == ACTION_LIST_WITH));
	expect(taken == (entry->type != POLICY_REJECT),
	       "a reject takes an action, or an accept none");
}

static struct policy_body *build(const struct plain *plain)
{
	struct policy_builder *builder = policy_builder_new();
	const struct plain_entry *entry;
	char name[24];
	unsigned int i;

	for (i = 0; i < plain->count; i++) {
		entry = &plain->entry[i];
		snprintfrr(name, sizeof(name), "entry %u", i);
		policy_builder_entry(builder, name, entry->type);
		policy_builder_families(builder, entry->families);
		if (entry->condition == CONDITION_PLAIN)
			policy_builder_condition(builder, &condition_plain, value_new(0));
		if (entry->condition == CONDITION_RPKI)
			policy_builder_condition(builder, &condition_rpki, value_new(0));
		if (entry->condition == CONDITION_LIST)
			policy_builder_prefix_list(builder, &policy_condition_prefix_list, &list);
		if (entry->called)
			policy_builder_call(builder, statements[entry->called - 1]);
		if (entry->broken)
			policy_builder_broken(builder);
		build_action(builder, entry);
	}
	if (plain->has_fallback) {
		expect(policy_builder_default(builder, plain->fallback.type),
		       "a default action is refused");
		if (plain->fallback.broken)
			policy_builder_broken(builder);
		build_action(builder, &plain->fallback);
	}
	return policy_builder_finish(builder);
}

static bool plain_action_answers(const struct plain_entry *entry, enum policy_question question)
{
	if (entry->type == POLICY_REJECT || !entry->action)
		return false;
	if (question == POLICY_ASK_CHANGES)
		return true;
	return question == POLICY_ASK_ROUTE_TARGET &&
	       (entry->action == ACTION_TARGET || entry->action == ACTION_LIST_WITH);
}

static bool plain_answer(const struct plain *plain, unsigned int statement,
			 enum policy_question question, unsigned int family)
{
	const struct plain *asked = &plain[statement];
	const struct plain_entry *entry;

	if (!asked->present)
		return false;
	for (entry = asked->entry; entry < asked->entry + asked->count; entry++) {
		if (entry->broken || !(entry->families & (1U << family)))
			continue;
		if (question == POLICY_ASK_CONDITION && (entry->condition || entry->called))
			return true;
		if (question == POLICY_ASK_RPKI && entry->condition == CONDITION_RPKI)
			return true;
		if (plain_action_answers(entry, question))
			return true;
		if (question != POLICY_ASK_CONDITION && entry->called &&
		    plain_answer(plain, entry->called - 1, question, family))
			return true;
	}
	return asked->has_fallback && !asked->fallback.broken &&
	       plain_action_answers(&asked->fallback, question);
}

static void plain_entry_random(struct plain_entry *entry, bool fallback)
{
	static const enum policy_type types[] = { POLICY_ACCEPT, POLICY_REJECT, POLICY_NEXT_POLICY,
						  POLICY_NEXT_ENTRY };

	*entry = (struct plain_entry){
		.families = random_below(2) ? POLICY_FAMILIES_ALL : random_below(1U << FAMILIES),
		.condition = random_below(4) ? 0 : 1 + random_below(CONDITIONS - 1),
		.action = random_below(4) ? 0 : 1 + random_below(ACTIONS - 1),
		.type = types[random_below(fallback ? 3 : 4)],
		.broken = !random_below(12),
	};
}

/* order: a statement calls only those with a lower place, so there is no circle. */
static void plain_random(struct plain *plain, unsigned int statement, const unsigned int *place)
{
	unsigned int i, called;

	memset(plain, 0, sizeof(*plain));
	plain->present = random_below(12);
	plain->count = random_below(ENTRIES + 1);
	for (i = 0; i < plain->count; i++) {
		plain_entry_random(&plain->entry[i], false);
		called = random_below(STATEMENTS);
		if (place[called] < place[statement])
			plain->entry[i].called = called + 1;
	}
	plain->has_fallback = random_below(2);
	plain_entry_random(&plain->fallback, true);
}

static void statement_set(unsigned int i, const struct plain *plain)
{
	policy_body_free(
		policy_statement_exchange(statements[i], plain->present ? build(plain) : NULL));
}

static void statements_make(void)
{
	char name[24];
	unsigned int i;

	for (i = 0; i < STATEMENTS; i++) {
		snprintfrr(name, sizeof(name), "%u", i);
		statements[i] = policy_statement_new(name);
	}
}

static void statements_free(void)
{
	unsigned int i;

	for (i = 0; i < STATEMENTS; i++)
		policy_statement_free(statements[i]);
}

static void check_answers(const struct plain *plain)
{
	struct policy_statement *chain[2];
	unsigned int question, family, a, b;
	bool want;

	for (question = 0; question < POLICY_ASK_END; question++)
		for (family = 0; family < FAMILIES; family++)
			for (a = 0; a < STATEMENTS; a++) {
				b = random_below(STATEMENTS);
				chain[0] = statements[a];
				chain[1] = statements[b];
				want = plain_answer(plain, a, question, family);
				expect(policy_chain_answer(chain, 1, question, family) == want,
				       "another answer of a statement");
				want = want || plain_answer(plain, b, question, family);
				expect(policy_chain_answer(chain, 2, question, family) == want,
				       "another answer of a chain of two");
			}
}

static void check_changes(void)
{
	struct plain plain[STATEMENTS];
	unsigned int place[STATEMENTS], round, i, other, was;

	for (round = 0; round < 3000; round++) {
		for (i = 0; i < STATEMENTS; i++)
			place[i] = i;
		for (i = 0; i < STATEMENTS; i++) {
			other = random_below(STATEMENTS);
			was = place[i];
			place[i] = place[other];
			place[other] = was;
		}
		statements_make();
		for (i = 0; i < STATEMENTS; i++) {
			plain_random(&plain[i], i, place);
			statement_set(i, &plain[i]);
		}
		policy_statements_answer(statements, STATEMENTS);
		check_answers(plain);
		for (i = 0; i < 6; i++) {
			other = random_below(STATEMENTS);
			plain_random(&plain[other], other, place);
			statement_set(other, &plain[other]);
			policy_statements_answer(statements, STATEMENTS);
			check_answers(plain);
		}
		statements_free();
	}
}

static bool says(unsigned int statement, enum policy_question question)
{
	return policy_chain_answer(&statements[statement], 1, question, 0);
}

static void check_kinds(void)
{
	struct plain plain[STATEMENTS] = {};
	unsigned int condition, action;

	statements_make();
	for (condition = 0; condition < CONDITIONS; condition++)
		for (action = 0; action < ACTIONS; action++) {
			plain[0] = (struct plain){ .present = true, .count = 1 };
			plain[0].entry[0] = (struct plain_entry){ .families = 1,
								  .condition = condition,
								  .action = action };
			/* it calls the first one and does nothing else */
			plain[1] = (struct plain){ .present = true, .count = 1 };
			plain[1].entry[0] = (struct plain_entry){ .families = 3, .called = 1 };
			statement_set(0, &plain[0]);
			statement_set(1, &plain[1]);
			policy_statements_answer(statements, STATEMENTS);
			check_answers(plain);

			expect(says(0, POLICY_ASK_CONDITION) == (condition != 0),
			       "a condition is none, or none is one");
			expect(says(1, POLICY_ASK_CONDITION), "a call is no condition");
			expect(says(1, POLICY_ASK_CHANGES) == (action != 0),
			       "a call hides an action, or makes one");
			expect(says(1, POLICY_ASK_ROUTE_TARGET) ==
				       (action == ACTION_TARGET || action == ACTION_LIST_WITH),
			       "a call hides a route target, or makes one");
			expect(says(1, POLICY_ASK_RPKI) == (condition == CONDITION_RPKI),
			       "a call hides a validator, or makes one");
			expect(!policy_chain_answer(&statements[1], 1, POLICY_ASK_CHANGES, 1),
			       "an entry of another family answers");
		}
	statements_free();
}

static void check_states(void)
{
	struct plain plain = { .present = true, .count = 1 };
	unsigned int question;

	plain.entry[0].families = POLICY_FAMILIES_ALL;
	statements_make();

	statement_set(0, &plain);
	for (question = 0; question < POLICY_ASK_END; question++)
		expect(says(0, question), "no before anybody looked");
	policy_statements_answer(statements, STATEMENTS);
	for (question = 0; question < POLICY_ASK_END; question++)
		expect(!says(0, question) && !says(1, question),
		       "yes of a statement without anything, or without content");

	/* 0 calls 1, 1 calls 2, 2 calls 1, 3 calls nothing */
	plain.entry[0].called = 2;
	statement_set(0, &plain);
	plain.entry[0].called = 3;
	statement_set(1, &plain);
	plain.entry[0].called = 2;
	statement_set(2, &plain);
	plain.entry[0].called = 0;
	statement_set(3, &plain);
	policy_statements_answer(statements, STATEMENTS);
	for (question = 0; question < POLICY_ASK_END; question++) {
		expect(says(0, question) && says(1, question) && says(2, question),
		       "no of a statement that calls in a circle");
		expect(!says(3, question), "a circle makes others answer");
	}
	statements_free();
}

static void check_content(void)
{
	struct plain plain = { .present = true, .count = 2 };
	struct policy_builder *builder;

	statements_make();
	plain.entry[0] = plain.entry[1] = (struct plain_entry){
		.families = POLICY_FAMILIES_ALL,
		.condition = CONDITION_PLAIN,
		.action = ACTION_PLAIN,
	};
	statement_set(0, &plain);
	expect(statements[0] && strmatch(policy_statement_name(statements[0]), "0"),
	       "another name of a statement");
	expect(statements[0] && policy_statement_entries(statements[0]) == 2 &&
		       strmatch(policy_statement_entry_name(statements[0], 1), "entry 1") &&
		       !policy_statement_entry_name(statements[0], 2),
	       "another entry");
	expect(statements[0] && !policy_statement_entries(statements[1]) &&
		       !policy_statement_entry_name(statements[1], 0),
	       "an entry of a statement without content");
	expect(values == 4, "a value is freed too early");

	/* a builder that nobody finishes, a default action there is not */
	builder = policy_builder_new();
	policy_builder_entry(builder, "one", POLICY_ACCEPT);
	policy_builder_condition(builder, &condition_plain, value_new(0));
	expect(!policy_builder_default(builder, POLICY_NEXT_ENTRY),
	       "next-entry as a default action");
	policy_builder_free(builder);
	policy_builder_free(NULL);
	expect(values == 4, "a builder leaves its values, or takes others");
	statements_free();
	expect(!values, "a value is not freed");
}

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 1)
		random_state += strtoull(argv[1], NULL, 10) * 2654435761U;

	check_changes();
	result("the answers after each change of one statement");
	check_kinds();
	result("what the kinds of conditions and actions answer");
	check_states();
	result("a statement before its answers are made, without content, and in a circle");
	check_content();
	result("the names and places of the entries, and each value freed once");
	return failed;
}
