// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The flow through a chain of policy statements (lib/policy_flow.h and
 * policy_apply()): every kind of entry, called statement and default action, over
 * two entries and two statements, against an evaluator that goes through them as
 * they are written. Every action leaves its number in the route, so what is left
 * at the end says which ones ran, and in which order.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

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

#define FAMILY	     1
#define FAMILY_OTHER 2

/* The object of a route: the numbers of the actions that wrote it, the last one at the end. */
struct object {
	uint64_t ran;
};

static unsigned int copies;
static int copies_open;

static void *object_copy(const void *object)
{
	struct object *copy = malloc(sizeof(*copy));

	*copy = *(const struct object *)object;
	copies++;
	copies_open++;
	return copy;
}

static void object_drop(void *copy)
{
	free(copy);
	copies_open--;
}

static void object_take(void *object, void *copy)
{
	*(struct object *)object = *(struct object *)copy;
	object_drop(copy);
}

static const struct policy_route_ops object_ops = { .copy = object_copy,
						    .take = object_take,
						    .drop = object_drop };

static const bool yes = true, no;

static bool condition_holds(const void *value, const struct prefix *prefix, const void *object)
{
	return *(const bool *)value;
}

static void action_change(const void *value, const struct prefix *prefix, void *object)
{
	struct object *changed = object;

	changed->ran = changed->ran << 4 | *(const uint8_t *)value;
}

static const struct policy_condition_type condition = { .name = "test", .holds = condition_holds };
static const struct policy_action_type action = { .name = "test", .change = action_change };

/* The numbers of the actions: an entry, what it calls, a default action. */
static const uint8_t numbers[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
#define NUMBERS array_size(numbers)

static unsigned int number_entry(unsigned int statement, unsigned int entry)
{
	return 1 + statement * 5 + entry * 2;
}

static unsigned int number_called(unsigned int statement, unsigned int entry)
{
	return number_entry(statement, entry) + 1;
}

static unsigned int number_default(unsigned int statement)
{
	return 5 + statement * 5;
}

/* What an entry calls. */
enum called {
	CALLS_NONE,
	CALLS_ACCEPT,
	CALLS_ACCEPT_CHANGED,
	CALLS_REJECT,
	/* a change by an entry, and the called statement rejects, or does not decide */
	CALLS_REJECT_CHANGED,
	CALLS_UNDECIDED_CHANGED,
	CALLS_END,
};

struct plain_entry {
	/* 0: for all */
	unsigned int family;
	bool matches;
	enum called called;
	enum policy_type type;
};

struct plain {
	unsigned int count;
	struct plain_entry entry[2];
	bool has_fallback;
	enum policy_type fallback;
};

/* For each number and way. */
static struct policy_statement *called[NUMBERS][CALLS_END];

static struct policy_statement *called_new(unsigned int number, enum called way)
{
	struct policy_builder *builder = policy_builder_new();
	struct policy_statement *statement = policy_statement_new("called");
	bool changes = way == CALLS_ACCEPT_CHANGED || way == CALLS_REJECT_CHANGED ||
		       way == CALLS_UNDECIDED_CHANGED;

	policy_builder_entry(builder, "change", POLICY_NEXT_ENTRY);
	if (changes)
		(void)policy_builder_action(builder, &action, (void *)&numbers[number]);
	if (way != CALLS_UNDECIDED_CHANGED)
		(void)policy_builder_default(builder,
					     way == CALLS_ACCEPT || way == CALLS_ACCEPT_CHANGED
						     ? POLICY_ACCEPT
						     : POLICY_REJECT);
	policy_statement_exchange(statement, policy_builder_finish(builder));
	policy_statements_answer(&statement, 1);
	return statement;
}

/* The statement as the one at place in the chain. */
static struct policy_statement *statement_new(const struct plain *plain, unsigned int place)
{
	struct policy_builder *builder = policy_builder_new();
	struct policy_statement *all[3] = { policy_statement_new("statement") };
	const struct plain_entry *entry;
	unsigned int i, count = 1;

	for (i = 0; i < plain->count; i++) {
		entry = &plain->entry[i];
		policy_builder_entry(builder, "entry", entry->type);
		if (entry->family)
			policy_builder_families(builder, 1U << entry->family);
		policy_builder_condition(builder, &condition,
					 (void *)(entry->matches ? &yes : &no));
		if (entry->called != CALLS_NONE) {
			all[count] = called[number_called(place, i)][entry->called];
			policy_builder_call(builder, all[count++]);
		}
		if (entry->type != POLICY_REJECT)
			(void)policy_builder_action(builder, &action,
						    (void *)&numbers[number_entry(place, i)]);
	}
	if (plain->has_fallback) {
		(void)policy_builder_default(builder, plain->fallback);
		if (plain->fallback != POLICY_REJECT)
			(void)policy_builder_action(builder, &action,
						    (void *)&numbers[number_default(place)]);
	}
	policy_statement_exchange(all[0], policy_builder_finish(builder));
	policy_statements_answer(all, count);
	return all[0];
}

/* The evaluator, in the words of the schema. */
static void plain_run(struct object *object, unsigned int number)
{
	object->ran = object->ran << 4 | number;
}

static bool plain_walk(const struct plain *const *chain, unsigned int count, struct object *object,
		       struct policy_result *want, unsigned int *want_copies)
{
	const struct plain_entry *entry;
	const struct plain *plain;
	unsigned int s, e;

	*want = (struct policy_result){ .decider = POLICY_DECIDER_NONE };
	for (s = 0; s < count; s++) {
		plain = chain[s];
		for (e = 0; e < plain->count; e++) {
			entry = &plain->entry[e];
			if (entry->family == FAMILY_OTHER || !entry->matches)
				continue;
			if (entry->called == CALLS_ACCEPT_CHANGED ||
			    entry->called == CALLS_REJECT_CHANGED ||
			    entry->called == CALLS_UNDECIDED_CHANGED)
				(*want_copies)++;
			if (entry->called >= CALLS_REJECT)
				continue;
			if (entry->called == CALLS_ACCEPT_CHANGED)
				plain_run(object, number_called(s, e));
			if (entry->type != POLICY_REJECT)
				plain_run(object, number_entry(s, e));
			if (entry->type == POLICY_NEXT_ENTRY)
				continue;
			if (entry->type == POLICY_NEXT_POLICY)
				break;
			want->decider = POLICY_DECIDER_ENTRY;
			want->statement = s;
			want->entry = e;
			want->accept = entry->type == POLICY_ACCEPT;
			return want->accept;
		}
		/* next-policy left the loop before its end */
		if (e < plain->count || !plain->has_fallback)
			continue;
		if (plain->fallback == POLICY_REJECT || plain->fallback == POLICY_ACCEPT) {
			want->decider = POLICY_DECIDER_DEFAULT;
			want->statement = s;
			want->accept = plain->fallback == POLICY_ACCEPT;
		}
		if (plain->fallback != POLICY_REJECT)
			plain_run(object, number_default(s));
		if (want->decider != POLICY_DECIDER_NONE)
			return want->accept;
	}
	return false;
}

static void check_chain(struct policy_statement *const *chain, const struct plain *const *plain,
			unsigned int count, bool two_objects)
{
	static const struct prefix prefix = { .family = AF_INET, .prefixlen = 8 };
	struct object match = {}, set = {}, want_set = {};
	struct policy_route route = {
		.family = FAMILY,
		.prefix = &prefix,
		.match = two_objects ? &match : &set,
		.set = &set,
		.ops = &object_ops,
	};
	struct policy_result got = { .statement = 99 }, want;
	unsigned int want_copies = 0;
	bool accept, want_accept;

	want_accept = plain_walk(plain, count, &want_set, &want, &want_copies);
	copies = 0;
	accept = policy_apply(chain, count, &route, &got);
	expect(accept == want_accept && got.accept == accept, "another verdict");
	expect(got.decider == want.decider, "another kind of decider");
	expect(want.decider == POLICY_DECIDER_NONE || got.statement == want.statement,
	       "another statement decided");
	expect(want.decider != POLICY_DECIDER_ENTRY || got.entry == want.entry,
	       "another entry decided");
	expect(set.ran == want_set.ran, "other actions ran, or in another order");
	expect(!match.ran, "an action wrote what the conditions read");
	expect(copies == want_copies, "another number of working copies");
	expect(!copies_open, "a working copy is left");
	expect(policy_apply(chain, count, &route, NULL) == want_accept,
	       "another verdict when nobody reads the decider");

	/* a place that only decides */
	set.ran = 0;
	copies = 0;
	route.ops = NULL;
	expect(policy_apply(chain, count, &route, &got) == want_accept, "another verdict");
	expect(!set.ran && !copies, "an action ran where a chain only decides");
}

static void check_table(void)
{
	static const enum policy_flow matched[] = {
		[POLICY_ACCEPT] = POLICY_FLOW_ACCEPT,
		[POLICY_REJECT] = POLICY_FLOW_REJECT,
		[POLICY_NEXT_ENTRY] = POLICY_FLOW_ENTRY,
		[POLICY_NEXT_POLICY] = POLICY_FLOW_STATEMENT,
	};
	unsigned int type;

	for (type = 0; type < array_size(matched); type++) {
		expect(policy_flow_entry(true, type) == matched[type], "an entry that matches");
		expect(policy_flow_entry(false, type) == POLICY_FLOW_ENTRY,
		       "an entry that does not match");
		expect(policy_flow_default(false, type) == POLICY_FLOW_STATEMENT,
		       "a default action that is not set");
		if (type != POLICY_NEXT_ENTRY)
			expect(policy_flow_default(true, type) == matched[type],
			       "a default action");
	}
	expect(policy_flow_end() == POLICY_FLOW_REJECT, "the end of the chain");
}

static void fallback_set(struct plain *plain, unsigned int kind)
{
	static const enum policy_type types[] = { POLICY_ACCEPT, POLICY_REJECT,
						  POLICY_NEXT_POLICY };

	plain->has_fallback = kind > 0;
	plain->fallback = kind ? types[kind - 1] : POLICY_ACCEPT;
}

static void check_one(void)
{
	static const unsigned int families[] = { 0, FAMILY, FAMILY_OTHER };
	static struct plain_entry entries[3 * 2 * CALLS_END * 4];
	unsigned int count = 0, family, matches, way, type, a, b, kind;
	struct plain plain = { .count = 2 };
	const struct plain *chain = &plain;
	struct policy_statement *statement;

	for (family = 0; family < array_size(families); family++)
		for (matches = 0; matches < 2; matches++)
			for (way = 0; way < CALLS_END; way++)
				for (type = 0; type < 4; type++)
					entries[count++] = (struct plain_entry){ families[family],
										 matches, way,
										 type };

	for (a = 0; a < count; a++)
		for (b = 0; b < count; b++)
			for (kind = 0; kind < 4; kind++) {
				plain.entry[0] = entries[a];
				plain.entry[1] = entries[b];
				fallback_set(&plain, kind);
				statement = statement_new(&plain, 0);
				check_chain(&statement, &chain, 1, false);
				check_chain(&statement, &chain, 1, true);
				policy_statement_free(statement);
			}
}

/* The entries that behave differently, one of each. */
static const struct plain_entry different[] = {
	{ FAMILY_OTHER, true, CALLS_NONE, POLICY_ACCEPT },
	{ 0, false, CALLS_NONE, POLICY_REJECT },
	{ FAMILY, true, CALLS_NONE, POLICY_ACCEPT },
	{ 0, true, CALLS_NONE, POLICY_REJECT },
	{ 0, true, CALLS_NONE, POLICY_NEXT_ENTRY },
	{ 0, true, CALLS_NONE, POLICY_NEXT_POLICY },
	{ 0, true, CALLS_ACCEPT_CHANGED, POLICY_ACCEPT },
	{ 0, true, CALLS_ACCEPT_CHANGED, POLICY_REJECT },
	{ 0, true, CALLS_ACCEPT_CHANGED, POLICY_NEXT_ENTRY },
	{ 0, true, CALLS_ACCEPT_CHANGED, POLICY_NEXT_POLICY },
	{ 0, true, CALLS_REJECT_CHANGED, POLICY_ACCEPT },
	{ 0, true, CALLS_UNDECIDED_CHANGED, POLICY_ACCEPT },
};
#define DIFFERENT	     array_size(different)
#define STATEMENTS_DIFFERENT ((1 + DIFFERENT + DIFFERENT * DIFFERENT) * 4)

static void check_two(void)
{
	static struct policy_statement *statements[2][STATEMENTS_DIFFERENT];
	static struct plain plain[STATEMENTS_DIFFERENT];
	struct policy_statement *chain[2];
	const struct plain *plain_chain[2];
	unsigned int count = 0, i, kind, a, b;

	for (i = 0; i < 1 + DIFFERENT + DIFFERENT * DIFFERENT; i++)
		for (kind = 0; kind < 4; kind++) {
			if (i > 0 && i <= DIFFERENT) {
				plain[count].count = 1;
				plain[count].entry[0] = different[i - 1];
			} else if (i > DIFFERENT) {
				plain[count].count = 2;
				plain[count].entry[0] = different[(i - 1 - DIFFERENT) / DIFFERENT];
				plain[count].entry[1] = different[(i - 1 - DIFFERENT) % DIFFERENT];
			}
			fallback_set(&plain[count], kind);
			statements[0][count] = statement_new(&plain[count], 0);
			statements[1][count] = statement_new(&plain[count], 1);
			count++;
		}

	for (a = 0; a < count; a++)
		for (b = 0; b < count; b++) {
			chain[0] = statements[0][a];
			chain[1] = statements[1][b];
			plain_chain[0] = &plain[a];
			plain_chain[1] = &plain[b];
			check_chain(chain, plain_chain, 2, (a + b) % 2);
		}
	for (a = 0; a < count; a++) {
		policy_statement_free(statements[0][a]);
		policy_statement_free(statements[1][a]);
	}
}

static void check_deciders(void)
{
	/* from the front of the chain to its end */
	static const struct policy_result order[] = {
		{ true, POLICY_DECIDER_ENTRY, 0, 0 },	  { true, POLICY_DECIDER_ENTRY, 0, 1 },
		{ true, POLICY_DECIDER_ENTRY, 0, 70000 }, { true, POLICY_DECIDER_DEFAULT, 0, 0 },
		{ true, POLICY_DECIDER_ENTRY, 1, 0 },	  { true, POLICY_DECIDER_ENTRY, 1, 5 },
		{ true, POLICY_DECIDER_DEFAULT, 1, 0 },	  { true, POLICY_DECIDER_DEFAULT, 2, 0 },
		{ false, POLICY_DECIDER_NONE, 0, 0 },
	};
	const struct policy_result other_none = { false, POLICY_DECIDER_NONE, 3, 0 };
	unsigned int a, b;

	for (a = 0; a < array_size(order); a++)
		for (b = 0; b < array_size(order); b++)
			expect(numcmp(policy_decider_cmp(&order[a], &order[b]), 0) == numcmp(a, b),
			       "another order");
	expect(!policy_decider_cmp(&order[array_size(order) - 1], &other_none),
	       "one end of the chain is in front of the other");
}

int main(int argc, char **argv)
{
	unsigned int number, way;

	setvbuf(stdout, NULL, _IOLBF, 0);
	check_table();
	result("what follows from each answer");

	for (number = 0; number < NUMBERS; number++)
		for (way = 0; way < CALLS_END; way++)
			called[number][way] = called_new(number, way);
	check_one();
	result("one statement of two entries, every way");
	check_two();
	result("two statements of up to two entries");
	for (number = 0; number < NUMBERS; number++)
		for (way = 0; way < CALLS_END; way++)
			policy_statement_free(called[number][way]);

	check_deciders();
	result("the order of the deciders");
	return failed;
}
