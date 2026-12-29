// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The chains of policies (lib/policy_chain.c): every sequence of five events
 * over two places, each bound to nothing, to one of two policies, to both in
 * either order or to one of them twice, and a copy of the first place, as an
 * update group has it. One
 * of the policies is defined and changes, the other one is a name that nothing
 * defines. What has to hold is written down as a state, the lists that the
 * places name: it is compared after every event.
 */

#include <zebra.h>

#include "jhash.h"
#include "memory.h"
#include "policy_chain.h"
#include "policy_release.h"

DEFINE_MGROUP(TEST_POLICY, "policy chain test");
DEFINE_MTYPE_STATIC(TEST_POLICY, TEST_OBJECT, "object");

#define LENGTH 5
#define KEY    0x5eed

/* what the sequences have to show, one line of output each */
enum finding {
	F_SAME,
	F_OTHER,
	F_CONTENT,
	F_TEXT,
	F_STAYS,
	F_SET,
	F_KEY,
	F_FREED,
	F_LEFT,
	F_NONE,
	F_END,
};

static const char *const finding_text[F_END] = {
	[F_SAME] = "places that name the same policies in the same order hold one chain",
	[F_OTHER] = "another policy, another order or one more is another chain",
	[F_CONTENT] = "a chain has the policies of its names, in order",
	[F_TEXT] = "its text is the names",
	[F_STAYS] = "a place keeps its chain while its policies come, change and go",
	[F_SET] = "a chain is in the set of a commit when one of its policies is",
	[F_KEY] = "the hash is that of the names in order",
	[F_FREED] = "a policy does not go while a chain has it",
	[F_LEFT] = "a chain goes with its last holder, and its policies with it",
	[F_NONE] = "no names are no chain",
};

static unsigned long found[F_END];
static char first_sequence[F_END][LENGTH + 1];
static char sequence_text[LENGTH + 1];

static void finding(enum finding what)
{
	if (!found[what]++)
		memcpy(first_sequence[what], sequence_text, sizeof(sequence_text));
}

/* ---- the policies ---- */

enum { ONE, TWO, POLICIES };
static const char *const policy_name[POLICIES] = { "one", "two" };
/* the objects that are there, NULL for none */
static struct policy_object *alive[POLICIES];

static struct policy_object *test_new(const char *name)
{
	struct policy_object *obj = XCALLOC(MTYPE_TEST_OBJECT, sizeof(*obj));

	obj->name = XSTRDUP(MTYPE_TEST_OBJECT, name);
	alive[strcmp(name, policy_name[ONE]) ? TWO : ONE] = obj;
	return obj;
}

static void test_free(struct policy_object *obj)
{
	alive[strcmp(obj->name, policy_name[ONE]) ? TWO : ONE] = NULL;
	XFREE(MTYPE_TEST_OBJECT, obj->name);
	XFREE(MTYPE_TEST_OBJECT, obj);
}

static const struct policy_object_ops test_ops = {
	.object_new = test_new,
	.object_free = test_free,
};

/* ---- the places ---- */

enum list_id { NOTHING, ONLY_ONE, ONLY_TWO, ONE_TWO, TWO_ONE, ONE_ONE, LISTS };

static const struct list {
	size_t count;
	const char *names[POLICIES];
	const char *text;
} lists[LISTS] = {
	[ONLY_ONE] = { 1, { "one" }, "one" },
	[ONLY_TWO] = { 1, { "two" }, "two" },
	[ONE_TWO] = { 2, { "one", "two" }, "one two" },
	[TWO_ONE] = { 2, { "two", "one" }, "two one" },
	[ONE_ONE] = { 2, { "one", "one" }, "one one" },
};

/* two that a name binds, and one that holds the chain of the first */
#define NAMED  2
#define COPY   2
#define PLACES 3

static struct policy_chain *place[PLACES];

/* The model: what each place names, and what is defined. */
static enum list_id model[PLACES];
static bool defined;

/* How often the list names the policy. */
static unsigned int names(enum list_id list, unsigned int policy)
{
	unsigned int times = 0;
	size_t i;

	for (i = 0; i < lists[list].count; i++)
		if (!strcmp(lists[list].names[i], policy_name[policy]))
			times++;
	return times;
}

/* Another chain than the place had, or the same one again: the old one goes last. */
static void bind_place(unsigned int which, struct policy_chain *chain, enum list_id list)
{
	struct policy_chain *old = place[which];

	place[which] = chain;
	model[which] = list;
	policy_chain_release(old);
}

static unsigned int steps;

static bool touched(const struct policy_object *obj)
{
	return policy_release_touched(obj);
}

static void step(void)
{
	unsigned int i;

	steps++;
	for (i = 0; i < PLACES; i++)
		if (policy_chain_any(place[i], touched) != (names(model[i], ONE) > 0))
			finding(F_SET);
}

enum { DEFINE = NAMED * LISTS, CHANGE, HOLD_COPY, END_COPY, EVENTS };

static void run_event(unsigned int event)
{
	struct policy_chain *before[PLACES];
	const struct list *list;
	unsigned int i;

	memcpy(before, place, sizeof(before));
	if (event < DEFINE) {
		list = &lists[event % LISTS];
		bind_place(event / LISTS,
			   policy_chain_hold_names(POLICY_ROUTE_MAP, list->names, list->count),
			   event % LISTS);
		return;
	}
	switch (event) {
	case DEFINE:
		if (defined)
			policy_object_undefine(alive[ONE]);
		else
			policy_object_define(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG,
					     policy_name[ONE]);
		defined = !defined;
		break;
	case CHANGE:
		if (!alive[ONE])
			break;
		steps = 0;
		policy_release_add(alive[ONE]);
		policy_release_run(step);
		policy_release_over();
		if (steps != 1)
			finding(F_SET);
		break;
	case HOLD_COPY:
		bind_place(COPY, policy_chain_hold(place[0]), model[0]);
		return;
	case END_COPY:
		bind_place(COPY, NULL, NOTHING);
		return;
	}
	for (i = 0; i < PLACES; i++)
		if (place[i] != before[i])
			finding(F_STAYS);
}

/* ---- what has to hold ---- */

static void check_place(unsigned int which)
{
	const struct list *list = &lists[model[which]];
	const struct policy_chain *chain = place[which];
	uint32_t key = KEY;
	size_t i;

	if (!chain != !list->count) {
		finding(F_NONE);
		return;
	}
	for (i = 0; i < list->count; i++)
		key = jhash(list->names[i], strlen(list->names[i]), key);
	if (policy_chain_hash(chain, KEY) != key)
		finding(F_KEY);
	if (policy_chain_any(chain, touched))
		finding(F_SET);
	if (!chain)
		return;
	if (strcmp(chain->text, list->text))
		finding(F_TEXT);
	if (chain->count != list->count) {
		finding(F_CONTENT);
		return;
	}
	for (i = 0; i < list->count; i++)
		if (chain->policies[i] !=
		    policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, list->names[i]))
			finding(F_CONTENT);
}

static void check_all(void)
{
	unsigned int i, j, holds_due, policy;

	for (i = 0; i < PLACES; i++) {
		check_place(i);
		for (j = 0; j < i; j++) {
			if (model[i] == model[j] && place[i] != place[j])
				finding(F_SAME);
			if (model[i] != model[j] && place[i] == place[j])
				finding(F_OTHER);
		}
	}

	/* a policy is held by each chain that is there, as often as it names it */
	for (policy = 0; policy < POLICIES; policy++) {
		holds_due = 0;
		for (i = 0; i < PLACES; i++) {
			for (j = 0; j < i; j++)
				if (model[j] == model[i])
					break;
			if (j == i)
				holds_due += names(model[i], policy);
		}
		if (!alive[policy]) {
			if (holds_due || (policy == ONE && defined))
				finding(F_FREED);
			continue;
		}
		if (alive[policy]->holds < holds_due)
			finding(F_FREED);
		if (alive[policy]->holds > holds_due || (!holds_due && !(policy == ONE && defined)))
			finding(F_LEFT);
	}
}

static void sequence(unsigned long number)
{
	unsigned int i;

	memset(sequence_text, 0, sizeof(sequence_text));
	for (i = 0; i < LENGTH; i++, number /= EVENTS) {
		sequence_text[i] = 'a' + number % EVENTS;
		run_event(number % EVENTS);
		check_all();
	}
	/* the end of every sequence: nothing is left for the next one */
	for (i = 0; i < PLACES; i++)
		bind_place(i, NULL, NOTHING);
	if (defined)
		run_event(DEFINE);
	check_all();
}

int main(int argc, char **argv)
{
	unsigned long number, count = 1;
	bool failed = false;
	unsigned int i;

	policy_object_ops_set(POLICY_ROUTE_MAP, &test_ops);
	for (i = 0; i < LENGTH; i++)
		count *= EVENTS;
	for (number = 0; number < count; number++)
		sequence(number);

	printf("%lu sequences\n", count);
	for (i = 0; i < F_END; i++) {
		printf("%s: %s\n", finding_text[i], found[i] ? "failed!" : "OK");
		if (found[i])
			printf("   %lu times, first in %s\n", found[i], first_sequence[i]);
		failed = failed || found[i];
	}
	return failed;
}
