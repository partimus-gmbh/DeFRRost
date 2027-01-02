// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The release step of a commit (lib/policy_release.c): every sequence of six
 * events over an object that something defines and one that a binding holds,
 * with a step that only reads, one that changes a policy again and one that
 * has a whole commit inside, and a reader that comes later and asks for the
 * sets of all steps until then. A model says which steps are due and what is in
 * the sets at any time, it is compared after every event.
 */

#include <zebra.h>

#include "memory.h"
#include "policy_release.h"
#include "printfrr.h"

DEFINE_MGROUP(TEST_POLICY, "policy release test");
DEFINE_MTYPE_STATIC(TEST_POLICY, TEST_OBJECT, "object");

#define LENGTH	6
#define OBJECTS 2
#define STEPS	8

/* what the sequences have to show, one line of output each */
enum finding {
	F_EARLY,
	F_SET,
	F_LATE,
	F_STEPS,
	F_INNER,
	F_FREED,
	F_LEFT,
	F_NONE,
	F_KEPT,
	F_KEPT_LATE,
	F_END,
};

static const char *const finding_text[F_END] = {
	[F_EARLY] = "nothing is in the set before the step",
	[F_SET] = "a step finds in the set what was added, and nothing else",
	[F_LATE] = "nothing is in the set when it is over",
	[F_STEPS] = "one step for all that was added, none for nothing",
	[F_INNER] = "what a step adds has a step of its own behind it",
	[F_FREED] = "an object does not go while it is in a set",
	[F_LEFT] = "an object goes with its last holder when the set is over",
	[F_NONE] = "a place without a policy is in no set",
	[F_KEPT] = "a later reader finds what all steps before it had, whatever ended since",
	[F_KEPT_LATE] = "a later reader finds nothing else, and nothing twice",
};

static unsigned long found[F_END];
static char first_sequence[F_END][LENGTH + 1];
static char sequence_text[LENGTH + 1];

static void finding(enum finding what)
{
	if (!found[what]++)
		memcpy(first_sequence[what], sequence_text, sizeof(sequence_text));
}

/* The objects: the first one is defined, the second one is held by a binding. */
static struct policy_object *object[OBJECTS];
static bool alive[OBJECTS];
static const char *const object_name[OBJECTS] = { "defined", "held" };

static struct policy_object *test_new(const char *name)
{
	struct policy_object *obj = XCALLOC(MTYPE_TEST_OBJECT, sizeof(*obj));
	unsigned int i;

	obj->name = XSTRDUP(MTYPE_TEST_OBJECT, name);
	for (i = 0; i < OBJECTS; i++)
		if (!strcmp(name, object_name[i]))
			alive[i] = true;
	return obj;
}

static void test_free(struct policy_object *obj)
{
	unsigned int i;

	for (i = 0; i < OBJECTS; i++)
		if (!strcmp(obj->name, object_name[i]))
			alive[i] = false;
	XFREE(MTYPE_TEST_OBJECT, obj->name);
	XFREE(MTYPE_TEST_OBJECT, obj);
}

static const struct policy_object_ops test_ops = {
	.object_new = test_new,
	.object_free = test_free,
};

/* The model: sets of objects as bits. */
static struct {
	/* defined or held by the test itself */
	unsigned int own;
	/* added for the next step, the set that is open, and what the later reader asks for */
	unsigned int waiting, touched, kept;
	/* the steps that are due in the event that runs, each with its set */
	unsigned int due[STEPS], due_count;
} model;

static unsigned int steps_seen;

enum inside {
	READ,
	CHANGE,
	COMMIT,
};
static enum inside inside;

/* the steps keep their sets for a later reader */
static bool keeping;

static unsigned int in_kept(void)
{
	unsigned int i, set = 0;

	for (i = 0; i < OBJECTS; i++)
		if (alive[i] && policy_release_kept(object[i]))
			set |= 1U << i;
	return set;
}

static unsigned int in_set(void)
{
	unsigned int i, set = 0;

	for (i = 0; i < OBJECTS; i++)
		if (alive[i] && policy_release_touched(object[i]))
			set |= 1U << i;
	return set;
}

static void step(void)
{
	unsigned int set = in_set();
	unsigned int n = steps_seen++;

	if (n >= model.due_count) {
		finding(F_STEPS);
		return;
	}
	if (set != model.due[n])
		finding(n ? F_INNER : F_SET);
	if (keeping)
		policy_release_keep();
	if (n || inside == READ)
		return;

	/* the first object is changed again, if it is still there */
	if (alive[0])
		policy_release_add(object[0]);
	if (inside == COMMIT) {
		policy_release_run(step);
		policy_release_over();
	}
	/* the set of this step is what it was, whatever happened inside */
	if (in_set() != model.due[0])
		finding(F_INNER);
}

enum event {
	ADD_DEFINED,
	ADD_HELD,
	RUN,
	RUN_CHANGE,
	RUN_COMMIT,
	OVER,
	UNDEFINE,
	LET_GO,
	KEEP,
	READ_KEPT,
	EVENTS,
};

static const char event_letter[EVENTS + 1] = "dhrcCoULkR";

static void model_run(enum inside what)
{
	model.due_count = 0;
	if (!model.waiting)
		return;
	model.due[model.due_count++] = model.waiting;
	model.touched = model.waiting;
	model.waiting = 0;
	/* the first object is there when its owner, the set of the step or the later reader holds it */
	if (what != READ && ((model.own | model.touched | model.kept) & 1)) {
		model.due[model.due_count++] = 1;
		model.touched = 1;
	}
	for (unsigned int i = 0; keeping && i < model.due_count; i++)
		model.kept |= model.due[i];
}

static void run_event(enum event event)
{
	model.due_count = 0;
	steps_seen = 0;

	switch (event) {
	case ADD_DEFINED:
	case ADD_HELD:
		if (!alive[event])
			break;
		policy_release_add(object[event]);
		model.waiting |= 1U << event;
		break;
	case RUN:
	case RUN_CHANGE:
	case RUN_COMMIT:
		inside = event == RUN ? READ : event == RUN_CHANGE ? CHANGE : COMMIT;
		model_run(inside);
		policy_release_run(step);
		break;
	case OVER:
		policy_release_over();
		model.touched = 0;
		break;
	case UNDEFINE:
		if (!(model.own & 1))
			break;
		model.own &= ~1U;
		policy_object_undefine(object[0]);
		break;
	case LET_GO:
		if (!(model.own & 2))
			break;
		model.own &= ~2U;
		policy_object_release(object[1]);
		break;
	case KEEP:
		keeping = !keeping;
		break;
	case READ_KEPT:
		if (model.kept & ~in_kept())
			finding(F_KEPT);
		policy_release_kept_over();
		model.kept = 0;
		break;
	case EVENTS:
		break;
	}
	if (steps_seen != model.due_count)
		finding(F_STEPS);
}

static void check_all(void)
{
	unsigned int i, set = in_set();

	if (set & ~model.touched)
		finding(set & model.waiting ? F_EARLY : F_LATE);
	if (model.touched & ~set)
		finding(F_SET);
	if (model.kept & ~in_kept())
		finding(F_KEPT);
	if (in_kept() & ~model.kept)
		finding(F_KEPT_LATE);
	if (policy_release_touched(NULL) || policy_release_kept(NULL))
		finding(F_NONE);
	for (i = 0; i < OBJECTS; i++) {
		bool due = (model.own | model.waiting | model.touched | model.kept) & (1U << i);

		if (due && !alive[i])
			finding(F_FREED);
		if (!due && alive[i])
			finding(F_LEFT);
	}
}

static void sequence(unsigned long number)
{
	unsigned int i;

	memset(&model, 0, sizeof(model));
	keeping = false;
	object[0] = policy_object_define(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG, object_name[0]);
	object[1] = policy_object_hold_name(POLICY_STATEMENT, 0, POLICY_SPACE_CONFIG,
					    object_name[1]);
	model.own = 3;
	memset(sequence_text, 0, sizeof(sequence_text));

	for (i = 0; i < LENGTH; i++, number /= EVENTS) {
		sequence_text[i] = event_letter[number % EVENTS];
		run_event(number % EVENTS);
		check_all();
	}
	/* the end of every sequence: the next commit finds nothing of it */
	run_event(RUN);
	run_event(OVER);
	run_event(READ_KEPT);
	run_event(UNDEFINE);
	run_event(LET_GO);
	check_all();
}

int main(int argc, char **argv)
{
	unsigned long number, count = 1;
	bool failed = false;
	unsigned int i;

	policy_object_ops_set(POLICY_STATEMENT, &test_ops);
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
