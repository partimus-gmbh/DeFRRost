// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a changed policy means to bgpd (bgpd/bgp_policy_acts.c), with the set
 * of a commit (lib/policy_release.c) under it.
 *
 * A commit changes, makes or takes away a policy and does the same to the
 * bindings, also with a writer that fails and leaves the old binding. Every
 * pair of places is taken, with one policy between them or one each, and
 * every sequence of two commits for each place. A model compares what the
 * place applied before the commit with what it applies behind it: an act is
 * due exactly where that differs.
 *
 * The ways of a received route through the policies are taken for every state
 * of a session and every set of causes.
 */

#include <zebra.h>

#include "memory.h"
#include "policy_release.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_policy_acts.h"

DEFINE_MGROUP(TEST_POLICY, "policy acts test");
DEFINE_MTYPE_STATIC(TEST_POLICY, TEST_OBJECT, "object");

/* asked for by the library */
struct zebra_privs_t bgpd_privs = {};

enum finding {
	F_ROW,
	F_SCOPE,
	F_EARLY,
	F_MISSED,
	F_NEEDLESS,
	F_ONCE,
	F_AFTER,
	F_LEFT,
	F_FILTER,
	F_STORED,
	F_RESET,
	F_NOTHING,
	F_END,
};

static const char *const finding_text[F_END] = {
	[F_ROW] = "every place has its row",
	[F_SCOPE] = "a place that is no reader has an act, and a reader has none",
	[F_EARLY] = "no act is due before the step",
	[F_MISSED] = "a place that applies something else gets its act",
	[F_NEEDLESS] = "a place that applies the same gets none",
	[F_ONCE] = "two places of one neighbor ask for one replay",
	[F_AFTER] = "nothing is due when the commit is over",
	[F_LEFT] = "a policy goes with its last binding",
	[F_FILTER] = "a neighbor is told its filter when that changed, and never without need",
	[F_STORED] = "the store serves every other cause",
	[F_RESET] = "a session ends only where nothing else brings the routes",
	[F_NOTHING] = "a family that takes no routes asks for none",
};

static unsigned long found[F_END];
static char first_case[F_END][128];
static char case_text[128];

static void finding(enum finding what)
{
	if (!found[what]++)
		strlcpy(first_case[what], case_text, sizeof(first_case[what]));
}

/* A policy, with a number that every change of its content raises. */
struct test_policy {
	struct policy_object obj;
	unsigned int version;
};

static unsigned int policies_alive;

static struct policy_object *test_new(const char *name)
{
	struct test_policy *policy = XCALLOC(MTYPE_TEST_OBJECT, sizeof(*policy));

	policy->obj.name = XSTRDUP(MTYPE_TEST_OBJECT, name);
	policies_alive++;
	return &policy->obj;
}

static void test_free(struct policy_object *obj)
{
	struct test_policy *policy = container_of(obj, struct test_policy, obj);

	XFREE(MTYPE_TEST_OBJECT, policy->obj.name);
	XFREE(MTYPE_TEST_OBJECT, policy);
	policies_alive--;
}

static const struct policy_object_ops test_ops = {
	.object_new = test_new,
	.object_free = test_free,
};

/* What a commit does to the policy a place names, and to the place. */
enum fate {
	POLICY_SAME,
	POLICY_CHANGED,
	POLICY_COMES,
	POLICY_GOES,
	FATES,
};
enum move {
	BINDING_KEPT,
	BINDING_MOVED,
	BINDING_TAKEN,
	BINDING_MADE,
	/* the writer fails: the old binding stands */
	BINDING_MOVE_FAILS,
	BINDING_TAKE_FAILS,
	MOVES,
};

#define PLACES 2

static const char *const policy_name[] = { "one", "two", "other" };

/* The bindings that the test plays, and what the model says of each. */
static struct bgp_policy_binding place[PLACES];

/* What a place applies: 0 for a place without a policy, 1 for one that is missing. */
static unsigned long applies(const struct policy_object *obj)
{
	if (!obj)
		return 0;
	if (!obj->present)
		return 1;
	return ((unsigned long)container_of(obj, struct test_policy, obj)->version << 2) +
	       (obj->name[0] == 'o' ? obj->name[1] == 'n' ? 2 : 3 : 1) + 4;
}

static struct policy_object *hold(const char *name)
{
	return policy_object_hold_name(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name);
}

static void bind_to(struct bgp_policy_binding *binding, const char *name)
{
	struct policy_object *old = (struct policy_object *)binding->object;

	binding->object = name ? hold(name) : NULL;
	policy_object_release(old);
}

static void policy_set(const char *name, enum fate fate)
{
	struct policy_object *obj = policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG,
						       name);

	if (fate == POLICY_SAME || (fate == POLICY_GOES && (!obj || !obj->present)) ||
	    (fate == POLICY_CHANGED && (!obj || !obj->present)) ||
	    (fate == POLICY_COMES && obj && obj->present))
		return;
	if (fate == POLICY_COMES)
		obj = policy_object_define(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, name);
	container_of(obj, struct test_policy, obj)->version++;
	policy_release_add(obj);
	if (fate == POLICY_GOES)
		policy_object_undefine(obj);
}

/* The writer of a binding: what it changes is due by itself, whatever became of the policy. */
static unsigned int binding_set(struct bgp_policy_binding *binding, enum move move,
				const char *name)
{
	const struct policy_object *old = binding->object;

	switch (move) {
	case BINDING_MOVED:
		bind_to(binding, "other");
		break;
	case BINDING_TAKEN:
		bind_to(binding, NULL);
		break;
	case BINDING_MADE:
		bind_to(binding, name);
		break;
	case BINDING_KEPT:
	case BINDING_MOVE_FAILS:
	case BINDING_TAKE_FAILS:
	case MOVES:
		break;
	}
	return old == binding->object ? 0 : bgp_policy_table[binding->place].acts;
}

static unsigned int step_due[PLACES], step_both;

static void step(void)
{
	unsigned int i;

	for (i = 0; i < PLACES; i++)
		step_due[i] = bgp_policy_due(&place[i], 1);
	step_both = bgp_policy_due(place, PLACES);
}

/* One commit. The policies change first, then the bindings, then the step. */
static void commit(const char *const names[PLACES], const enum fate fate[PLACES],
		   const enum move move[PLACES])
{
	unsigned long before[PLACES];
	unsigned int written[PLACES], i;

	for (i = 0; i < PLACES; i++) {
		before[i] = applies(place[i].object);
		/* a binding that is made was none before */
		if (move[i] == BINDING_MADE && place[i].object) {
			bind_to(&place[i], NULL);
			before[i] = 0;
		}
	}
	memset(step_due, 0, sizeof(step_due));
	step_both = 0;

	policy_commit_begin();
	for (i = 0; i < PLACES; i++)
		if (!i || names[i] != names[0])
			policy_set(names[i], fate[i]);
	for (i = 0; i < PLACES; i++)
		written[i] = binding_set(&place[i], move[i], names[i]);
	if (bgp_policy_due(place, PLACES))
		finding(F_EARLY);
	policy_release_run(step);

	for (i = 0; i < PLACES; i++) {
		unsigned int acts = bgp_policy_table[place[i].place].acts;
		bool differs = before[i] != applies(place[i].object);

		if (differs && (written[i] | step_due[i]) != acts)
			finding(F_MISSED);
		/* a binding that moves between two names is one of its own, whatever they say */
		if (!differs && step_due[i])
			finding(F_NEEDLESS);
	}
	if (step_both != (step_due[0] | step_due[1]))
		finding(F_ONCE);

	policy_release_over();
	if (bgp_policy_due(place, PLACES))
		finding(F_AFTER);
	policy_commit_end();
}

static void world_begin(enum bgp_policy_place a, enum bgp_policy_place b,
			const char *const names[PLACES], const enum fate fate[PLACES])
{
	unsigned int i;

	policy_object_define(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, "other");
	for (i = 0; i < PLACES; i++)
		/* a policy that comes was missing before */
		if (fate[i] != POLICY_COMES)
			policy_object_define(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, names[i]);
	place[0] = (struct bgp_policy_binding){ .place = a, .object = hold(names[0]) };
	place[1] = (struct bgp_policy_binding){ .place = b, .object = hold(names[1]) };
}

static void world_end(void)
{
	struct policy_object *obj;
	unsigned int i;

	for (i = 0; i < PLACES; i++)
		bind_to(&place[i], NULL);
	for (i = 0; i < array_size(policy_name); i++) {
		obj = policy_object_find(POLICY_ROUTE_MAP, 0, POLICY_SPACE_CONFIG, policy_name[i]);
		if (obj)
			policy_object_undefine(obj);
	}
	if (policies_alive) {
		finding(F_LEFT);
		policies_alive = 0;
	}
}

/* Every pair of places in one commit, with one policy or with two. */
static unsigned long every_pair(void)
{
	unsigned int a, b, shared, n, count = FATES * FATES * MOVES * MOVES;
	unsigned long cases = 0;

	for (a = 0; a < BGP_PLACE_END; a++)
		for (b = 0; b < BGP_PLACE_END; b++)
			for (shared = 0; shared < 2; shared++)
				for (n = 0; n < count; n++) {
					enum fate fate[PLACES] = { n % FATES, n / FATES % FATES };
					unsigned int m = n / (FATES * FATES);
					enum move move[PLACES] = { m % MOVES, m / MOVES };
					const char *names[PLACES] = { policy_name[0],
								      policy_name[!shared] };

					if (shared && fate[0] != fate[1])
						continue;
					snprintfrr(case_text, sizeof(case_text),
						   "places %u %u, one policy %u, fates %u %u, moves %u %u",
						   a, b, shared, fate[0], fate[1], move[0],
						   move[1]);
					world_begin(a, b, names, fate);
					commit(names, fate, move);
					world_end();
					cases++;
				}
	return cases;
}

/* Two commits behind each other, for each place. */
static unsigned long every_two(void)
{
	unsigned int a, n, count = FATES * MOVES * FATES * MOVES;
	const char *const names[PLACES] = { policy_name[0], policy_name[0] };
	unsigned long cases = 0;

	for (a = 0; a < BGP_PLACE_END; a++)
		for (n = 0; n < count; n++) {
			enum fate first[PLACES] = { n % FATES, n % FATES };
			enum move move1[PLACES] = { n / FATES % MOVES, BINDING_KEPT };
			unsigned int m = n / (FATES * MOVES);
			enum fate second[PLACES] = { m % FATES, m % FATES };
			enum move move2[PLACES] = { m / FATES, BINDING_KEPT };

			snprintfrr(case_text, sizeof(case_text),
				   "place %u, fate %u move %u, then fate %u move %u", a, first[0],
				   move1[0], second[0], move2[0]);
			world_begin(a, a, names, first);
			commit(names, first, move1);
			commit(names, second, move2);
			world_end();
			cases++;
		}
	return cases;
}

static void every_way(void)
{
	unsigned int bits, causes;

	for (bits = 0; bits < 32; bits++)
		for (causes = 0; causes < 8; causes++) {
			struct bgp_in_state state = {
				.negotiated = bits & 1,
				.disabled = bits & 2,
				.stored = bits & 4,
				.filter_told = bits & 8,
				.refresh = bits & 16,
			};
			enum bgp_in_way way = bgp_policy_in_way(&state, causes);
			bool refill = causes & BGP_IN_CAUSE_REFILL;
			bool taken = state.negotiated && (!state.disabled || refill) && causes;
			bool told = state.filter_told && state.refresh;

			snprintfrr(case_text, sizeof(case_text), "state 0x%x, causes 0x%x", bits,
				   causes);
			if (taken == (way == BGP_IN_WAY_NONE))
				finding(F_NOTHING);
			if (!taken)
				continue;
			if ((causes & BGP_IN_CAUSE_FILTER) && told && way != BGP_IN_WAY_FILTER)
				finding(F_FILTER);
			if (way == BGP_IN_WAY_FILTER && !told)
				finding(F_FILTER);
			if (way == BGP_IN_WAY_FILTER && !(causes & BGP_IN_CAUSE_FILTER) &&
			    state.stored)
				finding(F_FILTER);
			if (state.stored && !refill && !((causes & BGP_IN_CAUSE_FILTER) && told) &&
			    way != BGP_IN_WAY_STORED)
				finding(F_STORED);
			if (way == BGP_IN_WAY_STORED && (!state.stored || refill))
				finding(F_STORED);
			if ((way == BGP_IN_WAY_RESET) !=
			    (!state.refresh && (refill || !state.stored)))
				finding(F_RESET);
		}
}

static void every_row(void)
{
	unsigned int i;

	for (i = 0; i < BGP_PLACE_END; i++) {
		const struct bgp_policy_row *row = &bgp_policy_table[i];

		snprintfrr(case_text, sizeof(case_text), "place %u", i);
		if (!row->name || row->scope == BGP_SCOPE_NONE)
			finding(F_ROW);
		if ((row->scope == BGP_SCOPE_READER) != !row->acts)
			finding(F_SCOPE);
	}
}

int main(int argc, char **argv)
{
	unsigned long pairs, twos;
	bool failed = false;
	unsigned int i;

	policy_object_ops_set(POLICY_ROUTE_MAP, &test_ops);
	every_row();
	pairs = every_pair();
	twos = every_two();
	every_way();

	printf("%lu commits of two places, %lu sequences of two commits\n", pairs, twos);
	for (i = 0; i < F_END; i++) {
		printf("%s: %s\n", finding_text[i], found[i] ? "failed!" : "OK");
		if (found[i])
			printf("   %lu times, first in %s\n", found[i], first_case[i]);
		failed = failed || found[i];
	}
	return failed;
}
