// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which policy statement calls which (lib/policy_reach.c): every graph of four
 * statements against a plain search that follows every way, with the limits of
 * the depth from 1 to 4, and long ways.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "darr.h"
#include "policy_reach.h"

#define STATEMENTS 4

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

/* The matrix of a graph: calls[a] has a bit for each statement that a calls. */
struct graph {
	unsigned int calls[STATEMENTS];
};

/*
 * Follow every way down from the statement. seen are those on the way so far.
 * The longest one in calls, or -1 when one comes back to itself.
 */
static int plain_depth(const struct graph *graph, unsigned int statement, unsigned int seen)
{
	int longest = 0, below;
	unsigned int called;

	if (seen & (1U << statement))
		return -1;
	for (called = 0; called < STATEMENTS; called++) {
		if (!(graph->calls[statement] & (1U << called)))
			continue;
		below = plain_depth(graph, called, seen | (1U << statement));
		if (below < 0)
			return -1;
		longest = MAX(longest, below + 1);
	}
	return longest;
}

static struct policy_reach *reach_of(const struct graph *graph, unsigned int times)
{
	struct policy_reach *reach;
	struct policy_call *calls = NULL;
	unsigned int a, b, i;

	for (i = 0; i < times; i++)
		for (a = 0; a < STATEMENTS; a++)
			for (b = 0; b < STATEMENTS; b++)
				if (graph->calls[a] & (1U << b))
					*darr_append(calls) = (struct policy_call){ a, b };
	reach = policy_reach_new(STATEMENTS, calls, darr_len(calls));
	darr_free(calls);
	return reach;
}

static void check_graph(const struct graph *graph, unsigned int times)
{
	struct policy_reach *reach = reach_of(graph, times);
	unsigned int place[STATEMENTS], a, b, limit, ordered = 0, deepest;
	int depth[STATEMENTS], deepest_depth = -1;
	bool too_deep;

	expect(reach, "there is no answer");
	if (!reach)
		return;

	for (a = 0; a < STATEMENTS; a++) {
		depth[a] = plain_depth(graph, a, 0);
		ordered += depth[a] >= 0;
		deepest_depth = MAX(deepest_depth, depth[a]);
		place[a] = STATEMENTS;
	}
	expect(reach->count == STATEMENTS && reach->ordered == ordered,
	       "another number of statements without a circle");
	for (a = 0; a < reach->ordered; a++) {
		expect(place[reach->order[a]] == STATEMENTS, "a statement is twice in the order");
		place[reach->order[a]] = a;
	}

	for (a = 0; a < STATEMENTS; a++) {
		expect((place[a] < STATEMENTS) == (depth[a] >= 0),
		       "a statement in the order that calls in a circle, or the reverse");
		if (depth[a] < 0 || place[a] == STATEMENTS)
			continue;
		expect(reach->depth[a] == (unsigned int)depth[a], "another depth");
		for (b = 0; b < STATEMENTS; b++)
			if (graph->calls[a] & (1U << b))
				expect(place[b] < place[a],
				       "a caller stands before the called one");
		if (!depth[a])
			expect(reach->deepest[a] == a, "a way down from one that calls none");
		else
			expect((graph->calls[a] & (1U << reach->deepest[a])) &&
				       depth[reach->deepest[a]] == depth[a] - 1,
			       "the way down is not the longest one");
	}

	/* the limit of a commit, asked of the one statement with the longest way */
	deepest = policy_reach_deepest(reach);
	expect((deepest == STATEMENTS) == !ordered, "a deepest one of none, or none of some");
	for (limit = 1; limit <= 4; limit++) {
		too_deep = false;
		for (a = 0; a < STATEMENTS; a++)
			too_deep = too_deep || depth[a] > (int)limit;
		expect(too_deep == (deepest < STATEMENTS && reach->depth[deepest] > limit),
		       "a way over the limit is not found, or one below it is");
	}

	expect((reach->circle_count > 0) == (ordered < STATEMENTS),
	       "a circle that is not found, or found where there is none");
	for (a = 0; a < reach->circle_count; a++) {
		b = reach->circle[(a + 1) % reach->circle_count];
		expect(graph->calls[reach->circle[a]] & (1U << b),
		       "one of the circle does not call the next one");
		for (b = 0; b < a; b++)
			expect(reach->circle[a] != reach->circle[b],
			       "a statement is twice in the circle");
	}
	policy_reach_free(reach);
}

static void check_long(void)
{
	const uint32_t count = 100000;
	struct policy_call *calls = NULL;
	struct policy_reach *reach;
	uint32_t i, at;

	/* a statement calls the one before it, listed from the longest way on */
	for (i = count - 1; i > 0; i--)
		*darr_append(calls) = (struct policy_call){ i, i - 1 };
	reach = policy_reach_new(count, calls, darr_len(calls));
	expect(reach && reach->ordered == count && !reach->circle_count, "a long way is a circle");
	if (reach) {
		at = policy_reach_deepest(reach);
		expect(at == count - 1 && reach->depth[at] == count - 1, "a long way is shorter");
		for (i = 0; i < count - 1; i++)
			at = reach->deepest[at];
		expect(at == 0, "a long way ends elsewhere");
	}
	policy_reach_free(reach);

	/* and the first calls the last */
	*darr_append(calls) = (struct policy_call){ 0, count - 1 };
	reach = policy_reach_new(count, calls, darr_len(calls));
	expect(reach && !reach->ordered && reach->circle_count == count &&
		       policy_reach_deepest(reach) == count,
	       "a long circle is none");
	policy_reach_free(reach);
	darr_free(calls);
}

static void check_nothing(void)
{
	struct policy_reach *reach = policy_reach_new(0, NULL, 0);

	expect(reach && !reach->ordered && !reach->circle_count && !policy_reach_deepest(reach),
	       "something in a graph without statements");
	policy_reach_free(reach);

	reach = policy_reach_new(3, NULL, 0);
	expect(reach && reach->ordered == 3 && !reach->circle_count &&
		       policy_reach_deepest(reach) == 0 && !reach->depth[0],
	       "a way in a graph without calls");
	policy_reach_free(reach);
	policy_reach_free(NULL);
}

int main(int argc, char **argv)
{
	struct graph graph;
	unsigned int edges, a;

	setvbuf(stdout, NULL, _IOLBF, 0);
	for (edges = 0; edges < 1U << (STATEMENTS * STATEMENTS); edges++) {
		for (a = 0; a < STATEMENTS; a++)
			graph.calls[a] = (edges >> (a * STATEMENTS)) & 0xf;
		check_graph(&graph, 1);
	}
	result("every graph of four statements");

	for (edges = 0; edges < 1U << (STATEMENTS * STATEMENTS); edges += 7) {
		for (a = 0; a < STATEMENTS; a++)
			graph.calls[a] = (edges >> (a * STATEMENTS)) & 0xf;
		check_graph(&graph, 3);
	}
	result("a graph of calls that come twice");

	check_long();
	result("one long way of 100000 statements, and one long circle");

	check_nothing();
	result("a graph without statements or without calls");
	return failed;
}
