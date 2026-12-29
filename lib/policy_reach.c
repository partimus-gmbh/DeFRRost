// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_reach.h"

DEFINE_MTYPE_STATIC(LIB, POLICY_REACH, "Policy calls");

/* The callers of each statement, those of s from first[s] to first[s + 1]. */
struct callers {
	uint32_t *first;
	uint32_t *caller;
};

static void callers_make(struct callers *callers, uint32_t count, const struct policy_call *calls,
			 size_t calls_count)
{
	size_t i;

	callers->first = XCALLOC(MTYPE_POLICY_REACH, (count + 1) * sizeof(*callers->first));
	callers->caller = XCALLOC(MTYPE_POLICY_REACH, (calls_count + 1) * sizeof(*callers->caller));
	for (i = 0; i < calls_count; i++)
		callers->first[calls[i].called]++;
	/* the end of each row, which the next loop moves to its beginning */
	for (i = 1; i <= count; i++)
		callers->first[i] += callers->first[i - 1];
	for (i = 0; i < calls_count; i++)
		callers->caller[--callers->first[calls[i].called]] = calls[i].caller;
}

static void callers_free(struct callers *callers)
{
	XFREE(MTYPE_POLICY_REACH, callers->first);
	XFREE(MTYPE_POLICY_REACH, callers->caller);
}

/*
 * Every statement with waiting calls has one to another such statement, so the
 * way from one to the next comes back to one it was at. That one is in a circle.
 */
static void reach_circle(struct policy_reach *reach, const uint32_t *waiting,
			 const struct policy_call *calls, size_t calls_count)
{
	uint32_t *next = XCALLOC(MTYPE_POLICY_REACH, reach->count * sizeof(*next));
	bool *seen = XCALLOC(MTYPE_POLICY_REACH, reach->count * sizeof(*seen));
	uint32_t at = reach->count, start;
	size_t i;

	for (i = 0; i < calls_count; i++) {
		if (!waiting[calls[i].caller] || !waiting[calls[i].called])
			continue;
		next[calls[i].caller] = calls[i].called;
		at = calls[i].caller;
	}
	for (; !seen[at]; at = next[at])
		seen[at] = true;

	reach->circle = XCALLOC(MTYPE_POLICY_REACH, reach->count * sizeof(*reach->circle));
	start = at;
	do {
		reach->circle[reach->circle_count++] = at;
		at = next[at];
	} while (at != start);

	XFREE(MTYPE_POLICY_REACH, next);
	XFREE(MTYPE_POLICY_REACH, seen);
}

struct policy_reach *policy_reach_new(uint32_t count, const struct policy_call *calls,
				      size_t calls_count)
{
	struct policy_reach *reach = XCALLOC(MTYPE_POLICY_REACH, sizeof(*reach));
	/* how many calls of a statement go to one that is not in the order yet */
	uint32_t *waiting = XCALLOC(MTYPE_POLICY_REACH, (count + 1) * sizeof(*waiting));
	struct callers callers;
	uint32_t done, called, caller, i;
	size_t call;

	reach->count = count;
	reach->order = XCALLOC(MTYPE_POLICY_REACH, (count + 1) * sizeof(*reach->order));
	reach->depth = XCALLOC(MTYPE_POLICY_REACH, (count + 1) * sizeof(*reach->depth));
	reach->deepest = XCALLOC(MTYPE_POLICY_REACH, (count + 1) * sizeof(*reach->deepest));
	callers_make(&callers, count, calls, calls_count);

	for (call = 0; call < calls_count; call++)
		waiting[calls[call].caller]++;
	for (i = 0; i < count; i++) {
		reach->deepest[i] = i;
		if (!waiting[i])
			reach->order[reach->ordered++] = i;
	}

	/*
	 * The order grows behind `done` while it is read, and a statement comes
	 * into it behind all with a shorter way down. So the called one that a
	 * caller waits for last is on its longest way.
	 */
	for (done = 0; done < reach->ordered; done++) {
		called = reach->order[done];
		for (i = callers.first[called]; i < callers.first[called + 1]; i++) {
			caller = callers.caller[i];
			if (--waiting[caller])
				continue;
			reach->depth[caller] = reach->depth[called] + 1;
			reach->deepest[caller] = called;
			reach->order[reach->ordered++] = caller;
		}
	}

	if (reach->ordered < count)
		reach_circle(reach, waiting, calls, calls_count);
	callers_free(&callers);
	XFREE(MTYPE_POLICY_REACH, waiting);
	return reach;
}

void policy_reach_free(struct policy_reach *reach)
{
	if (!reach)
		return;
	XFREE(MTYPE_POLICY_REACH, reach->order);
	XFREE(MTYPE_POLICY_REACH, reach->depth);
	XFREE(MTYPE_POLICY_REACH, reach->deepest);
	XFREE(MTYPE_POLICY_REACH, reach->circle);
	XFREE(MTYPE_POLICY_REACH, reach);
}

uint32_t policy_reach_deepest(const struct policy_reach *reach)
{
	uint32_t deepest = reach->count, i;

	for (i = 0; i < reach->ordered; i++)
		if (deepest == reach->count ||
		    reach->depth[reach->order[i]] > reach->depth[deepest])
			deepest = reach->order[i];
	return deepest;
}
