// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * zclient_vrf_step() decides what a client does with each VRF message of
 * zebra. The program asks for every state, event, case, kind of client and
 * for a line written before or not, and compares the whole answer with a
 * table written by hand. Then it walks every sequence of up to four events
 * from the start and checks what must hold at each of them.
 */

#include <zebra.h>

#include "lib/vrf_zapi.h"

#define N_STATES (ZCLIENT_VRF_KNOWN + 1)
#define N_EVENTS (ZCLIENT_VRF_LOST + 1)
#define N_CASES	 (VRF_ADD_BOTH + 1)

static bool all_ok = true;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	fflush(stdout);
	if (!ok)
		all_ok = false;
}

/* When a row writes the line. */
enum line {
	NEVER,
	ONCE,
	ALWAYS,
};

struct row {
	enum vrf_zapi_action action;
	enum line line;
};

/* clang-format off */
static const struct row adds[N_STATES][2][N_CASES] = {
	/* a client that keeps state per VRF, in the first inventory */
	[ZCLIENT_VRF_FIRST][true] = {
		[VRF_ADD_NO_NAME] =      { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_DEFAULT_NAME] = { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_IMPOSSIBLE] =   { VRF_ZAPI_DROP, ONCE },
		[VRF_ADD_NO_ID] =        { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_SAME] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_NEW] =          { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_TAKE] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_FIRST_NAME] =   { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_RENAME] =       { VRF_ZAPI_DROP, ONCE },
		[VRF_ADD_OTHER_ID] =     { VRF_ZAPI_DROP, ONCE },
		[VRF_ADD_HELD_ID] =      { VRF_ZAPI_DROP, ONCE },
		[VRF_ADD_BOTH] =         { VRF_ZAPI_DROP, ONCE },
	},
	/* the same client later */
	[ZCLIENT_VRF_KNOWN][true] = {
		[VRF_ADD_NO_NAME] =      { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_DEFAULT_NAME] = { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_IMPOSSIBLE] =   { VRF_ZAPI_END, ALWAYS },
		[VRF_ADD_NO_ID] =        { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_SAME] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_NEW] =          { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_TAKE] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_FIRST_NAME] =   { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_RENAME] =       { VRF_ZAPI_END, ALWAYS },
		[VRF_ADD_OTHER_ID] =     { VRF_ZAPI_END, ALWAYS },
		[VRF_ADD_HELD_ID] =      { VRF_ZAPI_END, ALWAYS },
		[VRF_ADD_BOTH] =         { VRF_ZAPI_END, ALWAYS },
	},
	/* a client without state per VRF: the line, whatever the state */
	[ZCLIENT_VRF_FIRST][false] = {
		[VRF_ADD_NO_NAME] =      { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_DEFAULT_NAME] = { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_IMPOSSIBLE] =   { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_NO_ID] =        { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_SAME] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_NEW] =          { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_TAKE] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_FIRST_NAME] =   { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_RENAME] =       { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_OTHER_ID] =     { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_HELD_ID] =      { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_BOTH] =         { VRF_ZAPI_APPLY, ONCE },
	},
	[ZCLIENT_VRF_KNOWN][false] = {
		[VRF_ADD_NO_NAME] =      { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_DEFAULT_NAME] = { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_IMPOSSIBLE] =   { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_NO_ID] =        { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_SAME] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_NEW] =          { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_TAKE] =         { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_FIRST_NAME] =   { VRF_ZAPI_APPLY, NEVER },
		[VRF_ADD_RENAME] =       { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_OTHER_ID] =     { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_HELD_ID] =      { VRF_ZAPI_APPLY, ONCE },
		[VRF_ADD_BOTH] =         { VRF_ZAPI_APPLY, ONCE },
	},
};

/* the state after an event, no event but an add does more */
static const enum zclient_vrf_state after[N_STATES][N_EVENTS] = {
	[ZCLIENT_VRF_FIRST] = {
		[ZCLIENT_VRF_ADD] = ZCLIENT_VRF_FIRST,
		[ZCLIENT_VRF_DELETE] = ZCLIENT_VRF_FIRST,
		[ZCLIENT_VRF_MARK] = ZCLIENT_VRF_KNOWN,
		[ZCLIENT_VRF_LOST] = ZCLIENT_VRF_KNOWN,
	},
	[ZCLIENT_VRF_KNOWN] = {
		[ZCLIENT_VRF_ADD] = ZCLIENT_VRF_KNOWN,
		[ZCLIENT_VRF_DELETE] = ZCLIENT_VRF_KNOWN,
		[ZCLIENT_VRF_MARK] = ZCLIENT_VRF_KNOWN,
		[ZCLIENT_VRF_LOST] = ZCLIENT_VRF_KNOWN,
	},
};
/* clang-format on */

static bool answer_is(enum zclient_vrf_state state, enum zclient_vrf_event event,
		      enum vrf_add_case add_case, bool ends, bool logged)
{
	struct zclient_vrf_result got = zclient_vrf_step(state, event, add_case, ends, logged);
	struct row row = { VRF_ZAPI_APPLY, NEVER };
	bool line;

	if (event == ZCLIENT_VRF_ADD)
		row = adds[state][ends][add_case];
	line = row.line == ALWAYS || (row.line == ONCE && !logged);

	if (got.state == after[state][event] && got.action == row.action && got.line == line &&
	    got.logged == (logged || line))
		return true;

	printf("  state %d event %d case %d ends %d logged %d: state %d action %d line %d logged %d\n",
	       state, event, add_case, ends, logged, got.state, got.action, got.line, got.logged);
	return false;
}

static bool every_answer(void)
{
	bool ok = true;

	for (int state = 0; state < N_STATES; state++)
		for (int event = 0; event < N_EVENTS; event++)
			for (int add_case = 0; add_case < N_CASES; add_case++)
				for (int flags = 0; flags < 4; flags++)
					ok &= answer_is(state, event, add_case, flags & 1,
							flags & 2);
	return ok;
}

/* What a sequence of events has shown so far. */
struct walk {
	enum zclient_vrf_state state;
	bool logged;
	/* a mark or a loss was among the events */
	bool learned;
	unsigned int lines;
	unsigned int ended;
	unsigned int sequences;
	bool ok;
};

static void walk_on(struct walk *total, struct walk walk, bool ends, int depth)
{
	total->sequences++;
	if (depth == 0)
		return;

	for (int event = 0; event < N_EVENTS; event++) {
		int n_cases = 1;

		if (event == ZCLIENT_VRF_ADD)
			n_cases = N_CASES;

		for (int add_case = 0; add_case < n_cases; add_case++) {
			struct walk next = walk;
			struct zclient_vrf_result got =
				zclient_vrf_step(walk.state, event, add_case, ends, walk.logged);

			next.state = got.state;
			next.logged = got.logged;
			next.learned |= event == ZCLIENT_VRF_MARK || event == ZCLIENT_VRF_LOST;
			next.lines += got.line;

			/* the end comes only to a client with the rule, after an inventory */
			if (got.action == VRF_ZAPI_END &&
			    (!ends || !walk.learned || event != ZCLIENT_VRF_ADD || !got.line))
				total->ok = false;
			/* what contradicts is applied by no client with the rule */
			if (ends && event == ZCLIENT_VRF_ADD && got.action == VRF_ZAPI_APPLY &&
			    (add_case == VRF_ADD_IMPOSSIBLE || add_case >= VRF_ADD_RENAME))
				total->ok = false;
			/* a client without the rule drops nothing */
			if (!ends && got.action != VRF_ZAPI_APPLY)
				total->ok = false;
			/* one line, and one more only for the end */
			if (next.lines > 1u + (got.action == VRF_ZAPI_END) ||
			    next.logged != (next.lines > 0))
				total->ok = false;
			if ((next.state == ZCLIENT_VRF_KNOWN) != next.learned)
				total->ok = false;

			if (got.action == VRF_ZAPI_END) {
				total->ended++;
				total->sequences++;
				continue;
			}
			walk_on(total, next, ends, depth - 1);
		}
	}
}

int main(int argc, char **argv)
{
	struct walk with_rule = { .ok = true };
	struct walk without = { .ok = true };
	const struct walk start = { .state = ZCLIENT_VRF_FIRST };

	result("every state, event, case and kind of client", every_answer());

	walk_on(&with_rule, start, true, 4);
	result("every sequence of four events of a client with state per VRF",
	       with_rule.ok && with_rule.ended > 0);
	walk_on(&without, start, false, 4);
	result("every sequence of four events of a client without state per VRF",
	       without.ok && without.ended == 0 && without.sequences > with_rule.sequences);

	return all_ok ? 0 : 1;
}
