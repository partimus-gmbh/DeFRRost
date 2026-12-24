// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every state of a bridge domain's binding to zebra that
 * bgp_evpn_bd_bind_step() reaches from the zero value, with a shadow of
 * whether the VNI is live that the actions keep (a publish sets it, an
 * unpublish clears it, a new VNI starts without it). Breadth first, every
 * input in every state, each state once, then every two inputs in a row
 * from every state reached. Every answer is checked against the table
 * below, and the rules after every step, each by name. No action can fail:
 * a publish always succeeds, a request not sent is the absence of its
 * input.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_bd_bind.h"

#define BINDS  (BGP_EVPN_BD_ENDED + 1)
#define INPUTS BGP_EVPN_BD_INPUTS

struct node {
	struct bgp_evpn_bd_bind_state state;
	/* the shadow: the VNI is live */
	bool live;
};

static const char *const bind_names[BINDS] = {
	[BGP_EVPN_BD_ABSENT] = "absent",
	[BGP_EVPN_BD_PRESENT] = "present",
	[BGP_EVPN_BD_INCOMPATIBLE] = "incompatible",
	[BGP_EVPN_BD_STALE] = "stale",
	[BGP_EVPN_BD_ENDED] = "ended",
};

static const char *const input_names[INPUTS] = {
	[BGP_EVPN_BD_IN_MADE] = "made",
	[BGP_EVPN_BD_IN_ADD_COMPATIBLE] = "add(compatible)",
	[BGP_EVPN_BD_IN_ADD_INCOMPATIBLE] = "add(incompatible)",
	[BGP_EVPN_BD_IN_DEL] = "del",
	[BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE] = "revalidate(compatible)",
	[BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE] = "revalidate(incompatible)",
	[BGP_EVPN_BD_IN_ZEBRA_UP] = "zebra up",
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = "sync(complete)",
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = "sync(incomplete)",
	[BGP_EVPN_BD_IN_SENT] = "sent",
	[BGP_EVPN_BD_IN_COVERED] = "covered",
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = "new incarnation",
	[BGP_EVPN_BD_IN_RETIRE] = "retire",
};

/*
 * The table, by input and by the binding before (absent, present,
 * incompatible, stale): the binding after, what dropped becomes (k kept,
 * s set, c cleared) and the actions in order (P publish, R reinstall,
 * U unpublish, E recall, A ask, a ask where dropped was set, W want, S sweep with
 * the input's completeness, F free).
 */
struct cell {
	enum bgp_evpn_bd_bind next;
	char dropped;
	const char *actions;
};

#define AB BGP_EVPN_BD_ABSENT
#define PR BGP_EVPN_BD_PRESENT
#define IC BGP_EVPN_BD_INCOMPATIBLE
#define ST BGP_EVPN_BD_STALE
#define EN BGP_EVPN_BD_ENDED

static const struct cell table[INPUTS][BGP_EVPN_BD_ENDED] = {
	/* made: only from the zero value, see refusals */
	[BGP_EVPN_BD_IN_MADE] = { { AB, 's', "W" },
				  { PR, 'k', "" },
				  { IC, 'k', "" },
				  { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_ADD_COMPATIBLE] = { { PR, 'k', "Pa" },
					    { PR, 'k', "P" },
					    { PR, 'k', "Pa" },
					    { PR, 'k', "RP" } },
	[BGP_EVPN_BD_IN_ADD_INCOMPATIBLE] = { { IC, 's', "" },
					      { IC, 's', "U" },
					      { IC, 's', "" },
					      { IC, 's', "U" } },
	[BGP_EVPN_BD_IN_DEL] = { { AB, 'k', "" },
				 { AB, 'k', "U" },
				 { AB, 'k', "" },
				 { AB, 'k', "U" } },
	[BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE] = { { AB, 'k', "" },
						   { PR, 'k', "" },
						   { AB, 'k', "W" },
						   { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE] = { { AB, 'k', "" },
						     { IC, 's', "U" },
						     { IC, 's', "" },
						     { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_ZEBRA_UP] = { { AB, 's', "" },
				      { ST, 's', "" },
				      { AB, 's', "" },
				      { ST, 's', "" } },
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = { { AB, 'k', "" },
					   { PR, 'k', "S" },
					   { IC, 'k', "" },
					   { AB, 'k', "U" } },
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = { { AB, 'k', "" },
					     { PR, 'k', "S" },
					     { IC, 'k', "" },
					     { AB, 'k', "U" } },
	[BGP_EVPN_BD_IN_SENT] = { { AB, 'c', "" },
				  { PR, 'c', "" },
				  { IC, 'c', "" },
				  { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_COVERED] = { { AB, 'c', "" },
				     { PR, 'c', "" },
				     { IC, 'c', "" },
				     { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = { { AB, 'k', "" },
					     { AB, 'k', "" },
					     { AB, 'k', "" },
					     { AB, 'k', "" } },
	[BGP_EVPN_BD_IN_RETIRE] = { { EN, 'k', "F" },
				    { EN, 'k', "UF" },
				    { EN, 'k', "F" },
				    { EN, 'k', "UF" } },
};

static const char *const rules[] = {
#define TABLE 0
	"every answer is the table's",
#define LIVE_PUBLISHED 1
	"the VNI is live exactly while the binding is present or stale",
#define DROPPED_WRITERS 2
	"dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect, an incompatible add and an observation of present or incompatible found incompatible",
#define ASK_EXACT 3
	"the replay is asked exactly where the binding goes present from absent or incompatible with dropped set",
#define WANT_EXACT 4
	"the replay is wanted exactly at the make and where an incompatible observation turns compatible",
#define PUBLISH_BY_ADD 5
	"exactly a compatible add publishes, a reinstall only from stale and right before the publish",
#define UNPUBLISH_EXACT 6
	"a publication is withdrawn exactly where the binding leaves present or stale, but for a new VNI",
#define QUIET_INPUTS 7
	"a request and a new VNI do nothing, a new VNI changes only the binding",
#define ZEBRA_UP_STALE 8
	"zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present",
#define ENDED_TERMINAL 9
	"nothing follows the end",
#define REFUSALS 10
	"the make comes only to the zero value, a refused input changes nothing",
#define ALL_REACHED 11
	"every binding with dropped set and clear is reached, and the end",
};

#define RULES array_size(rules)

static unsigned long broken[RULES];
static char first_broken[RULES][200];

static void rule(int r, bool ok, const char *what)
{
	if (ok)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}

static bool published(enum bgp_evpn_bd_bind bind)
{
	return bind == BGP_EVPN_BD_PRESENT || bind == BGP_EVPN_BD_STALE;
}

static bool has(const struct bgp_evpn_bd_bind_out *out, enum bgp_evpn_bd_action action)
{
	for (int k = 0; k < out->n; k++)
		if (out->actions[k] == action)
			return true;
	return false;
}

static bool is_sweep(enum bgp_evpn_bd_action action)
{
	return action == BGP_EVPN_BD_DO_SWEEP_COMPLETE || action == BGP_EVPN_BD_DO_SWEEP_INCOMPLETE;
}

static char letter(enum bgp_evpn_bd_action action)
{
	switch (action) {
	case BGP_EVPN_BD_DO_PUBLISH:
		return 'P';
	case BGP_EVPN_BD_DO_REINSTALL:
		return 'R';
	case BGP_EVPN_BD_DO_UNPUBLISH:
		return 'U';
	case BGP_EVPN_BD_DO_RECALL:
		return 'E';
	case BGP_EVPN_BD_DO_ASK:
		return 'A';
	case BGP_EVPN_BD_DO_WANT:
		return 'W';
	case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
	case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		return 'S';
	case BGP_EVPN_BD_DO_FREE:
		return 'F';
	}
	return '?';
}

/* The table's answer for state at input, as the actions' letters, against out. */
static bool table_holds(struct bgp_evpn_bd_bind_state state, enum bgp_evpn_bd_bind_input input,
			const struct bgp_evpn_bd_bind_out *out)
{
	const struct cell *cell = &table[input][state.bind];
	bool dropped = cell->dropped == 's' ? true : cell->dropped == 'c' ? false : state.dropped;
	char want[8], got[8];
	int n = 0;

	for (const char *a = cell->actions; *a; a++) {
		if (*a == 'a') {
			if (state.dropped)
				want[n++] = 'A';
			continue;
		}
		want[n++] = *a;
	}
	want[n] = '\0';
	for (n = 0; n < out->n; n++)
		got[n] = letter(out->actions[n]);
	got[n] = '\0';
	if (has(out, BGP_EVPN_BD_DO_SWEEP_COMPLETE) !=
	    (input == BGP_EVPN_BD_IN_SYNC_COMPLETE && strchr(want, 'S')))
		return false;
	return out->next.bind == cell->next && out->next.dropped == dropped && !strcmp(want, got);
}

/* Whether input is refused in state. */
static bool refusal(struct bgp_evpn_bd_bind_state state, enum bgp_evpn_bd_bind_input input)
{
	if (state.bind == BGP_EVPN_BD_ENDED)
		return true;
	return input == BGP_EVPN_BD_IN_MADE && (state.bind != BGP_EVPN_BD_ABSENT || state.dropped);
}

/* The step of from at input, its rules checked; to the next node. */
static void step(const struct node *from, enum bgp_evpn_bd_bind_input input, struct node *to)
{
	struct bgp_evpn_bd_bind_state s = from->state;
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(s, input);
	struct bgp_evpn_bd_bind_state n = out.next;
	bool want, set, clear;
	char what[200];

	snprintfrr(what, sizeof(what), "%s%s, live %d, %s", bind_names[s.bind],
		   s.dropped ? " dropped" : "", from->live, input_names[input]);

	*to = *from;
	if (refusal(s, input)) {
		rule(REFUSALS,
		     out.refused && out.n == 0 && n.bind == s.bind && n.dropped == s.dropped, what);
		rule(ENDED_TERMINAL,
		     s.bind != BGP_EVPN_BD_ENDED || (out.refused && n.bind == s.bind), what);
		return;
	}
	rule(REFUSALS, !out.refused, what);
	to->state = n;
	for (int k = 0; k < out.n; k++) {
		if (out.actions[k] == BGP_EVPN_BD_DO_PUBLISH)
			to->live = true;
		if (out.actions[k] == BGP_EVPN_BD_DO_UNPUBLISH)
			to->live = false;
	}
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION)
		to->live = false;

	rule(TABLE, table_holds(s, input, &out), what);
	rule(LIVE_PUBLISHED, to->live == published(n.bind), what);

	clear = input == BGP_EVPN_BD_IN_SENT || input == BGP_EVPN_BD_IN_COVERED;
	set = input == BGP_EVPN_BD_IN_MADE || input == BGP_EVPN_BD_IN_ZEBRA_UP ||
	      input == BGP_EVPN_BD_IN_ADD_INCOMPATIBLE ||
	      (input == BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE &&
	       (s.bind == BGP_EVPN_BD_PRESENT || s.bind == BGP_EVPN_BD_INCOMPATIBLE));
	rule(DROPPED_WRITERS, clear ? !n.dropped : set ? n.dropped : n.dropped == s.dropped, what);

	rule(ASK_EXACT,
	     has(&out, BGP_EVPN_BD_DO_ASK) ==
		     ((s.bind == BGP_EVPN_BD_ABSENT || s.bind == BGP_EVPN_BD_INCOMPATIBLE) &&
		      n.bind == BGP_EVPN_BD_PRESENT && s.dropped),
	     what);

	want = input == BGP_EVPN_BD_IN_MADE || (input == BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE &&
						s.bind == BGP_EVPN_BD_INCOMPATIBLE);
	rule(WANT_EXACT, has(&out, BGP_EVPN_BD_DO_WANT) == want, what);

	rule(PUBLISH_BY_ADD,
	     has(&out, BGP_EVPN_BD_DO_PUBLISH) == (input == BGP_EVPN_BD_IN_ADD_COMPATIBLE), what);
	for (int k = 0; k < out.n; k++)
		if (out.actions[k] == BGP_EVPN_BD_DO_REINSTALL)
			rule(PUBLISH_BY_ADD,
			     s.bind == BGP_EVPN_BD_STALE && k + 1 < out.n &&
				     out.actions[k + 1] == BGP_EVPN_BD_DO_PUBLISH,
			     what);

	rule(UNPUBLISH_EXACT,
	     has(&out, BGP_EVPN_BD_DO_UNPUBLISH) == (published(s.bind) && !published(n.bind) &&
						     input != BGP_EVPN_BD_IN_NEW_INCARNATION),
	     what);

	if (input == BGP_EVPN_BD_IN_SENT || input == BGP_EVPN_BD_IN_COVERED)
		rule(QUIET_INPUTS, out.n == 0 && n.bind == s.bind, what);
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION)
		rule(QUIET_INPUTS, out.n == 0 && n.dropped == s.dropped, what);

	if (input == BGP_EVPN_BD_IN_ZEBRA_UP)
		rule(ZEBRA_UP_STALE,
		     (n.bind == BGP_EVPN_BD_ABSENT || n.bind == BGP_EVPN_BD_STALE) && n.dropped,
		     what);
	for (int k = 0; k < out.n; k++)
		if (is_sweep(out.actions[k]))
			rule(ZEBRA_UP_STALE,
			     s.bind == BGP_EVPN_BD_PRESENT &&
				     (out.actions[k] == BGP_EVPN_BD_DO_SWEEP_COMPLETE) ==
					     (input == BGP_EVPN_BD_IN_SYNC_COMPLETE),
			     what);
	if ((input == BGP_EVPN_BD_IN_SYNC_COMPLETE || input == BGP_EVPN_BD_IN_SYNC_INCOMPLETE) &&
	    s.bind == BGP_EVPN_BD_PRESENT)
		rule(ZEBRA_UP_STALE, out.n == 1 && is_sweep(out.actions[0]), what);
}

static unsigned int encode(const struct node *node)
{
	return (node->state.bind * 2 + node->state.dropped) * 2 + node->live;
}

#define CODES (BINDS * 4)

int main(int argc, char **argv)
{
	struct node queue[CODES], zero = {}, from, to, mid;
	bool seen[CODES] = {}, reached[BINDS][2] = {};
	unsigned long states = 0, steps = 0, pairs = 0;
	unsigned int head = 0, tail = 0, r, i, j;
	int failed = 0;
	bool all;

	/* the make, from the zero value */
	step(&zero, BGP_EVPN_BD_IN_MADE, &to);
	steps++;
	seen[encode(&to)] = true;
	queue[tail++] = to;
	while (head != tail) {
		from = queue[head++];
		states++;
		reached[from.state.bind][from.state.dropped] = true;
		for (i = 0; i < INPUTS; i++) {
			step(&from, i, &to);
			steps++;
			if (seen[encode(&to)])
				continue;
			seen[encode(&to)] = true;
			assert(tail < array_size(queue));
			queue[tail++] = to;
		}
	}
	/* every two inputs in a row from every state reached */
	for (head = 0; head < tail; head++)
		for (i = 0; i < INPUTS; i++)
			for (j = 0; j < INPUTS; j++) {
				step(&queue[head], i, &mid);
				step(&mid, j, &to);
				pairs++;
			}

	all = reached[BGP_EVPN_BD_ENDED][0];
	for (r = 0; r < BGP_EVPN_BD_ENDED; r++)
		all = all && reached[r][0] && reached[r][1];
	rule(ALL_REACHED, all, "the states reached");

	printf("bd binding: %lu states, %lu steps, %lu pairs\n", states, steps, pairs);
	for (r = 0; r < RULES; r++) {
		if (!broken[r]) {
			printf("bd binding, %s: OK\n", rules[r]);
			continue;
		}
		printf("bd binding, %s: failed %lu times, first at: %s\n", rules[r], broken[r],
		       first_broken[r]);
		failed = 1;
	}
	return failed;
}
