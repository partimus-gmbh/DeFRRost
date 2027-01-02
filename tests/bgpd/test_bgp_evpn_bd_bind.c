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
 *
 * A second walk joins the step with what it is for, one address that bgpd
 * tells zebra with one of two MACs, see struct joined.
 *
 * The judge of the SVI's VRF, which makes the step's inputs, is asked for
 * every place of an SVI, with the bridge domain's VRF there and missing. A
 * third walk joins it with the step, the time of a held binding, zebra and
 * the kernel, see struct whole, and runs again with one part of the wiring
 * wrong at a time.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_bd_bind.h"
#include "bgpd/bgp_evpn_bd_link.h"

#define BINDS  (BGP_EVPN_BD_ENDED + 1)
#define INPUTS BGP_EVPN_BD_INPUTS

struct node {
	struct bgp_evpn_bd_bind_state state;
	/* the shadow: the VNI is live */
	bool live;
};

static const char *const bind_names[BINDS] = {
	[BGP_EVPN_BD_ABSENT] = "absent", [BGP_EVPN_BD_PRESENT] = "present",
	[BGP_EVPN_BD_HELD] = "held",	 [BGP_EVPN_BD_INCOMPATIBLE] = "incompatible",
	[BGP_EVPN_BD_STALE] = "stale",	 [BGP_EVPN_BD_ENDED] = "ended",
};

static const char *const input_names[INPUTS] = {
	[BGP_EVPN_BD_IN_MADE] = "made",
	[BGP_EVPN_BD_IN_ADD_COMPATIBLE] = "add(compatible)",
	[BGP_EVPN_BD_IN_ADD_DOUBT] = "add(doubt)",
	[BGP_EVPN_BD_IN_ADD_INCOMPATIBLE] = "add(incompatible)",
	[BGP_EVPN_BD_IN_DEL] = "del",
	[BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE] = "revalidate(compatible)",
	[BGP_EVPN_BD_IN_REVALIDATE_DOUBT] = "revalidate(doubt)",
	[BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE] = "revalidate(incompatible)",
	[BGP_EVPN_BD_IN_TIME_OVER] = "time over",
	[BGP_EVPN_BD_IN_ZEBRA_UP] = "zebra up",
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = "sync(complete)",
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = "sync(incomplete)",
	[BGP_EVPN_BD_IN_SENT] = "sent",
	[BGP_EVPN_BD_IN_COVERED] = "covered",
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = "new incarnation",
	[BGP_EVPN_BD_IN_RETIRE] = "retire",
};

/*
 * The table, by input and by the binding before (absent, present, held,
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
#define HE BGP_EVPN_BD_HELD
#define IC BGP_EVPN_BD_INCOMPATIBLE
#define ST BGP_EVPN_BD_STALE
#define EN BGP_EVPN_BD_ENDED

static const struct cell table[INPUTS][BGP_EVPN_BD_ENDED] = {
	/* made: only from the zero value, see refusals */
	[BGP_EVPN_BD_IN_MADE] = { { AB, 's', "W" },
				  { PR, 'k', "" },
				  { HE, 'k', "" },
				  { IC, 'k', "" },
				  { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_ADD_COMPATIBLE] = { { PR, 'k', "Pa" },
					    { PR, 'k', "P" },
					    { PR, 'k', "P" },
					    { PR, 'k', "Pa" },
					    { PR, 'k', "RP" } },
	[BGP_EVPN_BD_IN_ADD_DOUBT] = { { IC, 's', "" },
				       { HE, 'k', "P" },
				       { HE, 'k', "P" },
				       { IC, 's', "" },
				       { HE, 'k', "RP" } },
	[BGP_EVPN_BD_IN_ADD_INCOMPATIBLE] = { { IC, 's', "" },
					      { IC, 's', "UE" },
					      { IC, 's', "UE" },
					      { IC, 's', "" },
					      { IC, 's', "UE" } },
	[BGP_EVPN_BD_IN_DEL] = { { AB, 'k', "" },
				 { AB, 'k', "UE" },
				 { AB, 'k', "UE" },
				 { AB, 'k', "" },
				 { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE] = { { AB, 'k', "" },
						   { PR, 'k', "" },
						   { PR, 'k', "" },
						   { AB, 'k', "W" },
						   { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_REVALIDATE_DOUBT] = { { AB, 'k', "" },
					      { HE, 'k', "" },
					      { HE, 'k', "" },
					      { IC, 's', "" },
					      { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE] = { { AB, 'k', "" },
						     { IC, 's', "UE" },
						     { IC, 's', "UE" },
						     { IC, 's', "" },
						     { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_TIME_OVER] = { { AB, 'k', "" },
				       { PR, 'k', "" },
				       { IC, 's', "UE" },
				       { IC, 'k', "" },
				       { ST, 'k', "" } },
	[BGP_EVPN_BD_IN_ZEBRA_UP] = { { AB, 's', "" },
				      { ST, 's', "" },
				      { ST, 's', "" },
				      { AB, 's', "" },
				      { ST, 's', "" } },
	[BGP_EVPN_BD_IN_SYNC_COMPLETE] = { { AB, 'k', "" },
					   { PR, 'k', "S" },
					   { HE, 'k', "S" },
					   { IC, 'k', "" },
					   { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_SYNC_INCOMPLETE] = { { AB, 'k', "" },
					     { PR, 'k', "S" },
					     { HE, 'k', "S" },
					     { IC, 'k', "" },
					     { AB, 'k', "UE" } },
	[BGP_EVPN_BD_IN_SENT] = { { AB, 'c', "" },
				  { PR, 'c', "" },
				  { HE, 'c', "" },
				  { IC, 'c', "" },
				  { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_COVERED] = { { AB, 'c', "" },
				     { PR, 'c', "" },
				     { HE, 'c', "" },
				     { IC, 'c', "" },
				     { ST, 'c', "" } },
	[BGP_EVPN_BD_IN_NEW_INCARNATION] = { { AB, 'k', "" },
					     { AB, 'k', "E" },
					     { AB, 'k', "E" },
					     { AB, 'k', "" },
					     { AB, 'k', "E" } },
	[BGP_EVPN_BD_IN_RETIRE] = { { EN, 'k', "F" },
				    { EN, 'k', "UEF" },
				    { EN, 'k', "UEF" },
				    { EN, 'k', "F" },
				    { EN, 'k', "UEF" } },
};

static const char *const rules[] = {
#define TABLE 0
	"every answer is the table's",
#define LIVE_PUBLISHED 1
	"the VNI is live exactly while the binding is present, held or stale",
#define DROPPED_WRITERS 2
	"dropped is cleared exactly by a request sent, set exactly by the make, zebra's connect and what leaves or finds the binding incompatible",
#define ASK_EXACT 3
	"the replay is asked exactly where the binding goes present from absent or incompatible with dropped set",
#define WANT_EXACT 4
	"the replay is wanted exactly at the make and where an incompatible observation turns compatible",
#define PUBLISH_BY_ADD 5
	"exactly a compatible add publishes, and one in doubt what is published already, a reinstall only from stale and right before the publish",
#define UNPUBLISH_EXACT 6
	"a publication is withdrawn exactly where the binding leaves present, held or stale, but for a new VNI",
#define QUIET_INPUTS 7
	"a request does nothing, a new VNI changes only the binding and withdraws nothing",
#define ZEBRA_UP_STALE 8
	"zebra's connect leaves absent or stale with dropped set, the sweep comes exactly from the echo in present or held",
#define ENDED_TERMINAL 9
	"nothing follows the end",
#define REFUSALS 10
	"the make comes only to the zero value, a refused input changes nothing",
#define ALL_REACHED 11
	"every binding with dropped set and clear is reached, and the end",
#define RECALL_EXACT 12
	"what zebra was told is recalled exactly where the binding leaves present, held or stale, a new VNI among them",
#define RECALL_ORDER 13
	"a recall stands behind the unpublish and before the free, never with a publish, an ask or a want",
#define JOINED_NONE 14
	"joined: nothing under way and not published, zebra has nothing of the VNI",
#define JOINED_SELECTION 15
	"joined: nothing under way and published in this zebra, zebra has what bgpd selected",
#define JOINED_SILENT 16
	"joined: no install leaves bgpd while the VNI is not live",
#define JOINED_MET 17
	"joined: a recall met each address in zebra, behind an install zebra had still to read, in a VNI made again",
#define DOUBT_WAITS 18
	"a doubt starts no publication and ends none, the end of the time ends exactly a held one",
#define TIME_EXACT 19
	"the time starts exactly on the way into held and stops exactly on the way out",
#define JUDGE 20
	"every verdict on an SVI is the table's, with the VRF there and missing",
#define WHOLE_REST 21
	"whole: nothing under way and not held, published exactly with a VNI that has no SVI, one in the tenant's VRF, or one in default while that is missing",
#define WHOLE_TIME 22
	"whole: the timer runs exactly while the binding is held, but for one that was over without zebra, and no longer than its time",
#define WHOLE_WORD 23
	"whole: a publication ends at an SVI in another VRF in the step that says it, at the VNI's end or at the time, never on the VRF's way",
#define WHOLE_ALONE 24
	"whole: without zebra no publication ends or starts",
#define WHOLE_LINK 25
	"whole: linked only while the SVI said last is in the tenant's VRF, at rest exactly while it is there",
#define WHOLE_MET 26
	"whole: a held binding, the end of its time and one without zebra are met",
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
	return bind == BGP_EVPN_BD_PRESENT || bind == BGP_EVPN_BD_HELD || bind == BGP_EVPN_BD_STALE;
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
	      (n.bind == BGP_EVPN_BD_INCOMPATIBLE &&
	       (s.bind != BGP_EVPN_BD_INCOMPATIBLE || input == BGP_EVPN_BD_IN_ADD_DOUBT ||
		input == BGP_EVPN_BD_IN_ADD_INCOMPATIBLE ||
		input == BGP_EVPN_BD_IN_REVALIDATE_DOUBT ||
		input == BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE));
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
	     has(&out, BGP_EVPN_BD_DO_PUBLISH) ==
		     (input == BGP_EVPN_BD_IN_ADD_COMPATIBLE ||
		      (input == BGP_EVPN_BD_IN_ADD_DOUBT && published(s.bind))),
	     what);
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
		rule(QUIET_INPUTS,
		     out.n == has(&out, BGP_EVPN_BD_DO_RECALL) && n.dropped == s.dropped, what);

	rule(RECALL_EXACT,
	     has(&out, BGP_EVPN_BD_DO_RECALL) == (published(s.bind) && !published(n.bind)), what);
	for (int k = 0; k < out.n; k++) {
		if (out.actions[k] != BGP_EVPN_BD_DO_RECALL)
			continue;
		rule(RECALL_ORDER,
		     (k ? out.actions[k - 1] == BGP_EVPN_BD_DO_UNPUBLISH
			: input == BGP_EVPN_BD_IN_NEW_INCARNATION) &&
			     (k + 1 == out.n || out.actions[k + 1] == BGP_EVPN_BD_DO_FREE) &&
			     !has(&out, BGP_EVPN_BD_DO_PUBLISH) &&
			     !has(&out, BGP_EVPN_BD_DO_ASK) && !has(&out, BGP_EVPN_BD_DO_WANT),
		     what);
	}

	if (input == BGP_EVPN_BD_IN_ZEBRA_UP)
		rule(ZEBRA_UP_STALE,
		     (n.bind == BGP_EVPN_BD_ABSENT || n.bind == BGP_EVPN_BD_STALE) && n.dropped,
		     what);
	for (int k = 0; k < out.n; k++)
		if (is_sweep(out.actions[k]))
			rule(ZEBRA_UP_STALE,
			     (s.bind == BGP_EVPN_BD_PRESENT || s.bind == BGP_EVPN_BD_HELD) &&
				     (out.actions[k] == BGP_EVPN_BD_DO_SWEEP_COMPLETE) ==
					     (input == BGP_EVPN_BD_IN_SYNC_COMPLETE),
			     what);
	if ((input == BGP_EVPN_BD_IN_SYNC_COMPLETE || input == BGP_EVPN_BD_IN_SYNC_INCOMPLETE) &&
	    (s.bind == BGP_EVPN_BD_PRESENT || s.bind == BGP_EVPN_BD_HELD))
		rule(ZEBRA_UP_STALE, out.n == 1 && is_sweep(out.actions[0]), what);

	if (input == BGP_EVPN_BD_IN_ADD_DOUBT || input == BGP_EVPN_BD_IN_REVALIDATE_DOUBT)
		rule(DOUBT_WAITS, published(n.bind) == published(s.bind), what);
	if (input == BGP_EVPN_BD_IN_TIME_OVER)
		rule(DOUBT_WAITS,
		     published(n.bind) == (published(s.bind) && s.bind != BGP_EVPN_BD_HELD), what);
	rule(TIME_EXACT,
	     bgp_evpn_bd_bind_time(s.bind, n.bind) ==
		     (s.bind == n.bind		   ? BGP_EVPN_BD_TIME_KEEP
		      : n.bind == BGP_EVPN_BD_HELD ? BGP_EVPN_BD_TIME_START
		      : s.bind == BGP_EVPN_BD_HELD ? BGP_EVPN_BD_TIME_STOP
						   : BGP_EVPN_BD_TIME_KEEP),
	     what);
}

static const char *const verdict_names[] = {
	[BGP_EVPN_BD_SVI_FITS] = "fits",
	[BGP_EVPN_BD_SVI_AWAY] = "away",
	[BGP_EVPN_BD_SVI_DOUBT] = "doubt",
	[BGP_EVPN_BD_SVI_WRONG] = "wrong",
};

#define FITS  BGP_EVPN_BD_SVI_FITS
#define AWAY  BGP_EVPN_BD_SVI_AWAY
#define DOUBT BGP_EVPN_BD_SVI_DOUBT
#define WRONG BGP_EVPN_BD_SVI_WRONG

/*
 * The verdicts on an SVI, by where it is and by the bridge domain's VRF:
 * RED there, RED missing, the default VRF, which is always there.
 */
static const struct {
	bool svi;
	vrf_id_t vrf_id;
	const char *vrf;
	enum bgp_evpn_bd_svi there, missing, in_default;
} verdicts[] = {
	/* no SVI, whatever zebra says beside it */
	{ false, VRF_DEFAULT, "default", FITS, FITS, FITS },
	{ false, 11, "BLUE", FITS, FITS, FITS },
	{ false, 12, NULL, FITS, FITS, FITS },
	{ false, VRF_UNKNOWN, NULL, FITS, FITS, FITS },
	{ true, VRF_DEFAULT, "default", DOUBT, AWAY, FITS },
	/* a number no VRF has now */
	{ true, 12, NULL, DOUBT, AWAY, DOUBT },
	{ true, 11, "BLUE", WRONG, WRONG, WRONG },
	/* zebra has no number for it */
	{ true, VRF_UNKNOWN, NULL, WRONG, WRONG, WRONG },
};

static void judge(const char *own, bool own_there, unsigned int k, enum bgp_evpn_bd_svi want)
{
	struct bgp_evpn_bd_svi_in in = {
		.svi = verdicts[k].svi,
		.vrf_id = verdicts[k].vrf_id,
		.vrf = verdicts[k].vrf,
		.own = own,
		.own_there = own_there,
	};
	enum bgp_evpn_bd_svi got = bgp_evpn_bd_svi_judge(&in);
	char what[200];

	snprintfrr(what, sizeof(what), "%s in %s (%u), %s %s: %s", in.svi ? "an SVI" : "no SVI",
		   in.vrf ? in.vrf : "none", in.vrf_id, own, own_there ? "there" : "missing",
		   verdict_names[got]);
	rule(JUDGE, got == want, what);
}

static void judge_walk(void)
{
	struct bgp_evpn_bd_svi_in in_own = {
		.svi = true, .vrf_id = 10, .vrf = "RED", .own = "RED", .own_there = true
	};

	rule(JUDGE, bgp_evpn_bd_svi_judge(&in_own) == FITS, "an SVI in RED, RED there");
	for (unsigned int k = 0; k < array_size(verdicts); k++) {
		judge("RED", true, k, verdicts[k].there);
		judge("RED", false, k, verdicts[k].missing);
		judge("default", true, k, verdicts[k].in_default);
	}
}

static unsigned int encode(const struct node *node)
{
	return (node->state.bind * 2 + node->state.dropped) * 2 + node->live;
}

#define CODES (BINDS * 4)

/*
 * The step joined with bgpd's selection of one address of the VNI, bgpd's
 * queue to zebra, the two streams and zebra's row for the address. What
 * the row has to be is the selection as the events made it, never what the
 * step says. Every event in every state, breadth first to the end.
 */
enum mac { MAC_NONE = 0, MAC_A, MAC_B, MACS };

/* bgpd's queue holds one place for the address, a withdrawal keeps an install zebra was not told */
enum slot {
	SLOT_EMPTY = 0,
	SLOT_INSTALL, /* + MAC_A or MAC_B - 1 */
	SLOT_DELETE = SLOT_INSTALL + 2,
	SLOT_INSTALL_DELETE = SLOT_DELETE + 2,
	SLOTS = SLOT_INSTALL_DELETE + 2,
};

/* A stream is its messages as the digits of a number, the oldest the lowest, 0: no more */
enum to_zebra { TELL_INSTALL = 1, TELL_DELETE = TELL_INSTALL + 2, TELL_RECALL = 5, TELLS };
enum to_bgpd { SAY_DEL = 1, SAY_ADD, SAY_ADD_DOUBT, SAY_ADD_INCOMPATIBLE, SAY_SYNC, SAYS };
#define TELL_CODES (TELLS * TELLS * TELLS)
#define SAY_CODES  (SAYS * SAYS)

struct joined {
	struct bgp_evpn_bd_bind_state state;
	bool live;
	enum mac selected;
	unsigned int slot;
	unsigned int tell;
	unsigned int say;
	/* zebra has the VNI, and the MAC of its row for the address */
	bool vni;
	enum mac row;
};

#define JOINED_CODES (BINDS * 2 * 2 * MACS * SLOTS * TELL_CODES * SAY_CODES * 2 * MACS)

static unsigned int joined_encode(const struct joined *j)
{
	unsigned int code = j->state.bind;

	code = code * 2 + j->state.dropped;
	code = code * 2 + j->live;
	code = code * MACS + j->selected;
	code = code * SLOTS + j->slot;
	code = code * TELL_CODES + j->tell;
	code = code * SAY_CODES + j->say;
	code = code * 2 + j->vni;
	return code * MACS + j->row;
}

static void joined_decode(unsigned int code, struct joined *j)
{
	j->row = code % MACS;
	code /= MACS;
	j->vni = code % 2;
	code /= 2;
	j->say = code % SAY_CODES;
	code /= SAY_CODES;
	j->tell = code % TELL_CODES;
	code /= TELL_CODES;
	j->slot = code % SLOTS;
	code /= SLOTS;
	j->selected = code % MACS;
	code /= MACS;
	j->live = code % 2;
	code /= 2;
	j->state.dropped = code % 2;
	j->state.bind = code / 2;
}

/* A message at the end of a stream with room for codes: false where it is full. */
static bool stream_put_last(unsigned int *stream, unsigned int message, unsigned int base,
			    unsigned int codes)
{
	unsigned int place = 1;

	while (*stream / place)
		place *= base;
	if (place >= codes)
		return false;
	*stream += message * place;
	return true;
}

static unsigned int stream_take(unsigned int *stream, unsigned int base)
{
	unsigned int message = *stream % base;

	*stream /= base;
	return message;
}

static bool tell(struct joined *j, unsigned int message)
{
	return stream_put_last(&j->tell, message, TELLS, TELL_CODES);
}

static bool say(struct joined *j, unsigned int message)
{
	return stream_put_last(&j->say, message, SAYS, SAY_CODES);
}

static const char *joined_text(const struct joined *j, const char *event)
{
	static char text[200];

	snprintfrr(text, sizeof(text),
		   "%s%s, live %d, selected %d, slot %u, to zebra %u, to bgpd %u, zebra %d row %d, %s",
		   bind_names[j->state.bind], j->state.dropped ? " dropped" : "", j->live,
		   j->selected, j->slot, j->tell, j->say, j->vni, j->row, event);
	return text;
}

/* One input of the step with its actions: false where a stream has no room for them. */
static bool joined_input(struct joined *j, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(j->state, input);

	if (out.refused)
		return false;
	j->state = out.next;
	if (input == BGP_EVPN_BD_IN_NEW_INCARNATION) {
		/* the VNI ended with its table, its selection and its places in the queue */
		j->live = false;
		j->selected = MAC_NONE;
		j->slot = SLOT_EMPTY;
	}
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
			j->live = true;
			break;
		case BGP_EVPN_BD_DO_REINSTALL:
			if (j->selected)
				j->slot = SLOT_INSTALL + j->selected - 1;
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			j->live = false;
			j->selected = MAC_NONE;
			j->slot = SLOT_EMPTY;
			break;
		case BGP_EVPN_BD_DO_RECALL:
			if (!tell(j, TELL_RECALL))
				return false;
			break;
		case BGP_EVPN_BD_DO_ASK:
		case BGP_EVPN_BD_DO_WANT:
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		case BGP_EVPN_BD_DO_FREE:
			break;
		}
	}
	return true;
}

/* bgpd selects mac for the address, MAC_NONE: no route is left. */
static bool joined_select(struct joined *j, enum mac mac)
{
	if (!j->live || j->selected == mac)
		return false;
	if (mac)
		j->slot = SLOT_INSTALL + mac - 1;
	else if (j->slot == SLOT_INSTALL + (unsigned int)j->selected - 1)
		j->slot = SLOT_INSTALL_DELETE + j->selected - 1;
	else
		j->slot = SLOT_DELETE + j->selected - 1;
	j->selected = mac;
	return true;
}

/* bgpd's queue runs. */
static bool joined_queue(struct joined *j)
{
	struct joined was = *j;
	unsigned int slot = j->slot;

	if (slot == SLOT_EMPTY)
		return false;
	j->slot = SLOT_EMPTY;
	if (slot >= SLOT_INSTALL_DELETE) {
		slot -= SLOT_INSTALL_DELETE;
		rule(JOINED_SILENT, j->live, joined_text(&was, "the queue"));
		return tell(j, TELL_INSTALL + slot) && tell(j, TELL_DELETE + slot);
	}
	if (slot >= SLOT_DELETE)
		return tell(j, TELL_DELETE + slot - SLOT_DELETE);
	rule(JOINED_SILENT, j->live, joined_text(&was, "the queue"));
	return tell(j, TELL_INSTALL + slot - SLOT_INSTALL);
}

/* A recall met zebra's row with A, with B, with nothing, and an install in the VNI made again. */
static bool recall_met[MACS], recall_met_new_vni;

/* zebra reads one message. */
static bool joined_zebra_reads(struct joined *j)
{
	unsigned int message;

	if (!j->tell)
		return false;
	message = stream_take(&j->tell, TELLS);
	if (!j->vni)
		return true;
	if (message == TELL_RECALL) {
		recall_met[j->row] = true;
		/* bgpd has still to read that the VNI ended and is there again */
		if (j->row && j->say == SAY_ADD)
			recall_met_new_vni = true;
		j->row = MAC_NONE;
	} else if (message >= TELL_DELETE) {
		/* a withdrawal names a MAC: of another one than the row's it changes nothing */
		if (j->row == message - TELL_DELETE + MAC_A)
			j->row = MAC_NONE;
	} else {
		j->row = message - TELL_INSTALL + MAC_A;
	}
	return true;
}

/* bgpd reads one message. */
static bool joined_bgpd_reads(struct joined *j)
{
	if (!j->say)
		return false;
	switch (stream_take(&j->say, SAYS)) {
	case SAY_DEL:
		return joined_input(j, BGP_EVPN_BD_IN_DEL);
	case SAY_ADD:
		return joined_input(j, BGP_EVPN_BD_IN_ADD_COMPATIBLE);
	case SAY_ADD_DOUBT:
		return joined_input(j, BGP_EVPN_BD_IN_ADD_DOUBT);
	case SAY_ADD_INCOMPATIBLE:
		return joined_input(j, BGP_EVPN_BD_IN_ADD_INCOMPATIBLE);
	default:
		return joined_input(j, BGP_EVPN_BD_IN_SYNC_COMPLETE);
	}
}

/* A new zebra has the VNI (say: its add) or not (0), and tells bgpd all there is. */
static bool joined_zebra_restarts(struct joined *j, unsigned int message)
{
	j->tell = 0;
	j->say = 0;
	j->vni = message;
	j->row = MAC_NONE;
	return joined_input(j, BGP_EVPN_BD_IN_ZEBRA_UP) && (!message || say(j, message)) &&
	       say(j, SAY_SYNC);
}

/* Event number event of j; false where it cannot come. */
static bool joined_event(struct joined *j, unsigned int event)
{
	switch (event) {
	case 0:
	case 1:
	case 2:
		return joined_select(j, event);
	case 3:
		return joined_queue(j);
	case 4:
		return joined_zebra_reads(j);
	case 5:
		return joined_bgpd_reads(j);
	case 6:
		/* zebra ends the VNI with its rows */
		if (!j->vni)
			return false;
		j->vni = false;
		j->row = MAC_NONE;
		return say(j, SAY_DEL);
	case 7:
	case 8:
		/* zebra makes the VNI, or says it again with another SVI */
		j->vni = true;
		return say(j, event == 7 ? SAY_ADD : SAY_ADD_INCOMPATIBLE);
	case 9:
	case 10:
	case 11:
		return joined_zebra_restarts(j, event == 9    ? 0
						: event == 10 ? SAY_ADD
							      : SAY_ADD_INCOMPATIBLE);
	case 12:
		return joined_input(j, BGP_EVPN_BD_IN_REVALIDATE_COMPATIBLE);
	case 13:
		return joined_input(j, BGP_EVPN_BD_IN_REVALIDATE_INCOMPATIBLE);
	case 14:
		return joined_input(j, BGP_EVPN_BD_IN_SENT);
	case 15:
		return joined_input(j, BGP_EVPN_BD_IN_NEW_INCARNATION);
	case 16:
		/* zebra says the VNI again, its SVI on the way */
		j->vni = true;
		return say(j, SAY_ADD_DOUBT);
	case 17:
		return joined_zebra_restarts(j, SAY_ADD_DOUBT);
	case 18:
		return joined_input(j, BGP_EVPN_BD_IN_REVALIDATE_DOUBT);
	case 19:
		return joined_input(j, BGP_EVPN_BD_IN_TIME_OVER);
	default:
		return joined_input(j, BGP_EVPN_BD_IN_RETIRE);
	}
}

#define JOINED_EVENTS 21

static void joined_walk(void)
{
	unsigned int *queue = calloc(JOINED_CODES, sizeof(*queue)), head = 0, tail = 0, code;
	bool *seen = calloc(JOINED_CODES, sizeof(*seen));
	struct joined from, to;

	assert(queue && seen);
	memset(&from, 0, sizeof(from));
	assert(joined_input(&from, BGP_EVPN_BD_IN_MADE));
	queue[tail++] = joined_encode(&from);
	seen[queue[0]] = true;
	while (head != tail) {
		joined_decode(queue[head++], &from);
		if (from.vni && !from.tell && !from.say && !from.slot) {
			if (!from.live)
				rule(JOINED_NONE, !from.row, joined_text(&from, "at rest"));
			else if (from.state.bind != BGP_EVPN_BD_STALE)
				rule(JOINED_SELECTION, from.row == from.selected,
				     joined_text(&from, "at rest"));
		}
		for (unsigned int event = 0; event < JOINED_EVENTS; event++) {
			to = from;
			if (!joined_event(&to, event))
				continue;
			code = joined_encode(&to);
			if (seen[code])
				continue;
			seen[code] = true;
			queue[tail++] = code;
		}
	}
	rule(JOINED_MET,
	     recall_met[MAC_NONE] && recall_met[MAC_A] && recall_met[MAC_B] && recall_met_new_vni,
	     "the recalls zebra read");
	printf("bd binding joined with one address: %u states\n", tail);
	free(queue);
	free(seen);
}

/*
 * The third walk: a tenant's VRF RED that goes and is made again, each time
 * under the other of two numbers, the SVI in it, which the kernel puts into
 * the default VRF then or an operator moves, and the device of the VNI;
 * zebra, which reads one change after the other and writes what it says of
 * each into one stream; bgpd, which reads one message, asks the judge and
 * makes the step; the time of a held binding in ticks; the connection, lost
 * and made; a start of bgpd. Every event in every state, breadth first to
 * the end. What has to be published is asked of the kernel, in the walk's
 * own words, never of the judge.
 */
enum place { SVI_NONE = 0, SVI_RED_A, SVI_RED_B, SVI_DEFAULT, SVI_BLUE, PLACES };

static const char *const place_names[PLACES] = {
	[SVI_NONE] = "none",	      [SVI_RED_A] = "in RED", [SVI_RED_B] = "in RED (2)",
	[SVI_DEFAULT] = "in default", [SVI_BLUE] = "in BLUE",
};

/* zebra's messages: an add with the SVI's place on top, the rest behind */
enum word {
	WORD_ADD = 1,
	WORD_RED_A = WORD_ADD + PLACES,
	WORD_RED_B,
	WORD_RED_GONE,
	WORD_DEL,
	WORD_SYNC
};
#define STREAM_MAX 5
/* the ticks a binding is held */
#define TICKS 2

struct whole {
	/* the kernel: RED is there, the number it has or had last, the SVI, the device */
	bool red;
	unsigned int number;
	enum place svi;
	bool device;
	/* zebra's messages bgpd has still to read, four bits each, the oldest lowest */
	unsigned int stream;
	bool connected;
	/* bgpd: the binding, the SVI of the last add read and the one published */
	struct bgp_evpn_bd_bind_state state;
	bool live;
	enum place seen, told;
	/* the VRF RED as zebra gave it; its name is known all the time, it is configured */
	bool has_red;
	unsigned int red_number;
	/* the ticks left of the timer, 0: it does not run, and how many the binding was held */
	unsigned int left, held;
};

/* one part of the wiring wrong, each found by the rule beside it */
enum fault {
	FAULT_NONE = 0,
	THERE_BY_NAME,
	DOUBT_IS_WRONG,
	DOUBT_IS_AWAY,
	DOUBT_STARTS_AGAIN,
	RED_END_UNASKED,
	RED_BACK_UNASKED,
	TIMER_OUTLIVES,
	HELD_UNTOLD,
	OVER_WITHOUT_ZEBRA,
	FAULTS,
};

static enum fault fault;

static const struct {
	const char *name;
	int rule;
} faults[FAULTS] = {
	[THERE_BY_NAME] = { "a VRF is there by its name", WHOLE_REST },
	[DOUBT_IS_WRONG] = { "a doubt is wrong", WHOLE_WORD },
	[DOUBT_IS_AWAY] = { "a doubt is a missing VRF", WHOLE_REST },
	[DOUBT_STARTS_AGAIN] = { "a second doubt starts the time again", WHOLE_TIME },
	[RED_END_UNASKED] = { "the end of the VRF asks nobody", WHOLE_REST },
	[RED_BACK_UNASKED] = { "the VRF made again asks nobody", WHOLE_REST },
	[TIMER_OUTLIVES] = { "the timer outlives the held binding", WHOLE_TIME },
	[HELD_UNTOLD] = { "a doubt is not told to the VNI", WHOLE_LINK },
	[OVER_WITHOUT_ZEBRA] = { "the time ends a publication without zebra", WHOLE_ALONE },
};

static unsigned long long whole_encode(const struct whole *w)
{
	/* no code is 0, the set's empty place */
	unsigned long long code = 1ULL << (4 * STREAM_MAX) | w->stream;

	code = code << 1 | w->red;
	code = code << 1 | w->number;
	code = code << 3 | w->svi;
	code = code << 1 | w->device;
	code = code << 1 | w->connected;
	code = code << 3 | w->state.bind;
	code = code << 1 | w->state.dropped;
	code = code << 1 | w->live;
	code = code << 3 | w->seen;
	code = code << 3 | w->told;
	code = code << 1 | w->has_red;
	code = code << 1 | w->red_number;
	code = code << 2 | w->left;
	return code << 2 | w->held;
}

static unsigned int take_bits(unsigned long long *code, unsigned int bits)
{
	unsigned int value = *code & ((1U << bits) - 1);

	*code >>= bits;
	return value;
}

static void whole_decode(unsigned long long code, struct whole *w)
{
	w->held = take_bits(&code, 2);
	w->left = take_bits(&code, 2);
	w->red_number = take_bits(&code, 1);
	w->has_red = take_bits(&code, 1);
	w->told = take_bits(&code, 3);
	w->seen = take_bits(&code, 3);
	w->live = take_bits(&code, 1);
	w->state.dropped = take_bits(&code, 1);
	w->state.bind = take_bits(&code, 3);
	w->connected = take_bits(&code, 1);
	w->device = take_bits(&code, 1);
	w->svi = take_bits(&code, 3);
	w->number = take_bits(&code, 1);
	w->red = take_bits(&code, 1);
	w->stream = take_bits(&code, 4 * STREAM_MAX);
}

static const char *whole_text(const struct whole *w, const char *event)
{
	static char text[400];

	snprintfrr(text, sizeof(text),
		   "%s, RED %d.%u, SVI %s, device %d, stream %x, connected %d, binding %s%s, live %d, seen %s, told %s, has RED %d.%u, left %u, held %u",
		   event, w->red, w->number, place_names[w->svi], w->device, w->stream,
		   w->connected, bind_names[w->state.bind], w->state.dropped ? " dropped" : "",
		   w->live, place_names[w->seen], place_names[w->told], w->has_red, w->red_number,
		   w->left, w->held);
	return text;
}

/* zebra writes one message, without a connection none: false where the stream is full. */
static bool whole_say(struct whole *w, unsigned int word)
{
	unsigned int k = 0;

	if (!w->connected)
		return true;
	while (w->stream >> (4 * k))
		k++;
	if (k == STREAM_MAX)
		return false;
	w->stream |= word << (4 * k);
	return true;
}

/* zebra says the VNI with its SVI where that is now, without the device nothing. */
static bool whole_say_vni(struct whole *w)
{
	return !w->device || whole_say(w, WORD_ADD + w->svi);
}

/* The SVI is in RED as zebra gave it. */
static bool whole_in_red(const struct whole *w, enum place svi)
{
	return w->has_red && svi == SVI_RED_A + w->red_number;
}

static enum bgp_evpn_bd_svi whole_judge(const struct whole *w)
{
	static const vrf_id_t numbers[PLACES] = {
		[SVI_NONE] = VRF_DEFAULT,    [SVI_RED_A] = 10, [SVI_RED_B] = 13,
		[SVI_DEFAULT] = VRF_DEFAULT, [SVI_BLUE] = 11,
	};
	struct bgp_evpn_bd_svi_in in = {
		.svi = w->seen != SVI_NONE,
		.vrf_id = numbers[w->seen],
		.vrf = w->seen == SVI_BLUE	  ? "BLUE"
		       : whole_in_red(w, w->seen) ? "RED"
		       : numbers[w->seen]	  ? NULL
						  : "default",
		.own = "RED",
		.own_there = w->has_red || fault == THERE_BY_NAME,
	};
	enum bgp_evpn_bd_svi svi = bgp_evpn_bd_svi_judge(&in);

	if (svi == BGP_EVPN_BD_SVI_DOUBT && fault == DOUBT_IS_WRONG)
		return BGP_EVPN_BD_SVI_WRONG;
	if (svi == BGP_EVPN_BD_SVI_DOUBT && fault == DOUBT_IS_AWAY)
		return BGP_EVPN_BD_SVI_AWAY;
	return svi;
}

/* The value stored: its timer. */
static void whole_store(struct whole *w, struct bgp_evpn_bd_bind_state next)
{
	switch (bgp_evpn_bd_bind_time(w->state.bind, next.bind)) {
	case BGP_EVPN_BD_TIME_KEEP:
		if (fault == DOUBT_STARTS_AGAIN && next.bind == BGP_EVPN_BD_HELD)
			w->left = TICKS;
		break;
	case BGP_EVPN_BD_TIME_START:
		w->left = TICKS;
		break;
	case BGP_EVPN_BD_TIME_STOP:
		if (fault != TIMER_OUTLIVES)
			w->left = 0;
		break;
	}
	if (next.bind != BGP_EVPN_BD_HELD)
		w->held = 0;
	w->state = next;
}

/* One input with its actions: false where zebra's answer finds no room. */
static bool whole_input(struct whole *w, enum bgp_evpn_bd_bind_input input)
{
	struct bgp_evpn_bd_bind_out out = bgp_evpn_bd_bind_step(w->state, input);

	assert(!out.refused);
	whole_store(w, out.next);
	for (int k = 0; k < out.n; k++) {
		switch (out.actions[k]) {
		case BGP_EVPN_BD_DO_PUBLISH:
			w->live = true;
			if (fault != HELD_UNTOLD || w->state.bind != BGP_EVPN_BD_HELD)
				w->told = w->seen;
			break;
		case BGP_EVPN_BD_DO_UNPUBLISH:
			w->live = false;
			w->told = SVI_NONE;
			break;
		case BGP_EVPN_BD_DO_ASK:
		case BGP_EVPN_BD_DO_WANT:
			if (!w->connected)
				break;
			whole_store(w, bgp_evpn_bd_bind_step(w->state, BGP_EVPN_BD_IN_SENT).next);
			if (!whole_say_vni(w))
				return false;
			break;
		case BGP_EVPN_BD_DO_REINSTALL:
		case BGP_EVPN_BD_DO_RECALL:
		case BGP_EVPN_BD_DO_SWEEP_COMPLETE:
		case BGP_EVPN_BD_DO_SWEEP_INCOMPLETE:
		case BGP_EVPN_BD_DO_FREE:
			break;
		}
	}
	return true;
}

/* The last add looked at again, where the binding holds one. */
static bool whole_look(struct whole *w)
{
	return whole_input(w, bgp_evpn_bd_svi_input(whole_judge(w), false));
}

/* bgpd's connection is made: the full replay is asked, zebra says all there is. */
static bool whole_connect(struct whole *w)
{
	w->connected = true;
	w->stream = 0;
	whole_store(w, bgp_evpn_bd_bind_step(w->state, BGP_EVPN_BD_IN_COVERED).next);
	return (!w->red || whole_say(w, WORD_RED_A + w->number)) && whole_say_vni(w) &&
	       whole_say(w, WORD_SYNC);
}

static bool whole_bgpd_starts(struct whole *w)
{
	w->state = (struct bgp_evpn_bd_bind_state){};
	w->live = false;
	w->seen = w->told = SVI_NONE;
	w->has_red = false;
	w->red_number = 0;
	w->left = w->held = 0;
	w->connected = false;
	return whole_input(w, BGP_EVPN_BD_IN_MADE) && whole_connect(w);
}

/* bgpd reads word. */
static bool whole_read(struct whole *w, unsigned int word)
{
	switch (word) {
	case WORD_RED_A:
	case WORD_RED_B:
		/* bgpd does not live with a VRF under another number: it starts anew */
		if (w->has_red && w->red_number != word - WORD_RED_A)
			return whole_bgpd_starts(w);
		w->has_red = true;
		w->red_number = word - WORD_RED_A;
		return fault == RED_BACK_UNASKED || whole_look(w);
	case WORD_RED_GONE:
		w->has_red = false;
		w->red_number = 0;
		return fault == RED_END_UNASKED || whole_look(w);
	case WORD_DEL:
		return whole_input(w, BGP_EVPN_BD_IN_DEL);
	case WORD_SYNC:
		return whole_input(w, BGP_EVPN_BD_IN_SYNC_COMPLETE);
	default:
		w->seen = word - WORD_ADD;
		return whole_input(w, bgp_evpn_bd_svi_input(whole_judge(w), true));
	}
}

enum whole_event {
	/* the kernel takes the SVI out of RED in front of its end, or behind it */
	RED_ENDS = 0,
	RED_ENDS_FIRST,
	RED_MADE,
	/* the SVI goes, or is put into RED, the default VRF, BLUE */
	SVI_ENDS,
	SVI_TO_RED,
	SVI_TO_DEFAULT,
	SVI_TO_BLUE,
	DEVICE,
	READ,
	COMMIT,
	TICK,
	LOST,
	MADE,
	BGPD_STARTS,
	WHOLE_EVENTS,
};

static const char *const event_names[WHOLE_EVENTS] = {
	[RED_ENDS] = "RED ends",
	[RED_ENDS_FIRST] = "RED ends before its SVI is out",
	[RED_MADE] = "RED made",
	[SVI_ENDS] = "the SVI ends",
	[SVI_TO_RED] = "the SVI into RED",
	[SVI_TO_DEFAULT] = "the SVI into default",
	[SVI_TO_BLUE] = "the SVI into BLUE",
	[DEVICE] = "the device",
	[READ] = "bgpd reads",
	[COMMIT] = "a commit",
	[TICK] = "a tick",
	[LOST] = "the connection lost",
	[MADE] = "the connection made",
	[BGPD_STARTS] = "bgpd starts",
};

static bool whole_move(struct whole *w, enum place svi)
{
	if (w->svi == svi)
		return false;
	w->svi = svi;
	return whole_say_vni(w);
}

/* event of w, word: the message a read takes; false where it cannot come. */
static bool whole_do(struct whole *w, enum whole_event event, unsigned int word)
{
	bool in_red = w->svi == SVI_RED_A || w->svi == SVI_RED_B;

	switch (event) {
	case RED_ENDS:
	case RED_ENDS_FIRST:
		if (!w->red || (event == RED_ENDS_FIRST && !in_red))
			return false;
		w->red = false;
		if (event == RED_ENDS_FIRST)
			return whole_say(w, WORD_RED_GONE) && whole_move(w, SVI_DEFAULT);
		/* as the kernel does it: out, down, up */
		if (in_red && !(whole_move(w, SVI_DEFAULT) && whole_move(w, SVI_NONE) &&
				whole_move(w, SVI_DEFAULT)))
			return false;
		return whole_say(w, WORD_RED_GONE);
	case RED_MADE:
		if (w->red)
			return false;
		w->red = true;
		w->number = !w->number;
		return whole_say(w, WORD_RED_A + w->number);
	case SVI_ENDS:
		return whole_move(w, SVI_NONE);
	case SVI_TO_RED:
		return w->red && whole_move(w, SVI_RED_A + w->number);
	case SVI_TO_DEFAULT:
		return whole_move(w, SVI_DEFAULT);
	case SVI_TO_BLUE:
		return whole_move(w, SVI_BLUE);
	case DEVICE:
		w->device = !w->device;
		return w->device ? whole_say_vni(w) : whole_say(w, WORD_DEL);
	case READ:
		if (!word)
			return false;
		w->stream >>= 4;
		return whole_read(w, word);
	case COMMIT:
		return whole_look(w);
	case TICK:
		if (!w->left && w->state.bind != BGP_EVPN_BD_HELD)
			return false;
		if (w->state.bind == BGP_EVPN_BD_HELD && w->held < TICKS)
			w->held++;
		if (!w->left || --w->left)
			return true;
		return (!w->connected && fault != OVER_WITHOUT_ZEBRA) ||
		       whole_input(w, BGP_EVPN_BD_IN_TIME_OVER);
	case LOST:
		if (!w->connected)
			return false;
		w->connected = false;
		w->stream = 0;
		return true;
	case MADE:
		return !w->connected && whole_input(w, BGP_EVPN_BD_IN_ZEBRA_UP) && whole_connect(w);
	case BGPD_STARTS:
		return whole_bgpd_starts(w);
	case WHOLE_EVENTS:
		break;
	}
	return false;
}

/* The link of the VNI to RED's instance, by its own decision. */
static bool whole_linked(const struct whole *w)
{
	struct bgp *instance = (struct bgp *)w;
	struct bgp_evpn_bd_link_in in = {
		.bind = w->state.bind,
		.tenant = "RED",
		.ipvrf_tenant = "RED",
		.l3vni = 4000,
		.instance = instance,
		.instance_l3vni = 4000,
		.routed = whole_in_red(w, w->told),
		.linked = instance,
	};

	return bgp_evpn_bd_link_decide(&in) == BGP_EVPN_BD_LINK_OK;
}

/* Rule r of w, which event made. */
static void whole_rule(int r, bool ok, enum whole_event event, const struct whole *w)
{
	if (!ok)
		rule(r, false, whole_text(w, event_names[event]));
}

/* The rules of w, which event (a read of word) made from was. */
static void whole_check(const struct whole *was, enum whole_event event, unsigned int word,
			const struct whole *w)
{
	bool held = w->state.bind == BGP_EVPN_BD_HELD, anew, in_red;

	whole_rule(WHOLE_TIME, !w->left || held, event, w);
	whole_rule(WHOLE_TIME, !held || !w->connected || (w->left && w->held < TICKS), event, w);

	/* a new bgpd has published nothing yet, by its start or by a message that ends it */
	anew = event == BGPD_STARTS ||
	       (event == READ && (word == WORD_RED_A || word == WORD_RED_B) && was->has_red &&
		was->red_number != word - WORD_RED_A);
	if (was->live && !w->live && !anew && event != TICK)
		whole_rule(WHOLE_WORD,
			   event == READ && (word == WORD_ADD + SVI_BLUE || word == WORD_DEL ||
					     word == WORD_SYNC),
			   event, w);
	if (event == READ && word == WORD_ADD + SVI_BLUE)
		whole_rule(WHOLE_WORD, !w->live, event, w);
	if (!was->connected && !w->connected)
		whole_rule(WHOLE_ALONE, w->live == was->live, event, w);
	/* a stale one keeps the link it had */
	if (w->state.bind != BGP_EVPN_BD_STALE)
		whole_rule(WHOLE_LINK, !whole_linked(w) || whole_in_red(w, w->seen), event, w);

	/* RED went while nobody told bgpd: it keeps the VRF, a limit of the inventory */
	if (w->stream || !w->connected || (w->has_red && !w->red))
		return;
	in_red = w->svi == SVI_RED_A || w->svi == SVI_RED_B;
	whole_rule(WHOLE_LINK, whole_linked(w) == (w->device && in_red), event, w);
	if (held)
		whole_rule(WHOLE_REST, w->device && w->svi == SVI_DEFAULT && w->red, event, w);
	else
		whole_rule(WHOLE_REST,
			   w->live == (w->device && (w->svi == SVI_NONE || in_red ||
						     (w->svi == SVI_DEFAULT && !w->red))),
			   event, w);
}

/* A set of codes, open addressing. */
#define WHOLE_SLOTS (1U << 22)

static bool whole_new(unsigned long long *set, unsigned long long code)
{
	unsigned int k = (code * 0x9e3779b97f4a7c15ULL) >> 42;

	while (set[k] && set[k] != code)
		k = (k + 1) % WHOLE_SLOTS;
	if (set[k])
		return false;
	set[k] = code;
	return true;
}

/* Every state and every event in it; with a fault up to the first break of its rule. */
static unsigned int whole_walk(void)
{
	unsigned long long *set = calloc(WHOLE_SLOTS, sizeof(*set));
	unsigned long long *queue = calloc(WHOLE_SLOTS / 2, sizeof(*queue));
	unsigned int head = 0, tail = 0, word;
	bool held = false, over = false, alone = false;
	struct whole from = {}, to;

	assert(set && queue);
	/* RED is there with the SVI in it, bgpd starts */
	from.red = true;
	from.svi = SVI_RED_A;
	from.device = true;
	assert(whole_bgpd_starts(&from));
	queue[tail++] = whole_encode(&from);
	whole_new(set, queue[0]);
	while (head != tail && !(fault && broken[faults[fault].rule])) {
		whole_decode(queue[head++], &from);
		word = from.stream & 0xf;
		for (unsigned int event = 0; event < WHOLE_EVENTS; event++) {
			to = from;
			if (!whole_do(&to, event, word))
				continue;
			whole_check(&from, event, word, &to);
			held |= to.state.bind == BGP_EVPN_BD_HELD;
			over |= event == TICK && from.live && !to.live;
			alone |= event == TICK && !from.connected && from.left == 1;
			if (!whole_new(set, whole_encode(&to)))
				continue;
			assert(tail < WHOLE_SLOTS / 2);
			queue[tail++] = whole_encode(&to);
		}
	}
	if (!fault)
		rule(WHOLE_MET, held && over && alone, "the states reached");
	free(queue);
	free(set);
	return tail;
}

/* The walk with one fault at a time: whether its own rule finds it. */
static int whole_faults(void)
{
	int failed = 0;

	for (fault = FAULT_NONE + 1; fault < FAULTS; fault++) {
		memset(broken, 0, sizeof(broken));
		whole_walk();
		printf("bd binding, fault found: %s: %s\n", faults[fault].name,
		       broken[faults[fault].rule] ? "OK" : "failed");
		failed |= !broken[faults[fault].rule];
	}
	return failed;
}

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
	joined_walk();
	judge_walk();
	printf("bd binding, the whole: %u states\n", whole_walk());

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
	return failed | whole_faults();
}
