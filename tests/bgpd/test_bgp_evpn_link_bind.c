// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * Every state of an IP-VRF's binding to zebra that
 * bgp_evpn_link_bind_step() reaches from the zero value, beside a model
 * of what bgpd holds: of the IP-VRF whether zebra's add is bound and
 * whether zebra answered without it, of the tenant instance whether it
 * holds the L3VNI and whether it is marked for the echo. The model moves
 * by the handlers of bgpd's events (add, delete, commit, connect, echo,
 * the end of a replay, a VRF away, an end), written out below without the
 * step's table, and records the calls and debug lines each makes.
 *
 * An entry is an event followed by the outcome of its add or delete.
 * Breadth first, every entry in every pair of state and model, each pair
 * once, an outcome both ways: an add and a delete fail before they write
 * anything. Two deletes cannot fail and are not branched: the echo's (it
 * runs on the EVPN instance the delete needs) and the end's (it runs
 * before the EVPN instance goes). After an end the IP-VRF is made again
 * over the same instance. Then every two entries in a row from every pair.
 *
 * The model takes every call to reach the instance the IP-VRF is
 * published in, and every instance to be marked at zebra's connect.
 */

#include <zebra.h>

#include "printfrr.h"

#include "bgpd/bgp_evpn_link_bind.h"

#define BINDS  (BGP_EVPN_LINK_ENDED + 1)
#define INPUTS BGP_EVPN_LINK_INPUTS
/* the inputs that are events, the outcomes come after them */
#define EVENTS BGP_EVPN_LINK_IN_PUBLISHED

/* What bgpd holds of an IP-VRF and of its tenant instance. */
struct model {
	/* the IP-VRF is there, zebra's add of it holds, zebra answered without it */
	bool made;
	bool bound;
	bool absent;
	/* the instance holds the L3VNI, the instance is marked for the echo */
	bool live;
	bool mark;
};

struct node {
	struct bgp_evpn_link_bind_state state;
	struct model model;
};

/* The calls and debug lines of one event, as letters (letter()). */
struct calls {
	char text[8];
	int n;
};

static const char *const bind_names[BINDS] = {
	[BGP_EVPN_LINK_UNMADE] = "unmade",   [BGP_EVPN_LINK_ABSENT] = "absent",
	[BGP_EVPN_LINK_HELD] = "held",	     [BGP_EVPN_LINK_PRESENT] = "present",
	[BGP_EVPN_LINK_STALE] = "stale",     [BGP_EVPN_LINK_STALE_BOUND] = "stale_bound",
	[BGP_EVPN_LINK_UNBOUND] = "unbound", [BGP_EVPN_LINK_ENDED] = "ended",
};

static const char *const input_names[INPUTS] = {
	[BGP_EVPN_LINK_IN_MADE] = "made",
	[BGP_EVPN_LINK_IN_ADD_FIT] = "add(fit)",
	[BGP_EVPN_LINK_IN_ADD_UNFIT] = "add(unfit)",
	[BGP_EVPN_LINK_IN_DEL_FIT] = "del(fit)",
	[BGP_EVPN_LINK_IN_DEL_UNFIT] = "del(unfit)",
	[BGP_EVPN_LINK_IN_REVALIDATE_FIT] = "revalidate(fit)",
	[BGP_EVPN_LINK_IN_REVALIDATE_UNFIT] = "revalidate(unfit)",
	[BGP_EVPN_LINK_IN_ZEBRA_UP] = "zebra up",
	[BGP_EVPN_LINK_IN_SYNC] = "sync",
	[BGP_EVPN_LINK_IN_NONE] = "none",
	[BGP_EVPN_LINK_IN_AWAY] = "away",
	[BGP_EVPN_LINK_IN_NEW_INCARNATION] = "new incarnation",
	[BGP_EVPN_LINK_IN_RETIRE] = "retire",
	[BGP_EVPN_LINK_IN_PUBLISHED] = "published",
	[BGP_EVPN_LINK_IN_WITHDRAWN] = "withdrawn",
};

enum rule {
	VALUE,
	ACTIONS,
	ECHO,
	MISSING,
	PUBLICATION,
	CALLS,
	REFUSALS,
	TERMINAL,
	COMMUTES,
	REACHED,
	RULES,
};

static const char *const rules[RULES] = {
	[VALUE] =
		"the value is what bgpd holds: an observation where zebra's add is bound, a publication where the instance holds the L3VNI, an old one where it is marked, missing where zebra answered without it",
	[ACTIONS] = "the actions are the calls and the debug lines bgpd makes of the event",
	[ECHO] = "the echo, its withdrawal and the delete after it leave what the echo's walk leaves",
	[MISSING] =
		"missing stands only without an observation, set only by the end of a replay, cleared only by an add, zebra's connect and the end",
	[PUBLICATION] =
		"the publication changes only by an outcome, zebra's connect, the echo, a new instance and the end",
	[CALLS] =
		"a publish needs an observation, an unpublish a publication, a new instance and the end of a replay do neither",
	[REFUSALS] =
		"an input that cannot come is refused and changes nothing, every other is taken",
	[TERMINAL] = "nothing follows the end",
	[COMMUTES] =
		"a new instance found before or after zebra's connect or the end of a replay is the same",
	[REACHED] = "11 states are reached, 54 of their 165 inputs refused",
};

static unsigned long broken[RULES];
static char first_broken[RULES][200];

static void rule(enum rule r, bool ok, const char *what)
{
	if (ok)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}

static char letter(enum bgp_evpn_link_action action)
{
	switch (action) {
	case BGP_EVPN_LINK_DO_PUBLISH:
		return 'P';
	case BGP_EVPN_LINK_DO_UNPUBLISH:
		return 'U';
	case BGP_EVPN_LINK_DO_WANT:
		return 'W';
	case BGP_EVPN_LINK_DO_NO_DEVICE:
		return 'N';
	case BGP_EVPN_LINK_DO_GONE:
		return 'G';
	case BGP_EVPN_LINK_DO_FREE:
		return 'F';
	}
	return '?';
}

static void call(struct calls *calls, enum bgp_evpn_link_action action)
{
	assert(calls->n + 1 < (int)sizeof(calls->text));
	calls->text[calls->n++] = letter(action);
	calls->text[calls->n] = '\0';
}

/* The handlers of bgpd's events. ok: the add or the delete works. */

/* the add into the instance: it takes the L3VNI and the mark goes */
static void model_l3vni_add(struct model *m, struct calls *calls, bool ok)
{
	call(calls, BGP_EVPN_LINK_DO_PUBLISH);
	if (!ok)
		return;
	m->live = true;
	m->mark = false;
}

/* the delete from the instance: the mark stays */
static void model_l3vni_del(struct model *m, struct calls *calls, bool ok)
{
	call(calls, BGP_EVPN_LINK_DO_UNPUBLISH);
	if (ok)
		m->live = false;
}

static void model_made(struct model *m, struct calls *calls)
{
	m->made = true;
	m->bound = false;
	m->absent = false;
	call(calls, BGP_EVPN_LINK_DO_WANT);
}

static void model_zebra_add(struct model *m, struct calls *calls, bool fit, bool ok)
{
	m->bound = true;
	m->absent = false;
	if (fit)
		model_l3vni_add(m, calls, ok);
}

static void model_zebra_del(struct model *m, struct calls *calls, bool fit, bool ok)
{
	m->bound = false;
	if (fit && m->live)
		model_l3vni_del(m, calls, ok);
}

static void model_evaluate(struct model *m, struct calls *calls, bool fit, bool ok)
{
	if (m->live)
		return;
	if (m->bound && fit)
		model_l3vni_add(m, calls, ok);
	else if (!m->absent)
		call(calls, BGP_EVPN_LINK_DO_WANT);
}

static void model_zebra_connected(struct model *m)
{
	m->mark = true;
	m->bound = false;
	m->absent = false;
}

/* the echo's walk up to zebra's delete, which only a marked instance with an L3VNI gets */
static void model_echo(struct model *m, struct calls *calls, bool ok)
{
	if (!m->mark)
		return;
	m->mark = false;
	if (!m->live)
		return;
	call(calls, BGP_EVPN_LINK_DO_GONE);
	model_l3vni_del(m, calls, ok);
}

static void model_replay_ended(struct model *m, struct calls *calls)
{
	if (m->bound)
		return;
	m->absent = true;
	call(calls, BGP_EVPN_LINK_DO_NO_DEVICE);
}

static void model_away(struct model *m, struct calls *calls, bool ok)
{
	m->bound = false;
	if (m->live)
		model_l3vni_del(m, calls, ok);
}

/* a new instance holds no L3VNI and no mark */
static void model_new_instance(struct model *m)
{
	m->live = false;
	m->mark = false;
}

static void model_end(struct model *m, struct calls *calls, bool ok)
{
	if (m->live)
		model_l3vni_del(m, calls, ok);
	call(calls, BGP_EVPN_LINK_DO_FREE);
	m->made = false;
	m->bound = false;
	m->absent = false;
}

static void model_event(struct model *m, enum bgp_evpn_link_bind_input input, bool ok,
			struct calls *calls)
{
	switch (input) {
	case BGP_EVPN_LINK_IN_MADE:
		model_made(m, calls);
		break;
	case BGP_EVPN_LINK_IN_ADD_FIT:
	case BGP_EVPN_LINK_IN_ADD_UNFIT:
		model_zebra_add(m, calls, input == BGP_EVPN_LINK_IN_ADD_FIT, ok);
		break;
	case BGP_EVPN_LINK_IN_DEL_FIT:
	case BGP_EVPN_LINK_IN_DEL_UNFIT:
		model_zebra_del(m, calls, input == BGP_EVPN_LINK_IN_DEL_FIT, ok);
		break;
	case BGP_EVPN_LINK_IN_REVALIDATE_FIT:
	case BGP_EVPN_LINK_IN_REVALIDATE_UNFIT:
		model_evaluate(m, calls, input == BGP_EVPN_LINK_IN_REVALIDATE_FIT, ok);
		break;
	case BGP_EVPN_LINK_IN_ZEBRA_UP:
		model_zebra_connected(m);
		break;
	case BGP_EVPN_LINK_IN_SYNC:
		model_echo(m, calls, ok);
		break;
	case BGP_EVPN_LINK_IN_NONE:
		model_replay_ended(m, calls);
		break;
	case BGP_EVPN_LINK_IN_AWAY:
		model_away(m, calls, ok);
		break;
	case BGP_EVPN_LINK_IN_NEW_INCARNATION:
		model_new_instance(m);
		break;
	case BGP_EVPN_LINK_IN_RETIRE:
		model_end(m, calls, ok);
		break;
	case BGP_EVPN_LINK_IN_PUBLISHED:
	case BGP_EVPN_LINK_IN_WITHDRAWN:
		break;
	}
}

/* The value read as its parts. */

static bool observed(enum bgp_evpn_link_bind bind)
{
	return bind == BGP_EVPN_LINK_HELD || bind == BGP_EVPN_LINK_PRESENT ||
	       bind == BGP_EVPN_LINK_STALE_BOUND;
}

/* the publication: n none, y yes, o old */
static char publication(enum bgp_evpn_link_bind bind)
{
	switch (bind) {
	case BGP_EVPN_LINK_PRESENT:
	case BGP_EVPN_LINK_UNBOUND:
		return 'y';
	case BGP_EVPN_LINK_STALE:
	case BGP_EVPN_LINK_STALE_BOUND:
		return 'o';
	case BGP_EVPN_LINK_UNMADE:
	case BGP_EVPN_LINK_ABSENT:
	case BGP_EVPN_LINK_HELD:
	case BGP_EVPN_LINK_ENDED:
		break;
	}
	return 'n';
}

static bool value_is(struct bgp_evpn_link_bind_state s, const struct model *m)
{
	char live = m->mark ? 'o' : 'y';

	if (!m->made)
		return (s.bind == BGP_EVPN_LINK_UNMADE || s.bind == BGP_EVPN_LINK_ENDED) &&
		       !s.missing && !m->live;
	return s.bind != BGP_EVPN_LINK_UNMADE && s.bind != BGP_EVPN_LINK_ENDED &&
	       observed(s.bind) == m->bound && s.missing == m->absent &&
	       publication(s.bind) == (m->live ? live : 'n') &&
	       bgp_evpn_link_bind_observed(s.bind) == m->bound;
}

static bool refusal(struct bgp_evpn_link_bind_state s, enum bgp_evpn_link_bind_input input)
{
	switch (s.bind) {
	case BGP_EVPN_LINK_UNMADE:
		return input != BGP_EVPN_LINK_IN_MADE;
	case BGP_EVPN_LINK_ENDED:
		return true;
	case BGP_EVPN_LINK_ABSENT:
		return input == BGP_EVPN_LINK_IN_MADE ||
		       input == BGP_EVPN_LINK_IN_REVALIDATE_FIT ||
		       input == BGP_EVPN_LINK_IN_PUBLISHED || input == BGP_EVPN_LINK_IN_WITHDRAWN;
	case BGP_EVPN_LINK_HELD:
	case BGP_EVPN_LINK_STALE_BOUND:
		return input == BGP_EVPN_LINK_IN_MADE || input == BGP_EVPN_LINK_IN_WITHDRAWN;
	case BGP_EVPN_LINK_PRESENT:
		return input == BGP_EVPN_LINK_IN_MADE;
	case BGP_EVPN_LINK_STALE:
	case BGP_EVPN_LINK_UNBOUND:
		return input == BGP_EVPN_LINK_IN_MADE ||
		       input == BGP_EVPN_LINK_IN_REVALIDATE_FIT ||
		       input == BGP_EVPN_LINK_IN_PUBLISHED;
	}
	return true;
}

/* The publication after input where s had pub. */
static char publication_after(enum bgp_evpn_link_bind_input input, char pub)
{
	switch (input) {
	case BGP_EVPN_LINK_IN_PUBLISHED:
		return 'y';
	case BGP_EVPN_LINK_IN_WITHDRAWN:
	case BGP_EVPN_LINK_IN_NEW_INCARNATION:
	case BGP_EVPN_LINK_IN_RETIRE:
		return 'n';
	case BGP_EVPN_LINK_IN_ZEBRA_UP:
		return pub == 'n' ? 'n' : 'o';
	case BGP_EVPN_LINK_IN_SYNC:
		return pub == 'o' ? 'y' : pub;
	case BGP_EVPN_LINK_IN_MADE:
	case BGP_EVPN_LINK_IN_ADD_FIT:
	case BGP_EVPN_LINK_IN_ADD_UNFIT:
	case BGP_EVPN_LINK_IN_DEL_FIT:
	case BGP_EVPN_LINK_IN_DEL_UNFIT:
	case BGP_EVPN_LINK_IN_REVALIDATE_FIT:
	case BGP_EVPN_LINK_IN_REVALIDATE_UNFIT:
	case BGP_EVPN_LINK_IN_NONE:
	case BGP_EVPN_LINK_IN_AWAY:
		break;
	}
	return pub;
}

static bool has(const struct bgp_evpn_link_bind_out *out, enum bgp_evpn_link_action action)
{
	for (int k = 0; k < out->n; k++)
		if (out->actions[k] == action)
			return true;
	return false;
}

/* The step of s at input, with the rules a step alone keeps. */
static struct bgp_evpn_link_bind_out step(struct bgp_evpn_link_bind_state s,
					  enum bgp_evpn_link_bind_input input, const char *what)
{
	struct bgp_evpn_link_bind_out out = bgp_evpn_link_bind_step(s, input);
	struct bgp_evpn_link_bind_state n = out.next;
	bool publish = has(&out, BGP_EVPN_LINK_DO_PUBLISH);
	bool unpublish = has(&out, BGP_EVPN_LINK_DO_UNPUBLISH);
	bool sets, clears;

	if (refusal(s, input)) {
		bool nothing = out.refused && out.n == 0 && n.bind == s.bind &&
			       n.missing == s.missing;

		rule(REFUSALS, nothing, what);
		if (s.bind == BGP_EVPN_LINK_ENDED)
			rule(TERMINAL, nothing, what);
		return out;
	}
	rule(REFUSALS, !out.refused, what);

	sets = input == BGP_EVPN_LINK_IN_NONE && !observed(s.bind);
	clears = input == BGP_EVPN_LINK_IN_ADD_FIT || input == BGP_EVPN_LINK_IN_ADD_UNFIT ||
		 input == BGP_EVPN_LINK_IN_ZEBRA_UP || input == BGP_EVPN_LINK_IN_RETIRE;
	rule(MISSING, n.missing == (sets || (s.missing && !clears)), what);
	rule(MISSING,
	     !n.missing || (!observed(n.bind) && n.bind != BGP_EVPN_LINK_UNMADE &&
			    n.bind != BGP_EVPN_LINK_ENDED),
	     what);

	rule(PUBLICATION, publication(n.bind) == publication_after(input, publication(s.bind)),
	     what);

	rule(CALLS, !publish || observed(n.bind), what);
	rule(CALLS, !unpublish || publication(s.bind) != 'n', what);
	if (input == BGP_EVPN_LINK_IN_NEW_INCARNATION || input == BGP_EVPN_LINK_IN_NONE)
		rule(CALLS, !publish && !unpublish, what);

	rule(TERMINAL, (n.bind == BGP_EVPN_LINK_ENDED) == (input == BGP_EVPN_LINK_IN_RETIRE), what);
	for (int k = 0; k < out.n; k++)
		if (out.actions[k] == BGP_EVPN_LINK_DO_FREE)
			rule(TERMINAL, input == BGP_EVPN_LINK_IN_RETIRE && k == out.n - 1, what);
	return out;
}

static void describe(char *what, size_t size, const struct node *node,
		     enum bgp_evpn_link_bind_input input, bool ok)
{
	const struct model *m = &node->model;

	snprintfrr(what, size, "%s%s (bound %d, absent %d, live %d, mark %d), %s%s",
		   bind_names[node->state.bind], node->state.missing ? " missing" : "", m->bound,
		   m->absent, m->live, m->mark, input_names[input], ok ? "" : ", its call failed");
}

/*
 * One entry from from: the event, then the outcome of its call where ok.
 * Whether it had a call that can fail.
 */
static bool enter(const struct node *from, enum bgp_evpn_link_bind_input event, bool ok,
		  struct node *to)
{
	struct bgp_evpn_link_bind_out out, after;
	struct calls calls = {}, got = {};
	bool fails = false;
	char what[200];

	describe(what, sizeof(what), from, event, ok);
	*to = *from;
	out = step(from->state, event, what);
	if (out.refused)
		return false;
	model_event(&to->model, event, ok, &calls);
	to->state = out.next;
	for (int k = 0; k < out.n; k++) {
		bool publish = out.actions[k] == BGP_EVPN_LINK_DO_PUBLISH;

		call(&got, out.actions[k]);
		if (!publish && out.actions[k] != BGP_EVPN_LINK_DO_UNPUBLISH)
			continue;
		if (event == BGP_EVPN_LINK_IN_RETIRE)
			continue;
		fails = event != BGP_EVPN_LINK_IN_SYNC;
		if (!ok)
			continue;
		after = step(to->state,
			     publish ? BGP_EVPN_LINK_IN_PUBLISHED : BGP_EVPN_LINK_IN_WITHDRAWN,
			     what);
		rule(REFUSALS, !after.refused, what);
		rule(ACTIONS, after.n == 0, what);
		to->state = after.next;
	}
	rule(ACTIONS, !strcmp(got.text, calls.text), what);
	rule(VALUE, value_is(to->state, &to->model), what);
	return fails;
}

/* The IP-VRF made again over the instance the ended one leaves. */
static void replace(const struct node *from, struct node *to)
{
	struct node zero = { .model = from->model };

	enter(&zero, BGP_EVPN_LINK_IN_MADE, true, to);
}

/*
 * The whole echo of a value it finds old: the echo, its withdrawal, then
 * zebra's delete of the L3VNI, against the walk of the echo, whose delete
 * ends the binding and takes the L3VNI from the instance.
 */
static void echo(const struct node *from)
{
	struct model walk = from->model;
	struct calls calls = {};
	struct node mid, to;
	char what[200];

	if (publication(from->state.bind) != 'o')
		return;
	describe(what, sizeof(what), from, BGP_EVPN_LINK_IN_SYNC, true);
	walk.mark = false;
	call(&calls, BGP_EVPN_LINK_DO_GONE);
	model_zebra_del(&walk, &calls, true, true);

	rule(ECHO, bgp_evpn_link_bind_step(from->state, BGP_EVPN_LINK_IN_SYNC).n == calls.n, what);
	enter(from, BGP_EVPN_LINK_IN_SYNC, true, &mid);
	rule(ECHO, bgp_evpn_link_bind_step(mid.state, BGP_EVPN_LINK_IN_DEL_FIT).n == 0, what);
	enter(&mid, BGP_EVPN_LINK_IN_DEL_FIT, true, &to);
	rule(ECHO, value_is(to.state, &walk) && to.state.bind == BGP_EVPN_LINK_ABSENT, what);
}

/* first and second in either order from s: the same value, the same actions. */
static void commutes(struct bgp_evpn_link_bind_state s, enum bgp_evpn_link_bind_input other,
		     const char *what)
{
	const enum bgp_evpn_link_bind_input made_again = BGP_EVPN_LINK_IN_NEW_INCARNATION;
	enum bgp_evpn_link_bind_input order[2][2] = { { made_again, other },
						      { other, made_again } };
	struct bgp_evpn_link_bind_state end[2];
	struct calls calls[2] = {};

	for (int o = 0; o < 2; o++) {
		end[o] = s;
		for (int i = 0; i < 2; i++) {
			struct bgp_evpn_link_bind_out out = bgp_evpn_link_bind_step(end[o],
										    order[o][i]);

			for (int k = 0; k < out.n; k++)
				call(&calls[o], out.actions[k]);
			end[o] = out.next;
		}
	}
	rule(COMMUTES,
	     end[0].bind == end[1].bind && end[0].missing == end[1].missing &&
		     !strcmp(calls[0].text, calls[1].text),
	     what);
}

static unsigned int encode(const struct node *node)
{
	const struct model *m = &node->model;

	const bool bits[] = {
		node->state.missing, m->made, m->bound, m->absent, m->live, m->mark,
	};
	unsigned int code = node->state.bind;

	for (unsigned int i = 0; i < array_size(bits); i++)
		code = code * 2 + bits[i];
	return code;
}

#define CODES (BINDS * 64)

static struct node queue[CODES];
static bool seen[CODES];
static unsigned int tail;

static void push(const struct node *node)
{
	if (seen[encode(node)])
		return;
	seen[encode(node)] = true;
	assert(tail < array_size(queue));
	queue[tail++] = *node;
}

/* Every entry from node: to next each result. */
static unsigned long entries(const struct node *node, void (*next)(const struct node *))
{
	unsigned long n = 0;
	struct node to;
	bool fails;

	for (unsigned int i = 0; i < EVENTS; i++) {
		fails = enter(node, i, true, &to);
		next(&to);
		n++;
		if (!fails)
			continue;
		enter(node, i, false, &to);
		next(&to);
		n++;
	}
	if (node->state.bind == BGP_EVPN_LINK_ENDED) {
		replace(node, &to);
		next(&to);
		n++;
	}
	return n;
}

static unsigned long pairs;

static void drop(const struct node *node)
{
}

static void second(const struct node *node)
{
	pairs += entries(node, drop);
}

int main(int argc, char **argv)
{
	struct node zero = {};
	bool reached[BINDS][2] = {};
	unsigned int states = 0, cells = 0, refused = 0, head, b, i;
	unsigned long steps = 0;
	char what[200];
	int failed = 0;

	/* no IP-VRF, the instance without or with the mark of zebra's connect */
	push(&zero);
	zero.model.mark = true;
	push(&zero);
	for (head = 0; head < tail; head++) {
		struct node from = queue[head];

		reached[from.state.bind][from.state.missing] = true;
		steps += entries(&from, push);
		echo(&from);
	}
	for (head = 0; head < tail; head++)
		entries(&queue[head], second);

	/* every state reached against every input, the outcomes too */
	for (b = 0; b < BINDS * 2; b++) {
		struct node node = { .state = { .bind = b / 2, .missing = b % 2 } };

		if (!reached[b / 2][b % 2])
			continue;
		states++;
		for (i = 0; i < INPUTS; i++) {
			describe(what, sizeof(what), &node, i, true);
			cells++;
			refused += step(node.state, i, what).refused;
		}
		describe(what, sizeof(what), &node, BGP_EVPN_LINK_IN_ZEBRA_UP, true);
		commutes(node.state, BGP_EVPN_LINK_IN_ZEBRA_UP, what);
		describe(what, sizeof(what), &node, BGP_EVPN_LINK_IN_NONE, true);
		commutes(node.state, BGP_EVPN_LINK_IN_NONE, what);
	}
	snprintfrr(what, sizeof(what), "%u states, %u inputs, %u refused", states, cells, refused);
	rule(REACHED, states == 11 && cells == 165 && refused == 54, what);

	printf("link binding: %s, %u pairs of state and model, %lu entries, %lu pairs of entries\n",
	       what, tail, steps, pairs);
	for (i = 0; i < RULES; i++) {
		if (!broken[i]) {
			printf("link binding, %s: OK\n", rules[i]);
			continue;
		}
		printf("link binding, %s: failed %lu times, first at: %s\n", rules[i], broken[i],
		       first_broken[i]);
		failed = 1;
	}
	return failed;
}
