// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra holds of a remote VTEP of an Ethernet segment by what the sessions
 * of bgpd said (zebra/zebra_evpn_es_vtep_said.h).
 *
 * A few orders of words with their results written by hand. Then every order of
 * five events, against a rule that looks at the whole order from its end: a fact
 * is there by the last word that gave it, unless a later word of that word's own
 * session does not have it, or a sweep came behind that takes the session. The
 * events are the words of a session, the next session, the end of its restart
 * and a late word of the session before. Whether the segment is single-active goes
 * with the word the next hop is there by, without a next hop with the last word of
 * all. The same orders with a part of zebra wrong have to find that.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include "zebra/zebra_evpn_es_vtep_said.h"

static int failed;

static void check(const char *name, bool ok)
{
	printfrr("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

static const struct zevpn_es_vtep_word words[] = {
	{},
	{ .es_route = true },
	{ .next_hop = true },
	{ .es_route = true, .next_hop = true },
	{ .es_route = true, .single_active = true },
	{ .es_route = true, .next_hop = true, .single_active = true },
};

#define WORDS array_size(words)

enum { NONE, ROUTE, HOP, BOTH, ROUTE_SINGLE, BOTH_SINGLE };

enum fault {
	RIGHT,
	LATER_SESSION_TAKES,
	EARLIER_SESSION_GIVES,
	SWEEP_BY_THE_LAST_WORD,
	MODE_BY_THE_LAST_WORD,
	SWEEP_FORGETS_THE_MODE,
};

static enum fault fault;

/* one step of an order: a word heard, or a sweep up to a cut */
struct step {
	bool sweep;
	int64_t cut;
	struct zevpn_es_vtep_word word;
};

static void hear(struct zevpn_es_vtep_facts *facts, struct zevpn_es_vtep_word word)
{
	if (fault == EARLIER_SESSION_GIVES)
		facts->session = 0;
	if (fault == LATER_SESSION_TAKES && word.session >= facts->session) {
		facts->es_route_session = word.session;
		facts->next_hop_session = word.session;
	}
	zevpn_es_vtep_hear(facts, &word);
	if (fault == MODE_BY_THE_LAST_WORD)
		facts->single_active = facts->single_active_said;
}

static void take_step(struct zevpn_es_vtep_facts *facts, const struct step *step)
{
	if (!step->sweep) {
		hear(facts, step->word);
		return;
	}
	if (fault == SWEEP_BY_THE_LAST_WORD && facts->session > step->cut)
		return;
	if (zevpn_es_vtep_sweep(facts, step->cut) && fault == SWEEP_FORGETS_THE_MODE)
		facts->single_active = false;
}

static bool has(const struct zevpn_es_vtep_word *word, bool route)
{
	return route ? word->es_route : word->next_hop;
}

/* The word a fact is there by, NULL: it is not. */
static const struct zevpn_es_vtep_word *there_by(const struct step *steps, size_t n, bool route)
{
	const struct zevpn_es_vtep_word *by = NULL;
	size_t at;

	for (at = n; at && !by; at--) {
		const struct zevpn_es_vtep_word *word = &steps[at - 1].word;
		bool newest = true;

		if (steps[at - 1].sweep || !has(word, route))
			continue;
		for (size_t i = 0; i < at; i++)
			if (!steps[i].sweep && steps[i].word.session > word->session)
				newest = false;
		if (newest)
			by = word;
	}
	if (!by)
		return NULL;
	for (size_t i = at + 1; i < n; i++) {
		if (steps[i].sweep && by->session <= steps[i].cut)
			return NULL;
		if (!steps[i].sweep && steps[i].word.session == by->session &&
		    !has(&steps[i].word, route))
			return NULL;
	}
	return by;
}

/* The last word that is not a late one, NULL: none was said. */
static const struct zevpn_es_vtep_word *last_word(const struct step *steps, size_t n)
{
	const struct zevpn_es_vtep_word *last = NULL;

	for (size_t i = 0; i < n; i++)
		if (!steps[i].sweep && (!last || steps[i].word.session >= last->session))
			last = &steps[i].word;
	return last;
}

static bool holds(const struct zevpn_es_vtep_facts *facts, const struct step *steps, size_t n)
{
	const struct zevpn_es_vtep_word *route = there_by(steps, n, true);
	const struct zevpn_es_vtep_word *hop = there_by(steps, n, false);

	if ((route || hop) &&
	    facts->single_active != (hop ? hop : last_word(steps, n))->single_active)
		return false;
	return facts->es_route == !!route && facts->next_hop == !!hop &&
	       zevpn_es_vtep_there(facts) == (route || hop);
}

/* The events. The first session has the number 1, the late words are of the one before. */
enum { SAYS = 0, LATE = WORDS, NEXT = 2 * WORDS, COMPLETE, EVENTS };

#define DEPTH 5

static bool order_from(struct zevpn_es_vtep_facts facts, struct step *steps, size_t n,
		       unsigned int depth, uint32_t session)
{
	if (!holds(&facts, steps, n))
		return false;
	if (depth == DEPTH)
		return true;
	for (int event = 0; event < EVENTS; event++) {
		const bool late = event >= LATE && event < NEXT;
		struct zevpn_es_vtep_facts then = facts;
		struct step *step = &steps[n];

		if (event == NEXT) {
			if (!order_from(then, steps, n, depth + 1, session + 1))
				return false;
			continue;
		}
		if (late && session == 1)
			continue;
		*step = (struct step){ .sweep = event == COMPLETE, .cut = (int64_t)session - 1 };
		if (event != COMPLETE) {
			step->word = words[event % WORDS];
			step->word.session = late ? session - 1 : session;
		}
		take_step(&then, step);
		if (!order_from(then, steps, n + 1, depth + 1, session))
			return false;
	}
	return true;
}

static bool every_order(void)
{
	struct step steps[DEPTH];

	return order_from((struct zevpn_es_vtep_facts){}, steps, 0, 0, 1);
}

static void check_fault(const char *name, enum fault what)
{
	fault = what;
	check(name, !every_order());
	fault = RIGHT;
}

static struct zevpn_es_vtep_facts facts;

static void says(uint32_t session, int word)
{
	struct zevpn_es_vtep_word said = words[word];

	said.session = session;
	zevpn_es_vtep_hear(&facts, &said);
}

static bool is(bool es_route, bool next_hop)
{
	return facts.es_route == es_route && facts.next_hop == next_hop;
}

int main(void)
{
	bool ok;

	says(1, BOTH);
	check("both facts", is(true, true) && zevpn_es_vtep_there(&facts));
	says(1, ROUTE);
	check("the session takes the next hop back", is(true, false));
	says(1, BOTH);
	says(2, ROUTE);
	check("a later session has the ES route alone, the next hop stays", is(true, true));
	says(2, NONE);
	check("it takes its ES route back, the next hop stays", is(false, true));
	says(2, ROUTE);
	ok = zevpn_es_vtep_sweep(&facts, 1);
	check("the end of its restart takes the next hop", ok && is(true, false));
	ok = zevpn_es_vtep_sweep(&facts, 1);
	check("once", !ok && is(true, false));
	says(3, HOP);
	check("a later session has the next hop alone, the ES route stays", is(true, true));
	says(3, BOTH);
	says(2, ROUTE);
	says(2, NONE);
	check("a late word of the session before changes nothing", is(true, true));
	says(3, BOTH_SINGLE);
	says(4, ROUTE);
	check("the segment is single-active as long as the next hop of the session that said so stays",
	      is(true, true) && facts.single_active);
	says(4, BOTH);
	check("the next session has the next hop too and says all-active",
	      is(true, true) && !facts.single_active);
	says(5, ROUTE_SINGLE);
	check("a later session has no next hop yet, it is all-active until then",
	      is(true, true) && !facts.single_active);
	zevpn_es_vtep_sweep(&facts, 4);
	check("the next hop ends with the restart, what the session said holds",
	      is(true, false) && facts.single_active);
	says(5, NONE);
	check("the last fact", is(false, false) && !zevpn_es_vtep_there(&facts));

	says(6, BOTH);
	check("it can take the segment by both facts", zevpn_es_vtep_can_take(&facts, 6));
	check("not by what the session before said, and not without one",
	      !zevpn_es_vtep_can_take(&facts, 7) && !zevpn_es_vtep_can_take(&facts, 0));
	says(7, ROUTE);
	check("not while the session has said one of them alone",
	      is(true, true) && !zevpn_es_vtep_can_take(&facts, 7));
	says(7, HOP);
	check("not without the ES route", !zevpn_es_vtep_can_take(&facts, 7));

	check("every order of five events", every_order());
	check_fault("fault: a word of a later session takes what it does not have",
		    LATER_SESSION_TAKES);
	check_fault("fault: a late word of the session before gives", EARLIER_SESSION_GIVES);
	check_fault("fault: a sweep asks for the last word alone", SWEEP_BY_THE_LAST_WORD);
	check_fault("fault: a later session without the next hop changes the mode",
		    MODE_BY_THE_LAST_WORD);
	check_fault("fault: the mode ends with the next hop", SWEEP_FORGETS_THE_MODE);
	return failed;
}
