// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What zebra holds of a remote VTEP of an Ethernet segment by what the sessions
 * of bgpd said (zebra/zebra_evpn_es_vtep_said.h).
 *
 * A few orders of words with their results written by hand. Then every order of
 * five events, against a rule that looks at the whole order from its end: a fact
 * is there by the last word that gave it, unless a later word of that word's own
 * session does not have it, or a sweep came behind that takes the session. The
 * events are the words of a session, a session that ends with a word still
 * waiting, the next session, the end of its restart and a late word of the
 * session before. The same orders with a part of zebra wrong have to find that.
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

#define PREF 2 /* the algorithm of the DF election */

static const struct zevpn_es_vtep_word words[] = {
	{},
	{ .es_route = true, .df_alg = PREF, .df_pref = 100 },
	{ .es_route = true, .df_alg = PREF, .df_pref = 200 },
	{ .next_hop = true },
	{ .es_route = true, .df_alg = PREF, .df_pref = 100, .next_hop = true },
};

#define WORDS array_size(words)

enum { NONE, ROUTE, OTHER_ROUTE, HOP, BOTH };

enum fault { RIGHT, LATER_SESSION_TAKES, ENDED_GIVES, ENDED_IS_DROPPED, SWEEP_BY_THE_LAST_WORD };

static enum fault fault;

/* one step of an order: a word heard, or a sweep up to a cut */
struct step {
	bool sweep;
	int64_t cut;
	struct zevpn_es_vtep_word word;
};

static void hear(struct zevpn_es_vtep_facts *facts, struct zevpn_es_vtep_word word)
{
	if (fault == ENDED_IS_DROPPED && word.ended)
		return;
	if (fault == ENDED_GIVES)
		word.ended = false;
	if (fault == LATER_SESSION_TAKES && word.session >= facts->session) {
		facts->es_route_session = word.session;
		facts->next_hop_session = word.session;
	}
	zevpn_es_vtep_hear(facts, &word);
}

static void take_step(struct zevpn_es_vtep_facts *facts, const struct step *step)
{
	if (!step->sweep) {
		hear(facts, step->word);
		return;
	}
	if (fault == SWEEP_BY_THE_LAST_WORD && facts->session > step->cut)
		return;
	zevpn_es_vtep_sweep(facts, step->cut);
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

		if (steps[at - 1].sweep || word->ended || !has(word, route))
			continue;
		for (size_t i = 0; i < at; i++)
			if (!steps[i].sweep && !steps[i].word.ended &&
			    steps[i].word.session > word->session)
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

static bool holds(const struct zevpn_es_vtep_facts *facts, const struct step *steps, size_t n)
{
	const struct zevpn_es_vtep_word *route = there_by(steps, n, true);
	const struct zevpn_es_vtep_word *hop = there_by(steps, n, false);

	return facts->es_route == !!route && facts->next_hop == !!hop &&
	       facts->df_alg == (route ? route->df_alg : 0) &&
	       facts->df_pref == (route ? route->df_pref : 0) &&
	       zevpn_es_vtep_there(facts) == (route || hop);
}

/* The events. The first session has the number 1, the late words are of the one before. */
enum { SAYS = 0, LATE = WORDS, ENDS = 2 * WORDS, NEXT = 3 * WORDS, COMPLETE, EVENTS };

#define DEPTH 5

static bool order_from(struct zevpn_es_vtep_facts facts, struct step *steps, size_t n,
		       unsigned int depth, uint32_t session)
{
	if (!holds(&facts, steps, n))
		return false;
	if (depth == DEPTH)
		return true;
	for (int event = 0; event < EVENTS; event++) {
		const bool late = event >= LATE && event < ENDS;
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
			step->word.ended = event >= ENDS;
		}
		take_step(&then, step);
		if (!order_from(then, steps, n + 1, depth + 1, session + step->word.ended))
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

static void says(uint32_t session, int word, bool ended)
{
	struct zevpn_es_vtep_word said = words[word];

	said.session = session;
	said.ended = ended;
	zevpn_es_vtep_hear(&facts, &said);
}

static bool is(uint16_t df_pref, bool next_hop)
{
	return facts.es_route == !!df_pref && facts.df_pref == df_pref &&
	       facts.next_hop == next_hop;
}

int main(void)
{
	bool ok;

	says(1, BOTH, false);
	check("both facts", is(100, true) && zevpn_es_vtep_there(&facts));
	says(1, ROUTE, false);
	check("the session takes the next hop back", is(100, false));
	says(1, BOTH, false);
	says(2, OTHER_ROUTE, false);
	check("a later session has the ES route alone, the next hop stays", is(200, true));
	says(2, NONE, false);
	check("it takes its ES route back, the next hop stays", is(0, true));
	says(2, ROUTE, false);
	ok = zevpn_es_vtep_sweep(&facts, 1);
	check("the end of its restart takes the next hop", ok && is(100, false));
	ok = zevpn_es_vtep_sweep(&facts, 1);
	check("once", !ok && is(100, false));
	says(3, HOP, false);
	check("a later session has the next hop alone, the ES route stays", is(100, true));
	says(3, BOTH, false);
	says(2, OTHER_ROUTE, false);
	says(2, NONE, false);
	check("a late word of the session before changes nothing", is(100, true));
	says(3, ROUTE, true);
	check("what a session took back goes when it ended", is(100, false));
	says(3, BOTH, true);
	check("nothing comes by its words", is(100, false));
	says(3, NONE, true);
	check("the last fact", is(0, false) && !zevpn_es_vtep_there(&facts));

	check("every order of five events", every_order());
	check_fault("fault: a word of a later session takes what it does not have",
		    LATER_SESSION_TAKES);
	check_fault("fault: the words of a session that ended give", ENDED_GIVES);
	check_fault("fault: the words of a session that ended are dropped", ENDED_IS_DROPPED);
	check_fault("fault: a sweep asks for the last word alone", SWEEP_BY_THE_LAST_WORD);
	return failed;
}
