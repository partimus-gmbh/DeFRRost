// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * One step of the machine of lib/evpn_handover.h: every state with every set of facts, and
 * behind each of them a second step with one of 397 sets, so that each pair of a set and a
 * state it leads to is there many times. What holds behind each step is asked of the state before,
 * the facts and the state behind alone:
 *
 * - "open" is said at the way into OPEN, "not" at the way out of it, and both nowhere else,
 *   but where zebra forgot the word. Each word has the next number, a silent step has none.
 * - It opens only as the winner that may, 3 s behind its own routes, and beside members none
 *   of which says that it is open, asks, or went a moment ago.
 * - The route says "closed" only of an EVI that a report showed closed, and never beside a
 *   report for another word. It has an answer only then, and beside it the last question.
 * - Without a new fact a second step does nothing.
 *
 * test_evpn_handover_walk has several nodes and their routes. This one has the steps that no
 * way of that world leads to, and the parts a caller asks for beside the step.
 */

#include <zebra.h>

#include "lib/evpn_handover.h"

#define NOW   INT64_C(1000000)
#define V     7U
#define N(c)  evpn_ho_number(V, c)
#define WORD  9
#define LAST  N(0x3001)
#define FRESH N(0x4001)

static int failed;
/* the rules that are to be broken by a planted fault */
static bool quiet;
static unsigned long broken;

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	failed |= !ok;
}

/* What is planted: a step that forgets one of the rules. */
enum fault {
	NO_FAULT = 0,
	EACH_REPORT_COUNTS,
	A_GONE_ONE_IS_CLEAR,
	OPEN_IS_NOT_WAITED_FOR,
	A_QUESTION_IS_NOT_WAITED_FOR,
	OWN_WAIT_IS_OVER,
	IT_MAY_ALWAYS,
	THE_WORD_IS_KEPT,
	ALL_WORDS_HAVE_ONE_NUMBER,
	ANSWERS_WHILE_IT_CLOSES,
	NO_WORD_AT_THE_END,
	NUMBERS_ARE_NOT_COMPARED,
	FAULTS,
};

static const char *const planted[FAULTS] = {
	[EACH_REPORT_COUNTS] = "planted: a report for another word counts",
	[A_GONE_ONE_IS_CLEAR] = "planted: a member that went is not waited for",
	[OPEN_IS_NOT_WAITED_FOR] = "planted: a member that is open is not waited for",
	[A_QUESTION_IS_NOT_WAITED_FOR] = "planted: a member that asks is not waited for",
	[OWN_WAIT_IS_OVER] = "planted: no wait behind its own routes",
	[IT_MAY_ALWAYS] = "planted: it opens though it may not",
	[THE_WORD_IS_KEPT] = "planted: zebra forgot the word and nobody says it anew",
	[ALL_WORDS_HAVE_ONE_NUMBER] = "planted: a word has the number of the one before",
	[ANSWERS_WHILE_IT_CLOSES] = "planted: it answers before it is seen closed",
	[NO_WORD_AT_THE_END] = "planted: it closes and tells nobody",
	[NUMBERS_ARE_NOT_COMPARED] = "planted: it opens beside another number that elects",
};

static enum fault fault;

static void step(struct evpn_ho_state *state, const struct evpn_ho_facts *facts,
		 struct evpn_ho_out *out)
{
	const uint32_t word = state->word;
	struct evpn_ho_facts wrong = *facts;
	struct evpn_ho_member members[2] = {};

	for (unsigned int i = 0; i < facts->count; i++)
		members[i] = facts->members[i];
	wrong.members = members;
	if (fault == EACH_REPORT_COUNTS)
		wrong.report = state->word;
	for (unsigned int i = 0; i < facts->count; i++) {
		if (fault == A_GONE_ONE_IS_CLEAR && !members[i].here)
			members[i].heard = false;
		if (fault == OPEN_IS_NOT_WAITED_FOR && members[i].p)
			members[i].heard = false;
		if (fault == A_QUESTION_IS_NOT_WAITED_FOR && members[i].question && !members[i].p)
			members[i].heard = false;
	}
	if (fault == OWN_WAIT_IS_OVER)
		wrong.own_since = 0;
	wrong.may |= fault == IT_MAY_ALWAYS;
	wrong.forgot &= fault != THE_WORD_IS_KEPT;
	wrong.by_number &= fault != NUMBERS_ARE_NOT_COMPARED;
	evpn_ho_step(state, &wrong, out);
	if (fault == ALL_WORDS_HAVE_ONE_NUMBER)
		state->word = word;
	if (fault == ANSWERS_WHILE_IT_CLOSES && state->where == EVPN_HO_CLOSING)
		out->answer = N(0x5001);
	if (fault == NO_WORD_AT_THE_END && out->word == EVPN_HO_SAY_NOT && !facts->forgot)
		out->word = EVPN_HO_SAY_NOTHING;
}

/* ------------------------------------------------------------------ */
/* the states and the facts                                           */
/* ------------------------------------------------------------------ */

/* Each state that the machine can be in, with its times. */
static bool state_make(struct evpn_ho_state *state, unsigned int n)
{
	const enum evpn_ho_where where = n % 4;
	const bool flag = n / 4 % 2, old = n / 8 % 2, asked = n / 16 % 2, answered = n / 32 % 2;

	*state = (struct evpn_ho_state){
		.where = where,
		.word = WORD,
		.said_at = NOW - (old ? EVPN_HO_WAIT_MS : 1),
		.last = asked || where == EVPN_HO_ASKING ? LAST : 0,
		.answer = answered ? N(0x5001) : 0,
	};
	switch (where) {
	case EVPN_HO_CLOSING:
		state->due = true;
		state->question = flag && state->last ? LAST : 0;
		return !flag || asked;
	case EVPN_HO_CLOSED:
		state->due = flag;
		return true;
	case EVPN_HO_ASKING:
		state->unseen = state->due = flag;
		state->question = LAST;
		state->asked_at = NOW - 1;
		state->won_at = NOW - (old ? EVPN_HO_WAIT_MS : 1);
		return !asked;
	case EVPN_HO_OPEN:
		state->question = LAST;
		state->won_at = NOW - EVPN_HO_WAIT_MS;
		return !flag && asked;
	}
	return false;
}

#define STATES 64

enum member {
	NEVER_HEARD,
	WENT_NOW,
	WENT_BEFORE,
	SAYS_OPEN,
	SAYS_OPEN_AND_ASKS,
	ASKS,
	ANSWERS,
	SAYS_CLOSED,
	SAYS_CLOSED_FOR_LONG,
	NO_MARK,
	NO_MARK_FOR_LONG,
	ANOTHER_NUMBER,
	MEMBERS,
};

static struct evpn_ho_member member_make(enum member kind, bool lower,
					 const struct evpn_ho_state *state)
{
	struct evpn_ho_member member = {
		.heard = kind != NEVER_HEARD,
		.here = kind > WENT_BEFORE,
		.lower = lower,
		.mark = kind > WENT_BEFORE && kind < NO_MARK,
		.differs = kind == ANOTHER_NUMBER,
		.other = kind == ANOTHER_NUMBER ? V + 1 : 0,
		.p = kind == SAYS_OPEN || kind == SAYS_OPEN_AND_ASKS,
		.question = kind == ASKS || kind == SAYS_OPEN_AND_ASKS ? N(0x6001 + lower) : 0,
		.answer = kind == ANSWERS ? state->question : 0,
		.changed_at = NOW - 1,
	};

	if (kind == WENT_BEFORE || kind == NO_MARK_FOR_LONG || kind == ANOTHER_NUMBER)
		member.changed_at = NOW - EVPN_HO_WAIT_MS;
	if (kind == SAYS_CLOSED_FOR_LONG)
		member.changed_at = NOW - EVPN_HO_SILENT_MS;
	return member;
}

struct input {
	struct evpn_ho_facts facts;
	struct evpn_ho_member members[2];
	enum member kinds[2];
};

/* may, forgot, the own wait, no report or one, right or wrong, the four winners, by number */
#define FACTS  (2 * 2 * 2 * 3 * 4 * 2)
#define INPUTS (FACTS * MEMBERS * MEMBERS)

static void input_make(struct input *in, unsigned int n, const struct evpn_ho_state *state)
{
	const unsigned int kinds = n / FACTS, report = n / 8 % 3;

	in->kinds[0] = kinds % MEMBERS;
	in->kinds[1] = kinds / MEMBERS;
	in->members[0] = member_make(in->kinds[0], true, state);
	in->members[1] = member_make(in->kinds[1], false, state);
	in->facts = (struct evpn_ho_facts){
		.now = NOW,
		.may = n % 2,
		.forgot = n / 2 % 2,
		.own_since = NOW - (n / 4 % 2 ? EVPN_HO_WAIT_MS : 1),
		.reported = report,
		.report = state->word - (report == 2),
		.winner = (int)(n / 24 % 4) - 2,
		.by_number = n / 96 % 2,
		.fresh = FRESH,
		.members = in->members,
		.count = 2,
	};
}

/* ------------------------------------------------------------------ */
/* the rules                                                          */
/* ------------------------------------------------------------------ */

static void rule(bool ok, const char *what, const struct evpn_ho_state *was,
		 const struct input *in, const struct evpn_ho_state *is)
{
	if (ok)
		return;
	broken++;
	if (quiet || broken > 10)
		return;
	printf("%s: %d due %d unseen %d -> %d, may %d forgot %d own %d report %d/%u winner %d members %d %d\n",
	       what, was->where, was->due, was->unseen, is->where, in->facts.may, in->facts.forgot,
	       (int)(NOW - in->facts.own_since), in->facts.reported, in->facts.report,
	       in->facts.winner, in->kinds[0], in->kinds[1]);
}

/* Nothing keeps this node from opening beside a member of that kind. */
static bool kind_is_clear(enum member kind, const struct evpn_ho_state *was,
			  const struct evpn_ho_state *is)
{
	switch (kind) {
	case NEVER_HEARD:
	case WENT_BEFORE:
		return true;
	case ANSWERS:
		/* it is the answer to the question that was out in front of the step */
		return was->where == EVPN_HO_ASKING && is->last == was->question;
	case NO_MARK_FOR_LONG:
	/* where its number elects nobody opens beside it at all, see below */
	case ANOTHER_NUMBER:
		return was->won_at && NOW - was->won_at >= EVPN_HO_WAIT_MS;
	case SAYS_CLOSED_FOR_LONG:
	case WENT_NOW:
	case SAYS_OPEN:
	case SAYS_OPEN_AND_ASKS:
	case ASKS:
	case SAYS_CLOSED:
	case NO_MARK:
	case MEMBERS:
		return false;
	}
	return false;
}

static void rules(const struct evpn_ho_state *was, const struct input *in,
		  const struct evpn_ho_state *is, const struct evpn_ho_out *out)
{
	const struct evpn_ho_facts *facts = &in->facts;
	const bool opens = was->where != EVPN_HO_OPEN && is->where == EVPN_HO_OPEN;
	const bool closes = was->where == EVPN_HO_OPEN && is->where != EVPN_HO_OPEN;
	const bool told = facts->reported && facts->report == was->word && !facts->forgot;
	const bool was_shut = was->where == EVPN_HO_CLOSED ||
			      (was->where == EVPN_HO_ASKING && !was->unseen);
	const bool lower_open = in->kinds[0] == SAYS_OPEN_AND_ASKS;
	const bool differs = facts->by_number &&
			     (in->kinds[0] == ANOTHER_NUMBER || in->kinds[1] == ANOTHER_NUMBER);
	const bool may = facts->may && !differs;

	rule((out->word == EVPN_HO_SAY_OPEN) == opens, "\"open\" is said when it opens", was, in,
	     is);
	rule(out->word != EVPN_HO_SAY_NOT || closes || facts->forgot,
	     "\"not\" is said when it closes", was, in, is);
	rule(!closes || out->word == EVPN_HO_SAY_NOT, "it closes by a word", was, in, is);
	rule(!facts->forgot || is->word > was->word, "what zebra forgot is said anew", was, in, is);
	rule(out->word == EVPN_HO_SAY_NOTHING ? is->word == was->word : is->word > was->word,
	     "each word has a number of its own", was, in, is);
	if (opens || (is->where == EVPN_HO_OPEN && facts->forgot)) {
		rule(may && facts->winner == EVPN_HO_SELF, "it opens as the winner that may", was,
		     in, is);
		rule(facts->own_since <= NOW - EVPN_HO_WAIT_MS, "3 s behind its own routes", was,
		     in, is);
		for (unsigned int i = 0; i < 2; i++)
			rule(kind_is_clear(in->kinds[i], was, is), "beside members that are clear",
			     was, in, is);
	}
	rule(may || (is->where != EVPN_HO_OPEN && is->where != EVPN_HO_ASKING),
	     "one that may not neither asks nor is open", was, in, is);
	rule(out->differs == (!differs			       ? EVPN_HO_NOBODY
			      : in->kinds[0] == ANOTHER_NUMBER ? 0
							       : 1),
	     "it names the member with another number", was, in, is);
	rule(out->p || (is->where != EVPN_HO_OPEN && (was_shut || told)),
	     "\"closed\" is said of what was seen closed", was, in, is);
	rule(!out->p || is->where != EVPN_HO_CLOSED, "one that was seen closed says so", was, in,
	     is);
	rule(!out->answer || (is->where == EVPN_HO_CLOSED && out->question == is->last),
	     "a closed one alone answers, beside its last question", was, in, is);
	rule(is->where != EVPN_HO_ASKING || (out->question == is->question && is->question),
	     "one that asks has a question", was, in, is);
	rule(is->where != EVPN_HO_CLOSED || (in->kinds[0] != ASKS && in->kinds[1] != ASKS) ||
		     out->answer,
	     "a closed one answers whoever asks", was, in, is);
	/* the member with the lower address was open first */
	rule(!out->gives_way || (closes && may && facts->winner != EVPN_HO_NOBODY && lower_open),
	     "it gives way to one that is open with a lower address", was, in, is);
	rule(was->where != EVPN_HO_OPEN || !may || facts->forgot || !lower_open ||
		     is->where != EVPN_HO_OPEN,
	     "of two that are open the higher address closes", was, in, is);
	rule(was->where != EVPN_HO_OPEN || !may || facts->forgot ||
		     facts->winner != EVPN_HO_SELF || lower_open || is->where == EVPN_HO_OPEN,
	     "a winner that is open stays it", was, in, is);
}

/* Each state, each input and what follows without another fact, then with each other one. */
static void every_step(bool two)
{
	struct evpn_ho_state state, first, second;
	struct evpn_ho_out out, again;
	struct input in, next;

	for (unsigned int s = 0; s < STATES; s++) {
		if (!state_make(&state, s))
			continue;
		for (unsigned int i = 0; i < INPUTS; i++) {
			input_make(&in, i, &state);
			first = state;
			step(&first, &in.facts, &out);
			rules(&state, &in, &first, &out);

			next = in;
			next.facts.members = next.members;
			next.facts.forgot = next.facts.reported = false;
			second = first;
			step(&second, &next.facts, &again);
			/* a report that came at once with a new word is not for it */
			rule(second.where == first.where && again.word == EVPN_HO_SAY_NOTHING &&
				     second.word == first.word && again.p == out.p &&
				     again.question == out.question && again.answer == out.answer,
			     "a second step does nothing", &first, &next, &second);
			/* one of 397 inputs, another one behind each first step */
			for (unsigned int j = (i + s) % 397; two && j < INPUTS; j += 397) {
				input_make(&next, j, &first);
				second = first;
				step(&second, &next.facts, &again);
				rules(&first, &next, &second, &again);
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* the parts beside the step                                          */
/* ------------------------------------------------------------------ */

static void another_number(void)
{
	struct evpn_ho_state state, was;
	const uint32_t v = 0xfffffe;
	bool ok = true, seen = true;

	for (unsigned int s = 0; s < STATES; s++) {
		if (!state_make(&state, s))
			continue;
		was = state;
		evpn_ho_renumber(&state, v);
		ok &= !state.answer && state.where != EVPN_HO_ASKING && state.word == was.word &&
		      state.said_at == was.said_at && state.due == was.due;
		ok &= !state.question || evpn_ho_names(state.question) == v;
		ok &= !!state.last == !!was.last &&
		      (!state.last ||
		       (evpn_ho_names(state.last) == v && !evpn_ho_later(state.last, was.last) &&
			!evpn_ho_later(was.last, state.last)));
		/* nobody has seen it closed by that */
		seen &= state.where == (was.where != EVPN_HO_ASKING ? was.where
					: was.unseen		    ? EVPN_HO_CLOSING
								    : EVPN_HO_CLOSED);
	}
	check("another number: no question and no answer names the old one", ok);
	check("another number: what was seen of the port stands", seen);
}

static void the_first_route(void)
{
	struct evpn_ho_state state;
	const struct evpn_ho_facts report = {
		.now = NOW + 5,
		.reported = true,
		.report = 1,
		.winner = EVPN_HO_NOBODY,
	};
	struct evpn_ho_out out;

	evpn_ho_start(&state, NOW);
	check("the first route waits for the first report, 3 s at most",
	      evpn_ho_first_waits(&state, NOW, NOW) &&
		      evpn_ho_first_waits(&state, NOW, NOW + EVPN_HO_WAIT_MS - 1) &&
		      !evpn_ho_first_waits(&state, NOW, NOW + EVPN_HO_WAIT_MS));
	evpn_ho_step(&state, &report, &out);
	check("it goes with the report and says \"closed\"",
	      !evpn_ho_first_waits(&state, NOW, NOW + 5) && !out.p);
}

static void for_long(void)
{
	struct evpn_ho_state state;
	bool ok = true;

	for (unsigned int s = 0; s < STATES; s++)
		if (state_make(&state, s))
			ok &= !evpn_ho_asks_long(&state, state.asked_at + EVPN_HO_LONG_MS - 1) &&
			      evpn_ho_asks_long(&state, state.asked_at + EVPN_HO_LONG_MS) ==
				      (state.where == EVPN_HO_ASKING);
	check("one that asks for 10 s does so for long, and no other one", ok);
}

int main(void)
{
	every_step(true);
	check("every state and all facts, and a second step behind each", !broken);

	quiet = true;
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++) {
		broken = 0;
		every_step(false);
		check(planted[fault], broken);
	}
	fault = NO_FAULT;
	another_number();
	the_first_route();
	for_long();
	return failed;
}
