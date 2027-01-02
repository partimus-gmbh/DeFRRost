// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What bgpd makes of the word of zebra whether it kept anything (bgp_gr_told_step(),
 * bgp_gr_kept_nothing()).
 *
 * Every sequence of events up to LENGTH behind a start, also those that no zebra
 * makes: a connection that is lost in the middle of a word, a zebra that never
 * answers, one that does not know the word. After each event the state is what the
 * history says, in words that know nothing of the step. Then the same with one fault
 * at a time, and the check has to find it. Then the facts of a family, each input.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "privs.h"

#include "bgpd/bgp_gr_kept.h"

/* what bgpd/bgp_main.c has for the rest of bgpd */
struct zebra_privs_t bgpd_privs = {};

#define LENGTH 6

static bool failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	failed |= !ok;
}

/* ---- the step ---- */

enum fault {
	NONE,
	NO_TIME_LIMIT,
	WAITS_AGAIN_BEHIND_A_LOSS,
	WORD_GOES_WITH_THE_CONNECTION,
	HALF_A_WORD_COUNTS,
	OLDER_ZEBRA_KEEPS_THE_WORD,
	NOBODY_STARTS_THE_SESSIONS,
	TIMER_RUNS_ON,
	ALONE_WAITS,
	NO_LOOK_AT_THE_WORD,
	A_LATE_WORD_COUNTS,
	FAULTS,
};

static const char *const fault_names[FAULTS] = {
	[NO_TIME_LIMIT] = "the time ends no wait",
	[WAITS_AGAIN_BEHIND_A_LOSS] = "the sessions wait again behind a loss",
	[WORD_GOES_WITH_THE_CONNECTION] = "the word goes with its connection",
	[HALF_A_WORD_COUNTS] = "half a word counts",
	[OLDER_ZEBRA_KEEPS_THE_WORD] = "the word stands with an older zebra",
	[NOBODY_STARTS_THE_SESSIONS] = "nobody starts the sessions",
	[TIMER_RUNS_ON] = "the timer runs on",
	[ALONE_WAITS] = "a bgpd without zebra waits",
	[NO_LOOK_AT_THE_WORD] = "no table looks at the word",
	[A_LATE_WORD_COUNTS] = "the word of a zebra that starts later counts",
};

static struct bgp_gr_told_todo step(struct bgp_gr_told_state *state, enum bgp_gr_told_event event,
				    enum fault fault)
{
	const struct bgp_gr_told_state before = *state;
	struct bgp_gr_told_todo todo;

	if (fault == ALONE_WAITS && event == BGP_GR_TOLD_START_ALONE)
		event = BGP_GR_TOLD_START;
	if (fault == A_LATE_WORD_COUNTS && event == BGP_GR_TOLD_INVENTORY_LATE)
		event = BGP_GR_TOLD_INVENTORY_OVER;
	todo = bgp_gr_told_step(state, event);

	switch (fault) {
	case NO_TIME_LIMIT:
		if (event == BGP_GR_TOLD_TIME_OVER) {
			*state = before;
			todo.sessions_start = false;
		}
		break;
	case WAITS_AGAIN_BEHIND_A_LOSS:
		state->waits |= event == BGP_GR_TOLD_LOST;
		break;
	case WORD_GOES_WITH_THE_CONNECTION:
		if (event == BGP_GR_TOLD_LOST)
			state->told = BGP_GR_TOLD_NOT_YET;
		break;
	case HALF_A_WORD_COUNTS:
		if (event == BGP_GR_TOLD_LOST)
			state->begun = before.begun;
		break;
	case OLDER_ZEBRA_KEEPS_THE_WORD:
		if (state->told == BGP_GR_TOLD_NO_WORD && before.told == BGP_GR_TOLD_WORD)
			state->told = before.told;
		break;
	case NOBODY_STARTS_THE_SESSIONS:
		if (event != BGP_GR_TOLD_TIME_OVER)
			todo.sessions_start = false;
		break;
	case TIMER_RUNS_ON:
		todo.timer_stops = false;
		break;
	case NO_LOOK_AT_THE_WORD:
		todo.word_counts = false;
		break;
	case NONE:
	case ALONE_WAITS:
	case A_LATE_WORD_COUNTS:
	case FAULTS:
		break;
	}
	return todo;
}

/* What a history of events says, found by looking back over all of it. */
struct history {
	enum bgp_gr_told_event event[LENGTH + 1];
	unsigned int count;
};

/* The place of the last such event in front of end, -1: none. */
static int last(const struct history *h, enum bgp_gr_told_event event, int end)
{
	for (int i = end - 1; i >= 0; i--)
		if (h->event[i] == event)
			return i;
	return -1;
}

/* The place of the last end of an inventory in front of end, a late one as well. */
static int last_inventory(const struct history *h, int end)
{
	return MAX(last(h, BGP_GR_TOLD_INVENTORY_OVER, end),
		   last(h, BGP_GR_TOLD_INVENTORY_LATE, end));
}

/* Whether the inventory that ends there counts: a late one does as the first of all. */
static bool counts(const struct history *h, int place)
{
	return h->event[place] == BGP_GR_TOLD_INVENTORY_OVER ||
	       (h->event[place] == BGP_GR_TOLD_INVENTORY_LATE && last_inventory(h, place) < 0);
}

/* A word is whole when a message of it came behind the last end or loss. */
static bool word_before(const struct history *h, int end)
{
	const int message = last(h, BGP_GR_TOLD_MESSAGE, end);

	return message > last(h, BGP_GR_TOLD_LOST, end) && message > last_inventory(h, end);
}

static enum bgp_gr_told told_of(const struct history *h)
{
	for (int i = h->count - 1; i >= 0; i--)
		if (counts(h, i))
			return word_before(h, i) ? BGP_GR_TOLD_WORD : BGP_GR_TOLD_NO_WORD;
	return BGP_GR_TOLD_NOT_YET;
}

static bool awaited_of(const struct history *h, int end)
{
	return h->event[0] == BGP_GR_TOLD_START && last(h, BGP_GR_TOLD_TIME_OVER, end) < 0 &&
	       last_inventory(h, end) < 0;
}

static bool as_the_history(const struct history *h, const struct bgp_gr_told_state *state,
			   const struct bgp_gr_told_todo *todo)
{
	const int now = h->count - 1;
	const enum bgp_gr_told_event event = h->event[now];
	const bool over = counts(h, now);
	const bool waited = now && awaited_of(h, now), waits = awaited_of(h, h->count);

	return state->told == told_of(h) && bgp_gr_told_awaited(state) == waits &&
	       todo->sessions_start == (waited && !waits) &&
	       todo->timer_starts == (!now && waits) && todo->timer_stops == (waited && over) &&
	       todo->word_counts == (over && word_before(h, now)) &&
	       todo->word_begins == (event == BGP_GR_TOLD_MESSAGE && !word_before(h, now));
}

/* The timer runs from the start on, until it is over or stopped: its end comes once. */
static bool can_come(const struct history *h, enum bgp_gr_told_event event)
{
	if (event == BGP_GR_TOLD_START || event == BGP_GR_TOLD_START_ALONE)
		return false;
	return event != BGP_GR_TOLD_TIME_OVER || awaited_of(h, h->count);
}

static bool walk(struct history *h, struct bgp_gr_told_state state, enum fault fault,
		 unsigned long *seen)
{
	for (int event = 0; event < BGP_GR_TOLD_NEVENTS; event++) {
		struct bgp_gr_told_state next = state;
		struct bgp_gr_told_todo todo;
		bool ok;

		if (!can_come(h, event))
			continue;
		h->event[h->count++] = event;
		todo = step(&next, event, fault);
		(*seen)++;
		ok = as_the_history(h, &next, &todo) &&
		     (h->count > LENGTH || walk(h, next, fault, seen));
		h->count--;
		if (!ok)
			return false;
	}
	return true;
}

static bool every_sequence(enum fault fault, unsigned long *seen)
{
	static const enum bgp_gr_told_event starts[] = {
		BGP_GR_TOLD_START,
		BGP_GR_TOLD_START_ALONE,
	};

	for (unsigned int i = 0; i < array_size(starts); i++) {
		struct history h = { .event = { starts[i] }, .count = 1 };
		struct bgp_gr_told_state state = {};
		struct bgp_gr_told_todo todo = step(&state, starts[i], fault);

		if (!as_the_history(&h, &state, &todo) || !walk(&h, state, fault, seen))
			return false;
	}
	return true;
}

/* ---- the ends of the wait, each by itself ---- */

static bool awaited_behind(enum bgp_gr_told_event start, const enum bgp_gr_told_event *events,
			   unsigned int count)
{
	struct bgp_gr_told_state state = {};

	(void)bgp_gr_told_step(&state, start);
	for (unsigned int i = 0; i < count; i++)
		(void)bgp_gr_told_step(&state, events[i]);
	return bgp_gr_told_awaited(&state);
}

static void the_wait(void)
{
	static const enum bgp_gr_told_event over[] = { BGP_GR_TOLD_TIME_OVER };
	static const enum bgp_gr_told_event older[] = { BGP_GR_TOLD_INVENTORY_OVER };
	static const enum bgp_gr_told_event hangs[] = { BGP_GR_TOLD_MESSAGE };
	static const enum bgp_gr_told_event hung[] = { BGP_GR_TOLD_MESSAGE, BGP_GR_TOLD_TIME_OVER };

	result("a session waits for zebra", awaited_behind(BGP_GR_TOLD_START, NULL, 0));
	result("without any zebra until the time is over",
	       !awaited_behind(BGP_GR_TOLD_START, over, 1));
	result("with an older zebra until its inventory ends",
	       !awaited_behind(BGP_GR_TOLD_START, older, 1));
	result("with one that hangs in its word until the time is over",
	       awaited_behind(BGP_GR_TOLD_START, hangs, 1) &&
		       !awaited_behind(BGP_GR_TOLD_START, hung, 2));
	result("a bgpd that runs without zebra does not wait",
	       !awaited_behind(BGP_GR_TOLD_START_ALONE, NULL, 0));
}

/* ---- the facts of a family ---- */

static void every_fact(void)
{
	bool nothing = true, passes = true;

	for (int told = BGP_GR_TOLD_NOT_YET; told <= BGP_GR_TOLD_WORD; told++)
		for (unsigned int bits = 0; bits < 32; bits++) {
			const struct bgp_gr_kept_facts facts = {
				.told = told,
				.kept = bits & 1,
				.installs_nothing = bits & 2,
				.clients = bits & 4,
				.evpn = bits & 8,
				.evpn_domain = bits & 16,
			};
			/* 8 without 16: EVPN on a node without a domain */
			const bool on = (bits & (2 | 4)) || (bits & (8 | 16)) == 8;

			passes &= bgp_gr_passes_on(&facts) == on;
			nothing &= bgp_gr_kept_nothing(&facts) ==
				   (told == BGP_GR_TOLD_WORD && !(bits & 1) && !on);
		}
	result("which node only passes a family on", passes);
	result("when nothing was kept", nothing);
}

static void each_node(void)
{
	static const struct {
		const char *name;
		struct bgp_gr_kept_facts facts;
		bool nothing;
	} nodes[] = {
		{ "a leaf that boots", { .evpn = true, .evpn_domain = true }, true },
		{ "a router that boots", {}, true },
		{ "a leaf whose bgpd restarts",
		  { .kept = true, .evpn = true, .evpn_domain = true },
		  false },
		{ "a reflector that boots", { .evpn = true, .clients = true }, false },
		{ "a route server that boots", { .clients = true }, false },
		{ "a spine without clients that boots", { .evpn = true }, false },
		{ "a leaf that is a reflector too",
		  { .evpn = true, .evpn_domain = true, .clients = true },
		  false },
		{ "a bgpd that installs nothing", { .installs_nothing = true }, false },
	};
	bool bit = true;

	for (unsigned int i = 0; i < array_size(nodes); i++) {
		struct bgp_gr_kept_facts facts = nodes[i].facts;

		facts.told = BGP_GR_TOLD_WORD;
		result(nodes[i].name, bgp_gr_kept_nothing(&facts) == nodes[i].nothing);
	}
	for (unsigned int bits = 0; bits < 8; bits++)
		bit &= bgp_gr_forwarding_kept(bits & 1, bits & 2, bits & 4) == (bits == 3);
	result("the bit is for a restart, configured, with something kept", bit);
	result("the long-lived bit is away in a restart with nothing kept alone",
	       bgp_gr_forwarding_kept_long(false, false) &&
		       bgp_gr_forwarding_kept_long(false, true) &&
		       bgp_gr_forwarding_kept_long(true, false) &&
		       !bgp_gr_forwarding_kept_long(true, true));
}

int main(void)
{
	unsigned long seen = 0, ignored = 0;

	result("every sequence of events", every_sequence(NONE, &seen));
	printf("steps: %lu\n", seen);
	for (int fault = NONE + 1; fault < FAULTS; fault++)
		result(fault_names[fault], !every_sequence(fault, &ignored));
	the_wait();
	every_fact();
	each_node();
	return failed ? 1 : 0;
}
