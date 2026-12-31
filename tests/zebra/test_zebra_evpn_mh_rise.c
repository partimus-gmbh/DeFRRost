// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the port of a segment counts as up, without I/O: every fact against every other,
 * at any time, and every sequence of them
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

#include <linux/if_bonding.h>

#include "zebra/zebra_evpn_mh_rise.h"

enum fault {
	FAULT_NONE,
	FAULT_UP_WITH_THE_LINK,
	FAULT_DOWN_WITH_LACP,
	FAULT_WAITS_IN_EACH_MODE,
	FAULT_NO_LIMIT,
	FAULT_NOT_ASKED_AGAIN,
	FAULT_THE_LIMIT_BEGINS_ANEW,
	FAULT_THE_WAIT_OUTLASTS_THE_LINK,
	FAULT_UP_WITHOUT_A_LINK,
	FAULT_THE_WAIT_IS_NOT_SAID,
	FAULT_SAID_AS_UP,
	FAULT_WAITS_ALONE,
	FAULT_WAITS_ONCE_MORE,
	FAULT_NO_ANSWER_IS_NO,
	FAULT_NO_ANSWER_FOR_THE_LIMIT,
	FAULT_THE_HOST_IS_ASKED_ONCE,
	FAULT_UP_WHILE_IT_IS_HELD,
	FAULT_THE_WAIT_RUNS_IN_THE_HOLD,
	FAULT_THE_HOLD_IS_SAID_AS_A_WAIT,
	/* from here on where one node serves the whole port */
	FAULT_WHOLE,
	FAULT_WHOLE_OLD_STATE = FAULT_WHOLE,
	FAULT_WHOLE_HEARD_ONE_WAY,
	FAULT_WHOLE_LIMIT,
	FAULT_WHOLE_WAITS_ALONE,
	FAULT_WHOLE_IS_SAID,
	FAULT_WHOLE_DOWN_WITH_LACP,
	FAULT_WHOLE_ELECTED_WAITS,
	FAULT_WHOLE_ONE_ANSWER_MISSING,
	FAULT_WHOLE_NEVER_AN_ANSWER,
	FAULT_WHOLE_NO_ANSWER_IS_NO,
	FAULT_WHOLE_NOT_ASKED_AGAIN,
	FAULT_WHOLE_ASKED_TOO_OFTEN,
	FAULT_WHOLE_ASKED_LATE,
	FAULT_WHOLE_SILENCE_COUNTS,
	FAULT_WHOLE_HELD,
	FAULT_WHOLE_KEPT_OVER_A_MODE,
	FAULT_MAX,
};

static const char *const fault_names[FAULT_MAX] = {
	[FAULT_UP_WITH_THE_LINK] = "the port counts as up with the link",
	[FAULT_DOWN_WITH_LACP] = "the port goes down with LACP",
	[FAULT_WAITS_IN_EACH_MODE] = "a port that is to be elected waits",
	[FAULT_NO_LIMIT] = "a host without LACP is waited for in vain",
	[FAULT_NOT_ASKED_AGAIN] = "nobody asks when the time is over",
	[FAULT_THE_LIMIT_BEGINS_ANEW] = "each look begins the time anew",
	[FAULT_THE_WAIT_OUTLASTS_THE_LINK] = "the time goes on without a link",
	[FAULT_UP_WITHOUT_A_LINK] = "the port stays up without a link",
	[FAULT_THE_WAIT_IS_NOT_SAID] = "bgpd hears nothing of a port that waits",
	[FAULT_SAID_AS_UP] = "bgpd hears that a port that waits is up",
	[FAULT_WAITS_ALONE] = "a node that is alone waits",
	[FAULT_WAITS_ONCE_MORE] = "a port that is up waits for a node that comes",
	[FAULT_NO_ANSWER_IS_NO] = "no answer of the kernel counts as no LACP",
	[FAULT_NO_ANSWER_FOR_THE_LIMIT] = "the kernel is asked once and then after the limit",
	[FAULT_THE_HOST_IS_ASKED_ONCE] = "the host is looked at once and then after the limit",
	[FAULT_UP_WHILE_IT_IS_HELD] = "a port counts as up while this node keeps the host off it",
	[FAULT_THE_WAIT_RUNS_IN_THE_HOLD] = "the time runs while this node keeps the host off",
	[FAULT_THE_HOLD_IS_SAID_AS_A_WAIT] =
		"bgpd hears that LACP is awaited while the port is held",
	[FAULT_WHOLE_OLD_STATE] = "what was said on the old link counts",
	[FAULT_WHOLE_HEARD_ONE_WAY] = "it is enough that this node hears the host",
	[FAULT_WHOLE_LIMIT] = "the role is taken from another node after a while of silence",
	[FAULT_WHOLE_WAITS_ALONE] = "a node that is alone waits for the two to hear each other",
	[FAULT_WHOLE_IS_SAID] = "bgpd announces the ES route while the two do not hear each other",
	[FAULT_WHOLE_DOWN_WITH_LACP] = "a port that is up goes down when the host is silent",
	[FAULT_WHOLE_ELECTED_WAITS] = "a node that is elected waits when its link comes up",
	[FAULT_WHOLE_ONE_ANSWER_MISSING] = "one missing answer ends a long wait",
	[FAULT_WHOLE_NEVER_AN_ANSWER] = "a kernel that never answers is waited for in vain",
	[FAULT_WHOLE_NO_ANSWER_IS_NO] = "no answer counts as no LACP for the whole port",
	[FAULT_WHOLE_NOT_ASKED_AGAIN] = "nobody looks whether the two hear each other",
	[FAULT_WHOLE_ASKED_TOO_OFTEN] = "a silent host is looked at ten times a second for good",
	[FAULT_WHOLE_ASKED_LATE] = "the end of a long wait is seen late",
	[FAULT_WHOLE_SILENCE_COUNTS] = "a time of silence counts as one of hearing",
	[FAULT_WHOLE_HELD] = "the whole port counts as up while it is held",
	[FAULT_WHOLE_KEPT_OVER_A_MODE] = "a time of hearing goes on over a time in another mode",
};

static enum fault fault;
static unsigned long failures, steps;

static bool step(struct zevpn_rise *rise, struct zevpn_rise_facts facts, int64_t now,
		 int64_t *look_at)
{
	const struct zevpn_rise before = *rise;
	bool up;

	if (fault == FAULT_UP_WITH_THE_LINK)
		facts.waits = false;
	if (fault == FAULT_WAITS_IN_EACH_MODE)
		facts.waits = true;
	if (fault == FAULT_NO_ANSWER_IS_NO)
		facts.unknown = false;
	if (fault == FAULT_WAITS_ALONE)
		facts.other = true;
	if (fault == FAULT_WAITS_ONCE_MORE && facts.waits && facts.other && !facts.host_takes)
		rise->up = false;
	if (fault == FAULT_DOWN_WITH_LACP && facts.waits && !facts.host_takes)
		rise->up = false;
	if (fault == FAULT_UP_WHILE_IT_IS_HELD)
		facts.held = false;
	if (fault == FAULT_THE_LIMIT_BEGINS_ANEW)
		rise->since = 0;
	up = zevpn_rise_step(rise, &facts, now, look_at);
	if (fault == FAULT_NOT_ASKED_AGAIN)
		*look_at = 0;
	if (fault == FAULT_NO_ANSWER_FOR_THE_LIMIT && facts.unknown && *look_at)
		*look_at = rise->since + ZEVPN_RISE_WAIT;
	if (fault == FAULT_THE_HOST_IS_ASKED_ONCE && !facts.unknown && *look_at)
		*look_at = rise->since + ZEVPN_RISE_WAIT;
	if (fault == FAULT_NO_LIMIT && facts.waits && !facts.host_takes && !before.up)
		up = rise->up = false;
	if (fault == FAULT_THE_WAIT_OUTLASTS_THE_LINK && !facts.link)
		rise->since = before.since;
	if (fault == FAULT_THE_WAIT_RUNS_IN_THE_HOLD && facts.held && facts.link)
		rise->since = before.since;
	if (fault == FAULT_THE_HOLD_IS_SAID_AS_A_WAIT && facts.held && facts.link)
		rise->since = now;
	if (fault == FAULT_UP_WITHOUT_A_LINK && !facts.link)
		rise->up = before.up;
	return up;
}

/* What bgpd hears. announced: the segment is, by a port that is up. */
static enum zapi_evpn_es_link says(const struct zevpn_rise *rise, bool announced)
{
	const enum zapi_evpn_es_link link = zevpn_rise_says(rise, announced, false);

	if (link != ZAPI_EVPN_ES_WAITS)
		return link;
	if (fault == FAULT_THE_WAIT_IS_NOT_SAID)
		return ZAPI_EVPN_ES_DOWN;
	return fault == FAULT_SAID_AS_UP ? ZAPI_EVPN_ES_UP : link;
}

/* The facts are toggled one by one, the time goes on by half of the limit or to what was named */
enum { LINK, WAITS, HOST_TAKES, OTHER, UNKNOWN, HELD, FACTS, HALF = FACTS, DUE, ACTS };

static const char *const act_names[ACTS] = {
	"link", "LACP", "the host takes", "other", "no answer", "held", "half of the limit", "due",
};

/* long enough for a wait, a link that goes in it, and a second wait to its end */
#define DEPTH 8

struct world {
	struct zevpn_rise rise;
	bool facts[FACTS];
	int64_t now, look_at;
	/* what must hold, from the facts and a clock of its own: since the host could use it */
	bool up;
	int64_t link_since;
};

static int path[DEPTH];

static void say(const char *what, int depth)
{
	if (failures++ || fault != FAULT_NONE)
		return;
	printf("FAIL %s\n", what);
	for (int i = 0; i <= depth; i++)
		printf("  %s\n", act_names[path[i]]);
}

static void look(struct world *w, int depth)
{
	const bool *f = w->facts;
	const struct zevpn_rise_facts facts = {
		.link = f[LINK],
		.waits = f[WAITS] && !f[UNKNOWN],
		.host_takes = f[HOST_TAKES] && !f[UNKNOWN],
		.unknown = f[UNKNOWN],
		.other = f[OTHER],
		.held = f[HELD],
	};
	const bool there = f[LINK] && !f[HELD];
	const bool before = w->up;
	int64_t due = 0;
	bool up;

	if (!there)
		w->link_since = 0;
	else if (!w->link_since)
		w->link_since = w->now;
	w->up = there && (before || !f[OTHER] || (!f[UNKNOWN] && (!f[WAITS] || f[HOST_TAKES])) ||
			  w->now - w->link_since >= ZEVPN_RISE_WAIT);
	if (there && !w->up)
		due = MIN(w->link_since + ZEVPN_RISE_WAIT,
			  w->now + (f[UNKNOWN] ? ZEVPN_RISE_ASK : ZEVPN_RISE_LOOK));

	up = step(&w->rise, facts, w->now, &w->look_at);
	steps++;
	if (up != w->up)
		say(up ? "it counts as up too early" : "it does not count as up", depth);
	if (w->look_at != due)
		say("the time is wrong", depth);
	if (says(&w->rise, up) != (w->up   ? ZAPI_EVPN_ES_UP
				   : there ? ZAPI_EVPN_ES_WAITS
					   : ZAPI_EVPN_ES_DOWN))
		say("bgpd hears something else of the port", depth);
	/* the segment can end while its port is up */
	if (w->up && says(&w->rise, false) != ZAPI_EVPN_ES_DOWN)
		say("bgpd hears of a port that is not announced", depth);
}

static void walk(const struct world *from, int depth)
{
	struct world w;

	for (int act = 0; act < ACTS && !(fault != FAULT_NONE && failures); act++) {
		w = *from;
		path[depth] = act;
		if (act < FACTS)
			w.facts[act] = !w.facts[act];
		else if (act == HALF)
			w.now += ZEVPN_RISE_WAIT / 2;
		else if (w.look_at)
			w.now = MAX(w.now, w.look_at);
		else
			continue;
		look(&w, depth);
		if (depth + 1 < DEPTH)
			walk(&w, depth + 1);
	}
}

static void walk_all(void)
{
	struct world w = { .now = 10000000 };

	walk(&w, 0);
}

static bool by_hand(void)
{
	struct zevpn_rise_facts f = { .link = true, .waits = true, .other = true };
	struct zevpn_rise r = {};
	int64_t at;
	bool ok = !step(&r, f, 1000, &at) && at == 1100;

	/* the bond gives frames to the link by now, and the host does not take them */
	ok &= !step(&r, f, 3400, &at) && at == 3500;
	/* it does */
	f.host_takes = true;
	ok &= step(&r, f, 3500, &at) && !at;
	/* it is silent for a moment */
	f.host_takes = false;
	ok &= step(&r, f, 60000, &at) && !at;
	f.link = false;
	ok &= !step(&r, f, 61000, &at) && !at;
	/* a host without LACP */
	f.link = true;
	ok &= !step(&r, f, 70000, &at) && at == 70100;
	ok &= !step(&r, f, 79999, &at) && at == 80000;
	ok &= step(&r, f, 80000, &at) && !at;
	/* another mode, or a bond without LACP */
	r = (struct zevpn_rise){};
	f.waits = false;
	return ok && step(&r, f, 90000, &at) && !at;
}

/* Two nodes of one segment, by what each hears of the other: one that waits is not heard. */
static bool with_another(void)
{
	struct zevpn_rise_facts f = { .link = true, .waits = true };
	struct zevpn_rise one = {}, two = {};
	int64_t at;
	bool ok;

	/* both boot at once, or bgpd is new and knows nobody yet: neither waits */
	ok = step(&one, f, 1000, &at) && !at && step(&two, f, 1000, &at) && !at;
	/* the other comes behind that */
	f.other = true;
	ok &= step(&one, f, 1010, &at) && !at && step(&two, f, 1010, &at) && !at;
	/* a link of one goes and returns while the other serves */
	f.link = false;
	ok &= !step(&two, f, 2000, &at);
	f.link = true;
	ok &= !step(&two, f, 5000, &at) && at == 5000 + ZEVPN_RISE_LOOK &&
	      says(&two, false) == ZAPI_EVPN_ES_WAITS;
	/* the port of the other goes in that time: its own waits too when it returns */
	f.other = false;
	ok &= step(&two, f, 6000, &at) && !at && says(&two, true) == ZAPI_EVPN_ES_UP;
	/* it is back and serves, or goes again */
	f.other = true;
	ok &= step(&two, f, 7000, &at) && !at;
	f.other = false;
	return ok && step(&two, f, 8000, &at) && !at;
}

/* A question to the kernel that gets no answer says nothing of the bond. */
static bool without_an_answer(void)
{
	const struct zevpn_rise_facts none = { .link = true, .other = true, .unknown = true };
	const struct zevpn_rise_facts lacp = { .link = true, .other = true, .waits = true };
	struct zevpn_rise_facts f = lacp;
	struct zevpn_rise r = {};
	int64_t at;
	bool ok;

	/* then it is a bond with LACP: its time runs from the link on */
	ok = !step(&r, none, 1000, &at) && at == 1500 && says(&r, false) == ZAPI_EVPN_ES_WAITS;
	ok &= !step(&r, lacp, 1500, &at) && at == 1600;
	f.host_takes = true;
	ok &= step(&r, f, 3500, &at) && !at;
	/* one is lost behind that */
	ok &= step(&r, none, 4000, &at) && !at;
	/* then it is one without */
	r = (struct zevpn_rise){};
	f = (struct zevpn_rise_facts){ .link = true, .other = true };
	ok &= !step(&r, none, 1000, &at) && step(&r, f, 1500, &at) && !at;
	/* there is none for good: the limit is that of a host without LACP */
	r = (struct zevpn_rise){};
	for (int64_t now = 1000; now < 11000; now += ZEVPN_RISE_ASK)
		ok &= !step(&r, none, now, &at) && at == now + ZEVPN_RISE_ASK;
	ok &= step(&r, none, 11000, &at) && !at;
	/* the link goes meanwhile, and the time begins anew with the next one */
	r = (struct zevpn_rise){};
	f = (struct zevpn_rise_facts){ .other = true, .unknown = true };
	ok &= !step(&r, none, 1000, &at) && !step(&r, f, 1200, &at) && !at &&
	      says(&r, false) == ZAPI_EVPN_ES_DOWN;
	return ok && !step(&r, none, 20000, &at) && at == 20500 && !step(&r, lacp, 20500, &at) &&
	       at == 20600;
}

/* This node has kept the host off its link and lets it go: the host is back a little later. */
static bool behind_a_hold(void)
{
	struct zevpn_rise_facts f = { .link = true, .waits = true, .other = true };
	struct zevpn_rise r = { .up = true };
	int64_t at;
	bool ok;

	f.held = true;
	ok = !step(&r, f, 1000, &at) && !at && says(&r, false) == ZAPI_EVPN_ES_DOWN;
	/* however long that was, the time begins with its end */
	ok &= !step(&r, f, 60000, &at) && !at;
	f.held = false;
	ok &= !step(&r, f, 60010, &at) && at == 60010 + ZEVPN_RISE_LOOK &&
	      says(&r, false) == ZAPI_EVPN_ES_WAITS;
	f.host_takes = true;
	ok &= step(&r, f, 60700, &at) && !at;
	/* a port that is to be elected is back at once */
	f = (struct zevpn_rise_facts){ .link = true, .other = true, .held = true };
	ok &= !step(&r, f, 70000, &at) && !at;
	f.held = false;
	return ok && step(&r, f, 70010, &at) && !at;
}

/*
 * One node serves the whole port, or all do, and that changes at any time.
 *
 * Each state that can be reached, with each set of facts behind it, at once and in the order of
 * the walk: so each order of events is in it, of any length. Times are in ticks of 100 ms.
 *
 * What is true of the link stands beside what the kernel shows of it: for up to two ticks behind
 * a new link it shows what was said on the old one.
 */
#define TICK	  100
#define OLD_TICKS 2
#define TICKS(ms) ((ms) / TICK)
/* what is older than all limits is of one age */
#define AGE_MAX	  (TICKS(ZEVPN_RISE_WAIT) + 1)
#define WHOLE_NOW ((int64_t)100000000)

enum {
	W_LINK,
	W_LACP,
	W_US,
	W_SERVER,
	W_OTHER,
	W_HELD,
	W_UNKNOWN,
	W_ANNOUNCED,
	W_OLD,
	W_WHOLE,
	W_TAKES,
	W_FACTS
};

static const char *const whole_names[W_FACTS] = {
	"link",
	"LACP",
	"we hear the host",
	"the host hears us",
	"another node",
	"held",
	"no answer",
	"announced already",
	"heard on the old link",
	"one serves",
	"the host takes frames",
};

/* the ages count from 1, 0: it is not so */
struct whole {
	struct zevpn_rise rise;
	/* of the kernel */
	uint8_t old_left;
	bool link;
	/* what must hold, with ages of its own */
	bool up;
	uint8_t waited, heard, unanswered;
	/*
	 * Whatever mode the port was in: for how long each look at the link has shown that the two
	 * hear each other, one tick more than the settling at most
	 */
	uint8_t shown;
};

#define WHOLE_STATES (1 << 16)
static struct whole whole_seen[WHOLE_STATES];
static uint64_t whole_keys[WHOLE_STATES];
static uint32_t whole_slots[WHOLE_STATES * 2];
static uint32_t whole_count;

static uint64_t whole_age(int64_t since)
{
	return since ? MIN((WHOLE_NOW - since) / TICK + 1, (int64_t)AGE_MAX) : 0;
}

static int64_t whole_since(uint64_t age)
{
	return age ? WHOLE_NOW - (int64_t)(age - 1) * TICK : 0;
}

/* The state at the time WHOLE_NOW, noted if it is a new one */
static void whole_note(struct whole w)
{
	const uint64_t since = whole_age(w.rise.since), heard = whole_age(w.rise.heard_since),
		       unknown = whole_age(w.rise.unknown_since);
	const uint64_t key = 1 | (uint64_t)w.rise.up << 1 | (uint64_t)w.up << 2 |
			     (uint64_t)w.link << 3 | (uint64_t)w.old_left << 4 | since << 8 |
			     heard << 16 | unknown << 24 | (uint64_t)w.waited << 32 |
			     (uint64_t)w.heard << 40 | (uint64_t)w.unanswered << 48 |
			     (uint64_t)w.shown << 56;
	uint32_t slot = (key * 0x9e3779b97f4a7c15ULL) >> 47;

	while (whole_slots[slot]) {
		if (whole_keys[whole_slots[slot] - 1] == key)
			return;
		slot = (slot + 1) % array_size(whole_slots);
	}
	assert(whole_count < WHOLE_STATES);
	w.rise.since = whole_since(since);
	w.rise.heard_since = whole_since(heard);
	w.rise.unknown_since = whole_since(unknown);
	whole_keys[whole_count] = key;
	whole_seen[whole_count] = w;
	whole_slots[slot] = ++whole_count;
}

static bool whole_step(struct zevpn_rise *rise, struct zevpn_rise_facts facts, uint8_t own,
		       uint8_t host, int64_t now, int64_t *look_at)
{
	const struct zevpn_rise before = *rise;
	bool up;

	facts.hear_each_other =
		!facts.unknown &&
		zevpn_rise_hear_each_other(own, fault == FAULT_WHOLE_HEARD_ONE_WAY ? own : host);
	if (fault == FAULT_WHOLE_OLD_STATE && facts.hear_each_other)
		rise->heard_since = now - ZEVPN_RISE_SETTLES;
	if (fault == FAULT_WHOLE_WAITS_ALONE)
		facts.other = true;
	if (fault == FAULT_WHOLE_DOWN_WITH_LACP && facts.waits && facts.other &&
	    !facts.hear_each_other)
		rise->up = false;
	if (fault == FAULT_WHOLE_ELECTED_WAITS)
		facts.announced = false;
	if (fault == FAULT_WHOLE_ONE_ANSWER_MISSING && facts.unknown)
		rise->unknown_since = rise->since;
	if (fault == FAULT_WHOLE_NEVER_AN_ANSWER)
		rise->unknown_since = 0;
	if (fault == FAULT_WHOLE_NO_ANSWER_IS_NO)
		facts.unknown = false;
	if (fault == FAULT_WHOLE_HELD)
		facts.held = false;
	up = zevpn_rise_step(rise, &facts, now, look_at);
	steps++;
	if (fault == FAULT_WHOLE_LIMIT && rise->since && now - rise->since >= ZEVPN_RISE_WAIT)
		up = rise->up = true;
	if (fault == FAULT_WHOLE_NOT_ASKED_AGAIN)
		*look_at = 0;
	if (fault == FAULT_WHOLE_ASKED_TOO_OFTEN && *look_at)
		*look_at = MIN(*look_at, now + ZEVPN_RISE_LOOK);
	if (fault == FAULT_WHOLE_ASKED_LATE && *look_at && !facts.unknown &&
	    now - rise->since >= ZEVPN_RISE_WAIT)
		*look_at = now + ZEVPN_RISE_LOOK_LATER;
	if (fault == FAULT_WHOLE_SILENCE_COUNTS && !facts.unknown && rise->since)
		rise->heard_since = rise->heard_since ? rise->heard_since : before.heard_since;
	if (fault == FAULT_WHOLE_KEPT_OVER_A_MODE && !facts.whole && rise->since)
		rise->heard_since = before.heard_since;
	return up;
}

static enum zapi_evpn_es_link whole_says(const struct zevpn_rise *rise, bool announced, bool whole)
{
	return zevpn_rise_says(rise, announced, whole && fault != FAULT_WHOLE_IS_SAID);
}

static void whole_say(const char *what, const struct whole *w, const bool *f, int ticks)
{
	if (failures++ || fault != FAULT_NONE)
		return;
	printf("FAIL %s: waited %u heard %u unanswered %u old %u, then %d ticks and", what,
	       w->waited, w->heard, w->unanswered, w->old_left, ticks);
	for (int i = 0; i < W_FACTS; i++)
		if (f[i])
			printf(", %s", whole_names[i]);
	printf("\n");
}

static uint8_t whole_grown(uint8_t age, bool is_so, int ticks)
{
	return is_so ? (age ? MIN(age + ticks, AGE_MAX) : 1) : 0;
}

/* Whether the port is to count as up, if it has a link that nothing holds. */
static bool whole_ends(const struct whole *w, const bool *f)
{
	if (!f[W_OTHER] || (!f[W_UNKNOWN] && !f[W_LACP]))
		return true;
	if (!f[W_WHOLE])
		return (!f[W_UNKNOWN] && f[W_TAKES]) || w->waited > TICKS(ZEVPN_RISE_WAIT);
	return f[W_ANNOUNCED] || w->heard > TICKS(ZEVPN_RISE_SETTLES) ||
	       w->unanswered > TICKS(ZEVPN_RISE_WAIT);
}

/* In how many ticks a port that waits is to be looked at */
static int whole_due(const struct whole *w, const bool *f)
{
	int due = TICKS(f[W_UNKNOWN] ? ZEVPN_RISE_ASK : ZEVPN_RISE_LOOK);

	if (!f[W_WHOLE])
		return MIN(due, TICKS(ZEVPN_RISE_WAIT) + 1 - w->waited);
	if (!f[W_UNKNOWN] && w->waited > TICKS(ZEVPN_RISE_WAIT))
		due = TICKS(ZEVPN_RISE_LOOK_LATER);
	if (w->heard)
		due = MIN(due, TICKS(ZEVPN_RISE_SETTLES) + 1 - w->heard);
	if (w->unanswered)
		due = MIN(due, TICKS(ZEVPN_RISE_WAIT) + 1 - w->unanswered);
	return due;
}

/* The time goes on, the facts are f, and the port is looked at. */
static void whole_look(const struct whole *from, const bool *f, int ticks)
{
	const int64_t now = WHOLE_NOW + ticks * TICK;
	const bool there = f[W_LINK] && !f[W_HELD], known = !f[W_UNKNOWN];
	const struct zevpn_rise_facts facts = {
		.link = f[W_LINK],
		.waits = f[W_LACP] && known,
		.other = f[W_OTHER],
		.held = f[W_HELD],
		.unknown = !known,
		.announced = f[W_ANNOUNCED],
		.whole = f[W_WHOLE],
		.host_takes = f[W_TAKES] && f[W_LACP] && known,
	};
	struct whole w = *from;
	uint8_t own = LACP_STATE_LACP_ACTIVITY | LACP_STATE_AGGREGATION, host = own;
	bool up, hear, shown;
	int64_t look_at, due = 0;
	enum zapi_evpn_es_link waits;

	w.link = f[W_LINK];
	if (!w.link)
		w.old_left = 0;
	else if (!from->link)
		w.old_left = f[W_OLD] ? OLD_TICKS : 0;
	else
		w.old_left -= MIN(w.old_left, ticks);
	/* a bond that hears nobody has no state of the host, but the one it has made up */
	if (!w.old_left && !f[W_US]) {
		own |= LACP_STATE_DEFAULTED;
		host = LACP_STATE_LACP_TIMEOUT;
	} else if (!w.old_left && !f[W_SERVER]) {
		host |= LACP_STATE_DEFAULTED;
	}
	hear = f[W_LACP] && known && (w.old_left || (f[W_US] && f[W_SERVER]));
	if (!f[W_LACP])
		own |= LACP_STATE_DEFAULTED;

	w.up = from->up && there;
	w.waited = whole_grown(from->waited, there && !w.up, ticks);
	/* what one mode waits for is not what the other one has waited for */
	w.heard = whole_grown(from->heard, w.waited && hear && f[W_WHOLE], ticks);
	w.unanswered = whole_grown(from->unanswered, w.waited && !known && f[W_WHOLE], ticks);
	w.shown = MIN(whole_grown(from->shown, w.waited && hear, ticks),
		      TICKS(ZEVPN_RISE_SETTLES) + 1);
	shown = w.shown > TICKS(ZEVPN_RISE_SETTLES);
	if (w.waited && whole_ends(&w, f)) {
		w.up = true;
		w.waited = w.heard = w.unanswered = w.shown = 0;
	}
	if (w.waited)
		due = whole_due(&w, f);

	waits = w.waited && !f[W_WHOLE] ? ZAPI_EVPN_ES_WAITS : ZAPI_EVPN_ES_DOWN;

	up = whole_step(&w.rise, facts, own, host, now, &look_at);
	if (up != w.up)
		whole_say(up ? "it counts as up too early" : "it does not count as up", from, f,
			  ticks);
	if (look_at != (due ? now + due * TICK : 0))
		whole_say("the time is wrong", from, f, ticks);
	/* without a word of what the function goes by */
	if (up && !from->up && f[W_WHOLE] && f[W_OTHER] && f[W_LACP] && known && !f[W_ANNOUNCED]) {
		if (!(f[W_US] && f[W_SERVER]))
			whole_say("the role is taken, and the two do not hear each other", from, f,
				  ticks);
		if (!shown)
			whole_say("the role is taken, and the two were not heard all the time",
				  from, f, ticks);
	}
	if (!up && there && !f[W_OTHER])
		whole_say("nobody serves", from, f, ticks);
	if (whole_says(&w.rise, up, f[W_WHOLE]) != (up ? ZAPI_EVPN_ES_UP : waits) ||
	    whole_says(&w.rise, false, f[W_WHOLE]) != (up ? ZAPI_EVPN_ES_DOWN : waits))
		whole_say("bgpd hears something else of the port", from, f, ticks);

	/* back to the time of all states */
	if (w.rise.since)
		w.rise.since -= ticks * TICK;
	if (w.rise.heard_since)
		w.rise.heard_since -= ticks * TICK;
	if (w.rise.unknown_since)
		w.rise.unknown_since -= ticks * TICK;
	whole_note(w);
}

static void whole_walk(void)
{
	/* at once, the next look, the end of the settling, the later look, and the limit */
	static const int waits[] = { 0, 1, 5, 10, TICKS(ZEVPN_RISE_WAIT) };
	bool f[W_FACTS];

	whole_count = 0;
	memset(whole_slots, 0, sizeof(whole_slots));
	whole_note((struct whole){});
	for (uint32_t at = 0; at < whole_count; at++)
		for (size_t wait = 0; wait < array_size(waits); wait++)
			for (int set = 0; set < 1 << W_FACTS; set++) {
				for (int i = 0; i < W_FACTS; i++)
					f[i] = set & (1 << i);
				whole_look(&whole_seen[at], f, waits[wait]);
				/* the states behind a wrong one are of no use */
				if (failures)
					return;
			}
}

/* The two states of a link in LACP, each against each */
static bool hear_each_other(void)
{
	const uint8_t deaf = LACP_STATE_DEFAULTED | LACP_STATE_EXPIRED;
	bool ok = true;

	for (int own = 0; own <= UINT8_MAX; own++)
		for (int host = 0; host <= UINT8_MAX; host++)
			ok &= zevpn_rise_hear_each_other(own, host) ==
			      (!(own & deaf) && !(host & deaf));
	/* as a bond of Linux shows a new link, a host that hears nobody yet, and one that does */
	return ok && !zevpn_rise_hear_each_other(0xc7, 0x02) &&
	       !zevpn_rise_hear_each_other(0x47, 0x00) &&
	       !zevpn_rise_hear_each_other(0x07, 0x47) && zevpn_rise_hear_each_other(0x07, 0x07);
}

/* Each case is the return of a node beside one that serves. */
static bool whole_by_hand(void)
{
	const struct zevpn_rise_facts silent = {
		.link = true, .waits = true, .whole = true, .other = true
	};
	struct zevpn_rise_facts hear = silent, f;
	struct zevpn_rise r = {};
	int64_t at;
	bool ok;

	hear.hear_each_other = true;
	/* the plain one: the state of the old link, then nothing, then the first frames */
	ok = !zevpn_rise_step(&r, &hear, 1000, &at) && at == 1100;
	ok &= !zevpn_rise_step(&r, &hear, 1100, &at) && at == 1200;
	ok &= !zevpn_rise_step(&r, &silent, 1200, &at) && at == 1300;
	ok &= zevpn_rise_says(&r, false, true) == ZAPI_EVPN_ES_DOWN;
	ok &= !zevpn_rise_step(&r, &hear, 1900, &at) && at == 2000;
	ok &= !zevpn_rise_step(&r, &hear, 2399, &at) && at == 2400;
	ok &= zevpn_rise_step(&r, &hear, 2400, &at) && !at;
	/* the host is silent later */
	ok &= zevpn_rise_step(&r, &silent, 500000, &at) && !at;

	/* the host is late for an hour, and then heard */
	r = (struct zevpn_rise){};
	ok &= !zevpn_rise_step(&r, &silent, 1000, &at) && at == 1100;
	ok &= !zevpn_rise_step(&r, &silent, 3601000, &at) && at == 3602000;
	ok &= !zevpn_rise_step(&r, &hear, 3602000, &at) && at == 3602500;
	ok &= zevpn_rise_step(&r, &hear, 3602500, &at) && !at;

	/* the other node goes meanwhile */
	r = (struct zevpn_rise){};
	f = silent;
	ok &= !zevpn_rise_step(&r, &silent, 1000, &at);
	f.other = false;
	ok &= zevpn_rise_step(&r, &f, 60000, &at) && !at;

	/* the mode is another one while the host is silent for a moment */
	r = (struct zevpn_rise){};
	f = silent;
	f.whole = false;
	ok &= !zevpn_rise_step(&r, &hear, 1000, &at);
	ok &= !zevpn_rise_step(&r, &f, 1200, &at) && !zevpn_rise_step(&r, &hear, 1600, &at);
	ok &= !zevpn_rise_step(&r, &hear, 2099, &at) && zevpn_rise_step(&r, &hear, 2100, &at);

	/* one question gets no answer behind an hour, and no other does */
	r = (struct zevpn_rise){};
	f = silent;
	f.unknown = true;
	f.waits = false;
	ok &= !zevpn_rise_step(&r, &silent, 1000, &at);
	ok &= !zevpn_rise_step(&r, &f, 3601000, &at) && at == 3601500;
	ok &= !zevpn_rise_step(&r, &silent, 3601500, &at) && at == 3602500;
	ok &= !zevpn_rise_step(&r, &f, 3602500, &at) && !zevpn_rise_step(&r, &f, 3612499, &at) &&
	      at == 3612500;
	return ok && zevpn_rise_step(&r, &f, 3612500, &at) && !at;
}

/*
 * The port with its sign to the host and with what it serves by, beside a node that serves with
 * a lower preference. speaks_at: the host speaks LACP from then on, 0: never. Returns whether
 * the segment was announced once and no more, and stays so. *first is the time of it, 0: never.
 */
static bool beside_the_sign(bool silent_down, bool preferred, int64_t speaks_at, int64_t *first,
			    int *link_downs)
{
	struct zevpn_signal signal = {};
	struct zevpn_signal_wish wish = {};
	struct zevpn_serves serves = {};
	struct zevpn_rise rise = {};
	bool announced = false, was_down = false;
	int64_t since = 0, at;
	int changes = 0;

	*first = 0;
	*link_downs = 0;
	for (int64_t now = TICK; now <= 600000; now += TICK) {
		const bool link = !wish.down, speaks = link && speaks_at && now >= speaks_at;
		const struct zevpn_rise_facts facts = {
			.link = link,
			.waits = true,
			.whole = true,
			.other = true,
			.hear_each_other = speaks,
			.announced = announced,
		};
		const bool up = zevpn_rise_step(&rise, &facts, now, &at);
		/* elected 3 s behind its ES route */
		const bool open = preferred && announced && now - since >= 3000;
		const struct zevpn_signal_facts told = {
			.whole_here = true,
			.there = ZEVPN_SIGNAL_THERE_WHOLE,
			.any_open = open,
			.all_closed = !open,
			.lacp = true,
			.lacp_known = true,
			.silent_down = silent_down,
			.link = up || rise.since,
			.partner = speaks,
		};
		struct zevpn_serves_facts can = { .whole_here = true, .link = up };
		const bool was = announced;

		wish = zevpn_signal_step(&signal, &told, now);
		can.down = wish.down;
		announced = zevpn_serves_step(&serves, &can, now, &at);
		if (announced != was) {
			changes++;
			since = now;
			if (!*first)
				*first = now;
		}
		*link_downs += wish.down && !was_down;
		was_down = wish.down;
	}
	return changes <= 1 && announced == !!*first;
}

static bool whole_and_sign(void)
{
	int64_t first;
	int downs;
	bool ok;

	/* a silent host: the link stays up, and the other node serves for good */
	ok = beside_the_sign(false, true, 0, &first, &downs) && !first && !downs;
	ok &= beside_the_sign(false, false, 0, &first, &downs) && !first && !downs;
	/* one that is late */
	ok &= beside_the_sign(false, true, 60000, &first, &downs) && !downs &&
	      first >= 60000 + ZEVPN_RISE_SETTLES &&
	      first <= 60000 + ZEVPN_RISE_SETTLES + ZEVPN_RISE_LOOK_LATER;
	/* the operator wants links down that nobody answers on: then the segment is announced */
	ok &= beside_the_sign(true, true, 0, &first, &downs) && downs == 1 &&
	      first == TICK + ZEVPN_SIGNAL_SILENT;
	ok &= beside_the_sign(true, false, 0, &first, &downs) && downs == 1 &&
	      first == TICK + ZEVPN_SIGNAL_SILENT;
	return ok && beside_the_sign(true, true, 5000, &first, &downs) && !downs &&
	       first == 5000 + ZEVPN_RISE_SETTLES;
}

static void check(const char *what, bool ok)
{
	printf("%s: %s\n", what, ok ? "OK" : "failed");
	if (!ok)
		failures++;
}

int main(void)
{
	unsigned long bad;
	char what[128];

	check("by hand", by_hand());
	check("beside another node", with_another());
	check("without an answer of the kernel", without_an_answer());
	check("behind a hold", behind_a_hold());
	walk_all();
	check("every sequence of facts and times", !failures);
	check("the states of a link", hear_each_other());
	check("the whole port by hand", whole_by_hand());
	check("the whole port and the sign", whole_and_sign());
	bad = failures;
	failures = 0;
	whole_walk();
	check("the whole port, every state with every fact", !failures);
	bad += failures;
	printf("steps: %lu, states: %u\n", steps, whole_count);
	for (int i = FAULT_NONE + 1; i < FAULT_MAX; i++) {
		fault = i;
		failures = 0;
		if (i < FAULT_WHOLE)
			walk_all();
		else
			whole_walk();
		snprintfrr(what, sizeof(what), "fault: %s", fault_names[i]);
		if (!failures)
			bad++;
		printf("%s: %s\n", what, failures ? "OK" : "failed");
	}
	return bad ? 1 : 0;
}
