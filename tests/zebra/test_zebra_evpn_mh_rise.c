// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the port of a segment counts as up, without I/O: every fact against every other,
 * at any time, and every sequence of them
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "printfrr.h"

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
	const enum zapi_evpn_es_link link = zevpn_rise_says(rise, announced);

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
	bad = failures;
	printf("steps: %lu\n", steps);
	for (int i = FAULT_NONE + 1; i < FAULT_MAX; i++) {
		fault = i;
		failures = 0;
		walk_all();
		snprintfrr(what, sizeof(what), "fault: %s", fault_names[i]);
		if (!failures)
			bad++;
		printf("%s: %s\n", what, failures ? "OK" : "failed");
	}
	return bad ? 1 : 0;
}
