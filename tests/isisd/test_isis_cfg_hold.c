// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When isisd generates its LSPs: every cell of the table of
 * isis_cfg_hold_step(), every sequence of up to seven events from isisd's
 * start checked against what the hold promises, and the runs of a start, a
 * load, a first configuration that fails and a connection lost on the way.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "isisd/isis_cfg_hold.h"

#define LOAD  ISIS_CFG_HOLD_LOAD
#define FIRST ISIS_CFG_HOLD_FIRST
#define ARM   ISIS_CFG_HOLD_ARM_BOUND
#define STOP  ISIS_CFG_HOLD_CANCEL_BOUND
#define ALL   ISIS_CFG_HOLD_GENERATE_ALL
#define GO    ISIS_CFG_HOLD_GO

static const char *const event_names[] = {
	[ISIS_CFG_HOLD_START] = "start",
	[ISIS_CFG_HOLD_CONNECTED] = "connected",
	[ISIS_CFG_HOLD_LOST] = "lost",
	[ISIS_CFG_HOLD_FIRST_DONE] = "first configuration applied",
	[ISIS_CFG_HOLD_LOAD_BEGIN] = "load begins",
	[ISIS_CFG_HOLD_LOAD_END] = "load ends",
	[ISIS_CFG_HOLD_GENERATE] = "generation asked",
	[ISIS_CFG_HOLD_BOUND_EXPIRED] = "bound expired",
};

static void report(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
}

/*
 * One row of the table: from the reasons, the event gives the reasons
 * after it and the bits. ALL is in the bits only when a generation was
 * wanted before: the row says "released", the check adds ALL then.
 */
struct row {
	uint8_t from;
	enum isis_cfg_hold_event event;
	uint8_t to;
	uint8_t out;
	bool released;
};

/* clang-format off */
static const struct row table[] = {
	{ 0, ISIS_CFG_HOLD_START, FIRST, ARM, false },
	{ LOAD, ISIS_CFG_HOLD_START, LOAD | FIRST, ARM, false },
	{ FIRST, ISIS_CFG_HOLD_START, FIRST, ARM, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_START, LOAD | FIRST, ARM, false },

	{ 0, ISIS_CFG_HOLD_CONNECTED, FIRST, ARM, false },
	{ LOAD, ISIS_CFG_HOLD_CONNECTED, LOAD | FIRST, ARM, false },
	{ FIRST, ISIS_CFG_HOLD_CONNECTED, FIRST, ARM, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_CONNECTED, LOAD | FIRST, ARM, false },

	{ 0, ISIS_CFG_HOLD_LOST, 0, 0, false },
	{ LOAD, ISIS_CFG_HOLD_LOST, LOAD, 0, false },
	{ FIRST, ISIS_CFG_HOLD_LOST, FIRST, 0, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_LOST, LOAD | FIRST, 0, false },

	{ 0, ISIS_CFG_HOLD_FIRST_DONE, 0, 0, false },
	{ LOAD, ISIS_CFG_HOLD_FIRST_DONE, LOAD, 0, false },
	{ FIRST, ISIS_CFG_HOLD_FIRST_DONE, 0, STOP, true },
	{ LOAD | FIRST, ISIS_CFG_HOLD_FIRST_DONE, LOAD, 0, false },

	{ 0, ISIS_CFG_HOLD_LOAD_BEGIN, LOAD, ARM, false },
	{ LOAD, ISIS_CFG_HOLD_LOAD_BEGIN, LOAD, ARM, false },
	{ FIRST, ISIS_CFG_HOLD_LOAD_BEGIN, LOAD | FIRST, ARM, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_LOAD_BEGIN, LOAD | FIRST, ARM, false },

	{ 0, ISIS_CFG_HOLD_LOAD_END, 0, 0, false },
	{ LOAD, ISIS_CFG_HOLD_LOAD_END, 0, STOP, true },
	{ FIRST, ISIS_CFG_HOLD_LOAD_END, FIRST, 0, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_LOAD_END, FIRST, 0, false },

	{ 0, ISIS_CFG_HOLD_GENERATE, 0, GO, false },
	{ LOAD, ISIS_CFG_HOLD_GENERATE, LOAD, 0, false },
	{ FIRST, ISIS_CFG_HOLD_GENERATE, FIRST, 0, false },
	{ LOAD | FIRST, ISIS_CFG_HOLD_GENERATE, LOAD | FIRST, 0, false },

	{ 0, ISIS_CFG_HOLD_BOUND_EXPIRED, 0, 0, false },
	{ LOAD, ISIS_CFG_HOLD_BOUND_EXPIRED, 0, STOP, true },
	{ FIRST, ISIS_CFG_HOLD_BOUND_EXPIRED, 0, STOP, true },
	{ LOAD | FIRST, ISIS_CFG_HOLD_BOUND_EXPIRED, 0, STOP, true },
};
/* clang-format on */

/* Every row, from a hold that wanted a generation and from one that did not. */
static bool test_table(void)
{
	bool ok = true;
	size_t i;
	int wanted, from;
	bool seen[ISIS_CFG_HOLD_EVENT_COUNT][4] = {};

	for (i = 0; i < array_size(table); i++) {
		const struct row *row = &table[i];

		seen[row->event][row->from] = true;
		for (wanted = 0; wanted < 2; wanted++) {
			struct isis_cfg_hold hold = { .reasons = row->from, .wanted = wanted };
			uint8_t want_out = row->out;
			bool want_wanted;
			uint8_t out;

			/* a generation is wanted only while held */
			if (wanted && !row->from)
				continue;
			if (row->released && wanted)
				want_out |= ALL;
			if (row->released)
				want_wanted = false;
			else if (row->event == ISIS_CFG_HOLD_GENERATE && row->from)
				want_wanted = true;
			else
				want_wanted = wanted;

			out = isis_cfg_hold_step(&hold, row->event);
			if (out != want_out || hold.reasons != row->to ||
			    hold.wanted != want_wanted) {
				printf("  from %#x%s, %s: bits %#x reasons %#x wanted %d, want bits %#x reasons %#x wanted %d\n",
				       row->from, wanted ? " wanted" : "", event_names[row->event],
				       out, hold.reasons, hold.wanted, want_out, row->to,
				       want_wanted);
				ok = false;
			}
		}
	}
	for (i = 0; i < ISIS_CFG_HOLD_EVENT_COUNT; i++)
		for (from = 0; from < 4; from++)
			if (!seen[i][from]) {
				printf("  no row for %s from %#x\n", event_names[i], from);
				ok = false;
			}
	return ok;
}

/*
 * What the hold promises, checked over a sequence by a model of its own:
 * the reasons are the ones begun and not ended (the bound ends all), a
 * generation goes ahead only when nothing holds, one held back is made
 * exactly once, by the event that ends the last reason, and the bound
 * runs exactly while something holds.
 */
struct model {
	bool load, first;
	bool wanted;
	bool bound;
};

#define MAX_STEPS 7

static bool check_step(struct model *m, struct isis_cfg_hold *hold, enum isis_cfg_hold_event event,
		       const enum isis_cfg_hold_event *seq, int n)
{
	bool held_before = m->load || m->first;
	bool held_after;
	bool want_go, want_all;
	uint8_t out;
	int i;

	switch (event) {
	case ISIS_CFG_HOLD_START:
	case ISIS_CFG_HOLD_CONNECTED:
		m->first = true;
		break;
	case ISIS_CFG_HOLD_LOST:
		break;
	case ISIS_CFG_HOLD_FIRST_DONE:
		m->first = false;
		break;
	case ISIS_CFG_HOLD_LOAD_BEGIN:
		m->load = true;
		break;
	case ISIS_CFG_HOLD_LOAD_END:
		m->load = false;
		break;
	case ISIS_CFG_HOLD_GENERATE:
		if (held_before)
			m->wanted = true;
		break;
	case ISIS_CFG_HOLD_BOUND_EXPIRED:
		m->load = m->first = false;
		break;
	case ISIS_CFG_HOLD_EVENT_COUNT:
		break;
	}
	held_after = m->load || m->first;
	want_go = event == ISIS_CFG_HOLD_GENERATE && !held_before;
	want_all = held_before && !held_after && m->wanted;
	if (!held_after)
		m->wanted = false;

	out = isis_cfg_hold_step(hold, event);

	if (!!(out & GO) == want_go && !!(out & ALL) == want_all &&
	    isis_cfg_held(hold) == held_after && (!(out & ARM) || held_after) &&
	    (!(out & STOP) || !held_after) && !((out & ARM) && (out & STOP))) {
		if (out & ARM)
			m->bound = true;
		if (out & STOP)
			m->bound = false;
		/* the bound runs while held: armed at the begin, stopped at the end */
		if (m->bound == held_after)
			return true;
	}
	printf("  after");
	for (i = 0; i <= n; i++)
		printf(" %s,", event_names[seq[i]]);
	printf(" bits %#x reasons %#x, want go %d all %d held %d (bound %d)\n", out, hold->reasons,
	       want_go, want_all, held_after, m->bound);
	return false;
}

static bool walk(enum isis_cfg_hold_event *seq, int depth, int max, struct model m,
		 struct isis_cfg_hold hold, unsigned long *count)
{
	enum isis_cfg_hold_event event;

	if (depth == max)
		return true;
	for (event = 0; event < ISIS_CFG_HOLD_EVENT_COUNT; event++) {
		struct model m2 = m;
		struct isis_cfg_hold hold2 = hold;

		seq[depth] = event;
		(*count)++;
		if (!check_step(&m2, &hold2, event, seq, depth))
			return false;
		if (!walk(seq, depth + 1, max, m2, hold2, count))
			return false;
	}
	return true;
}

static bool test_sequences(void)
{
	enum isis_cfg_hold_event seq[MAX_STEPS];
	struct isis_cfg_hold hold = {};
	struct model m = {};
	unsigned long count = 0;
	bool ok;

	ok = walk(seq, 0, MAX_STEPS, m, hold, &count);
	printf("  %lu steps checked\n", count);
	return ok;
}

/* A run: events in order, the bits each must give. */
struct run_step {
	enum isis_cfg_hold_event event;
	uint8_t out;
};

static bool run(const char *name, const struct run_step *steps, size_t n)
{
	struct isis_cfg_hold hold = {};
	bool ok = true;
	size_t i;

	for (i = 0; i < n; i++) {
		uint8_t out = isis_cfg_hold_step(&hold, steps[i].event);

		if (out != steps[i].out) {
			printf("  %s, step %zu (%s): bits %#x, want %#x\n", name, i + 1,
			       event_names[steps[i].event], out, steps[i].out);
			ok = false;
		}
	}
	if (isis_cfg_held(&hold)) {
		printf("  %s: still held at the end\n", name);
		ok = false;
	}
	return ok;
}

#define RUN(name, ...)                                                                            \
	({                                                                                        \
		static const struct run_step _s[] = { __VA_ARGS__ };                              \
		run(name, _s, array_size(_s));                                                    \
	})

static bool test_runs(void)
{
	bool ok = true;

	/* restarted alone: the first configuration makes the LSPs once */
	ok &= RUN("isisd restarted alone", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL },
		  { ISIS_CFG_HOLD_GENERATE, GO });
	/* started with the router: the load of frr.conf ends after the first configuration */
	ok &= RUN("isisd started with a load", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_LOAD_BEGIN, ARM }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, STOP | ALL });
	/* a load that ends before the first configuration does not release */
	ok &= RUN("a load ends before the first configuration", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_LOAD_BEGIN, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, 0 }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* the first configuration fails: the connection closes, the next one brings it */
	ok &= RUN("a first configuration that fails", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* it never arrives: the bound releases what was held back */
	ok &= RUN("a first configuration that never arrives", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_BOUND_EXPIRED, STOP | ALL },
		  { ISIS_CFG_HOLD_GENERATE, GO });
	/* started without mgmtd: the bound ends the wait, mgmtd comes later */
	ok &= RUN("isisd started without mgmtd", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_BOUND_EXPIRED, STOP }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* mgmtd restarted with the same tree: nothing is asked, nothing is made */
	ok &= RUN("mgmtd restarted with the same tree", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL }, { ISIS_CFG_HOLD_LOST, 0 },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_FIRST_DONE, STOP });
	/* mgmtd lost in the middle of a load */
	ok &= RUN("mgmtd lost during a load", { ISIS_CFG_HOLD_LOAD_BEGIN, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_LOST, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, STOP | ALL }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP });
	return ok;
}

int main(int argc, char **argv)
{
	bool ok = true, one;

	one = test_table();
	report("every cell of the table", one);
	ok &= one;
	one = test_sequences();
	report("every sequence of events from the start", one);
	ok &= one;
	one = test_runs();
	report("the runs of a start, a load, a failure and a loss", one);
	ok &= one;
	return ok ? 0 : 1;
}
