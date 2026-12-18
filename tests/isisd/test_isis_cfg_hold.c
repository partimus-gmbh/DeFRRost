// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When isisd generates its LSPs: every cell of the table of
 * isis_cfg_hold_step(), every sequence of up to seven events from isisd's
 * start checked against what the hold promises, and the runs of a start, a
 * load, a first configuration that fails, a connection lost on the way, two
 * loads at once and a load that outlives the bound.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "isisd/isis_cfg_hold.h"

#define ARM  ISIS_CFG_HOLD_ARM_BOUND
#define STOP ISIS_CFG_HOLD_CANCEL_BOUND
#define ALL  ISIS_CFG_HOLD_GENERATE_ALL
#define GO   ISIS_CFG_HOLD_GO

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
 * The states of the table, each named by the events that lead to it from
 * isisd's start: the first configuration awaited or not, no, one or two
 * loads, and the bound run out or not. A state is compared with another
 * whole, so the table holds for any shape of struct isis_cfg_hold.
 */
#define S    ISIS_CFG_HOLD_START
#define LB   ISIS_CFG_HOLD_LOAD_BEGIN
#define X    ISIS_CFG_HOLD_BOUND_EXPIRED
#define NONE ISIS_CFG_HOLD_EVENT_COUNT

#define MAX_PATH 4

struct path {
	enum isis_cfg_hold_event e[MAX_PATH];
};

/* clang-format off */
#define P_FREE  { { NONE } }
#define P_F     { { S, NONE } }
#define P_L1    { { LB, NONE } }
#define P_L2    { { LB, LB, NONE } }
#define P_L3    { { LB, LB, LB, NONE } }
#define P_FL1   { { S, LB, NONE } }
#define P_FL2   { { S, LB, LB, NONE } }
#define P_FL3   { { S, LB, LB, LB } }
#define P_XF    { { S, X, NONE } }
#define P_XL1   { { LB, X, NONE } }
#define P_XL2   { { LB, LB, X, NONE } }
#define P_XFL1  { { S, LB, X, NONE } }
#define P_XFL2  { { S, LB, LB, X } }
/* clang-format on */

/* The state the events of path lead to from isisd's start. */
static void reach(struct isis_cfg_hold *hold, const struct path *path)
{
	memset(hold, 0, sizeof(*hold));
	for (int i = 0; i < MAX_PATH && path->e[i] != NONE; i++)
		isis_cfg_hold_step(hold, path->e[i]);
}

/*
 * One row of the table: from a state the event gives the bits and the
 * state after it. ALL is in the bits only when a generation was wanted
 * before: the row says "released", the check adds ALL then.
 */
struct row {
	const char *from_name;
	struct path from;
	enum isis_cfg_hold_event event;
	struct path to;
	uint8_t out;
	bool released;
};

#define ROW(from, event, to, out, released) { #from, from, event, to, out, released }

/* clang-format off */
static const struct row table[] = {
	/* a reason that begins while held keeps the bound as it runs */
	ROW(P_FREE, ISIS_CFG_HOLD_START, P_F, ARM, false),
	ROW(P_F, ISIS_CFG_HOLD_START, P_F, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_START, P_FL1, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_START, P_FL2, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_START, P_FL1, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_START, P_FL2, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_START, P_F, ARM, false),
	ROW(P_XL1, ISIS_CFG_HOLD_START, P_FL1, ARM, false),
	ROW(P_XL2, ISIS_CFG_HOLD_START, P_FL2, ARM, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_START, P_FL1, ARM, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_START, P_FL2, ARM, false),

	ROW(P_FREE, ISIS_CFG_HOLD_CONNECTED, P_F, ARM, false),
	ROW(P_F, ISIS_CFG_HOLD_CONNECTED, P_F, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_CONNECTED, P_FL1, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_CONNECTED, P_FL2, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_CONNECTED, P_FL1, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_CONNECTED, P_FL2, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_CONNECTED, P_F, ARM, false),
	ROW(P_XL1, ISIS_CFG_HOLD_CONNECTED, P_FL1, ARM, false),
	ROW(P_XL2, ISIS_CFG_HOLD_CONNECTED, P_FL2, ARM, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_CONNECTED, P_FL1, ARM, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_CONNECTED, P_FL2, ARM, false),

	ROW(P_FREE, ISIS_CFG_HOLD_LOST, P_FREE, 0, false),
	ROW(P_F, ISIS_CFG_HOLD_LOST, P_F, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_LOST, P_L1, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_LOST, P_L2, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_LOST, P_FL1, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_LOST, P_FL2, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_LOST, P_XF, 0, false),
	ROW(P_XL1, ISIS_CFG_HOLD_LOST, P_XL1, 0, false),
	ROW(P_XL2, ISIS_CFG_HOLD_LOST, P_XL2, 0, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_LOST, P_XFL1, 0, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_LOST, P_XFL2, 0, false),

	ROW(P_FREE, ISIS_CFG_HOLD_FIRST_DONE, P_FREE, 0, false),
	ROW(P_F, ISIS_CFG_HOLD_FIRST_DONE, P_FREE, STOP, true),
	ROW(P_L1, ISIS_CFG_HOLD_FIRST_DONE, P_L1, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_FIRST_DONE, P_L2, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_FIRST_DONE, P_L1, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_FIRST_DONE, P_L2, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_FIRST_DONE, P_FREE, 0, false),
	ROW(P_XL1, ISIS_CFG_HOLD_FIRST_DONE, P_XL1, 0, false),
	ROW(P_XL2, ISIS_CFG_HOLD_FIRST_DONE, P_XL2, 0, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_FIRST_DONE, P_XL1, 0, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_FIRST_DONE, P_XL2, 0, false),

	ROW(P_FREE, ISIS_CFG_HOLD_LOAD_BEGIN, P_L1, ARM, false),
	ROW(P_F, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL1, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_LOAD_BEGIN, P_L2, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_LOAD_BEGIN, P_L3, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL2, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL3, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL1, ARM, false),
	ROW(P_XL1, ISIS_CFG_HOLD_LOAD_BEGIN, P_L2, ARM, false),
	ROW(P_XL2, ISIS_CFG_HOLD_LOAD_BEGIN, P_L3, ARM, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL2, ARM, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_LOAD_BEGIN, P_FL3, ARM, false),

	/* the end of one load of two releases nothing */
	ROW(P_FREE, ISIS_CFG_HOLD_LOAD_END, P_FREE, 0, false),
	ROW(P_F, ISIS_CFG_HOLD_LOAD_END, P_F, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_LOAD_END, P_FREE, STOP, true),
	ROW(P_L2, ISIS_CFG_HOLD_LOAD_END, P_L1, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_LOAD_END, P_F, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_LOAD_END, P_FL1, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_LOAD_END, P_XF, 0, false),
	ROW(P_XL1, ISIS_CFG_HOLD_LOAD_END, P_FREE, 0, false),
	ROW(P_XL2, ISIS_CFG_HOLD_LOAD_END, P_XL1, 0, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_LOAD_END, P_XF, 0, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_LOAD_END, P_XFL1, 0, false),

	ROW(P_FREE, ISIS_CFG_HOLD_GENERATE, P_FREE, GO, false),
	ROW(P_F, ISIS_CFG_HOLD_GENERATE, P_F, 0, false),
	ROW(P_L1, ISIS_CFG_HOLD_GENERATE, P_L1, 0, false),
	ROW(P_L2, ISIS_CFG_HOLD_GENERATE, P_L2, 0, false),
	ROW(P_FL1, ISIS_CFG_HOLD_GENERATE, P_FL1, 0, false),
	ROW(P_FL2, ISIS_CFG_HOLD_GENERATE, P_FL2, 0, false),
	ROW(P_XF, ISIS_CFG_HOLD_GENERATE, P_XF, GO, false),
	ROW(P_XL1, ISIS_CFG_HOLD_GENERATE, P_XL1, GO, false),
	ROW(P_XL2, ISIS_CFG_HOLD_GENERATE, P_XL2, GO, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_GENERATE, P_XFL1, GO, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_GENERATE, P_XFL2, GO, false),

	/* the bound ends the hold, the reasons stay counted */
	ROW(P_FREE, ISIS_CFG_HOLD_BOUND_EXPIRED, P_FREE, 0, false),
	ROW(P_F, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XF, STOP, true),
	ROW(P_L1, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XL1, STOP, true),
	ROW(P_L2, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XL2, STOP, true),
	ROW(P_FL1, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XFL1, STOP, true),
	ROW(P_FL2, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XFL2, STOP, true),
	ROW(P_XF, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XF, 0, false),
	ROW(P_XL1, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XL1, 0, false),
	ROW(P_XL2, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XL2, 0, false),
	ROW(P_XFL1, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XFL1, 0, false),
	ROW(P_XFL2, ISIS_CFG_HOLD_BOUND_EXPIRED, P_XFL2, 0, false),
};
/* clang-format on */

/* The number of states of the table: every row starts from one of them. */
#define TABLE_STATES 11

/* The index of the state name in names, added when new, -1 past TABLE_STATES. */
static int state_index(const char **names, int *nstates, const char *name)
{
	for (int k = 0; k < *nstates; k++)
		if (!strcmp(names[k], name))
			return k;
	if (*nstates == TABLE_STATES)
		return -1;
	names[*nstates] = name;
	return (*nstates)++;
}

/*
 * Every row, from a state that wanted a generation and from one that did
 * not. A generation is wanted only while held: a state that is not held
 * stays the same when one is asked.
 */
static bool test_table(void)
{
	const char *names[TABLE_STATES] = {};
	bool seen[ISIS_CFG_HOLD_EVENT_COUNT][TABLE_STATES] = {};
	int nstates = 0;
	bool ok = true;
	size_t i;
	int wanted, k;

	for (i = 0; i < array_size(table); i++) {
		const struct row *row = &table[i];

		k = state_index(names, &nstates, row->from_name);
		if (k >= 0)
			seen[row->event][k] = true;

		for (wanted = 0; wanted < 2; wanted++) {
			struct isis_cfg_hold hold, want;
			uint8_t want_out = row->out;
			uint8_t out;

			reach(&hold, &row->from);
			if (wanted) {
				if (!isis_cfg_held(&hold))
					continue;
				isis_cfg_hold_step(&hold, ISIS_CFG_HOLD_GENERATE);
			}
			reach(&want, &row->to);
			if (row->released && wanted)
				want_out |= ALL;
			else if (wanted ||
				 (row->event == ISIS_CFG_HOLD_GENERATE && !(row->out & GO)))
				isis_cfg_hold_step(&want, ISIS_CFG_HOLD_GENERATE);

			out = isis_cfg_hold_step(&hold, row->event);
			if (out != want_out || memcmp(&hold, &want, sizeof(hold))) {
				printf("  from %s%s, %s: bits %#x held %d, want bits %#x held %d%s\n",
				       row->from_name, wanted ? " wanted" : "",
				       event_names[row->event], out, isis_cfg_held(&hold),
				       want_out, isis_cfg_held(&want),
				       memcmp(&hold, &want, sizeof(hold)) ? ", another state" : "");
				ok = false;
			}
		}
	}
	for (i = 0; i < ISIS_CFG_HOLD_EVENT_COUNT; i++)
		for (k = 0; k < TABLE_STATES; k++)
			if (!seen[i][k]) {
				printf("  no row for %s from state %d\n", event_names[i], k);
				ok = false;
			}
	return ok;
}

/*
 * What the hold promises, checked over a sequence by a model of its own:
 * the first configuration is awaited from a start or a connection to its
 * end, loads are counted from their begins to their ends, and the hold
 * runs while either is there. The bound starts when a hold begins and
 * ends it: a reason that begins later in the same hold does not start it
 * again, the reasons still there stay counted. A reason that begins after
 * the bound ended a hold begins a new one. A generation goes ahead only
 * when nothing holds, one held back is made exactly once, by the event
 * that ends the hold, and the bound runs exactly while something holds.
 */
struct model {
	bool first;
	int loads;
	bool expired;
	bool wanted;
	bool bound;
};

#define MAX_STEPS 7

static bool model_held(const struct model *m)
{
	return (m->first || m->loads) && !m->expired;
}

static bool check_step(struct model *m, struct isis_cfg_hold *hold, enum isis_cfg_hold_event event,
		       const enum isis_cfg_hold_event *seq, int n)
{
	bool held_before = model_held(m);
	bool held_after;
	bool want_go, want_all, want_arm, want_stop;
	uint8_t out;
	int i;

	switch (event) {
	case ISIS_CFG_HOLD_START:
	case ISIS_CFG_HOLD_CONNECTED:
		m->first = true;
		if (!held_before)
			m->expired = false;
		break;
	case ISIS_CFG_HOLD_LOST:
		break;
	case ISIS_CFG_HOLD_FIRST_DONE:
		m->first = false;
		break;
	case ISIS_CFG_HOLD_LOAD_BEGIN:
		m->loads++;
		if (!held_before)
			m->expired = false;
		break;
	case ISIS_CFG_HOLD_LOAD_END:
		if (m->loads)
			m->loads--;
		break;
	case ISIS_CFG_HOLD_GENERATE:
		if (held_before)
			m->wanted = true;
		break;
	case ISIS_CFG_HOLD_BOUND_EXPIRED:
		if (held_before)
			m->expired = true;
		break;
	case ISIS_CFG_HOLD_EVENT_COUNT:
		break;
	}
	if (!m->first && !m->loads)
		m->expired = false;
	held_after = model_held(m);
	want_go = event == ISIS_CFG_HOLD_GENERATE && !held_before;
	want_all = held_before && !held_after && m->wanted;
	want_arm = !held_before && held_after;
	want_stop = held_before && !held_after;
	if (!held_after)
		m->wanted = false;

	out = isis_cfg_hold_step(hold, event);

	if (!!(out & GO) == want_go && !!(out & ALL) == want_all &&
	    isis_cfg_held(hold) == held_after && !!(out & ARM) == want_arm &&
	    !!(out & STOP) == want_stop) {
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
	printf(" bits %#x, want go %d all %d arm %d stop %d held %d (bound %d)\n", out, want_go,
	       want_all, want_arm, want_stop, held_after, m->bound);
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
		  { ISIS_CFG_HOLD_CONNECTED, 0 }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL },
		  { ISIS_CFG_HOLD_GENERATE, GO });
	/* started with the router: the load of frr.conf ends after the first configuration */
	ok &= RUN("isisd started with a load", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_LOAD_BEGIN, 0 }, { ISIS_CFG_HOLD_CONNECTED, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, STOP | ALL });
	/* a load that ends before the first configuration does not release */
	ok &= RUN("a load ends before the first configuration", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_LOAD_BEGIN, 0 }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, 0 }, { ISIS_CFG_HOLD_CONNECTED, 0 },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* the first configuration fails: the connection closes, the next one brings it */
	ok &= RUN("a first configuration that fails", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, 0 }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_CONNECTED, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* it never arrives: reconnects keep the bound, which releases what was held back */
	ok &= RUN("a first configuration that never arrives", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, 0 }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_CONNECTED, 0 },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_CONNECTED, 0 },
		  { ISIS_CFG_HOLD_BOUND_EXPIRED, STOP | ALL }, { ISIS_CFG_HOLD_GENERATE, GO },
		  { ISIS_CFG_HOLD_LOST, 0 }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP });
	/* started without mgmtd: the bound ends the wait, mgmtd comes later */
	ok &= RUN("isisd started without mgmtd", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_BOUND_EXPIRED, STOP }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL });
	/* mgmtd restarted with the same tree: nothing is asked, nothing is made */
	ok &= RUN("mgmtd restarted with the same tree", { ISIS_CFG_HOLD_START, ARM },
		  { ISIS_CFG_HOLD_CONNECTED, 0 }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP | ALL }, { ISIS_CFG_HOLD_LOST, 0 },
		  { ISIS_CFG_HOLD_CONNECTED, ARM }, { ISIS_CFG_HOLD_FIRST_DONE, STOP });
	/* mgmtd lost in the middle of a load */
	ok &= RUN("mgmtd lost during a load", { ISIS_CFG_HOLD_LOAD_BEGIN, ARM },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_LOST, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, STOP | ALL }, { ISIS_CFG_HOLD_CONNECTED, ARM },
		  { ISIS_CFG_HOLD_FIRST_DONE, STOP });
	/* two vtys load: the end of one does not release the other's */
	ok &= RUN("two loads", { ISIS_CFG_HOLD_LOAD_BEGIN, ARM }, { ISIS_CFG_HOLD_LOAD_BEGIN, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_LOAD_END, 0 },
		  { ISIS_CFG_HOLD_GENERATE, 0 }, { ISIS_CFG_HOLD_LOAD_END, STOP | ALL },
		  { ISIS_CFG_HOLD_GENERATE, GO });
	/* a load still open when the bound ran out ends in the next hold */
	ok &= RUN("a load that outlives the bound", { ISIS_CFG_HOLD_LOAD_BEGIN, ARM },
		  { ISIS_CFG_HOLD_BOUND_EXPIRED, STOP }, { ISIS_CFG_HOLD_GENERATE, GO },
		  { ISIS_CFG_HOLD_LOAD_BEGIN, ARM }, { ISIS_CFG_HOLD_GENERATE, 0 },
		  { ISIS_CFG_HOLD_LOAD_END, 0 }, { ISIS_CFG_HOLD_LOAD_END, STOP | ALL });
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
