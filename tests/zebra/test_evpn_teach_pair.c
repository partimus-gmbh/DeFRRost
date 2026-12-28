// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_evpn_teach_pair.c with a kernel: every state that the events, a refusal of each op
 * and somebody else can lead to, and every event in each of them
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_teach_pair.h"

/* what has the names in the kernel. TWO: each is an end of another pair of zebra's */
enum thing { NOTHING, OTHER, HALF, TWO, OURS, THINGS };

struct world {
	struct zevpn_pair pair;
	enum thing thing;
	/* the number of the pair, and of the one whose filters this zebra made */
	int number, filters;
	bool wanted, settled, ended;
	/* ops that the kernel may still refuse */
	int refusals;
};

enum {
	PASS,
	WANT,
	UNWANT,
	SETTLE,
	FRAME_FAILS,
	NO_REASON,
	END,
	GOES,
	BECOMES_OTHER,
	IS_DAMAGED,
	FILTERS_GO,
	RESTARTS,
	TIME,
	EVENTS
};

/* a small number for each step of the time: now, and behind the pause */
static int64_t now;
static unsigned long failures;

#define CHECK(what)                                                                               \
	do {                                                                                      \
		if (!(what) && failures++ < 10)                                                   \
			printf("line %d: %s, thing %d state %d wanted %d\n", __LINE__, #what,     \
			       w->thing, w->pair.state, w->wanted);                               \
	} while (0)

/* The caller: it does each op until there is none. refuse: which op of the turn fails */
static void turn(struct world *w, struct zevpn_pair_event ev, int refuse)
{
	int ops = 0;

	for (;;) {
		const enum zevpn_pair_op op = zevpn_pair_step(&w->pair, &ev, now);
		const bool refused = op != ZEVPN_PAIR_OP_NONE && ops++ == refuse;

		if (op == ZEVPN_PAIR_OP_NONE)
			break;
		CHECK(ops <= 8);
		if (ops > 8)
			break;
		ev = (struct zevpn_pair_event){ .type = op == ZEVPN_PAIR_OP_LOOK
								? ZEVPN_PAIR_EV_SEEN
								: ZEVPN_PAIR_EV_DONE,
						.error = refused ? EPERM : 0 };
		if (refused)
			continue;
		switch (op) {
		case ZEVPN_PAIR_OP_NONE:
			break;
		case ZEVPN_PAIR_OP_LOOK:
			ev.seen = w->thing == NOTHING ? ZEVPN_PAIR_SEEN_NONE
				  : w->thing == OTHER ? ZEVPN_PAIR_SEEN_OTHER
				  : w->thing == OURS  ? ZEVPN_PAIR_SEEN_WHOLE
						      : ZEVPN_PAIR_SEEN_DAMAGED;
			ev.into = w->thing == OURS ? w->number : 0;
			ev.out = w->thing == OURS ? w->number + 1 : 0;
			break;
		case ZEVPN_PAIR_OP_MAKE:
			CHECK(w->thing == NOTHING && w->wanted && !w->ended);
			w->thing = OURS;
			/* two numbers are enough to tell a new one from the one before */
			w->number = w->number == 10 ? 20 : 10;
			break;
		case ZEVPN_PAIR_OP_REMOVE:
			CHECK(w->thing == HALF || w->thing == TWO || w->thing == OURS);
			CHECK(w->wanted || w->settled || w->ended);
			CHECK(!(w->thing == OURS && w->wanted && !w->ended));
			w->thing = w->thing == TWO ? HALF : NOTHING;
			w->filters = 0;
			break;
		case ZEVPN_PAIR_OP_EMPTY:
			CHECK(w->thing == OURS);
			w->filters = w->number;
			break;
		}
	}
	/* a pair is used only as it was seen, with the filters of this zebra */
	if (w->pair.state == ZEVPN_PAIR_READY)
		CHECK(w->pair.into && w->pair.out == w->pair.into + 1);
	if (w->pair.state == ZEVPN_PAIR_FAILED)
		CHECK(w->pair.error);
}

static void pass(struct world *w, int refuse)
{
	const struct zevpn_pair_event ev = { .type = ZEVPN_PAIR_EV_PASS,
					     .wanted = w->wanted,
					     .settled = w->settled };

	turn(w, ev, refuse);
}

/* Nobody refuses or changes anything more: what a pass makes of it */
static void settle(struct world world)
{
	struct world *w = &world;
	const enum thing before = w->thing;
	const bool ended = w->ended;

	if (ended)
		return;
	now += 2 * ZEVPN_PAIR_PAUSE;
	pass(w, -1);
	if (before == OTHER)
		CHECK(w->thing == OTHER);
	if (w->wanted) {
		CHECK(w->pair.state == (before == OTHER ? ZEVPN_PAIR_TAKEN : ZEVPN_PAIR_READY));
		if (before != OTHER)
			CHECK(w->thing == OURS && w->pair.into == w->number);
		/* filters that are gone are seen by the next frame, or port, that needs one */
		if (before != OTHER && w->filters != w->number) {
			const struct zevpn_pair_event lost = { .type = ZEVPN_PAIR_EV_LOST,
							       .error = ENOENT };

			turn(w, lost, -1);
			CHECK(w->filters == w->number && w->pair.state == ZEVPN_PAIR_READY);
		}
		/* and it stays so */
		now += 2 * ZEVPN_PAIR_PAUSE;
		pass(w, 1);
		CHECK(w->pair.state == (before == OTHER ? ZEVPN_PAIR_TAKEN : ZEVPN_PAIR_READY));
	} else if (w->settled) {
		/* one that somebody made behind the last look is not zebra's to look for */
		CHECK(w->thing == NOTHING || w->thing == OTHER);
	} else {
		CHECK(w->thing == before);
	}
	now -= w->wanted ? 4 * ZEVPN_PAIR_PAUSE : 2 * ZEVPN_PAIR_PAUSE;
}

static bool act(struct world *w, int event, int refuse)
{
	struct zevpn_pair_event ev = {};

	if (w->ended && event != RESTARTS)
		return false;
	switch (event) {
	case PASS:
		pass(w, refuse);
		return true;
	case WANT:
	case UNWANT:
		if (w->wanted == (event == WANT))
			return false;
		w->wanted = event == WANT;
		pass(w, refuse);
		return true;
	case SETTLE:
		if (w->settled)
			return false;
		w->settled = true;
		pass(w, refuse);
		return true;
	case FRAME_FAILS:
	case NO_REASON:
		/* only somebody else, or a filter that the kernel does not know, brings it about */
		ev = (struct zevpn_pair_event){ .type = ZEVPN_PAIR_EV_LOST,
						.error = event == FRAME_FAILS ? ENOENT : 0 };
		if (w->pair.state != ZEVPN_PAIR_READY)
			return false;
		turn(w, ev, refuse);
		return true;
	case END:
		ev.type = ZEVPN_PAIR_EV_END;
		w->ended = true;
		turn(w, ev, refuse);
		if (refuse < 0)
			CHECK(w->thing == NOTHING || w->thing == OTHER);
		return true;
	case GOES:
	case BECOMES_OTHER:
	case IS_DAMAGED:
		/* what zebra has not made does not get its mark */
		if (event == IS_DAMAGED && w->thing != OURS)
			return false;
		w->thing = event == GOES ? NOTHING : event == IS_DAMAGED ? HALF : OTHER;
		w->filters = 0;
		return refuse < 0;
	case FILTERS_GO:
		if (!w->filters)
			return false;
		w->filters = 0;
		return refuse < 0;
	case RESTARTS:
		memset(&w->pair, 0, sizeof(w->pair));
		w->ended = w->settled = false;
		w->filters = 0;
		return refuse < 0;
	case TIME:
		now += 2 * ZEVPN_PAIR_PAUSE;
		return refuse < 0;
	}
	return false;
}

/* The times as they are to now, so that two states that differ by them alone are one */
static struct world plain(const struct world *w)
{
	struct world p;

	memset(&p, 0, sizeof(p));
	p.pair.state = w->pair.state;
	p.pair.into = w->pair.into;
	p.pair.out = w->pair.out;
	p.pair.error = w->pair.error;
	p.pair.again = w->pair.again > now ? 1 + w->pair.again - now : 0;
	p.pair.wanted = w->pair.wanted;
	p.pair.settled = w->pair.settled;
	p.pair.lost = w->pair.lost && now - w->pair.lost < ZEVPN_PAIR_PAUSE ? 1 : 0;
	p.thing = w->thing;
	p.number = w->number;
	p.filters = w->filters;
	p.wanted = w->wanted;
	p.settled = w->settled;
	p.ended = w->ended;
	p.refusals = w->refusals;
	return p;
}

#define STATES 200000
static struct world states[STATES];
static unsigned int count;

static bool add(const struct world *w)
{
	const struct world p = plain(w);

	for (unsigned int i = 0; i < count; i++)
		if (!memcmp(&states[i], &p, sizeof(p)))
			return false;
	assert(count < STATES);
	memcpy(&states[count++], &p, sizeof(p));
	return true;
}

/* Each device that can have a name, beside each at the other name */
static bool judge_rows(void)
{
	/* bits: there, marked, up, enslaved, and whether it says that the other is its end */
	for (unsigned int i = 0; i < 32 * 32; i++) {
		const unsigned int n = i % 32, f = i / 32;
		const struct zevpn_pair_link near = { .there = n & 1,
						      .proven = n & 2,
						      .up = n & 4,
						      .enslaved = n & 8,
						      .ifindex = 5,
						      .peer = n & 16 ? 6 : 0 };
		const struct zevpn_pair_link far = { .there = f & 1,
						     .proven = f & 2,
						     .up = f & 4,
						     .enslaved = f & 8,
						     .ifindex = 6,
						     .peer = f & 16 ? 5 : 0 };
		const bool near_marked = (n & 3) == 3, far_marked = (f & 3) == 3;
		enum zevpn_pair_seen want = ZEVPN_PAIR_SEEN_OTHER, seen;
		ifindex_t remove;

		if (near_marked || far_marked)
			want = ZEVPN_PAIR_SEEN_DAMAGED;
		else if (!(n & 1) && !(f & 1))
			want = ZEVPN_PAIR_SEEN_NONE;
		/* there, marked, up, in nothing, and each the other's end */
		if (n == 23 && f == 23)
			want = ZEVPN_PAIR_SEEN_WHOLE;
		seen = zevpn_pair_judge(&near, &far, &remove);
		if (seen != want)
			return false;
		/* nothing without the mark is ever removed */
		if (remove ? !(remove == 5 ? near_marked : far_marked) : near_marked || far_marked)
			return false;
	}
	return true;
}

int main(void)
{
	const bool judged = judge_rows();

	struct world start;
	unsigned long steps = 0;

	for (int thing = 0; thing < THINGS; thing++) {
		memset(&start, 0, sizeof(start));
		start.thing = thing;
		start.number = thing == NOTHING || thing == OTHER ? 0 : 10;
		start.refusals = 2;
		add(&start);
	}
	for (unsigned int i = 0; i < count; i++)
		for (int event = 0; event < EVENTS; event++)
			for (int refuse = -1; refuse < 8; refuse++) {
				struct world w = states[i];

				if (refuse >= 0 && !w.refusals)
					break;
				now = 100000;
				w.pair.again = w.pair.again ? now + w.pair.again - 1 : 0;
				w.pair.lost = w.pair.lost ? now : 0;
				w.refusals -= refuse >= 0;
				if (!act(&w, event, refuse))
					continue;
				steps++;
				if (add(&w))
					settle(w);
			}
	printf("%u states, %lu steps, %lu failures\n", count, steps, failures);
	printf("every state, event and refusal: %s\n", failures ? "failed" : "OK");
	printf("what has the names: %s\n", judged ? "OK" : "failed");
	printf("end.\n");
	return failures || !judged ? 1 : 0;
}
