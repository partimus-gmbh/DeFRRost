// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A walk in parts over a small two-level RIB: three RDs with two keys each,
 * an entry per RD kept by bgp_rd_entry_step(), destinations that stay while
 * a walker locks them. Between two steps of a walk any one change may come:
 * a route added or removed (the current one too), or the release event. A
 * walk goes on after each step in one of three ways: it keeps its locks, it
 * saves its key and goes on strictly after it (as the clearing of a peer),
 * or it saves its key and goes on at it while the destination is not done
 * (as a BMP sync, two peers to send per destination). Every start, every
 * sequence of up to two changes, early exits and two walks at once are
 * tried. The rules of the walk are checked by name.
 */

#include <zebra.h>

#include "printfrr.h"

#include "tests/bgpd/test_bgp_rib_walk_world.h"

static const char *const rules[] = {
#define NOTHING_TWICE 0
	"nothing is visited twice",
#define NOTHING_MISSED 1
	"nothing there for the whole walk is missed",
#define IN_ORDER 2
	"the walk goes forward",
#define ALL_GIVEN_BACK 3
	"every lock and hold is given back, also after an early exit",
#define NO_DEAD_STEP 4
	"no step lands on a destination that is gone",
#define HELD_ENTRY_STAYS 5
	"the entry a walker holds is in its root",
#define NESTED_APART 6
	"two walks at once each keep these rules",
#define NOTHING_LEFT 7
	"after the walks and the release event no empty entry is left",
#define WALK_ENDS 8
	"every walk ends",
};


#define RULES array_size(rules)
static unsigned long broken[RULES];
static char first_broken[RULES][160];
static unsigned long walks;

static void rule(unsigned int r, bool ok, const char *what)
{
	if (ok)
		return;
	if (!broken[r]++)
		snprintfrr(first_broken[r], sizeof(first_broken[r]), "%s", what);
}


static void check_walker(const struct walker *w, const bool always[ALL], bool early,
			 unsigned int rule_twice, const char *what)
{
	unsigned int key, unit, units = w->kind == WALK_AT ? UNITS : 1;

	for (key = 0; key < ALL; key++)
		for (unit = 0; unit < units; unit++) {
			rule(rule_twice, w->sent[key][unit] <= 1, what);
			if (!early && always[key])
				rule(rule_twice == NESTED_APART ? NESTED_APART : NOTHING_MISSED,
				     w->sent[key][unit] == 1, what);
		}
	rule(rule_twice == NESTED_APART ? NESTED_APART : IN_ORDER, !w->out_of_order, what);
}

static void check_rib_after(struct rib *rib, const char *what)
{
	int key, rd;

	for (key = 0; key < ALL; key++)
		rule(ALL_GIVEN_BACK, !rib->lock[key], what);
	for (rd = 0; rd < RDS; rd++)
		rule(ALL_GIVEN_BACK, !rib->walker_holds[rd], what);
	while (rib->pending)
		run_release(rib);
	for (rd = 0; rd < RDS; rd++)
		if (rib->entry[rd])
			rule(NOTHING_LEFT, rib->es[rd].nodes > 0, what);
}

static void check_held(const struct rib *rib, const struct walker *w)
{
	if (w->cur >= 0)
		rule(HELD_ENTRY_STAYS,
		     rib->entry[rd_of(w->cur)] &&
			     rib->es[rd_of(w->cur)].phase == BGP_RD_ENTRY_ATTACHED,
		     "a held entry");
}

/*
 * One walk from rib: after each visit and pause one change, at most
 * changes_left of them, every choice tried; it stops early after stop
 * visits if stop is not 0.
 */
static void walk_from(const struct rib *start, const struct walker *wstart,
		      const bool always_start[ALL], unsigned int changes_left, unsigned int visits,
		      unsigned int stop)
{
	unsigned int c;

	rule(WALK_ENDS, visits <= MAX_PARTS, kind_name[wstart->kind]);
	if (visits > MAX_PARTS)
		return;
	for (c = 0; c < CHANGES; c++) {
		struct rib rib = *start;
		struct walker w = *wstart;
		bool always[ALL];

		if (c && !changes_left)
			break;
		memcpy(always, always_start, sizeof(always));
		walker_visit(&w);
		walker_pause(&rib, &w);
		if (!change(&rib, c, always))
			continue;
		walker_next(&rib, &w);
		check_held(&rib, &w);
		rule(NO_DEAD_STEP, !rib.dead_step, "a step");
		if (rib.dead_step)
			continue;
		if (w.done || (stop && visits + 1 >= stop)) {
			bool early = !w.done;

			walker_done(&rib, &w);
			walks++;
			check_walker(&w, always, early, NOTHING_TWICE, kind_name[w.kind]);
			check_rib_after(&rib, kind_name[w.kind]);
			continue;
		}
		walk_from(&rib, &w, always, changes_left - (c != 0), visits + 1, stop);
	}
}

/* Two walks at once, steps taken in turn, one change between any two. */
static void nested_from(const struct rib *start, const struct walker *astart,
			const struct walker *bstart, const bool always_start[ALL],
			unsigned int changes_left, unsigned int turn)
{
	unsigned int c;

	rule(WALK_ENDS, turn <= 2 * MAX_PARTS, "two walks");
	if (turn > 2 * MAX_PARTS)
		return;
	for (c = 0; c < CHANGES; c++) {
		struct rib rib = *start;
		struct walker a = *astart, b = *bstart;
		struct walker *w = turn % 2 ? &b : &a;
		bool always[ALL];

		if (c && !changes_left)
			break;
		memcpy(always, always_start, sizeof(always));
		if (w->done)
			w = turn % 2 ? &a : &b;
		walker_visit(w);
		walker_pause(&rib, w);
		if (!change(&rib, c, always))
			continue;
		walker_next(&rib, w);
		check_held(&rib, &a);
		check_held(&rib, &b);
		rule(NO_DEAD_STEP, !rib.dead_step, "a step");
		if (rib.dead_step)
			continue;
		if (a.done && b.done) {
			walks++;
			check_walker(&a, always, false, NESTED_APART, "two walks");
			check_walker(&b, always, false, NESTED_APART, "two walks");
			check_rib_after(&rib, "two walks");
			continue;
		}
		nested_from(&rib, &a, &b, always, changes_left - (c != 0), turn + 1);
	}
}

int main(void)
{
	unsigned int set, kind, kind2, stop, r;
	int failed = 0;

	for (set = 0; set < (1u << ALL); set++) {
		struct rib rib = {};
		bool always[ALL];
		int key;

		for (key = 0; key < ALL; key++) {
			always[key] = set & (1u << key);
			if (always[key])
				route_add(&rib, key);
		}
		/* the release event of the start has run */
		while (rib.pending)
			run_release(&rib);
		for (kind = 0; kind < WALK_KINDS; kind++)
			for (stop = 0; stop < 3; stop++) {
				struct rib r0 = rib;
				struct walker w;

				walker_first(&r0, &w, kind);
				if (w.done) {
					walker_done(&r0, &w);
					check_rib_after(&r0, "an empty walk");
					continue;
				}
				walk_from(&r0, &w, always, 2, 0, stop);
			}
		for (kind = 0; kind < WALK_KINDS; kind++)
			for (kind2 = 0; kind2 < WALK_KINDS; kind2++) {
				struct rib r0 = rib;
				struct walker a, b;

				walker_first(&r0, &a, kind);
				walker_first(&r0, &b, kind2);
				if (a.done || b.done) {
					walker_done(&r0, &a);
					walker_done(&r0, &b);
					continue;
				}
				nested_from(&r0, &a, &b, always, 1, 0);
			}
	}

	printf("rib walk model: %lu walks\n", walks);
	for (r = 0; r < RULES; r++) {
		if (!broken[r]) {
			printf("rib walk model, %s: OK\n", rules[r]);
			continue;
		}
		printf("rib walk model, %s: failed %lu times, first in a walk %s\n", rules[r],
		       broken[r], first_broken[r]);
		failed = 1;
	}
	return failed;
}
