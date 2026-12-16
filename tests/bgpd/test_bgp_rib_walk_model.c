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

#include "bgpd/bgp_rd_entry.h"

#define RDS   3
#define KEYS  2
#define ALL   (RDS * KEYS)
#define UNITS 2

struct rib {
	bool route[ALL];
	unsigned int lock[ALL];
	bool entry[RDS];
	struct bgp_rd_entry_state es[RDS];
	bool listed[RDS];
	bool pending;
	/* holds of walkers on entries, by RD */
	unsigned int walker_holds[RDS];
	bool dead_step;
};

enum walk_kind { WALK_HOLD, WALK_STRICT, WALK_AT };

#define WALK_KINDS 3
static const char *const kind_name[] = { "kept", "strict", "at" };

/* the way a strict walker goes on: the one clearing needs */
#define STRICT_RESUME BGP_RIB_RESUME_AFTER

struct walker {
	enum walk_kind kind;
	bool active, done;
	/* the current key, held: the entry of its RD and its destination */
	int cur;
	/* saved between parts, nothing held */
	bool paused;
	int saved;
	unsigned int unit;
	enum bgp_rib_resume resume;
	/* what it sent: key and unit */
	unsigned int sent[ALL][UNITS];
	int last_key, last_unit;
	bool out_of_order;
};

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

/* no walk has more parts than this: every key, each unit, every change */
#define MAX_PARTS (ALL * UNITS + 2 * 2 + 1)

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

static int rd_of(int key)
{
	return key / KEYS;
}

static bool node_exists(const struct rib *rib, int key)
{
	return rib->route[key] || rib->lock[key];
}

static void entry_step(struct rib *rib, int rd, enum bgp_rd_entry_event ev)
{
	unsigned int act = bgp_rd_entry_step(&rib->es[rd], BGP_RD_OWNER_LIVE, ev);

	assert(!(act & BGP_RD_ENTRY_INVALID));
	if (act & BGP_RD_ENTRY_LIST) {
		rib->listed[rd] = true;
		rib->pending = true;
	}
	if (act & BGP_RD_ENTRY_DESTROY)
		rib->entry[rd] = false;
}

static void route_add(struct rib *rib, int key)
{
	int rd = rd_of(key);

	if (!rib->entry[rd]) {
		memset(&rib->es[rd], 0, sizeof(rib->es[rd]));
		rib->entry[rd] = true;
		entry_step(rib, rd, BGP_RD_ENTRY_EV_MADE);
		entry_step(rib, rd, BGP_RD_ENTRY_EV_LINK);
	} else {
		entry_step(rib, rd, BGP_RD_ENTRY_EV_HOLD);
	}
	if (!node_exists(rib, key))
		entry_step(rib, rd, BGP_RD_ENTRY_EV_NODE_ADD);
	rib->route[key] = true;
	entry_step(rib, rd, BGP_RD_ENTRY_EV_RELEASE);
}

static void route_remove(struct rib *rib, int key)
{
	rib->route[key] = false;
	if (!rib->lock[key])
		entry_step(rib, rd_of(key), BGP_RD_ENTRY_EV_NODE_GONE);
}

static void run_release(struct rib *rib)
{
	int rd;

	rib->pending = false;
	for (rd = 0; rd < RDS; rd++)
		if (rib->listed[rd]) {
			rib->listed[rd] = false;
			entry_step(rib, rd, BGP_RD_ENTRY_EV_POP);
		}
}

static void dest_lock(struct rib *rib, int key)
{
	rule(NO_DEAD_STEP, node_exists(rib, key), "a step");
	if (!node_exists(rib, key))
		rib->dead_step = true;
	rib->lock[key]++;
}

/* The last unlock of a destination without a route frees it, as bgp_dest_unlock_node(). */
static void dest_unlock(struct rib *rib, int key)
{
	assert(rib->lock[key]);
	if (!--rib->lock[key] && !rib->route[key])
		entry_step(rib, rd_of(key), BGP_RD_ENTRY_EV_NODE_GONE);
}

static void entry_hold(struct rib *rib, int rd)
{
	entry_step(rib, rd, BGP_RD_ENTRY_EV_HOLD);
	rib->walker_holds[rd]++;
}

static void entry_release(struct rib *rib, int rd)
{
	assert(rib->walker_holds[rd]);
	rib->walker_holds[rd]--;
	entry_step(rib, rd, BGP_RD_ENTRY_EV_RELEASE);
}

/*
 * The first key from which the walk takes one: in RD order, the entries in
 * their root, then the keys with a node in the entry. The successor is
 * found from what the walker holds now, the new key held before the old one
 * is given back.
 */
static int find_from(const struct rib *rib, int from)
{
	int key;

	for (key = from < 0 ? 0 : from; key < ALL; key++)
		if (rib->entry[rd_of(key)] && rib->es[rd_of(key)].phase == BGP_RD_ENTRY_ATTACHED &&
		    node_exists(rib, key))
			return key;
	return -1;
}

static void walker_take(struct rib *rib, struct walker *w, int key)
{
	int old = w->cur;

	if (key >= 0) {
		if (old < 0 || rd_of(old) != rd_of(key))
			entry_hold(rib, rd_of(key));
		dest_lock(rib, key);
	}
	if (old >= 0) {
		dest_unlock(rib, old);
		if (key < 0 || rd_of(old) != rd_of(key))
			entry_release(rib, rd_of(old));
	}
	w->cur = key;
	if (key < 0)
		w->done = true;
}

static void walker_done(struct rib *rib, struct walker *w)
{
	walker_take(rib, w, -1);
}

static void walker_first(struct rib *rib, struct walker *w, enum walk_kind kind)
{
	memset(w, 0, sizeof(*w));
	w->kind = kind;
	w->cur = -1;
	w->saved = -1;
	w->last_key = -1;
	w->active = true;
	walker_take(rib, w, find_from(rib, 0));
}

/* Visit the current key: send the unit due. */
static void walker_visit(struct walker *w)
{
	unsigned int unit = w->kind == WALK_AT ? w->unit : 0;

	if (w->cur < 0)
		return;
	w->sent[w->cur][unit]++;
	if (w->cur < w->last_key || (w->cur == w->last_key && (int)unit <= w->last_unit))
		w->out_of_order = true;
	w->last_key = w->cur;
	w->last_unit = unit;
}

/* The end of a part: keep the locks, or save the key and let go. */
static void walker_pause(struct rib *rib, struct walker *w)
{
	if (w->kind == WALK_HOLD || w->cur < 0)
		return;
	w->saved = w->cur;
	if (w->kind == WALK_STRICT) {
		w->resume = STRICT_RESUME;
	} else if (w->unit + 1 < UNITS) {
		w->resume = BGP_RIB_RESUME_AT;
		w->unit++;
	} else {
		w->resume = BGP_RIB_RESUME_AFTER;
		w->unit = 0;
	}
	walker_done(rib, w);
	w->done = false;
	w->paused = true;
}

/* The next part: go on from what is held, or from the saved key. */
static void walker_next(struct rib *rib, struct walker *w)
{
	int key;

	if (w->done)
		return;
	if (!w->paused) {
		walker_take(rib, w, find_from(rib, w->cur + 1));
		return;
	}
	w->paused = false;
	for (key = find_from(rib, 0); key >= 0; key = find_from(rib, key + 1))
		if (bgp_rib_resume_takes(w->resume, key - w->saved))
			break;
	/* the saved destination is gone: a new one starts with its first unit */
	if (key != w->saved)
		w->unit = 0;
	walker_take(rib, w, key);
}

/* A change between two steps: 0 none, 1..ALL add, ALL+1..2*ALL remove, 2*ALL+1 release. */
#define CHANGES (2 * ALL + 2)

static bool change(struct rib *rib, unsigned int c, bool always[ALL])
{
	if (c == 0)
		return true;
	if (c <= ALL) {
		if (rib->route[c - 1])
			return false;
		route_add(rib, c - 1);
		return true;
	}
	if (c <= 2 * ALL) {
		if (!rib->route[c - 1 - ALL])
			return false;
		route_remove(rib, c - 1 - ALL);
		always[c - 1 - ALL] = false;
		return true;
	}
	if (!rib->pending)
		return false;
	run_release(rib);
	return true;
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
