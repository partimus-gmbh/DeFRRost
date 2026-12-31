// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a neighbor is owed of the table (bgp_owed_step()), from the request to the
 * walk of its group (bgp_walk_step()), over two neighbors of one update group and a
 * table of two routes. What the routes are to a neighbor does not depend on each
 * other, so one of the two is followed, the first one or the last one. The other one
 * is a place that the walk comes by.
 *
 * Every state that any sequence of events leads to, each event in each of them. The
 * answer for the route changes without a new best path (an address of this router),
 * or it has a new best path, a neighbor gets another next hop of its own or asks for
 * a refresh, its stored routes are read again and that ends or is given up, its time
 * is over, its session goes and comes back, a walk is one route further, what is
 * queued is written, two groups merge. Asked:
 *  - with nothing left to do both neighbors have what the table says, in the form
 *    that is theirs, and share a group
 *  - EoRR is behind the route that a refresh asked for
 *  - what a neighbor is owed while its stored routes are read waits for their end,
 *    and EoRR with it
 *  - what is owed has someone who asks for it, and it all comes to an end
 *
 * Each promise is seen broken by a fault that is put in for it.
 */

#include <zebra.h>

#include "memory.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_updgrp_walk.h"
#include "tests/bgpd/test_bgp_states.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define NEIGHBORS 2
#define DESTS	  2

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed++;
}

/* What is put in to see a promise broken. */
enum fault {
	NO_FAULT,
	/* the timer is what says that a table is owed, and goes with who stops it */
	TIMER_SAYS,
	/* the wait for the stored routes takes the force away */
	FORCE_LOST,
	/* a request behind another one does not add its force */
	NOT_GROWN,
	/* a walk for two neighbors has the force of the first one alone */
	COMBINED_MILD,
	/* the end of the reads leaves the neighbor held */
	NOT_RELEASED,
	/* a walk that another neighbor asked for answers a held one too */
	TAKEN_HELD,
	/* a request during the reads starts the timer */
	ASKED_HELD,
};

/* A route against what the table says now: a change of the table turns the last two around. */
enum value { NONE, RIGHT, WRONG };

struct neighbor {
	bool up;
	struct bgp_owed owed;
	bool timer;
	/* its stored routes are read again, and it was owed something meanwhile */
	bool reads;
	bool waits;
	/* BoRR went out, EoRR did not */
	bool refresh;
	/* the route as it has it */
	enum value has;
	/* with the next hop that was this neighbor's before */
	bool old_form;
	/* not sent since BoRR */
	bool stale;
};

struct group {
	/* what the group was sent, or is about to be */
	enum value adj;
	bool queued;
	/* it has the version of the table */
	bool version;
	struct bgp_walk walk;
	uint8_t place, mark;
};

struct world {
	enum fault fault;
	/* the place of the route that is followed */
	uint8_t route;
	struct neighbor neighbors[NEIGHBORS];
	/* that of each neighbor, the first one when they share it */
	struct group groups[NEIGHBORS];
	bool shared;

	/* of one step */
	const char *broken;
	uint8_t walked, at;
};

/* the one promise that is asked, NULL for all */
static const char *asked;

/* every event for both neighbors, not only for the one that comes_to() names */
static bool all_for_both;

static const char has_the_table[] = "a neighbor has not what the table says";
static const char has_its_form[] = "a neighbor has a route in the form of before";
static const char eorr_behind[] = "EoRR is in front of a route";
static const char has_a_group[] = "the neighbors share no group";
static const char behind_the_reads[] = "EoRR is there before the stored routes are read";
static const char is_asked_for[] = "no one asks for what is owed";
static const char is_over[] = "it comes to no end";

static void breaks(struct world *w, const char *promise)
{
	if (!w->broken && (!asked || asked == promise))
		w->broken = promise;
}

static struct group *group_of(struct world *w, size_t neighbor)
{
	return &w->groups[w->shared ? 0 : neighbor];
}

static bool in_group(const struct world *w, size_t neighbor, size_t group)
{
	return w->neighbors[neighbor].up && (w->shared ? 0 : neighbor) == group;
}

/* What makes no difference from here on is made the same, so that the states are fewer. */
static void group_plain(struct group *g)
{
	/* only a walk that waits asks what the group was told */
	if (g->walk.state != BGP_WALK_WAIT)
		g->walk.told = false;
	/* the version tells a new group from others, and so does what it was sent */
	if (g->adj)
		g->version = true;
}

static uint64_t world_key(struct world *w)
{
	uint64_t key = 0;

	group_plain(&w->groups[0]);
	group_plain(&w->groups[1]);
	put(&key, w->shared, 1);
	for (size_t i = 0; i < NEIGHBORS; i++) {
		const struct neighbor *n = &w->neighbors[i];
		const struct group *g = &w->groups[i];

		put(&key, n->up, 1);
		put(&key, n->owed.what, 2);
		put(&key, n->owed.held, 1);
		put(&key, n->timer, 1);
		put(&key, n->reads, 1);
		put(&key, n->waits, 1);
		put(&key, n->refresh, 1);
		put(&key, n->has, 2);
		put(&key, n->old_form, 1);
		put(&key, n->stale, 1);
		put(&key, g->adj, 2);
		put(&key, g->queued, 1);
		put(&key, g->version, 1);
		assert(g->walk.moved == !!g->place && g->walk.marked == !!g->mark);
		put(&key, g->walk.state, 2);
		put(&key, g->walk.told, 1);
		put(&key, g->walk.foreign, 1);
		put(&key, g->walk.force, 1);
		put(&key, g->walk.wrapped, 1);
		put(&key, g->place, 2);
		put(&key, g->mark, 2);
	}
	return key;
}

static void world_take(struct world *w, uint64_t key, enum fault fault, uint8_t route)
{
	memset(w, 0, sizeof(*w));
	w->fault = fault;
	w->route = route;
	for (size_t i = NEIGHBORS; i-- > 0;) {
		struct neighbor *n = &w->neighbors[i];
		struct group *g = &w->groups[i];

		g->mark = take(&key, 2);
		g->place = take(&key, 2);
		g->walk.marked = !!g->mark;
		g->walk.moved = !!g->place;
		g->walk.wrapped = take(&key, 1);
		g->walk.force = take(&key, 1);
		g->walk.foreign = take(&key, 1);
		g->walk.told = take(&key, 1);
		g->walk.state = take(&key, 2);
		g->version = take(&key, 1);
		g->queued = take(&key, 1);
		g->adj = take(&key, 2);
		n->stale = take(&key, 1);
		n->old_form = take(&key, 1);
		n->has = take(&key, 2);
		n->refresh = take(&key, 1);
		n->waits = take(&key, 1);
		n->reads = take(&key, 1);
		n->timer = take(&key, 1);
		n->owed.held = take(&key, 1);
		n->owed.what = take(&key, 2);
		n->up = take(&key, 1);
	}
	w->shared = take(&key, 1);
}

/* ---- what a neighbor is owed ---- */

static bool owes(const struct world *w, const struct neighbor *n)
{
	return w->fault == TIMER_SAYS ? n->timer : n->owed.what != BGP_OWED_NOTHING;
}

static void owed_step(struct neighbor *n, enum bgp_owed_event event)
{
	unsigned int todo = bgp_owed_step(&n->owed, event);

	if (CHECK_FLAG(todo, BGP_OWED_DO_TIMER_START))
		n->timer = true;
	if (CHECK_FLAG(todo, BGP_OWED_DO_TIMER_STOP))
		n->timer = false;
}

static void ask(struct world *w, struct neighbor *n, bool force)
{
	if (!n->up)
		return;
	if (w->fault == NOT_GROWN && n->owed.what != BGP_OWED_NOTHING)
		force = false;
	owed_step(n, force ? BGP_OWED_ASK_FORCE : BGP_OWED_ASK);
	n->waits = n->reads;
	if (w->fault == ASKED_HELD)
		n->timer = true;
}

static void reads_begin(struct world *w, struct neighbor *n)
{
	n->reads = true;
	n->waits = n->owed.what != BGP_OWED_NOTHING;
	if (w->fault == TIMER_SAYS) {
		owed_step(n, BGP_OWED_END);
		return;
	}
	owed_step(n, BGP_OWED_HOLD);
	if (w->fault == FORCE_LOST)
		n->owed.what = MIN(n->owed.what, BGP_OWED_TABLE);
}

static void reads_end(struct world *w, struct neighbor *n)
{
	n->reads = false;
	n->waits = false;
	if (w->fault != NOT_RELEASED)
		owed_step(n, BGP_OWED_RELEASE);
}

/* The group of the neighbor is asked, own: by the time of this one. */
static bool taken(struct world *w, struct neighbor *n, bool own)
{
	const bool held = n->owed.held;
	bool force;

	if (w->fault == TAKEN_HELD || (own && w->fault == ASKED_HELD))
		n->owed.held = false;
	force = !n->owed.held && n->owed.what == BGP_OWED_TABLE_FORCE;
	owed_step(n, BGP_OWED_TAKE);
	n->owed.held = held;
	return force;
}

/* ---- a group ---- */

static void group_step(struct group *g, unsigned int todo)
{
	assert(!CHECK_FLAG(todo, BGP_WALK_INVALID));
	if (CHECK_FLAG(todo, BGP_WALK_DO_MARK))
		g->mark = g->place;
	if (CHECK_FLAG(todo, BGP_WALK_DO_REWIND))
		g->place = 0;
	if (!bgp_walk_owes(&g->walk))
		g->place = 0;
	if (!g->walk.marked)
		g->mark = 0;
	if (CHECK_FLAG(todo, BGP_WALK_DO_FINISH))
		g->version = true;
}

static void group_ask(struct group *g, enum bgp_walk_event event)
{
	group_step(g, bgp_walk_step(&g->walk, event));
}

/* the route as it is now to the group */
static void announce(struct group *g, bool force)
{
	if (!force && g->adj == RIGHT)
		return;
	g->adj = RIGHT;
	g->queued = true;
}

static bool table_next(void *arg, bool *behind)
{
	struct world *w = arg;
	struct group *g = &w->groups[w->walked];

	if (g->place == DESTS)
		return false;
	w->at = g->place++;
	*behind = w->at >= g->mark;
	return true;
}

static void table_visit(void *arg)
{
	struct world *w = arg;
	struct group *g = &w->groups[w->walked];

	if (w->at == w->route)
		announce(g, g->walk.force);
}

static bool table_spent(void *arg)
{
	return true;
}

static const struct bgp_walk_table table = {
	.next = table_next,
	.visit = table_visit,
	.spent = table_spent,
};

static void group_written(struct world *w, size_t group)
{
	struct group *g = &w->groups[group];

	g->queued = false;
	for (size_t i = 0; i < NEIGHBORS; i++) {
		if (!in_group(w, i, group))
			continue;
		w->neighbors[i].has = g->adj;
		w->neighbors[i].old_form = false;
		w->neighbors[i].stale = false;
	}
}

/* as update_subgroup_ready_for_merge() asks it */
static bool group_ready(const struct world *w, size_t group)
{
	const struct group *g = &w->groups[group];

	if (g->queued)
		return false;
	for (size_t i = 0; i < NEIGHBORS; i++)
		if (in_group(w, i, group) && owes(w, &w->neighbors[i]))
			return false;
	return bgp_walk_merges(&g->walk);
}

static bool groups_merge(const struct world *w)
{
	const struct group *g = w->groups;

	return !w->shared && w->neighbors[0].up && w->neighbors[1].up && group_ready(w, 0) &&
	       group_ready(w, 1) && g[0].version == g[1].version && !g[0].adj == !g[1].adj;
}

/* The neighbor leaves the group that both share. */
static void split(struct world *w, size_t neighbor)
{
	struct group *from = &w->groups[!neighbor], *to = &w->groups[neighbor];

	if (neighbor == 0)
		*from = *to;
	*to = *from;
	w->shared = false;
	group_step(to, bgp_walk_split(&to->walk, &from->walk));
	to->mark = to->place = 0;
	/* what is queued is announced to the new one again */
	if (to->queued)
		to->adj = RIGHT;
}

/* as peer_af_announce_route() does it */
static void time_is_over(struct world *w, size_t neighbor)
{
	bool force = taken(w, &w->neighbors[neighbor], true);

	if (w->shared && owes(w, &w->neighbors[!neighbor])) {
		bool other = taken(w, &w->neighbors[!neighbor], false);

		if (w->fault != COMBINED_MILD)
			force |= other;
	} else if (w->shared) {
		split(w, neighbor);
	}
	group_ask(group_of(w, neighbor), force ? BGP_WALK_ASK_FORCE : BGP_WALK_ASK);
}

static void goes_away(struct world *w, size_t neighbor)
{
	struct neighbor *n = &w->neighbors[neighbor];

	owed_step(n, BGP_OWED_END);
	n->waits = false;
	n->up = false;
	n->refresh = false;
	n->has = NONE;
	n->old_form = n->stale = false;
	if (w->shared && neighbor == 0)
		w->groups[1] = w->groups[0];
	w->shared = false;
	memset(&w->groups[neighbor], 0, sizeof(w->groups[neighbor]));
}

static bool takes_a_neighbor(const struct group *g)
{
	return !g->version && !g->adj && !g->walk.foreign;
}

static void comes_back(struct world *w, size_t neighbor)
{
	struct group *g = &w->groups[neighbor], *other = &w->groups[!neighbor];

	w->neighbors[neighbor].up = true;
	if (w->neighbors[!neighbor].up && takes_a_neighbor(other)) {
		w->shared = true;
		if (neighbor == 0) {
			*g = *other;
			memset(other, 0, sizeof(*other));
		}
		g = &w->groups[0];
	}
	group_ask(g, BGP_WALK_ASK_LATER);
}

/* Another answer or another best path: what was right for the route no longer is. */
static void route_turns(struct world *w)
{
	static const enum value turned[] = { [NONE] = NONE, [RIGHT] = WRONG, [WRONG] = RIGHT };

	for (size_t i = 0; i < NEIGHBORS; i++) {
		w->neighbors[i].has = turned[w->neighbors[i].has];
		w->groups[i].adj = turned[w->groups[i].adj];
	}
}

/* ---- the events ---- */

enum what {
	ADDRESS,
	BEST_PATH,
	/* of a neighbor */
	FORM,
	REFRESH = FORM + NEIGHBORS,
	READS_BEGIN = REFRESH + NEIGHBORS,
	READS_GIVEN_UP = READS_BEGIN + NEIGHBORS,
	AWAY = READS_GIVEN_UP + NEIGHBORS,
	BACK = AWAY + NEIGHBORS,
	/* from here on: what comes by itself when it can */
	READS_END = BACK + NEIGHBORS,
	TIMER = READS_END + NEIGHBORS,
	EORR = TIMER + NEIGHBORS,
	/* of a group */
	COALESCED = EORR + NEIGHBORS,
	PIECE = COALESCED + NEIGHBORS,
	WRITTEN = PIECE + NEIGHBORS,
	/* the other one becomes part of it */
	MERGED = WRITTEN + NEIGHBORS,
	EVENTS = MERGED + NEIGHBORS,
};

static const char *event_name(uint8_t event, char *buf, size_t len)
{
	static const char *const names[] = {
		"has another next hop of its own",
		"asks for a refresh",
		"has its stored routes read again",
		"has the reads given up",
		"goes away",
		"comes back",
		"has its stored routes read to the end",
		"has its time over",
		"gets EoRR",
		"has its first wait over",
		"is walked for by one step",
		"is written to",
		"gets the other one into its group",
	};

	if (event < FORM)
		snprintfrr(buf, len, "%s", event == ADDRESS ? "address" : "best path");
	else
		snprintfrr(buf, len, "neighbor %u %s", (event - FORM) % NEIGHBORS,
			   names[(event - FORM) / NEIGHBORS]);
	return buf;
}

static bool neighbor_event(struct world *w, uint8_t event, size_t i)
{
	struct neighbor *n = &w->neighbors[i];
	const struct group *g = group_of(w, i);

	if (event == BACK) {
		if (n->up)
			return false;
		comes_back(w, i);
		return true;
	}
	if (event == READS_END) {
		if (!n->reads)
			return false;
		reads_end(w, n);
		ask(w, n, false);
		return true;
	}
	if (!n->up)
		return false;
	switch (event) {
	case FORM:
		n->old_form = n->has && !n->old_form;
		ask(w, n, true);
		return true;
	case REFRESH:
		n->refresh = true;
		n->stale = n->has != NONE;
		ask(w, n, true);
		return true;
	case READS_BEGIN:
		reads_begin(w, n);
		return true;
	case READS_GIVEN_UP:
		if (!n->reads)
			return false;
		reads_end(w, n);
		return true;
	case AWAY:
		goes_away(w, i);
		return true;
	case TIMER:
		if (!n->timer)
			return false;
		time_is_over(w, i);
		return true;
	case EORR:
		if (!n->refresh || owes(w, n) || bgp_walk_owes(&g->walk) || g->queued)
			return false;
		n->refresh = false;
		if (n->waits)
			breaks(w, behind_the_reads);
		if (n->stale) {
			breaks(w, eorr_behind);
			n->has = NONE;
			n->old_form = n->stale = false;
		}
		return true;
	}
	return false;
}

static bool group_event(struct world *w, uint8_t event, size_t i)
{
	struct group *g = &w->groups[i];

	switch (event) {
	case COALESCED:
		if (g->walk.state != BGP_WALK_WAIT)
			return false;
		group_ask(g, BGP_WALK_TIMER);
		return true;
	case PIECE:
		if (g->walk.state != BGP_WALK_OPEN)
			return false;
		w->walked = i;
		group_ask(g, bgp_walk_piece(&g->walk, &table, w));
		return true;
	case WRITTEN:
		if (!g->queued)
			return false;
		group_written(w, i);
		return true;
	case MERGED:
		if (!groups_merge(w))
			return false;
		w->groups[0] = w->groups[i];
		memset(&w->groups[1], 0, sizeof(w->groups[1]));
		w->shared = true;
		return true;
	}
	return false;
}

/* false: this event cannot come now */
static bool world_event(struct world *w, uint8_t event)
{
	const uint8_t i = event < FORM ? 0 : (event - FORM) % NEIGHBORS;

	if (event == ADDRESS) {
		route_turns(w);
		for (size_t n = 0; n < NEIGHBORS; n++)
			ask(w, &w->neighbors[n], false);
		return true;
	}
	if (event == BEST_PATH) {
		route_turns(w);
		for (size_t n = 0; n < NEIGHBORS; n++) {
			struct group *g = &w->groups[n];

			if (!in_group(w, 0, n) && !in_group(w, 1, n))
				continue;
			if (!bgp_walk_takes_change(&g->walk, false))
				continue;
			announce(g, false);
			g->version = true;
		}
		return true;
	}
	return event < COALESCED ? neighbor_event(w, event - i, i) : group_event(w, event - i, i);
}

/* All that comes by itself has come: false while something is left of it. */
static bool one_step(struct world *w)
{
	for (uint8_t event = READS_END; event < EVENTS; event++)
		if (world_event(w, event))
			return true;
	return false;
}

/* With nothing left to do everything is as it is to be. */
static void check_rest(struct world *w)
{
	for (size_t i = 0; i < NEIGHBORS; i++) {
		const struct neighbor *n = &w->neighbors[i];

		if (!n->up)
			continue;
		if (n->refresh)
			breaks(w, is_over);
		if (n->has != RIGHT)
			breaks(w, has_the_table);
		if (n->old_form)
			breaks(w, has_its_form);
	}
	if (w->neighbors[0].up && w->neighbors[1].up && !w->shared)
		breaks(w, has_a_group);
}

static void check(struct world *w)
{
	struct world rest = *w;
	unsigned int steps = 0;

	for (size_t i = 0; i < NEIGHBORS; i++) {
		const struct neighbor *n = &w->neighbors[i];

		if (n->owed.what != BGP_OWED_NOTHING && !n->timer && !n->reads)
			breaks(w, is_asked_for);
	}
	while (one_step(&rest))
		if (++steps > 200) {
			breaks(&rest, is_over);
			break;
		}
	check_rest(&rest);
	if (rest.broken)
		breaks(w, rest.broken);
}

/*
 * The neighbors are alike, and one of them is enough for most: the first one has the next
 * hop or the refresh and the stored routes, the session of the second one goes.
 */
static bool comes_to(uint8_t event)
{
	const size_t neighbor = event < FORM ? 0 : (event - FORM) % NEIGHBORS;

	if (all_for_both || event < FORM || event >= BACK)
		return true;
	return neighbor == (event >= AWAY);
}

/*
 * Returns the promise that is broken, or NULL. force: of the two reasons to send again
 * what is as it was sent, FORM or REFRESH, the one that comes in this run.
 */
static const char *two_neighbors(enum fault fault, uint8_t route, enum what force, bool loud,
				 uint32_t *states)
{
	struct seen seen = {};
	const char *broken = NULL;
	struct world w = { .fault = fault, .route = route };

	seen_add(&seen, world_key(&w), 0, 0);
	for (uint32_t at = 0; at < seen.count && !broken; at++)
		for (uint8_t event = 0; event < EVENTS && !broken; event++) {
			const enum what other = force == FORM ? REFRESH : FORM;
			uint64_t key;

			if ((event >= other && event < other + NEIGHBORS) || !comes_to(event))
				continue;
			world_take(&w, seen.keys[at], fault, route);
			if (!world_event(&w, event))
				continue;
			key = world_key(&w);
			if (!seen_has(&seen, key))
				check(&w);
			broken = w.broken;
			if (broken && loud) {
				printf("  %s, behind:\n", broken);
				seen_print(&seen, at, event, event_name);
			}
			seen_add(&seen, key, at, event);
		}
	if (states)
		*states = seen.count;
	seen_free(&seen);
	return broken;
}

/* ---- */

static void test_named(void)
{
	struct bgp_owed owed = {};

	result("a request makes the debt and starts the timer",
	       bgp_owed_step(&owed, BGP_OWED_ASK) == BGP_OWED_DO_TIMER_START &&
		       owed.what == BGP_OWED_TABLE);
	bgp_owed_step(&owed, BGP_OWED_ASK_FORCE);
	result("force adds to it", owed.what == BGP_OWED_TABLE_FORCE);
	bgp_owed_step(&owed, BGP_OWED_ASK);
	result("and stays behind a request without", owed.what == BGP_OWED_TABLE_FORCE);
	result("the reads stop the timer and leave the debt",
	       bgp_owed_step(&owed, BGP_OWED_HOLD) == BGP_OWED_DO_TIMER_STOP && owed.held &&
		       owed.what == BGP_OWED_TABLE_FORCE);
	result("a walk that another one asked for leaves it too",
	       bgp_owed_step(&owed, BGP_OWED_TAKE) == BGP_OWED_DO_TIMER_STOP &&
		       owed.what == BGP_OWED_TABLE_FORCE);
	result("the end of the reads starts the timer again",
	       bgp_owed_step(&owed, BGP_OWED_RELEASE) == BGP_OWED_DO_TIMER_START && !owed.held &&
		       owed.what == BGP_OWED_TABLE_FORCE);
	result("the debt ends where the group is asked",
	       bgp_owed_step(&owed, BGP_OWED_TAKE) == BGP_OWED_DO_TIMER_STOP &&
		       owed.what == BGP_OWED_NOTHING);
	bgp_owed_step(&owed, BGP_OWED_HOLD);
	result("the reads make none", owed.what == BGP_OWED_NOTHING);
	result("a request during the reads makes one and starts no timer",
	       bgp_owed_step(&owed, BGP_OWED_ASK) == BGP_OWED_DO_TIMER_STOP &&
		       owed.what == BGP_OWED_TABLE);
	result("it ends with the session, the reads go on",
	       bgp_owed_step(&owed, BGP_OWED_END) == BGP_OWED_DO_TIMER_STOP && owed.held &&
		       owed.what == BGP_OWED_NOTHING);
	result("and their end starts no timer then",
	       bgp_owed_step(&owed, BGP_OWED_RELEASE) == BGP_OWED_DO_TIMER_STOP && !owed.held);
}

static void test_fault(const char *name, enum fault fault, enum what force, const char *promise)
{
	asked = promise;
	result(name, two_neighbors(fault, 0, force, false, NULL));
	asked = NULL;
}

/* With the argument "all": every event for both, 100 million states and an hour. */
int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		uint8_t route;
		enum what force;
	} runs[] = {
		{ "every state with a next hop of each, the first route", 0, FORM },
		{ "every state with a next hop of each, the last route", 1, FORM },
		{ "every state with refreshes, the first route", 0, REFRESH },
		{ "every state with refreshes, the last route", 1, REFRESH },
	};
	uint32_t states;

	setvbuf(stdout, NULL, _IOLBF, 0);
	all_for_both = argc > 1 && !strcmp(argv[1], "all");
	test_named();
	for (size_t i = 0; i < array_size(runs); i++) {
		const char *broken = two_neighbors(NO_FAULT, runs[i].route, runs[i].force, true,
						   &states);

		printf("%u states\n", states);
		result(runs[i].name, !broken && states > 1000);
	}
	/* a fault says nothing then */
	if (failed)
		return 1;

	test_fault("a timer that says what is owed is seen by a route", TIMER_SAYS, FORM,
		   has_the_table);
	test_fault("a timer that says what is owed is seen by a next hop", TIMER_SAYS, FORM,
		   has_its_form);
	test_fault("a timer that says what is owed is seen by EoRR", TIMER_SAYS, REFRESH,
		   eorr_behind);
	test_fault("force that is lost in a wait is seen", FORCE_LOST, FORM, has_its_form);
	test_fault("force that a request does not add is seen", NOT_GROWN, FORM, has_its_form);
	test_fault("a walk for two with the force of one is seen", COMBINED_MILD, FORM,
		   has_its_form);
	test_fault("reads that leave the neighbor held are seen", NOT_RELEASED, FORM, is_asked_for);
	test_fault("a walk of another one that answers a held one is seen", TAKEN_HELD, REFRESH,
		   behind_the_reads);
	test_fault("a timer that starts during the reads is seen", ASKED_HELD, REFRESH,
		   behind_the_reads);
	return failed ? 1 : 0;
}
