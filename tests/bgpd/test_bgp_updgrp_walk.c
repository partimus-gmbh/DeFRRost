// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The walk of a table for a group of receivers, in pieces (bgp_walk_step(),
 * bgp_walk_piece()), over a table of three destinations.
 *
 * One group: every state that any sequence of events leads to, each event in
 * each of them, those included that have no meaning there. A destination
 * comes, changes or goes, the policies change, a refresh is asked for, the
 * group is split off, a piece ends after each number of destinations, what is
 * queued is written or not, the group goes. Asked after each step:
 *  - a group that owes no table has of each destination what the table says,
 *    visited since the last request, and sent again when a refresh asked for it
 *  - no receiver gets an older value behind a newer one
 *  - the timer runs in one state, the walk has a turn in one state
 *  - a walk that is left alone ends, and one that is asked again before each
 *    piece still comes by every destination
 *
 * Two groups of one update group: they merge only with the same routes, also
 * where one was split off from a third or came from other policies, and only
 * a group that was told nothing takes a new receiver.
 * Three walks: between two turns of one each of the others has at most one.
 *
 * Each promise is seen broken by a fault that is put in for it.
 */

#include <zebra.h>

#include "memory.h"
#include "printfrr.h"
#include "privs.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_updgrp_walk.h"

/* Satisfy link requirements from including bgpd.h */
struct zebra_privs_t bgpd_privs = {};

#define DESTS 3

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
	/* a request on the way is taken for done */
	REQUEST_LOST,
	/* a request on the way sends the walk back to the start */
	SENT_BACK,
	/* the end of the table is the end of the walk, also with a mark */
	NO_ROUND,
	/* the mark is one destination before the place of the walk */
	MARK_EARLY,
	/* a change on the way is left to the walk */
	CHANGE_LEFT,
	/* the walk sends what the table said at its start */
	SNAPSHOT,
	/* a group that is split off does not owe what the other one owes */
	SPLIT_LOST,
	/* what is queued stays behind when a group is split off */
	QUEUE_LEFT,
	/* what is sent again ends with the first piece */
	FORCE_SHORT,
	/* a group that goes keeps its turn */
	TURN_KEPT,
	/* the mark ends no walk, the end of the table does */
	MARK_PASSED,
	/* two groups merge by their versions alone */
	MERGE_BY_VERSION,
	/* also when one was told something under other policies */
	MERGE_FOREIGN,
	/* a group that is split off starts with the version of a new one */
	SPLIT_AS_NEW,
};

/* ---- the states seen, each a number, with the way that led there ---- */

struct seen {
	uint64_t *keys;
	uint32_t *from;
	uint8_t *by;
	uint32_t *slots;
	uint32_t count, room, mask;
};

static void seen_index(struct seen *seen, uint32_t at)
{
	uint64_t h = seen->keys[at] * 0x9e3779b97f4a7c15ULL;
	uint32_t i = (h >> 32) & seen->mask;

	while (seen->slots[i])
		i = (i + 1) & seen->mask;
	seen->slots[i] = at + 1;
}

static bool seen_has(const struct seen *seen, uint64_t key)
{
	uint64_t h = key * 0x9e3779b97f4a7c15ULL;

	for (uint32_t i = (h >> 32) & seen->mask; seen->slots && seen->slots[i];
	     i = (i + 1) & seen->mask)
		if (seen->keys[seen->slots[i] - 1] == key)
			return true;
	return false;
}

static void seen_add(struct seen *seen, uint64_t key, uint32_t from, uint8_t by)
{
	if (seen_has(seen, key))
		return;
	if (seen->count == seen->room) {
		seen->room = seen->room ? seen->room * 2 : 1024;
		seen->keys = XREALLOC(MTYPE_TMP, seen->keys, seen->room * sizeof(*seen->keys));
		seen->from = XREALLOC(MTYPE_TMP, seen->from, seen->room * sizeof(*seen->from));
		seen->by = XREALLOC(MTYPE_TMP, seen->by, seen->room * sizeof(*seen->by));
		XFREE(MTYPE_TMP, seen->slots);
		seen->mask = seen->room * 2 - 1;
		seen->slots = XCALLOC(MTYPE_TMP, seen->room * 2 * sizeof(*seen->slots));
		for (uint32_t i = 0; i < seen->count; i++)
			seen_index(seen, i);
	}
	seen->keys[seen->count] = key;
	seen->from[seen->count] = from;
	seen->by[seen->count] = by;
	seen_index(seen, seen->count++);
}

static void seen_free(struct seen *seen)
{
	XFREE(MTYPE_TMP, seen->keys);
	XFREE(MTYPE_TMP, seen->from);
	XFREE(MTYPE_TMP, seen->by);
	XFREE(MTYPE_TMP, seen->slots);
}

/* the events from the start to the state at, and the one behind it */
static void seen_print(const struct seen *seen, uint32_t at, uint8_t by,
		       const char *(*name)(uint8_t by, char *buf, size_t len))
{
	char buf[64];

	if (at)
		seen_print(seen, seen->from[at], seen->by[at], name);
	printf("  %s\n", name(by, buf, sizeof(buf)));
}

/* put and take the fields of a state */
static uint64_t put(uint64_t *key, uint64_t value, unsigned int bits)
{
	assert(value < (1ULL << bits));
	*key = (*key << bits) | value;
	return *key;
}

static unsigned int take(uint64_t *key, unsigned int bits)
{
	unsigned int value = *key & ((1ULL << bits) - 1);

	*key >>= bits;
	return value;
}

static void walk_put(uint64_t *key, const struct bgp_walk *walk)
{
	put(key, walk->state, 2);
	put(key, walk->told, 1);
	put(key, walk->foreign, 1);
	put(key, walk->force, 1);
	put(key, walk->moved, 1);
	put(key, walk->marked, 1);
	put(key, walk->wrapped, 1);
}

static void walk_take(uint64_t *key, struct bgp_walk *walk)
{
	bgp_walk_init(walk);
	walk->wrapped = take(key, 1);
	walk->marked = take(key, 1);
	walk->moved = take(key, 1);
	walk->force = take(key, 1);
	walk->foreign = take(key, 1);
	walk->told = take(key, 1);
	walk->state = take(key, 2);
}

/* ---- one group ---- */

/* what someone knows of a destination: its age, and whether it is a route */
struct value {
	uint8_t age;
	bool route;
};

struct dest {
	/* it has a best path */
	bool there;
	/* what the group is to have, by the best path and the policies */
	struct value want;
	/* what the walk copied (SNAPSHOT) */
	struct value copy;
	/* what waits to be written, and what was written */
	bool queued;
	struct value queue;
	struct value sent;
	/* not visited, and not sent again, since that was asked for */
	bool unseen;
	bool again;
};

struct world {
	enum fault fault;
	struct bgp_walk walk;
	bool timer, turn, permit;
	/* the destinations below them are visited, or stand before the mark */
	uint8_t place, mark;
	struct dest dests[DESTS];

	/* of one step */
	const char *broken;
	uint8_t at, visits, most;
	uint8_t visited;
};

/* the one promise that is asked, NULL for all */
static const char *asked;

static void breaks(struct world *w, const char *promise)
{
	if (!w->broken && (!asked || !strcmp(asked, promise)))
		w->broken = promise;
}

/* the ages of a destination without gaps, so that the states are finite */
static void ages_close(struct dest *d)
{
	struct value *all[] = { &d->want, &d->copy, &d->queue, &d->sent };
	uint8_t old[array_size(all)];

	if (!d->queued)
		d->queue = d->sent;
	for (size_t i = 0; i < array_size(all); i++)
		old[i] = all[i]->age;
	for (size_t i = 0; i < array_size(all); i++) {
		uint8_t below = 0;

		for (uint8_t age = 0; age < old[i]; age++)
			for (size_t j = 0; j < array_size(all); j++)
				if (old[j] == age) {
					below++;
					break;
				}
		all[i]->age = below;
	}
}

static uint64_t world_key(struct world *w)
{
	uint64_t key = 0;

	for (size_t i = 0; i < DESTS; i++) {
		struct dest *d = &w->dests[i];

		if (w->fault != SNAPSHOT)
			d->copy = d->want;
		ages_close(d);
		put(&key, d->there, 1);
		put(&key, d->want.age, 2);
		put(&key, d->want.route, 1);
		if (w->fault == SNAPSHOT) {
			put(&key, d->copy.age, 2);
			put(&key, d->copy.route, 1);
		}
		put(&key, d->queued, 1);
		put(&key, d->queue.age, 2);
		put(&key, d->queue.route, 1);
		put(&key, d->sent.age, 2);
		put(&key, d->sent.route, 1);
		put(&key, d->unseen, 1);
		put(&key, d->again, 1);
	}
	walk_put(&key, &w->walk);
	put(&key, w->permit, 1);
	put(&key, w->place, 2);
	put(&key, w->mark, 2);
	return key;
}

static void world_take(struct world *w, uint64_t key, enum fault fault)
{
	memset(w, 0, sizeof(*w));
	w->fault = fault;
	w->mark = take(&key, 2);
	w->place = take(&key, 2);
	w->permit = take(&key, 1);
	walk_take(&key, &w->walk);
	w->timer = w->walk.state == BGP_WALK_WAIT;
	w->turn = w->walk.state == BGP_WALK_OPEN;
	for (size_t i = DESTS; i-- > 0;) {
		struct dest *d = &w->dests[i];

		d->again = take(&key, 1);
		d->unseen = take(&key, 1);
		d->sent.route = take(&key, 1);
		d->sent.age = take(&key, 2);
		d->queue.route = take(&key, 1);
		d->queue.age = take(&key, 2);
		d->queued = take(&key, 1);
		if (fault == SNAPSHOT) {
			d->copy.route = take(&key, 1);
			d->copy.age = take(&key, 2);
		}
		d->want.route = take(&key, 1);
		d->want.age = take(&key, 2);
		d->there = take(&key, 1);
		if (fault != SNAPSHOT)
			d->copy = d->want;
	}
}

/* what the receivers have once the queue is written */
static struct value has(const struct dest *d)
{
	return d->queued ? d->queue : d->sent;
}

static bool same(struct value a, struct value b)
{
	return a.route == b.route && (!a.route || a.age == b.age);
}

/* value to the group, as bgp_adj_out_set_subgroup() and its counterpart do it */
static void send_value(struct world *w, struct dest *d, struct value value)
{
	d->unseen = false;
	if (value.route) {
		if (!w->walk.force && same(has(d), value))
			return;
		d->queued = true;
		d->queue = value;
	} else if (d->sent.route) {
		d->queued = true;
		d->queue = value;
	} else {
		d->queued = false;
		d->sent = value;
	}
	d->again = false;
}

static void write_one(struct world *w, struct dest *d)
{
	if (d->queue.age < d->sent.age)
		breaks(w, "an older value behind a newer one");
	d->sent = d->queue;
	d->queued = false;
}

/* a newer value of a destination, by its best path or by the policies */
static void renew(struct world *w, struct dest *d)
{
	d->want.age = 1 + MAX(d->want.age, MAX(d->copy.age, MAX(d->queue.age, d->sent.age)));
	d->want.route = d->there && w->permit;
}

static bool table_next(void *arg, bool *behind)
{
	struct world *w = arg;

	for (; w->place < DESTS; w->place++)
		if (w->dests[w->place].there) {
			w->at = w->place++;
			*behind = w->at >= w->mark && w->fault != MARK_PASSED;
			return true;
		}
	return false;
}

static void table_visit(void *arg)
{
	struct world *w = arg;
	struct dest *d = &w->dests[w->at];

	w->visits++;
	w->visited |= 1 << w->at;
	send_value(w, d, w->fault == SNAPSHOT ? d->copy : d->want);
}

static bool table_spent(void *arg)
{
	struct world *w = arg;

	return w->visits >= w->most;
}

static const struct bgp_walk_table table = {
	.next = table_next,
	.visit = table_visit,
	.spent = table_spent,
};

/* whether the group has what it is to have, when it owes no table */
static void check_rest(struct world *w)
{
	if (bgp_walk_owes(&w->walk))
		return;
	for (size_t i = 0; i < DESTS; i++) {
		const struct dest *d = &w->dests[i];

		if (!same(has(d), d->want))
			breaks(w, "the group has not what the table says");
		if (d->there && d->unseen)
			breaks(w, "a destination was not visited");
		if (d->there && d->want.route && d->again)
			breaks(w, "a destination was not sent again");
	}
}

/* what is to be done behind an event of the walk. walked: it was a piece */
static void apply(struct world *w, unsigned int todo, bool walked)
{
	if (CHECK_FLAG(todo, BGP_WALK_INVALID))
		breaks(w, "an event that can come is refused");
	if (CHECK_FLAG(todo, BGP_WALK_DO_TIMER_STOP)) {
		if (!w->timer)
			breaks(w, "a timer is stopped that does not run");
		w->timer = false;
	}
	if (CHECK_FLAG(todo, BGP_WALK_DO_TIMER_START)) {
		if (w->timer)
			breaks(w, "a timer is started twice");
		w->timer = true;
	}
	if (CHECK_FLAG(todo, BGP_WALK_DO_MARK) && !w->place)
		breaks(w, "a mark where no destination was visited");
	if (CHECK_FLAG(todo, BGP_WALK_DO_MARK))
		w->mark = w->fault == MARK_EARLY ? w->place - 1 : w->place;
	if (CHECK_FLAG(todo, BGP_WALK_DO_REWIND)) {
		w->place = 0;
		for (size_t i = 0; i < DESTS; i++)
			w->dests[i].copy = w->dests[i].want;
	}
	if (CHECK_FLAG(todo, BGP_WALK_DO_JOIN)) {
		if (w->turn)
			breaks(w, "a walk has two turns");
		w->turn = true;
	}
	if (CHECK_FLAG(todo, BGP_WALK_DO_LEAVE)) {
		if (!w->turn)
			breaks(w, "a walk leaves the turns and is in none");
		w->turn = false;
	}
	if (!!CHECK_FLAG(todo, BGP_WALK_DO_FINISH) != (walked && !bgp_walk_owes(&w->walk)))
		breaks(w, "the end of a walk is not told");

	if (!w->walk.marked)
		w->mark = 0;
	if (w->walk.state != BGP_WALK_OPEN)
		w->place = 0;
	if (w->timer != (w->walk.state == BGP_WALK_WAIT) ||
	    w->turn != (w->walk.state == BGP_WALK_OPEN))
		breaks(w, "a timer or a turn that is not of the state");
}

static void step(struct world *w, enum bgp_walk_event event)
{
	const struct bgp_walk before = w->walk;
	const bool asks = event < BGP_WALK_MOVED;
	unsigned int todo;

	if (w->fault == NO_ROUND && event == BGP_WALK_END)
		w->walk.marked = false;
	if (w->fault == REQUEST_LOST && asks && before.state == BGP_WALK_OPEN)
		return;
	todo = bgp_walk_step(&w->walk, event);
	if (w->fault == SENT_BACK && asks && before.state == BGP_WALK_OPEN) {
		w->walk.moved = w->walk.marked = w->walk.wrapped = false;
		todo = BGP_WALK_DO_REWIND;
	}
	if (w->fault == TURN_KEPT)
		UNSET_FLAG(todo, BGP_WALK_DO_LEAVE);
	if (w->fault == FORCE_SHORT && event == BGP_WALK_PIECE)
		w->walk.force = false;
	apply(w, todo, event >= BGP_WALK_PIECE && event <= BGP_WALK_ROUND);
}

/*
 * The world goes on as that of a group split off this one, as
 * update_subgroup_split_peer() does it: what was sent and a queued withdrawal
 * are copied, a queued route is announced again, as it is now.
 */
static void split(struct world *w)
{
	const struct bgp_walk from = w->walk;
	unsigned int todo;

	w->timer = w->turn = false;
	w->place = w->mark = 0;
	todo = bgp_walk_split(&w->walk, &from);
	if (w->fault == SPLIT_LOST) {
		bgp_walk_init(&w->walk);
		todo = 0;
	}
	for (size_t i = 0; i < DESTS; i++) {
		struct dest *d = &w->dests[i];
		const bool force = w->walk.force;

		if (d->queued && d->queue.route) {
			d->queued = false;
			/* a repeat is repeated */
			w->walk.force = same(d->queue, d->sent);
			if (w->fault != QUEUE_LEFT)
				send_value(w, d, d->want);
			w->walk.force = force;
		}
		if (bgp_walk_owes(&from))
			d->unseen = d->there;
	}
	apply(w, todo, false);
}

static void ask(struct world *w, enum bgp_walk_event event)
{
	for (size_t i = 0; i < DESTS; i++) {
		w->dests[i].unseen = w->dests[i].there;
		if (event == BGP_WALK_ASK_FORCE)
			w->dests[i].again = w->dests[i].there;
	}
	step(w, event);
}

static void turn(struct world *w, uint8_t most)
{
	w->turn = false;
	w->visits = 0;
	w->most = most;
	step(w, bgp_walk_piece(&w->walk, &table, w));
}

enum what {
	/* the best path of a destination */
	COMES,
	CHANGES = COMES + DESTS,
	GOES = CHANGES + DESTS,
	/* what is queued for it is written */
	WRITTEN = GOES + DESTS,
	/* a turn of so many destinations and one */
	TURN = WRITTEN + DESTS,
	ASKED = TURN + DESTS,
	ASKED_FORCE,
	ASKED_LATER,
	/* the policies are others, and then the table is asked for */
	POLICY_PERMITS,
	POLICY_DENIES,
	/* it comes to another update group, and who moves it sees to the rest */
	MOVED,
	SPLIT,
	TIMER,
	GROUP_GOES,
	EVENTS,
};

static const char *event_name(uint8_t event, char *buf, size_t len)
{
	static const char *const by_dest[] = { "comes", "changes", "goes", "is written" };
	static const char *const others[] = {
		"asked",
		"asked for all again",
		"asked behind a timer",
		"policy permits",
		"policy denies",
		"moved",
		"split off",
		"timer",
		"group goes",
	};

	if (event < TURN)
		snprintfrr(buf, len, "%u %s", event % DESTS, by_dest[event / DESTS]);
	else if (event < ASKED)
		snprintfrr(buf, len, "a piece of %u", event - TURN + 1);
	else
		snprintfrr(buf, len, "%s", others[event - ASKED]);
	return buf;
}

/* a change of the best path to the group, as group_announce_route_walkcb() does it */
static void changed(struct world *w, struct dest *d)
{
	bool now;

	renew(w, d);
	d->unseen = d->there;
	now = bgp_walk_takes_change(&w->walk, !d->want.route);
	if (w->fault == CHANGE_LEFT && w->walk.state == BGP_WALK_OPEN)
		now = false;
	if (now)
		send_value(w, d, d->want);
	if (!d->there)
		d->again = false;
}

/* false: this event cannot come now */
static bool world_event(struct world *w, uint8_t event)
{
	struct dest *d = event < TURN ? &w->dests[event % DESTS] : NULL;

	if (event < TURN) {
		switch (event / DESTS * DESTS) {
		case COMES:
			if (d->there)
				return false;
			d->there = true;
			changed(w, d);
			break;
		case CHANGES:
		case GOES:
			if (!d->there)
				return false;
			d->there = event < GOES;
			changed(w, d);
			break;
		default:
			if (!d->queued)
				return false;
			write_one(w, d);
			break;
		}
	} else if (event < ASKED) {
		if (!w->turn)
			return false;
		turn(w, event - TURN + 1);
	} else {
		switch (event) {
		case ASKED:
			ask(w, BGP_WALK_ASK);
			break;
		case ASKED_FORCE:
			ask(w, BGP_WALK_ASK_FORCE);
			break;
		case ASKED_LATER:
			ask(w, BGP_WALK_ASK_LATER);
			break;
		case POLICY_PERMITS:
		case POLICY_DENIES:
			w->permit = event == POLICY_PERMITS;
			for (size_t i = 0; i < DESTS; i++)
				if (w->dests[i].there)
					renew(w, &w->dests[i]);
			ask(w, BGP_WALK_ASK);
			break;
		case MOVED:
			step(w, BGP_WALK_MOVED);
			break;
		case SPLIT:
			split(w);
			break;
		case TIMER:
			if (!w->timer)
				return false;
			w->timer = false;
			step(w, BGP_WALK_TIMER);
			break;
		case GROUP_GOES:
			step(w, BGP_WALK_STOP);
			if (w->timer || w->turn || bgp_walk_owes(&w->walk))
				breaks(w, "a group that goes leaves something behind");
			/* the next one starts with nothing */
			bgp_walk_init(&w->walk);
			for (size_t i = 0; i < DESTS; i++) {
				w->dests[i].queued = false;
				w->dests[i].sent = (struct value){};
				w->dests[i].unseen = w->dests[i].again = false;
				renew(w, &w->dests[i]);
			}
			ask(w, BGP_WALK_ASK_LATER);
			break;
		default:
			return false;
		}
	}
	check_rest(w);
	return true;
}

/* the events that have no meaning in the state change nothing */
static void check_refused(struct world *w)
{
	static const struct {
		enum bgp_walk_event event;
		bool legal[BGP_WALK_OPEN + 1];
	} rows[] = {
		{ BGP_WALK_TIMER, { false, true, false } },
		{ BGP_WALK_PIECE, { false, false, true } },
		{ BGP_WALK_END, { false, false, true } },
		{ BGP_WALK_ROUND, { false, false, false } },
	};

	for (size_t i = 0; i < array_size(rows); i++) {
		struct bgp_walk walk = w->walk;

		if (rows[i].legal[walk.state] || (rows[i].event == BGP_WALK_ROUND && walk.wrapped))
			continue;
		if (bgp_walk_step(&walk, rows[i].event) != BGP_WALK_INVALID ||
		    memcmp(&walk, &w->walk, sizeof(walk)))
			breaks(w, "an event without a meaning changes the walk");
	}
}

/* what is owed is walked in the end, whatever is asked meanwhile */
static void check_ends(struct world *w)
{
	struct world run = *w;
	uint8_t there = 0, visits = 0, count = 0;

	for (size_t i = 0; i < DESTS; i++) {
		there |= run.dests[i].there << i;
		count += run.dests[i].there;
	}

	if (run.timer) {
		run.timer = false;
		step(&run, BGP_WALK_TIMER);
	}
	for (size_t i = 0; i < 2 * DESTS + 2 && run.turn; i++)
		turn(&run, 1);
	if (run.turn)
		breaks(w, "a walk does not end");
	if (!run.broken)
		check_rest(&run);
	if (run.broken)
		breaks(w, run.broken);

	/* once more from here: each destination once */
	run = *w;
	ask(&run, BGP_WALK_ASK);
	for (size_t i = 0; i < 2 * DESTS + 2 && run.turn; i++) {
		turn(&run, 1);
		visits += run.visits;
	}
	if (visits != count)
		breaks(w, "a destination is visited twice for one request");

	run = *w;
	run.visited = 0;
	for (size_t i = 0; i < 2 * DESTS + 2 && !run.broken; i++) {
		ask(&run, BGP_WALK_ASK);
		turn(&run, 1);
	}
	if (run.visited != there)
		breaks(w, "requests keep a destination from its turn");
}

/* what is broken first under fault, NULL when nothing is. loud: tell the way there */
static const char *one_group(enum fault fault, bool loud, uint32_t *states)
{
	struct seen seen = {};
	struct world w = { .fault = fault, .permit = true };
	const char *broken = NULL;

	bgp_walk_init(&w.walk);
	seen_add(&seen, world_key(&w), 0, 0);
	for (uint32_t at = 0; at < seen.count && !broken; at++) {
		struct world here;

		world_take(&here, seen.keys[at], fault);
		check_refused(&here);
		check_ends(&here);
		broken = here.broken;
		if (broken && loud) {
			printf("%s:\n", broken);
			seen_print(&seen, seen.from[at], seen.by[at], event_name);
		}
		for (uint8_t event = 0; event < EVENTS && !broken; event++) {
			world_take(&w, seen.keys[at], fault);
			if (!world_event(&w, event))
				continue;
			broken = w.broken;
			if (broken && loud) {
				printf("%s:\n", broken);
				seen_print(&seen, at, event, event_name);
			}
			if (!broken)
				seen_add(&seen, world_key(&w), at, event);
		}
	}
	if (states)
		*states = seen.count;
	seen_free(&seen);
	return broken;
}

/* ---- two groups of one update group ---- */

/* what a group has of a destination */
enum route {
	HAS_NONE,
	HAS_OLD,
	HAS_NOW,
};

struct pair_side {
	struct bgp_walk walk;
	uint8_t place, mark;
	uint8_t version;
	enum route has[DESTS];
};

struct pair {
	enum fault fault;
	/* the version of a destination, 0: no best path */
	uint8_t dests[DESTS];
	uint8_t version;
	struct pair_side sides[2];

	struct pair_side *side;
	uint8_t at, visits, most;
	const char *broken;
};

static uint64_t pair_key(struct pair *p)
{
	uint8_t *all[] = { &p->dests[0], &p->dests[1],	       &p->dests[2],
			   &p->version,	 &p->sides[0].version, &p->sides[1].version };
	uint8_t old[array_size(all)];
	uint64_t key = 0;

	/* versions without gaps, 0 stays */
	for (size_t i = 0; i < array_size(all); i++)
		old[i] = *all[i];
	for (size_t i = 0; i < array_size(all); i++) {
		uint8_t below = 0;

		for (uint8_t v = 1; v <= old[i]; v++)
			for (size_t j = 0; j < array_size(all); j++)
				if (old[j] == v) {
					below++;
					break;
				}
		*all[i] = below;
		put(&key, below, 3);
	}
	for (size_t s = 0; s < 2; s++) {
		walk_put(&key, &p->sides[s].walk);
		put(&key, p->sides[s].place, 2);
		put(&key, p->sides[s].mark, 2);
		for (size_t i = 0; i < DESTS; i++)
			put(&key, p->sides[s].has[i], 2);
	}
	return key;
}

static void pair_take(struct pair *p, uint64_t key, enum fault fault)
{
	memset(p, 0, sizeof(*p));
	p->fault = fault;
	for (size_t s = 2; s-- > 0;) {
		for (size_t i = DESTS; i-- > 0;)
			p->sides[s].has[i] = take(&key, 2);
		p->sides[s].mark = take(&key, 2);
		p->sides[s].place = take(&key, 2);
		walk_take(&key, &p->sides[s].walk);
	}
	p->sides[1].version = take(&key, 3);
	p->sides[0].version = take(&key, 3);
	p->version = take(&key, 3);
	for (size_t i = DESTS; i-- > 0;)
		p->dests[i] = take(&key, 3);
}

static bool pair_next(void *arg, bool *behind)
{
	struct pair *p = arg;
	struct pair_side *side = p->side;

	for (; side->place < DESTS; side->place++)
		if (p->dests[side->place]) {
			p->at = side->place++;
			*behind = p->at >= side->mark;
			return true;
		}
	return false;
}

static void pair_visit(void *arg)
{
	struct pair *p = arg;

	p->visits++;
	p->side->has[p->at] = HAS_NOW;
	p->side->version = MAX(p->side->version, p->dests[p->at]);
}

static bool pair_spent(void *arg)
{
	struct pair *p = arg;

	return p->visits >= p->most;
}

static const struct bgp_walk_table pair_table = {
	.next = pair_next,
	.visit = pair_visit,
	.spent = pair_spent,
};

static void pair_apply(struct pair *p, struct pair_side *side, unsigned int todo)
{
	if (CHECK_FLAG(todo, BGP_WALK_DO_MARK))
		side->mark = side->place;
	if (CHECK_FLAG(todo, BGP_WALK_DO_REWIND))
		side->place = 0;
	if (CHECK_FLAG(todo, BGP_WALK_DO_FINISH))
		side->version = MAX(side->version, p->version);
	if (!side->walk.marked)
		side->mark = 0;
	if (side->walk.state != BGP_WALK_OPEN)
		side->place = 0;
}

static void pair_step(struct pair *p, struct pair_side *side, enum bgp_walk_event event)
{
	pair_apply(p, side, bgp_walk_step(&side->walk, event));
}

enum pair_what {
	PAIR_CHANGES,
	PAIR_GOES = PAIR_CHANGES + DESTS,
	/* of the first group, then of the second */
	PAIR_SIDES = PAIR_GOES + DESTS,
	PAIR_TURN = 0,
	PAIR_ASKED = PAIR_TURN + DESTS,
	PAIR_TIMER,
	/* the group is another one, split off a group that had other policies */
	PAIR_SPLIT,
	/* it comes from another update group */
	PAIR_MOVED,
	PAIR_NEW,
	PAIR_SIDE_EVENTS,
	PAIR_EVENTS = PAIR_SIDES + 2 * PAIR_SIDE_EVENTS,
};

static const char *pair_name(uint8_t event, char *buf, size_t len)
{
	static const char *const others[] = { "asked", "timer", "split off", "moved", "new" };

	if (event < PAIR_SIDES) {
		snprintfrr(buf, len, "%u %s", event % DESTS,
			   event < PAIR_GOES ? "changes" : "goes");
		return buf;
	}
	event -= PAIR_SIDES;
	if (event % PAIR_SIDE_EVENTS < PAIR_ASKED)
		snprintfrr(buf, len, "group %u: a piece of %u", event / PAIR_SIDE_EVENTS,
			   event % PAIR_SIDE_EVENTS + 1);
	else
		snprintfrr(buf, len, "group %u: %s", event / PAIR_SIDE_EVENTS,
			   others[event % PAIR_SIDE_EVENTS - PAIR_ASKED]);
	return buf;
}

static bool pair_event(struct pair *p, uint8_t event)
{
	struct pair_side *side;
	struct bgp_walk from;
	uint8_t i = event % DESTS;

	if (event < PAIR_SIDES) {
		const bool goes = event >= PAIR_GOES;

		if (goes && !p->dests[i])
			return false;
		p->version++;
		p->dests[i] = goes ? 0 : p->version;
		for (size_t s = 0; s < 2; s++) {
			side = &p->sides[s];
			if (bgp_walk_takes_change(&side->walk, goes)) {
				side->has[i] = goes ? HAS_NONE : HAS_NOW;
				side->version = p->version;
			} else if (side->has[i] == HAS_NOW) {
				side->has[i] = HAS_OLD;
			}
		}
		return true;
	}
	side = &p->sides[(event - PAIR_SIDES) / PAIR_SIDE_EVENTS];
	event = (event - PAIR_SIDES) % PAIR_SIDE_EVENTS;
	switch (event) {
	case PAIR_ASKED:
		pair_step(p, side, BGP_WALK_ASK);
		return true;
	case PAIR_TIMER:
		if (side->walk.state != BGP_WALK_WAIT)
			return false;
		pair_step(p, side, BGP_WALK_TIMER);
		return true;
	case PAIR_SPLIT:
	case PAIR_MOVED:
		for (i = 0; i < DESTS; i++)
			if (side->has[i] == HAS_NOW)
				side->has[i] = HAS_OLD;
		if (event == PAIR_MOVED) {
			pair_step(p, side, BGP_WALK_MOVED);
			return true;
		}
		from = side->walk;
		side->place = side->mark = 0;
		if (p->fault == SPLIT_AS_NEW)
			side->version = 0;
		pair_apply(p, side, bgp_walk_split(&side->walk, &from));
		return true;
	case PAIR_NEW:
		pair_step(p, side, BGP_WALK_STOP);
		memset(side, 0, sizeof(*side));
		pair_step(p, side, BGP_WALK_ASK_LATER);
		return true;
	default:
		if (side->walk.state != BGP_WALK_OPEN)
			return false;
		p->side = side;
		p->visits = 0;
		p->most = event - PAIR_TURN + 1;
		pair_step(p, side, bgp_walk_piece(&side->walk, &pair_table, p));
		return true;
	}
}

static bool pair_merges(const struct pair *p, const struct pair_side *side)
{
	if (p->fault == MERGE_BY_VERSION)
		return true;
	if (p->fault == MERGE_FOREIGN)
		return !bgp_walk_owes(&side->walk);
	return bgp_walk_merges(&side->walk);
}

/* what update_subgroup_find() and update_subgroup_can_merge_into() ask, and whether it was right */
static void pair_check(struct pair *p)
{
	const struct pair_side *a = &p->sides[0], *b = &p->sides[1];

	for (size_t s = 0; s < 2; s++)
		for (size_t i = 0; i < DESTS; i++)
			if (!p->sides[s].version && !p->sides[s].walk.foreign && p->sides[s].has[i])
				p->broken = "a group that was told something takes a receiver";
	if (a->version != b->version)
		return;
	if (!pair_merges(p, a) || !pair_merges(p, b))
		return;
	for (size_t i = 0; i < DESTS; i++)
		if (a->has[i] != b->has[i])
			p->broken = "two groups with other routes merge";
}

static const char *two_groups(enum fault fault, bool loud, uint32_t *states)
{
	struct seen seen = {};
	struct pair p = { .fault = fault };
	const char *broken = NULL;

	for (size_t s = 0; s < 2; s++)
		pair_step(&p, &p.sides[s], BGP_WALK_ASK_LATER);
	seen_add(&seen, pair_key(&p), 0, 0);
	for (uint32_t at = 0; at < seen.count && !broken; at++)
		for (uint8_t event = 0; event < PAIR_EVENTS && !broken; event++) {
			pair_take(&p, seen.keys[at], fault);
			if (!pair_event(&p, event))
				continue;
			pair_check(&p);
			broken = p.broken;
			if (broken && loud) {
				printf("%s:\n", broken);
				seen_print(&seen, at, event, pair_name);
			}
			if (!broken)
				seen_add(&seen, pair_key(&p), at, event);
		}
	*states = seen.count;
	seen_free(&seen);
	return broken;
}

/* ---- three walks and their turns ---- */

#define WALKS 3

struct turns {
	struct bgp_walk_turns_head head;
	struct bgp_walk walks[WALKS];
	/* the turns of others since this one had to wait */
	uint8_t waited[WALKS][WALKS];
};

static bool turns_do(struct turns *t, struct bgp_walk *walk, unsigned int todo, bool to_head)
{
	if (CHECK_FLAG(todo, BGP_WALK_DO_LEAVE))
		bgp_walk_turns_del(&t->head, walk);
	if (CHECK_FLAG(todo, BGP_WALK_DO_JOIN)) {
		if (to_head)
			bgp_walk_turns_add_head(&t->head, walk);
		else
			bgp_walk_turns_add_tail(&t->head, walk);
		memset(t->waited[walk - t->walks], 0, sizeof(t->waited[0]));
	}
	return bgp_walk_turns_member(&t->head, walk) == (walk->state == BGP_WALK_OPEN);
}

/* each sequence of so many events: a walk is asked for or stopped, or the next one has its turn */
static bool turns_fair(const uint8_t *events, size_t count, bool to_head)
{
	struct turns t = {};
	bool ok = true;

	bgp_walk_turns_init(&t.head);
	for (size_t i = 0; i < count && ok; i++) {
		struct bgp_walk *walk = &t.walks[events[i] / 2];

		if (events[i] < 2 * WALKS) {
			ok = turns_do(&t, walk,
				      bgp_walk_step(walk,
						    events[i] % 2 ? BGP_WALK_STOP : BGP_WALK_ASK),
				      to_head);
			continue;
		}
		walk = bgp_walk_turns_pop(&t.head);
		if (!walk)
			continue;
		for (size_t j = 0; j < WALKS; j++)
			if (bgp_walk_turns_member(&t.head, &t.walks[j]) &&
			    ++t.waited[j][walk - t.walks] > 1)
				ok = false;
		ok = turns_do(&t, walk, bgp_walk_step(walk, BGP_WALK_PIECE), to_head) && ok;
	}
	while (bgp_walk_turns_pop(&t.head))
		;
	bgp_walk_turns_fini(&t.head);
	return ok;
}

static bool every_sequence(bool to_head)
{
	uint8_t events[8] = {};
	size_t i;

	do {
		if (!turns_fair(events, array_size(events), to_head))
			return false;
		for (i = 0; i < array_size(events); i++) {
			if (++events[i] <= 2 * WALKS)
				break;
			events[i] = 0;
		}
	} while (i < array_size(events));
	return true;
}

/* ---- */

static void test_named(void)
{
	struct bgp_walk walk, part;
	unsigned int todo;

	bgp_walk_init(&walk);
	result("a new group owes nothing before it is asked", !bgp_walk_owes(&walk));
	bgp_walk_step(&walk, BGP_WALK_ASK_LATER);
	result("a new group leaves an announcement to its walk and takes a withdrawal",
	       !bgp_walk_takes_change(&walk, false) && bgp_walk_takes_change(&walk, true));
	result("a refresh does not wait for the timer",
	       bgp_walk_step(&walk, BGP_WALK_ASK_FORCE) ==
		       (BGP_WALK_DO_TIMER_STOP | BGP_WALK_DO_REWIND | BGP_WALK_DO_JOIN));
	result("a request before the first piece is no other walk",
	       bgp_walk_step(&walk, BGP_WALK_ASK) == 0 && walk.force);
	bgp_walk_step(&walk, BGP_WALK_PIECE);
	result("an open walk takes every change", bgp_walk_takes_change(&walk, false));
	result("a request on the way marks the place",
	       bgp_walk_step(&walk, BGP_WALK_ASK) == BGP_WALK_DO_MARK);
	result("the end of the table is not the end of a marked walk",
	       bgp_walk_step(&walk, BGP_WALK_END) == (BGP_WALK_DO_REWIND | BGP_WALK_DO_JOIN) &&
		       bgp_walk_owes(&walk));
	result("the mark is", bgp_walk_step(&walk, BGP_WALK_ROUND) == BGP_WALK_DO_FINISH &&
				      !bgp_walk_owes(&walk) && !walk.force);
	bgp_walk_step(&walk, BGP_WALK_MOVED);
	result("a group that comes under other policies owes nothing by that and does not merge",
	       !bgp_walk_owes(&walk) && !bgp_walk_merges(&walk));
	bgp_walk_step(&walk, BGP_WALK_ASK);
	bgp_walk_step(&walk, BGP_WALK_MOVED);
	bgp_walk_step(&walk, BGP_WALK_END);
	result("nor behind a walk that was asked for before",
	       !bgp_walk_owes(&walk) && !bgp_walk_merges(&walk));
	bgp_walk_step(&walk, BGP_WALK_ASK);
	bgp_walk_step(&walk, BGP_WALK_END);
	result("but behind one that is asked for then", bgp_walk_merges(&walk));

	todo = bgp_walk_split(&part, &walk);
	result("a group split off one that owes nothing owes nothing and does not merge",
	       !todo && !bgp_walk_owes(&part) && !bgp_walk_merges(&part));
	bgp_walk_step(&walk, BGP_WALK_ASK_LATER);
	todo = bgp_walk_split(&part, &walk);
	result("one split off a group that waits has a timer of its own and takes every change",
	       todo == BGP_WALK_DO_TIMER_START && bgp_walk_owes(&part) &&
		       bgp_walk_takes_change(&part, false));
	bgp_walk_step(&walk, BGP_WALK_ASK_FORCE);
	bgp_walk_step(&walk, BGP_WALK_PIECE);
	todo = bgp_walk_split(&part, &walk);
	result("one split off in a refresh has the whole refresh before it",
	       todo == (BGP_WALK_DO_REWIND | BGP_WALK_DO_JOIN) && part.force);
}

static void test_fault(const char *name, enum fault fault, const char *promise)
{
	asked = promise;
	result(name, one_group(fault, false, NULL));
	asked = NULL;
}

int main(void)
{
	const char *broken;
	uint32_t states;

	test_named();

	broken = one_group(NO_FAULT, true, &states);
	printf("%u states of one group\n", states);
	result("one group in every state with every event", !broken && states > 1000);
	/* a fault says nothing then, and the states can be many */
	if (broken)
		return 1;
	test_fault("a request that is lost on the way is seen", REQUEST_LOST,
		   "a destination was not visited");
	test_fault("a walk that ends with a mark is seen", NO_ROUND,
		   "a destination was not visited");
	test_fault("a mark one destination early is seen", MARK_EARLY,
		   "a destination was not visited");
	test_fault("a walk that passes its mark is seen", MARK_PASSED,
		   "a destination is visited twice for one request");
	test_fault("a walk that is sent back by requests is seen", SENT_BACK,
		   "requests keep a destination from its turn");
	test_fault("a change that is left to an open walk is seen", CHANGE_LEFT,
		   "the group has not what the table says");
	test_fault("a walk of a copy is seen", SNAPSHOT, "an older value behind a newer one");
	test_fault("a group that is split off and owes nothing is seen", SPLIT_LOST,
		   "a destination was not visited");
	test_fault("a queue that stays behind a split is seen", QUEUE_LEFT,
		   "the group has not what the table says");
	test_fault("a refresh that ends with its first piece is seen", FORCE_SHORT,
		   "a destination was not sent again");
	test_fault("a group that goes and keeps its turn is seen", TURN_KEPT,
		   "a timer or a turn that is not of the state");

	broken = two_groups(NO_FAULT, true, &states);
	printf("%u states of two groups\n", states);
	result("two groups merge with the same routes only", !broken && states > 1000);
	broken = two_groups(MERGE_BY_VERSION, false, &states);
	result("a merge by the versions alone is seen",
	       broken && !strcmp(broken, "two groups with other routes merge"));

	broken = two_groups(MERGE_FOREIGN, false, &states);
	result("a merge of what was told under other policies is seen",
	       broken && !strcmp(broken, "two groups with other routes merge"));
	broken = two_groups(SPLIT_AS_NEW, false, &states);
	result("a receiver that comes to a group split off as to a new one is seen",
	       broken && !strcmp(broken, "a group that was told something takes a receiver"));

	result("three walks take turns", every_sequence(false));
	result("a walk that stays first is seen", !every_sequence(true));
	return failed ? 1 : 0;
}
