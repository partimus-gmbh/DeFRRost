// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The world of test_bgp_rib_walk_model.c, shared with the program that runs
 * the same walks on the tables of bgpd: a small two-level RIB, three RDs
 * with two keys each, an entry per RD kept by bgp_rd_entry_step(),
 * destinations that stay while a walker locks them, walkers of three kinds
 * and the changes that may come between two steps of a walk.
 */

#ifndef _TEST_BGP_RIB_WALK_WORLD_H
#define _TEST_BGP_RIB_WALK_WORLD_H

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

/* no walk has more parts than this: every key, each unit, every change */
#define MAX_PARTS (ALL * UNITS + 2 * 2 + 1)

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

/* A step to a destination that is gone is marked: the walk is broken. */
static void dest_lock(struct rib *rib, int key)
{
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

#endif /* _TEST_BGP_RIB_WALK_WORLD_H */
