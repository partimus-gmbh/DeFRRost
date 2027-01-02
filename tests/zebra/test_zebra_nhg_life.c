// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of a daemon's nexthop group (zebra/zebra_nhg_life.c), held to
 * tables of its own, and walked: bgpd, the stream of its messages, zebra's
 * queue in its order, one L3 instance, two VTEPs, one host's route and the two
 * numbers that a segment's group can have over bgpd's restarts. Every order of
 * a number of events is run with every order of reading messages and serving
 * the queue. With nothing left to do, what zebra has is compared with what
 * follows from the last word it read, from bgpd's wish and from the devices:
 * nothing is used wrongly, and all that may be used is used.
 *
 * A zebra that starts again can find the group and the route of the one before
 * in the kernel. What it finds names no L3 instance: it serves as it is until
 * bgpd says the group, and goes when bgpd did not.
 *
 * Then one rule after the other is taken out: the walk has to find each.
 *
 * With a number as argument that many events are walked, without the rules.
 * Not in the walk: the answers of the dataplane that are on their way
 * (test_zebra_nhg_fib_state has those), a leaf without a router MAC
 * (test_zebra_evpn_next_hop).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "zebra/zebra_nhg_life.h"

static int failed;

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

/* The rules that are taken out, one at a time */
enum fault {
	NONE = 0,
	LEAF_NOT_ASKED,
	INSTANCE_NOT_ASKED,
	ROUTE_WRITES_MEMBERS,
	MEMBER_LEAVES_THE_LIST,
	ENDING_KEEPS_ITS_MEMBERS,
	CHANGE_NOT_TOLD,
	MEMBERS_NOT_TOLD,
	DELETE_LETS_GO,
	DELETE_TAKES_THE_WORD,
	SESSION_END_LETS_GO,
	LATE_WORD_HOLDS,
	WORD_DOES_NOT_HOLD_AGAIN,
	LOOK_TAKES_A_HOLD,
	TABLE_WRITES_THE_ROUTE,
	HOLD_ASKS_NO_LOOK,
	INSTANCE_ASKS_NO_LOOK,
	WAITING_LEAF_DROPPED,
	WAITING_LEAF_OF_A_LATER_TENANT,
	OLDER_WAITING_LEAF_STAYS,
	REFUSED_NOT_ASKED_AGAIN,
	FAULTS,
};

static const char *const fault_names[] = {
	[LEAF_NOT_ASKED] = "a member is used without bgpd's hold",
	[INSTANCE_NOT_ASKED] = "a member is used while the instance is down",
	[ROUTE_WRITES_MEMBERS] = "a route's decision makes the members active",
	[MEMBER_LEAVES_THE_LIST] = "a member that cannot be used leaves the list",
	[ENDING_KEEPS_ITS_MEMBERS] = "a leaf goes while the group is ending, and it keeps it",
	[CHANGE_NOT_TOLD] = "the routes do not hear that the group can be used or not",
	[MEMBERS_NOT_TOLD] = "routes with the members in them do not hear of another member",
	[DELETE_LETS_GO] = "bgpd's delete ends the hold at once",
	[DELETE_TAKES_THE_WORD] = "bgpd's delete takes the group's word away that waits",
	[SESSION_END_LETS_GO] = "the session's end ends the hold at once",
	[LATE_WORD_HOLDS] = "the word of a session that ended holds the group",
	[WORD_DOES_NOT_HOLD_AGAIN] = "a group that is ending ends though bgpd said it again",
	[LOOK_TAKES_A_HOLD] = "a look at a group holds it",
	[TABLE_WRITES_THE_ROUTE] = "a table that moves writes the route undecided",
	[HOLD_ASKS_NO_LOOK] = "a leaf that comes or goes asks for no look",
	[INSTANCE_ASKS_NO_LOOK] = "the instance asks for no look",
	[WAITING_LEAF_DROPPED] = "a leaf that waits is dropped though the session's state is kept",
	[WAITING_LEAF_OF_A_LATER_TENANT] = "a leaf that waits is taken by a later tenant",
	[OLDER_WAITING_LEAF_STAYS] = "a leaf of an earlier session that waits outlives the end",
	[REFUSED_NOT_ASKED_AGAIN] = "a look does not ask for a refused group again",
};

static enum fault fault;

/* A message of bgpd, or an item of zebra's queue */
enum kind {
	LEAF_ADD = 1,
	LEAF_DEL,
	GROUP_ADD,
	GROUP_DEL,
	ROUTE,
	COMPLETE,
	CLOSED,
	LOOK,
	SETTLE,
	/* what the sessions said that ended, behind all that waits */
	SWEEP,
};
/* the ways of the route: by another next hop, by the group */
enum way { WAY_NONE = 0, WAY_OTHER, WAY_GROUP, WAY_MEMBERS };

struct item {
	uint8_t kind;
	/* the leaf, the members, the way of the route, whether the state is kept */
	uint8_t arg;
	uint8_t number;
	uint8_t session;
	/* the instance's life that the leaf was said for */
	uint8_t life;
};

#define LEN 8
struct fifo {
	uint8_t len;
	struct item items[LEN];
};

struct group {
	uint8_t life;
	uint8_t said;
	uint8_t used;
	/* by this SVI */
	uint8_t svi;
	uint8_t session;
	/* the kernel's object: its members and their SVI, 0 for none */
	uint8_t object;
	uint8_t object_svi;
	/* the last write was refused */
	uint8_t refused;
	/* read from the kernel, without names: no look decides it */
	uint8_t found;
};

struct route {
	uint8_t way;
	uint8_t number;
	uint8_t session;
};

struct world {
	/* the events that are left */
	uint8_t left;

	/* bgpd: its session (0: it is gone), the last one, the group's number */
	uint8_t open;
	uint8_t sessions;
	uint8_t number;
	/* the leaves of the segment, the host's route, and what it still has to say */
	uint8_t segment;
	uint8_t host;
	uint8_t owes_route;
	uint8_t owes_leaves;
	/* the instance's life that it knows */
	uint8_t knows;

	struct fifo stream;

	/* zebra: the session it reads, the instance (0: no tenant, 1: down, 2: up) */
	uint8_t reads;
	uint8_t instance;
	uint8_t life;
	uint8_t svi;
	/* the session that holds the leaf */
	uint8_t leaf[2];
	struct group group[2];
	struct route rib;
	uint8_t changed;
	/* the kernel's route: by an object, or the members and their SVI */
	uint8_t fib;
	uint8_t fib_arg;
	uint8_t fib_svi;
	/* the kernel refuses the next write of a group */
	uint8_t refuses;
	uint8_t look_waits;
	uint8_t settle_waits;
	/* what waits, in the order in which the queue serves it: rib_process is changed */
	struct fifo groups;
	struct fifo evpn;
	struct fifo routes;
	struct fifo last;

	/* the last word that zebra read, whatever became of it */
	uint8_t word_leaf[2];
	uint8_t word_members[2];
	struct route word_route;

	/* what zebra found in the kernel at its start is not swept yet */
	uint8_t finds;

	/* something happened that no state at rest shows */
	uint8_t wrong;
};

/* Routes go by an object in the kernel, or have their next hops themselves */
static bool objects;

static void push(struct fifo *fifo, struct item item)
{
	assert(fifo->len < LEN);
	fifo->items[fifo->len++] = item;
}

static struct item pop(struct fifo *fifo)
{
	struct item item = fifo->items[0];

	fifo->len--;
	memmove(fifo->items, fifo->items + 1, fifo->len * sizeof(item));
	/* states are compared as they lie in memory */
	fifo->items[fifo->len] = (struct item){};
	return item;
}

/* ---- zebra ---- */

static void ask_look(struct world *w)
{
	if (w->look_waits)
		return;
	w->look_waits = 1;
	push(&w->evpn, (struct item){ .kind = LOOK });
}

static void ask_settle(struct world *w)
{
	if (w->settle_waits)
		return;
	w->settle_waits = 1;
	push(&w->last, (struct item){ .kind = SETTLE });
}

static bool has_route(const struct world *w, int number)
{
	return w->rib.way == WAY_GROUP && w->rib.number == number;
}

static void group_event(struct world *w, int number, enum nhg_life_event event)
{
	struct group *g = &w->group[number];

	if (event == NHG_LIFE_SAID && g->life == NHG_LIFE_ENDING &&
	    fault == WORD_DOES_NOT_HOLD_AGAIN)
		return;
	g->life = nhg_life_step(g->life, event, has_route(w, number), g->object);
	if (g->life == NHG_LIFE_ENDING) {
		if ((event == NHG_LIFE_DELETED && fault == DELETE_LETS_GO) ||
		    (event == NHG_LIFE_SESSION_ENDED && fault == SESSION_END_LETS_GO))
			g->life = nhg_life_step(g->life, NHG_LIFE_SETTLED, has_route(w, number),
						g->object);
		else
			ask_settle(w);
	}
	if (g->life == NHG_LIFE_NONE)
		*g = (struct group){};
}

static uint8_t members_used(const struct world *w, uint8_t said)
{
	bool way = w->instance == 2 || (fault == INSTANCE_NOT_ASKED && w->instance);
	uint8_t used = 0;

	for (int i = 0; i < 2; i++)
		if (said & (1 << i) &&
		    nhg_member_used(way, w->leaf[i] || fault == LEAF_NOT_ASKED, true))
			used |= 1 << i;
	return used;
}

static void group_write(struct world *w, struct group *g)
{
	if (!objects || !g->used)
		return;
	g->refused = w->refuses;
	w->refuses = 0;
	if (g->refused)
		return;
	g->object = g->used;
	g->object_svi = g->svi;
}

/* The one place that writes the members of a group. said: the list from now on. */
static void group_look(struct world *w, int number, uint8_t said)
{
	struct group *g = &w->group[number];
	uint8_t used = members_used(w, said);
	uint8_t svi = used ? w->svi : 0;
	bool same = used == g->used && svi == g->svi;
	bool tells = nhg_life_tells(g->used, used, same, objects), refused = g->refused;

	if (g->used && used && fault == MEMBERS_NOT_TOLD)
		tells = false;
	if (!g->used != !used && fault == CHANGE_NOT_TOLD)
		tells = false;
	if (!same && fault == LOOK_TAKES_A_HOLD)
		g->life = NHG_LIFE_HELD;
	g->said = fault == MEMBER_LEAVES_THE_LIST && used ? used : said;
	g->used = used;
	g->svi = svi;
	/* what was refused before is no excuse from here on */
	g->refused = 0;
	if (!same || !refused || fault != REFUSED_NOT_ASKED_AGAIN)
		if (g->object != used || g->object_svi != svi)
			group_write(w, g);
	if (tells && has_route(w, number))
		w->changed = 1;
}

static void groups_look(struct world *w)
{
	for (int i = 0; i < 2; i++)
		if (w->group[i].life != NHG_LIFE_NONE && !w->group[i].found &&
		    (w->group[i].life != NHG_LIFE_ENDING || fault != ENDING_KEEPS_ITS_MEMBERS))
			group_look(w, i, w->group[i].said);
}

static void leaf_hold(struct world *w, int leaf, uint8_t session)
{
	bool had = w->leaf[leaf];

	w->leaf[leaf] = session;
	if (had != !!session && fault != HOLD_ASKS_NO_LOOK)
		ask_look(w);
}

/* The route's entry is another one, or none */
static void route_is(struct world *w, struct route route)
{
	struct route before = w->rib;

	if (route.way == WAY_GROUP) {
		/* the number leads to no group: the word of bgpd is lost */
		if (w->group[route.number].life == NHG_LIFE_NONE)
			w->wrong = 1;
		group_event(w, route.number, NHG_LIFE_TAKEN);
	}
	w->rib = route;
	w->changed = 1;
	if (before.way == WAY_GROUP && !has_route(w, before.number))
		group_event(w, before.number, NHG_LIFE_LEFT);
}

static void route_write(struct world *w, uint8_t way)
{
	w->fib = way;
	w->fib_arg = 0;
	w->fib_svi = 0;
	if (way != WAY_GROUP)
		return;
	w->fib_arg = w->rib.number;
	if (objects)
		return;
	w->fib = WAY_MEMBERS;
	w->fib_arg = w->group[w->rib.number].used;
	w->fib_svi = w->group[w->rib.number].svi;
}

static void route_decide(struct world *w)
{
	struct group *g = &w->group[w->rib.number];

	w->changed = 0;
	/* found with its next hops, it is in the kernel as it is */
	if (w->rib.way == WAY_MEMBERS)
		return;
	if (w->rib.way == WAY_GROUP && fault == ROUTE_WRITES_MEMBERS) {
		g->used = g->said;
		g->svi = w->svi;
	}
	route_write(w, w->rib.way == WAY_GROUP && !g->used ? WAY_NONE : w->rib.way);
}

/* The sessions up to last ended, or did not say again what they said */
static void sweep(struct world *w, uint8_t last)
{
	if (w->rib.way && w->rib.session <= last)
		route_is(w, (struct route){});
	for (int i = 0; i < 2; i++)
		if (w->leaf[i] && w->leaf[i] <= last)
			leaf_hold(w, i, 0);
	if (w->word_route.session <= last)
		w->word_route = (struct route){};
	for (int i = 0; i < 2; i++)
		if (w->word_leaf[i] <= last)
			w->word_leaf[i] = 0;
}

/* What waits of the sessions up to last is dropped */
static void drop_waiting(struct fifo *fifo, uint8_t kind, uint8_t first, uint8_t last)
{
	struct fifo left = {};

	for (int i = 0; i < fifo->len; i++)
		if (fifo->items[i].kind != kind || fifo->items[i].session < first ||
		    fifo->items[i].session > last)
			push(&left, fifo->items[i]);
	*fifo = left;
}

static void session_closed(struct world *w, uint8_t session, bool kept)
{
	w->reads = 0;
	for (int i = 0; i < 2; i++)
		if (w->group[i].session == session)
			group_event(w, i, NHG_LIFE_SESSION_ENDED);
	if (!kept || fault == WAITING_LEAF_DROPPED)
		drop_waiting(&w->evpn, LEAF_ADD, session, session);
	if (!kept) {
		/* what waits of the sessions before is taken once it is applied */
		if (fault != OLDER_WAITING_LEAF_STAYS)
			push(&w->last, (struct item){ .kind = SWEEP, .session = session });
		drop_waiting(&w->routes, ROUTE, 1, session);
		sweep(w, session);
	}
}

/* The word about a group takes the place of one that waits, but a delete of no other */
static void group_waits(struct world *w, struct item m)
{
	struct fifo left = {};

	for (int i = 0; i < w->groups.len; i++) {
		const struct item *before = &w->groups.items[i];

		if (before->number != m.number ||
		    (m.kind == GROUP_DEL && before->kind == GROUP_ADD &&
		     fault != DELETE_TAKES_THE_WORD))
			push(&left, *before);
	}
	w->groups = left;
	push(&w->groups, m);
}

static void read_message(struct world *w)
{
	struct item m = pop(&w->stream);

	switch (m.kind) {
	case LEAF_ADD:
	case LEAF_DEL:
		push(&w->evpn, m);
		if (m.life == w->life && w->instance)
			w->word_leaf[m.arg] = m.kind == LEAF_ADD ? m.session : 0;
		break;
	case GROUP_ADD:
		w->word_members[m.number] = m.arg;
		group_waits(w, m);
		break;
	case GROUP_DEL:
		group_waits(w, m);
		break;
	case ROUTE:
		w->word_route = m.arg ? (struct route){ m.arg, m.number, m.session }
				      : (struct route){};
		push(&w->routes, m);
		break;
	case COMPLETE:
		push(&w->last, m);
		break;
	case CLOSED:
		session_closed(w, m.session, m.arg);
		break;
	}
	if (m.kind != CLOSED)
		w->reads = m.session;
}

static bool zebra_waits(const struct world *w)
{
	return w->groups.len || w->evpn.len || w->routes.len || w->changed || w->last.len;
}

/* One item, of the first part of the queue that has one */
static void serve(struct world *w)
{
	struct item m;

	if (w->groups.len) {
		m = pop(&w->groups);
		if (m.kind == GROUP_DEL) {
			group_event(w, m.number, NHG_LIFE_DELETED);
			return;
		}
		group_event(w, m.number, NHG_LIFE_SAID);
		/* its session ended while the word waited */
		if (m.session != w->reads && fault != LATE_WORD_HOLDS)
			group_event(w, m.number, NHG_LIFE_SESSION_ENDED);
		w->group[m.number].session = m.session;
		w->group[m.number].found = 0;
		group_look(w, m.number, m.arg);
	} else if (w->evpn.len) {
		m = pop(&w->evpn);
		if (m.kind == LOOK) {
			w->look_waits = 0;
			groups_look(w);
		} else if (w->instance &&
			   (m.life == w->life || fault == WAITING_LEAF_OF_A_LATER_TENANT)) {
			leaf_hold(w, m.arg, m.kind == LEAF_ADD ? m.session : 0);
		}
	} else if (w->routes.len) {
		m = pop(&w->routes);
		route_is(w,
			 m.arg ? (struct route){ m.arg, m.number, m.session } : (struct route){});
	} else if (w->changed) {
		route_decide(w);
	} else {
		m = pop(&w->last);
		if (m.kind == COMPLETE) {
			w->finds = 0;
			sweep(w, m.session - 1);
			return;
		}
		if (m.kind == SWEEP) {
			sweep(w, m.session);
			return;
		}
		w->settle_waits = 0;
		for (int i = 0; i < 2; i++)
			group_event(w, i, NHG_LIFE_SETTLED);
	}
}

/* ---- bgpd ---- */

static void say(struct world *w, uint8_t kind, uint8_t arg)
{
	push(&w->stream,
	     (struct item){ .kind = kind,
			    .arg = arg,
			    .number = w->number,
			    .session = w->open,
			    .life = kind == LEAF_ADD || kind == LEAF_DEL ? w->knows : 0 });
}

static void say_route(struct world *w)
{
	w->owes_route = 0;
	say(w, ROUTE, !w->host ? WAY_NONE : w->segment ? WAY_GROUP : WAY_OTHER);
}

static void say_leaves(struct world *w)
{
	for (int i = 0; i < 2; i++)
		if (w->segment & (1 << i))
			say(w, LEAF_ADD, i);
}

static void say_all(struct world *w, bool leaves_first)
{
	w->owes_leaves = 0;
	w->knows = w->life;
	if (leaves_first)
		say_leaves(w);
	if (w->segment)
		say(w, GROUP_ADD, w->segment);
	if (!leaves_first)
		say_leaves(w);
	if (w->host)
		say_route(w);
	say(w, COMPLETE, 0);
}

/* ---- the events ---- */

enum event {
	LEAF_0,
	LEAF_1,
	/* the leaf's word goes in front of the group's */
	LEAF_0_FIRST,
	LEAF_1_FIRST,
	HOST,
	ENDS,
	ENDS_KEPT,
	/* it is gone and zebra reads nothing of what is on its way */
	BREAKS,
	BREAKS_KEPT,
	STARTS,
	STARTS_LEAVES_FIRST,
	STARTS_OTHER_NUMBER,
	INSTANCE_FLAPS,
	SVI_CHANGES,
	TENANT,
	TABLE_MOVES,
	KERNEL_REFUSES,
	ZEBRA_RESTARTS,
	/* the kernel keeps the group and the route */
	ZEBRA_RESTARTS_KEPT,
	EVENTS,
	/* not counted: what goes on by itself */
	READS = EVENTS,
	SERVES,
	SAYS_ROUTE,
	SAYS_LEAVES,
	/* the time of what zebra found is over */
	SWEEPS_FOUND,
	EXPIRES,
	STEPS,
};

static const char *const step_names[] = {
	[LEAF_0] = "leaf 0",
	[LEAF_1] = "leaf 1",
	[LEAF_0_FIRST] = "leaf 0, its word first",
	[LEAF_1_FIRST] = "leaf 1, its word first",
	[HOST] = "host",
	[ENDS] = "bgpd ends",
	[ENDS_KEPT] = "bgpd ends, kept",
	[BREAKS] = "bgpd breaks off",
	[BREAKS_KEPT] = "bgpd breaks off, kept",
	[STARTS] = "bgpd starts",
	[STARTS_LEAVES_FIRST] = "bgpd starts, leaves first",
	[STARTS_OTHER_NUMBER] = "bgpd starts, other number",
	[INSTANCE_FLAPS] = "instance",
	[SVI_CHANGES] = "other SVI",
	[TENANT] = "tenant",
	[TABLE_MOVES] = "table moves",
	[KERNEL_REFUSES] = "kernel refuses",
	[ZEBRA_RESTARTS] = "zebra restarts",
	[ZEBRA_RESTARTS_KEPT] = "zebra restarts, the kernel keeps",
	[READS] = "read",
	[SERVES] = "serve",
	[SAYS_ROUTE] = "bgpd says the route",
	[SAYS_LEAVES] = "bgpd says the leaves",
	[SWEEPS_FOUND] = "zebra sweeps what it found",
	[EXPIRES] = "expires",
};

static void leaf_event(struct world *w, int leaf, bool first)
{
	bool comes = !(w->segment & (1 << leaf)), had = w->segment;

	w->segment ^= 1 << leaf;
	if (!w->open)
		return;
	if (first)
		say(w, comes ? LEAF_ADD : LEAF_DEL, leaf);
	if (w->segment)
		say(w, GROUP_ADD, w->segment);
	else
		say(w, GROUP_DEL, 0);
	if (!first)
		say(w, comes ? LEAF_ADD : LEAF_DEL, leaf);
	/* the route gets its group behind it, and leaves it some time after its end */
	if (had != !!w->segment)
		w->owes_route = w->host;
}

static void drop_unread(struct fifo *stream, uint8_t session)
{
	struct fifo left = {};

	for (int i = 0; i < stream->len; i++)
		if (stream->items[i].session != session)
			push(&left, stream->items[i]);
	*stream = left;
}

static void bgpd_gone(struct world *w)
{
	w->open = 0;
	w->owes_route = 0;
	w->owes_leaves = 0;
}

static void tenant_event(struct world *w)
{
	if (w->instance) {
		w->instance = 0;
		for (int i = 0; i < 2; i++) {
			w->leaf[i] = 0;
			w->word_leaf[i] = 0;
		}
	} else {
		w->instance = 2;
		w->life++;
		w->owes_leaves = !!w->open;
	}
}

/* What zebra finds of the zebra before: the route, and the group if the route is on it */
static void zebra_finds(struct world *w, const struct world *before)
{
	const struct group *g = &before->group[before->fib_arg];

	w->finds = 1;
	w->fib = before->fib;
	w->fib_arg = before->fib_arg;
	w->fib_svi = before->fib_svi;
	w->rib.way = before->fib;
	if (before->fib != WAY_GROUP)
		return;
	w->rib.number = before->fib_arg;
	w->group[w->rib.number] = (struct group){
		.life = NHG_LIFE_RELEASED,
		.said = g->object,
		.used = g->object,
		.svi = g->object_svi,
		.object = g->object,
		.object_svi = g->object_svi,
		.found = 1,
	};
}

static void zebra_starts(struct world *w, bool finds)
{
	struct world fresh = {
		.left = w->left,
		.sessions = w->sessions,
		.segment = w->segment,
		.host = w->host,
		.number = w->number,
		.instance = w->instance,
		.svi = w->svi,
		.life = w->life + 1,
	};
	bool open = w->open;

	if (finds)
		zebra_finds(&fresh, w);
	*w = fresh;
	if (!open)
		return;
	w->open = ++w->sessions;
	say_all(w, true);
}

/* Whether the step can be made, and w behind it */
static bool step(struct world *w, int s)
{
	if (s < EVENTS) {
		if (!w->left || w->stream.len > 2)
			return false;
		w->left--;
	}
	switch (s) {
	case LEAF_0:
	case LEAF_1:
		leaf_event(w, s - LEAF_0, false);
		return true;
	case LEAF_0_FIRST:
	case LEAF_1_FIRST:
		if (!w->open)
			return false;
		leaf_event(w, s - LEAF_0_FIRST, true);
		return true;
	case HOST:
		w->host = !w->host;
		if (w->open)
			say_route(w);
		return true;
	case BREAKS:
	case BREAKS_KEPT:
		if (!w->open || !w->stream.len || w->stream.items[w->stream.len - 1].kind == CLOSED)
			return false;
		/* what an earlier session said is read all the same, and its end */
		drop_unread(&w->stream, w->open);
		fallthrough;
	case ENDS:
	case ENDS_KEPT:
		if (!w->open)
			return false;
		say(w, CLOSED, s == ENDS_KEPT || s == BREAKS_KEPT);
		bgpd_gone(w);
		return true;
	case STARTS_OTHER_NUMBER:
		if (w->group[!w->number].life != NHG_LIFE_NONE)
			return false;
		for (int i = 0; i < w->groups.len; i++)
			if (w->groups.items[i].number != w->number)
				return false;
		w->number = !w->number;
		fallthrough;
	case STARTS:
	case STARTS_LEAVES_FIRST:
		if (w->open || w->sessions == 3)
			return false;
		w->open = ++w->sessions;
		say_all(w, s == STARTS_LEAVES_FIRST);
		return true;
	case INSTANCE_FLAPS:
		if (!w->instance)
			return false;
		w->instance = 3 - w->instance;
		break;
	case SVI_CHANGES:
		w->svi++;
		break;
	case TENANT:
		tenant_event(w);
		break;
	case TABLE_MOVES:
		if (w->rib.way != WAY_GROUP)
			return false;
		if (fault == TABLE_WRITES_THE_ROUTE)
			route_write(w, w->rib.way);
		else
			w->changed = 1;
		return true;
	case KERNEL_REFUSES:
		if (w->refuses || !objects)
			return false;
		w->refuses = 1;
		return true;
	case ZEBRA_RESTARTS:
	case ZEBRA_RESTARTS_KEPT:
		if (w->sessions == 3 || (s == ZEBRA_RESTARTS_KEPT && w->fib == WAY_NONE))
			return false;
		zebra_starts(w, s == ZEBRA_RESTARTS_KEPT);
		return true;
	case READS:
		if (!w->stream.len || w->groups.len == LEN || w->evpn.len >= LEN - 1 ||
		    w->routes.len == LEN || w->last.len >= LEN - 1)
			return false;
		read_message(w);
		return true;
	case SERVES:
		if (!zebra_waits(w))
			return false;
		serve(w);
		return true;
	case SAYS_ROUTE:
		if (!w->owes_route || w->stream.len == LEN)
			return false;
		say_route(w);
		return true;
	case SAYS_LEAVES:
		if (!w->owes_leaves || w->stream.len > LEN - 2)
			return false;
		w->owes_leaves = 0;
		w->knows = w->life;
		say_leaves(w);
		return true;
	case SWEEPS_FOUND:
		if (!w->finds)
			return false;
		w->finds = 0;
		sweep(w, 0);
		return true;
	case EXPIRES:
		for (int i = 0; i < 2; i++)
			if (w->group[i].life == NHG_LIFE_PARKED) {
				group_event(w, i, NHG_LIFE_EXPIRED);
				return true;
			}
		return false;
	}
	/* the instance changed */
	if (w->evpn.len == LEN)
		return false;
	if (fault != INSTANCE_ASKS_NO_LOOK)
		ask_look(w);
	return true;
}

/* ---- what is right ---- */

static uint8_t leaves_said(const struct world *w)
{
	return (w->word_leaf[0] ? 1 : 0) | (w->word_leaf[1] ? 2 : 0);
}

static uint8_t may_be_used(const struct world *w, int number)
{
	return w->instance == 2 ? w->word_members[number] & leaves_said(w) : 0;
}

/* The members that the kernel forwards by, and that it is right with them */
static bool forwards(const struct world *w, uint8_t may)
{
	const struct group *g = &w->group[w->rib.number];

	if (!may)
		return w->fib == WAY_NONE;
	if (!objects)
		return w->fib == WAY_MEMBERS && w->fib_arg == may && w->fib_svi == w->svi;
	if (w->fib != WAY_GROUP || w->fib_arg != w->rib.number)
		return false;
	/* a refused group is asked for with the next look */
	return g->refused || (g->object == may && g->object_svi == w->svi);
}

/* NULL, or what is wrong in w, where nothing is left to do */
static const char *wrong_at_rest(const struct world *w)
{
	uint8_t wish = !w->host ? WAY_NONE : w->segment ? WAY_GROUP : WAY_OTHER;
	const struct route *route = &w->rib;

	if (w->open && w->instance && leaves_said(w) != w->segment)
		return "the walk itself: a leaf bgpd has and did not say";
	if (w->open && (w->word_route.way != wish ||
			(wish == WAY_GROUP && w->word_route.number != w->number)))
		return "the walk itself: a route bgpd has and did not say";
	if (route->way != w->word_route.way || route->number != w->word_route.number)
		return "the route is not the one that was said last";
	for (int i = 0; i < 2; i++) {
		const struct group *g = &w->group[i];
		bool held = w->open && w->segment && w->number == i;

		if (held != (g->life == NHG_LIFE_HELD))
			return held ? "bgpd's group is not held" : "a hold that nobody has";
		if (g->life == NHG_LIFE_ENDING)
			return "a group is still ending";
		if (!held && (g->life == NHG_LIFE_RELEASED) != has_route(w, i))
			return "a group without a holder";
		if (g->life != NHG_LIFE_NONE && !g->found && g->used != may_be_used(w, i))
			return g->used & ~may_be_used(w, i) ? "a member is used wrongly"
							    : "a member is not used";
	}
	if (route->way == WAY_GROUP)
		return forwards(w, may_be_used(w, route->number))
			       ? NULL
			       : "the kernel forwards otherwise";
	return w->fib == route->way ? NULL : "the kernel has another route";
}

static const char *wrong_now(const struct world *w)
{
	if (w->wrong)
		return "a route names a group that is gone";
	if (w->rib.way == WAY_GROUP && w->group[w->rib.number].life == NHG_LIFE_NONE)
		return "a route is on a group that is gone";
	return NULL;
}

/* ---- the walk ---- */

struct node {
	struct world world;
	uint32_t from;
	uint8_t step;
};

static struct {
	struct node *nodes;
	size_t count, room;
	uint32_t *slots;
	size_t size;
	size_t at_rest;
} walk;

static void walk_slots(size_t size)
{
	free(walk.slots);
	walk.size = size;
	walk.slots = calloc(size, sizeof(*walk.slots));
	assert(walk.slots);
	for (size_t i = 0; i < walk.count; i++) {
		size_t at = jhash(&walk.nodes[i].world, sizeof(struct world), 0) & (size - 1);

		while (walk.slots[at])
			at = (at + 1) & (size - 1);
		walk.slots[at] = i + 1;
	}
}

static void walk_add(const struct world *w, uint32_t from, uint8_t by)
{
	size_t at;

	if (walk.count * 2 >= walk.size)
		walk_slots(walk.size * 2);
	at = jhash(w, sizeof(*w), 0) & (walk.size - 1);
	for (; walk.slots[at]; at = (at + 1) & (walk.size - 1))
		if (!memcmp(&walk.nodes[walk.slots[at] - 1].world, w, sizeof(*w)))
			return;
	if (walk.count == walk.room) {
		walk.room *= 2;
		walk.nodes = realloc(walk.nodes, walk.room * sizeof(*walk.nodes));
		assert(walk.nodes);
	}
	walk.nodes[walk.count] = (struct node){ .world = *w, .from = from, .step = by };
	walk.slots[at] = ++walk.count;
}

static void walk_tell(size_t at, const char *what)
{
	if (at) {
		walk_tell(walk.nodes[at].from, NULL);
		printf(" %s,", step_names[walk.nodes[at].step]);
	}
	if (what)
		printf(" -> %s\n", what);
}

/* From start on every step in every order, until something is wrong. NULL: nothing is. */
static const char *walk_all(const struct world *start, size_t *at)
{
	const char *wrong = NULL;

	walk.count = 0;
	walk.at_rest = 0;
	walk.room = 1 << 16;
	walk.nodes = malloc(walk.room * sizeof(*walk.nodes));
	assert(walk.nodes);
	walk_slots(1 << 18);
	walk_add(start, 0, 0);

	for (*at = 0; *at < walk.count; ++*at) {
		bool rests = true;

		wrong = wrong_now(&walk.nodes[*at].world);
		if (wrong)
			break;
		for (int s = 0; s < STEPS; s++) {
			struct world w = walk.nodes[*at].world;

			if (!step(&w, s))
				continue;
			if (s >= READS && s != EXPIRES)
				rests = false;
			walk_add(&w, *at, s);
		}
		if (!rests)
			continue;
		walk.at_rest++;
		wrong = wrong_at_rest(&walk.nodes[*at].world);
		if (wrong)
			break;
	}
	return wrong;
}

static void walk_free(void)
{
	free(walk.nodes);
	free(walk.slots);
	walk.nodes = NULL;
	walk.slots = NULL;
}

/* The first world: a segment with these leaves and a host, all said and served */
static struct world settled(uint8_t segment, uint8_t left)
{
	struct world w = {
		.left = left,
		.sessions = 1,
		.open = 1,
		.reads = 1,
		.segment = segment,
		.host = !!segment,
		.instance = 2,
	};

	say_all(&w, true);
	while (step(&w, READS) || step(&w, SERVES))
		;
	return w;
}

static bool walk_is_right(uint8_t segment, uint8_t left)
{
	struct world start = settled(segment, left);
	size_t at;
	const char *wrong = walk_all(&start, &at);

	printf("%s, %s, %u events: %zu states, %zu at rest\n", objects ? "objects" : "no objects",
	       segment ? "loaded" : "empty", left, walk.count, walk.at_rest);
	if (wrong)
		walk_tell(at, wrong);
	walk_free();
	return !wrong;
}

/*
 * zebra starts again over what the kernel keeps, and bgpd says all in one go:
 * the leaves or the group first, the kernel has the route all the time.
 */
static bool route_stays_in_the_kernel(void)
{
	struct world w = settled(3, 1);
	bool stays = step(&w, ZEBRA_RESTARTS_KEPT);

	while (step(&w, READS))
		;
	do
		stays = stays && w.fib != WAY_NONE;
	while (step(&w, SERVES));
	return stays && !wrong_at_rest(&w);
}

/* The walk finds something wrong when the rule is gone, with few events */
static bool fault_is_found(enum fault rule)
{
	const char *wrong = NULL;
	size_t at;

	fault = rule;
	for (uint8_t left = 1; left <= 5 && !wrong; left++)
		for (int i = 0; i < 2 && !wrong; i++) {
			struct world start;

			objects = !i;
			start = settled(3, left);
			wrong = walk_all(&start, &at);
			if (wrong) {
				printf("[%s]", fault_names[rule]);
				walk_tell(at, wrong);
			}
			walk_free();
		}
	fault = NONE;
	return wrong;
}

/* ---- the tables ---- */

#define ANY -1

struct life_row {
	int life;
	int event;
	int routes;
	int dataplane;
	/* ANY: as it was */
	int then;
};

/* the first row that matches decides */
static const struct life_row life_rows[] = {
	/* the daemon's word counts whatever was before */
	{ ANY, NHG_LIFE_SAID, ANY, ANY, NHG_LIFE_HELD },

	/* its hold goes on until no route waits */
	{ NHG_LIFE_HELD, NHG_LIFE_DELETED, ANY, ANY, NHG_LIFE_ENDING },
	{ NHG_LIFE_HELD, NHG_LIFE_SESSION_ENDED, ANY, ANY, NHG_LIFE_ENDING },
	{ NHG_LIFE_ENDING, NHG_LIFE_SETTLED, 1, ANY, NHG_LIFE_RELEASED },
	{ NHG_LIFE_ENDING, NHG_LIFE_SETTLED, 0, 1, NHG_LIFE_PARKED },
	{ NHG_LIFE_ENDING, NHG_LIFE_SETTLED, 0, 0, NHG_LIFE_NONE },

	/* then the last route decides */
	{ NHG_LIFE_RELEASED, NHG_LIFE_LEFT, ANY, 1, NHG_LIFE_PARKED },
	{ NHG_LIFE_RELEASED, NHG_LIFE_LEFT, ANY, 0, NHG_LIFE_NONE },
	{ NHG_LIFE_PARKED, NHG_LIFE_TAKEN, ANY, ANY, NHG_LIFE_RELEASED },
	{ NHG_LIFE_PARKED, NHG_LIFE_EXPIRED, ANY, ANY, NHG_LIFE_NONE },

	{ ANY, ANY, ANY, ANY, ANY },
};

static bool fits(int row, int value)
{
	return row == ANY || row == value;
}

static bool lives_as_the_table_says(void)
{
	bool used[array_size(life_rows)] = {};
	bool right = true;

	for (int n = 0; n < NHG_LIVES * NHG_LIFE_EVENTS * 4; n++) {
		int routes = n & 1, dataplane = n >> 1 & 1;
		int event = (n >> 2) % NHG_LIFE_EVENTS, life = (n >> 2) / NHG_LIFE_EVENTS;
		const struct life_row *r = life_rows;
		enum nhg_life then;

		while (!fits(r->life, life) || !fits(r->event, event) ||
		       !fits(r->routes, routes) || !fits(r->dataplane, dataplane))
			r++;
		used[r - life_rows] = true;
		then = r->then == ANY ? life : r->then;
		right = right && nhg_life_step(life, event, routes, dataplane) == then;
	}
	for (size_t i = 0; i < array_size(used); i++)
		right = right && used[i];
	return right;
}

static bool members_need_all_three(void)
{
	bool right = true;

	for (int n = 0; n < 8; n++)
		right = right && nhg_member_used(n & 1, n & 2, n & 4) == (n == 7);
	return right;
}

/* could, can, same, by an object: told */
static const bool tell_rows[][5] = {
	{ 0, 0, 1, 0, 0 },
	{ 0, 0, 1, 1, 0 },
	/* it can be used from now on, or no more */
	{ 0, 1, 0, 0, 1 },
	{ 0, 1, 0, 1, 1 },
	{ 1, 0, 0, 0, 1 },
	{ 1, 0, 0, 1, 1 },
	/* others or by another interface: the object has them */
	{ 1, 1, 0, 0, 1 },
	{ 1, 1, 0, 1, 0 },
	{ 1, 1, 1, 0, 0 },
	{ 1, 1, 1, 1, 0 },
};

static bool tells_as_the_table_says(void)
{
	bool right = true;

	for (size_t i = 0; i < array_size(tell_rows); i++) {
		const bool *r = tell_rows[i];

		right = right && nhg_life_tells(r[0], r[1], r[2], r[3]) == r[4];
	}
	return right;
}

int main(int argc, char **argv)
{
	int left = argc > 1 ? atoi(argv[1]) : 3;

	check("each life takes each event as the table says", lives_as_the_table_says());
	check("a member needs its instance, bgpd and a router MAC", members_need_all_three());
	check("routes are told as the table says", tells_as_the_table_says());

	objects = true;
	check("routes by an object, a loaded start", walk_is_right(3, left));
	check("routes by an object, an empty start", walk_is_right(0, left));
	check("routes by an object, zebra starts over them", route_stays_in_the_kernel());
	objects = false;
	check("routes with their next hops, a loaded start", walk_is_right(3, left));
	check("routes with their next hops, an empty start", walk_is_right(0, left));
	check("routes with their next hops, zebra starts over them", route_stays_in_the_kernel());

	if (argc == 1)
		for (int i = NONE + 1; i < FAULTS; i++)
			check(fault_names[i], fault_is_found(i));
	return failed;
}
