// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The members of a daemon's nexthop group are exchanged in the entry that is
 * there (zebra/zebra_nhg_life.c, zebra/zebra_nhg_fib.c). Walked: two groups that
 * share two leaves, a route on each, the dataplane with its requests and answers
 * on their way, and one walk over the routes for all groups that have something
 * to tell. Every order of a number of events is run: the daemon's word, a leaf
 * that is held or not, a delete, the end of the session, the way out that goes
 * and comes, a route, an object that somebody else replaced in the kernel, a
 * refused request, one that is not queued and an answer that is lost. In between the kernel, the answers
 * and zebra's queue go on whenever they like.
 *
 * In every state the references add up, on the groups and on the single next
 * hops, and no route is on a group that is gone. With nothing left to do the
 * kernel has what each group is, and each route was decided with it.
 *
 * Then one rule after the other is taken out: the walk has to find each.
 *
 * With a number as argument that many events are walked, without the rules.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/jhash.h"
#include "zebra/zebra_nhg_fib.h"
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
	COMES_WITHOUT_THE_ROUTES,
	GOES_WITHOUT_THE_ROUTES,
	TIMER_COUNTS_TWICE,
	MARK_TAKEN_BACK,
	MARK_ASKS_FOR_NO_WALK,
	WALK_FORGETS_EARLIER_MARKS,
	EARLIER_ANSWER_COUNTS,
	EARLIER_ANSWER_NOT_HEARD,
	NOT_QUEUED_IS_THE_LAST,
	WAITS_FOR_THE_ANSWER,
	FAULTS,
};

static const char *const fault_names[] = {
	[COMES_WITHOUT_THE_ROUTES] = "a member comes with the group's own reference alone",
	[GOES_WITHOUT_THE_ROUTES] = "a member that goes keeps the references of the routes",
	[TIMER_COUNTS_TWICE] = "a word takes a reference beside the one of the timer",
	[MARK_TAKEN_BACK] = "a later exchange takes the mark back",
	[MARK_ASKS_FOR_NO_WALK] = "a word marks its group and asks for no walk",
	[WALK_FORGETS_EARLIER_MARKS] = "the walk of a look forgets what words marked",
	[EARLIER_ANSWER_COUNTS] = "the answer to a request before the last one counts",
	[EARLIER_ANSWER_NOT_HEARD] = "nobody hears that a request before the last one was taken",
	[NOT_QUEUED_IS_THE_LAST] = "a request that is not queued takes the place of the last one",
	[WAITS_FOR_THE_ANSWER] = "other members wait for the answer that is on its way",
};

static enum fault fault;

#define GROUPS 2
#define LEAVES 2
/* the single next hops: each leaf as one that is used and as one that is not */
#define HOPS (2 * LEAVES)
#define PIPE 5

/* no request names these members */
#define NOTHING 0xff
/* the object that somebody else wrote */
#define SOMEWHAT 0x10

struct group {
	uint8_t there;
	/* read from the kernel, no daemon said it */
	uint8_t kernels;
	uint8_t held, ending, parked;
	uint8_t refs;
	uint8_t said, used;
	/* the device is gone, and what is used with it */
	uint8_t lost;
	uint8_t marked;
	/* struct nhg_fib_state, and what the last request named */
	uint8_t installed, queued, stale;
	uint8_t named;
	/* the kernel does not have it, and nobody asked again or heard of it */
	uint8_t excused;
	uint8_t route;
	/* the route was decided with a group that can be used */
	uint8_t usable;
};

/* On its way to the kernel or, when it is done, back */
struct request {
	uint8_t number;
	/* 0: a delete */
	uint8_t members;
	/* the last one of the group, its answer counts */
	uint8_t last;
	/* 1: taken, 2: refused */
	uint8_t done;
};

struct world {
	/* events to go */
	uint8_t left;
	/* the tenant has a way out, the leaves that bgpd holds */
	uint8_t way, leaves;
	/* the kernel refuses the next request, the dataplane takes so many not at all */
	uint8_t refuses, not_queued;
	uint8_t look_waits, walk_waits, settle_waits;
	uint8_t wrong;
	/* the groups that have an object by a request whose answer was lost */
	uint8_t unheard;
	uint8_t object[GROUPS];
	uint8_t hop[HOPS];
	struct group group[GROUPS];
	uint8_t length;
	struct request pipe[PIPE];
};

/* the walks over the routes since somebody set it to 0 */
static unsigned int walks;

/* ---- references ---- */

static enum nhg_life life_of(const struct group *g)
{
	if (!g->there)
		return NHG_LIFE_NONE;
	if (g->parked)
		return NHG_LIFE_PARKED;
	if (g->ending)
		return NHG_LIFE_ENDING;
	return g->held ? NHG_LIFE_HELD : NHG_LIFE_RELEASED;
}

static uint8_t hops_of(const struct group *g)
{
	return g->used | (g->said & ~g->used) << LEAVES;
}

static void hops_add(struct world *w, uint8_t hops, int refs)
{
	for (int i = 0; i < HOPS; i++) {
		if (!(hops & (1 << i)))
			continue;
		if (w->hop[i] + refs < 0)
			w->wrong = 1;
		else
			w->hop[i] += refs;
	}
}

/* Another request of the group is its last one from here on */
static void earlier_requests(struct world *w, int number)
{
	for (int i = 0; i < w->length; i++)
		if (w->pipe[i].number == number && fault != EARLIER_ANSWER_COUNTS)
			w->pipe[i].last = 0;
}

static void push(struct world *w, struct request request)
{
	/* no more room: the state is not looked at */
	if (w->length == PIPE) {
		w->wrong = 2;
		return;
	}
	earlier_requests(w, request.number);
	request.last = 1;
	w->pipe[w->length++] = request;
}

static void group_ends(struct world *w, int number)
{
	struct group *g = &w->group[number];

	if (g->installed || g->queued)
		push(w, (struct request){ .number = number });
	hops_add(w, hops_of(g), -1);
	if (g->route)
		w->wrong = 1;
	*g = (struct group){};
}

/* zebra_nhg_increment_ref() */
static void group_ref(struct world *w, struct group *g)
{
	if (g->parked) {
		g->parked = 0;
		if (fault != TIMER_COUNTS_TWICE)
			return;
	}
	g->refs++;
	hops_add(w, hops_of(g), 1);
}

/* zebra_nhg_decrement_ref() */
static void group_unref(struct world *w, int number)
{
	struct group *g = &w->group[number];

	g->refs--;
	if (!g->refs && !g->kernels && !g->parked && (g->installed || g->queued)) {
		g->refs = 1;
		g->parked = 1;
		return;
	}
	hops_add(w, hops_of(g), -1);
	if (!g->refs && !g->kernels)
		group_ends(w, number);
}

/* What the daemon says, or that no route waits: its reference comes and goes */
static void life_event(struct world *w, int number, enum nhg_life_event event)
{
	struct group *g = &w->group[number];
	enum nhg_life before = life_of(g), life;
	bool held = nhg_life_is_held(before);

	life = nhg_life_step(before, event, g->refs > held, g->installed || g->queued);
	if (life == before)
		return;
	g->ending = 0;
	if (life == NHG_LIFE_ENDING) {
		g->ending = 1;
		w->settle_waits = 1;
	} else if (life == NHG_LIFE_HELD) {
		g->held = 1;
		if (!held)
			group_ref(w, g);
	} else {
		g->held = 0;
		group_unref(w, number);
	}
}

/* ---- the dataplane ---- */

static uint8_t members_now(const struct group *g)
{
	return g->lost ? 0 : g->used;
}

static void fib_event(struct world *w, int number, enum nhg_fib_event event)
{
	struct group *g = &w->group[number];
	struct nhg_fib_state state = { g->installed, g->queued, g->stale };
	uint8_t now = members_now(g);
	enum nhg_fib_action action = nhg_fib_step(&state, event, now, now == g->named);

	if (event != NHG_FIB_WANTED) {
		g->installed = state.installed;
		g->queued = state.queued;
		g->stale = state.stale;
	}
	if (action == NHG_FIB_TELL_FAILED)
		g->excused = 1;
	if (action != NHG_FIB_SEND)
		return;
	if (w->not_queued) {
		w->not_queued--;
		/* behind no answer that is to come nobody asks again by himself */
		g->excused = 1;
		for (int i = 0; i < w->length; i++)
			if (w->pipe[i].number == number && w->pipe[i].last && w->pipe[i].members)
				g->excused = 0;
		if (fault == NOT_QUEUED_IS_THE_LAST) {
			earlier_requests(w, number);
			g->named = now;
		}
		fib_event(w, number, NHG_FIB_NOT_SENT);
		return;
	}
	push(w, (struct request){ .number = number, .members = now });
	g->named = now;
	g->excused = 0;
	fib_event(w, number, NHG_FIB_SENT);
}

static void kernel_step(struct world *w)
{
	struct request *r = w->pipe;

	while (r->done)
		r++;
	r->done = 1;
	if (r->members && (w->refuses || !w->way)) {
		r->done = 2;
		w->refuses = 0;
		return;
	}
	w->object[r->number] = r->members;
}

static void answer_step(struct world *w, bool lost)
{
	struct request r = w->pipe[0];
	struct group *g = &w->group[r.number];

	w->length--;
	memmove(w->pipe, w->pipe + 1, w->length * sizeof(r));
	w->pipe[w->length] = (struct request){};
	if (r.done == 1)
		w->unheard &= ~(1 << r.number);
	if (!r.members || !g->there || g->named == NOTHING)
		return;
	if (lost) {
		g->excused = g->excused || r.last;
		w->unheard |= (r.done == 1) << r.number;
	} else if (r.last) {
		fib_event(w, r.number, r.done == 1 ? NHG_FIB_ACCEPTED : NHG_FIB_REFUSED);
	} else if (r.done == 1 && fault != EARLIER_ANSWER_NOT_HEARD) {
		fib_event(w, r.number, NHG_FIB_TAKEN_BEFORE);
	}
}

/* ---- the exchange ---- */

/*
 * The one place that writes the members of a group. Whether its routes have
 * something to decide again.
 */
static bool exchange(struct world *w, int number, uint8_t said, uint8_t used)
{
	struct group *g = &w->group[number];
	uint8_t had = hops_of(g), has;
	bool tells = nhg_life_tells(g->used, used, g->used == used, true);

	g->said = said;
	g->used = used;
	has = hops_of(g);
	for (int i = 0; i < HOPS; i++) {
		bool before = had & (1 << i), now = has & (1 << i);
		uint32_t gets = nhg_member_refs(now, g->refs);
		uint32_t gives = nhg_member_refs(before, g->refs);

		if (now && !before && fault == COMES_WITHOUT_THE_ROUTES)
			gets = 1;
		if (before && !now && fault == GOES_WITHOUT_THE_ROUTES)
			gives = 1;
		hops_add(w, 1 << i, (int)gets - (int)gives);
	}

	tells = tells && g->route;
	g->marked = tells || (g->marked && fault != MARK_TAKEN_BACK);
	return tells;
}

static void group_send(struct world *w, int number)
{
	struct group *g = &w->group[number];

	/* also members that it had, when the request that named them was given up */
	if (g->named != members_now(g) || g->stale) {
		g->excused = 0;
		fib_event(w, number,
			  fault == WAITS_FOR_THE_ANSWER ? NHG_FIB_OUTDATED : NHG_FIB_EXCHANGED);
	}
	/* the kernel can have refused it, this is an occasion to ask again */
	fib_event(w, number, NHG_FIB_WANTED);
}

static uint8_t leaves_used(const struct world *w, uint8_t said)
{
	return w->way ? said & w->leaves : 0;
}

static void word(struct world *w, int number, uint8_t said)
{
	struct group *g = &w->group[number];

	if (!g->there)
		*g = (struct group){ .there = 1, .named = NOTHING };
	g->kernels = 0;
	life_event(w, number, NHG_LIFE_SAID);
	if (exchange(w, number, said, leaves_used(w, said)) && fault != MARK_ASKS_FOR_NO_WALK)
		w->walk_waits = 1;
	g->lost = 0;
	group_send(w, number);
}

/* The one walk over all routes */
static void routes_walk(struct world *w)
{
	walks++;
	w->walk_waits = 0;
	for (int i = 0; i < GROUPS; i++) {
		if (w->group[i].marked)
			w->group[i].usable = !!w->group[i].used;
		w->group[i].marked = 0;
	}
}

static void look(struct world *w)
{
	bool tells = w->walk_waits;

	if (w->look_waits && fault == WALK_FORGETS_EARLIER_MARKS)
		for (int i = 0; i < GROUPS; i++)
			w->group[i].marked = 0;
	for (int i = 0; w->look_waits && i < GROUPS; i++) {
		struct group *g = &w->group[i];
		uint8_t used = leaves_used(w, g->said);

		if (!g->there || g->kernels)
			continue;
		if (used != g->used)
			tells = exchange(w, i, g->said, used) || tells;
		g->lost = 0;
		group_send(w, i);
	}
	w->look_waits = 0;
	if (tells)
		routes_walk(w);
}

/* ---- the events ---- */

enum event {
	SAYS_0_A,
	SAYS_0_B,
	SAYS_0_AB,
	SAYS_1_A,
	SAYS_1_B,
	SAYS_1_AB,
	DELETES_0,
	DELETES_1,
	SESSION_ENDS,
	LEAF_A,
	LEAF_B,
	WAY,
	ROUTE_0,
	ROUTE_1,
	KERNEL_WRITES_0,
	KERNEL_WRITES_1,
	REFUSES,
	QUEUES_NOT,
	LOSES_ANSWER,
	EVENTS,
	/* not counted: what goes on by itself */
	KERNEL = EVENTS,
	ANSWERS,
	LOOKS,
	SETTLES,
	EXPIRES,
	STEPS,
};

static const char *const step_names[] = {
	[SAYS_0_A] = "group 0 with leaf A",
	[SAYS_0_B] = "group 0 with leaf B",
	[SAYS_0_AB] = "group 0 with both",
	[SAYS_1_A] = "group 1 with leaf A",
	[SAYS_1_B] = "group 1 with leaf B",
	[SAYS_1_AB] = "group 1 with both",
	[DELETES_0] = "group 0 is deleted",
	[DELETES_1] = "group 1 is deleted",
	[SESSION_ENDS] = "the session ends",
	[LEAF_A] = "leaf A",
	[LEAF_B] = "leaf B",
	[WAY] = "the way out",
	[ROUTE_0] = "route 0",
	[ROUTE_1] = "route 1",
	[KERNEL_WRITES_0] = "somebody writes group 0",
	[KERNEL_WRITES_1] = "somebody writes group 1",
	[REFUSES] = "the kernel will refuse",
	[QUEUES_NOT] = "a request will not be queued",
	[LOSES_ANSWER] = "an answer is lost",
	[KERNEL] = "kernel",
	[ANSWERS] = "answer",
	[LOOKS] = "look",
	[SETTLES] = "settle",
	[EXPIRES] = "expires",
};

/* The device takes all objects with it, or gives back what it took */
static void way_event(struct world *w)
{
	w->way = !w->way;
	w->look_waits = 1;
	for (int i = 0; i < GROUPS; i++) {
		struct group *g = &w->group[i];

		if (!w->way && !g->kernels)
			w->object[i] = 0;
		if (!g->there || g->kernels || !g->used)
			continue;
		if (w->way && !g->lost)
			continue;
		g->lost = !w->way;
		if (g->lost)
			fib_event(w, i, NHG_FIB_LOST);
		else
			fib_event(w, i, NHG_FIB_WANTED);
	}
}

static void route_event(struct world *w, int number)
{
	struct group *g = &w->group[number];

	g->route = !g->route;
	if (g->route) {
		group_ref(w, g);
		g->usable = !!g->used;
	} else {
		g->usable = 0;
		group_unref(w, number);
	}
}

/* Another program: a group of the kernel's own changes in place, a daemon's is written again */
static void kernel_writes(struct world *w, int number)
{
	struct group *g = &w->group[number];
	uint8_t members = g->said == 3 ? 1 : 3;

	if (g->there && !g->kernels) {
		w->object[number] = SOMEWHAT;
		fib_event(w, number, NHG_FIB_OUTDATED);
		fib_event(w, number, NHG_FIB_WANTED);
		return;
	}
	if (!g->there)
		*g = (struct group){ .there = 1, .kernels = 1, .named = NOTHING };
	exchange(w, number, members, members);
	g->marked = 0;
	g->installed = 1;
	w->object[number] = members;
}

/* One step, false if there is none */
static bool step(struct world *w, int s)
{
	bool waits = w->look_waits || w->walk_waits, any = false;

	if (s < EVENTS) {
		if (!w->left)
			return false;
		w->left--;
	}
	switch (s) {
	case SAYS_0_A ... SAYS_1_AB:
		word(w, s / 3, s % 3 + 1);
		return true;
	case DELETES_0:
	case DELETES_1:
		if (life_of(&w->group[s - DELETES_0]) != NHG_LIFE_HELD)
			return false;
		life_event(w, s - DELETES_0, NHG_LIFE_DELETED);
		return true;
	case SESSION_ENDS:
		for (int i = 0; i < GROUPS; i++) {
			if (life_of(&w->group[i]) != NHG_LIFE_HELD)
				continue;
			life_event(w, i, NHG_LIFE_SESSION_ENDED);
			any = true;
		}
		return any;
	case LEAF_A:
	case LEAF_B:
		w->leaves ^= 1 << (s - LEAF_A);
		w->look_waits = 1;
		return true;
	case WAY:
		way_event(w);
		return true;
	case ROUTE_0:
	case ROUTE_1:
		if (!w->group[s - ROUTE_0].there)
			return false;
		route_event(w, s - ROUTE_0);
		return true;
	case KERNEL_WRITES_0:
	case KERNEL_WRITES_1:
		/* it takes no number that zebra has and did not send, or still deletes */
		if (w->group[s - KERNEL_WRITES_0].there ? !w->group[s - KERNEL_WRITES_0].installed
							: w->length)
			return false;
		kernel_writes(w, s - KERNEL_WRITES_0);
		return true;
	case REFUSES:
		if (w->refuses)
			return false;
		w->refuses = 1;
		return true;
	case QUEUES_NOT:
		w->not_queued++;
		return true;
	case LOSES_ANSWER:
	case ANSWERS:
		if (!w->length || !w->pipe[0].done)
			return false;
		answer_step(w, s == LOSES_ANSWER);
		return true;
	case KERNEL:
		if (!w->length || w->pipe[w->length - 1].done)
			return false;
		kernel_step(w);
		return true;
	case LOOKS:
		if (!waits)
			return false;
		look(w);
		return true;
	case SETTLES:
		if (waits || !w->settle_waits)
			return false;
		w->settle_waits = 0;
		for (int i = 0; i < GROUPS; i++)
			life_event(w, i, NHG_LIFE_SETTLED);
		return true;
	case EXPIRES:
		for (int i = 0; i < GROUPS; i++) {
			if (!w->group[i].parked)
				continue;
			group_unref(w, i);
			any = true;
		}
		return any;
	}
	return false;
}

/* ---- what has to hold ---- */

static const char *wrong_now(const struct world *w)
{
	uint8_t hop[HOPS] = {};

	if (w->wrong)
		return "a route is on a group that is gone, or a next hop has less than nothing";
	for (int i = 0; i < GROUPS; i++) {
		const struct group *g = &w->group[i];

		if (g->refs != nhg_life_is_held(life_of(g)) + g->parked + g->route)
			return "the references on a group do not add up";
		for (int h = 0; h < HOPS; h++)
			if (g->there && hops_of(g) & (1 << h))
				hop[h] += 1 + g->refs;
		if (g->marked && !w->walk_waits)
			return "a group is marked and no walk comes";
	}
	if (memcmp(hop, w->hop, sizeof(hop)))
		return "the references on a next hop do not add up";
	return NULL;
}

/* All that goes on by itself did */
static const char *wrong_at_rest(const struct world *w)
{
	for (int i = 0; i < GROUPS; i++) {
		const struct group *g = &w->group[i];

		if (g->route && g->usable != !!g->used)
			return "a route does not know what its group is";
		if (!g->there && w->object[i] && !(w->unheard & (1 << i)))
			return "the kernel has a group that zebra does not know";
		if (g->there && g->used && !g->excused && w->object[i] != members_now(g))
			return "the kernel has not what the group is";
	}
	return NULL;
}

/* However much waits, one walk over the routes is enough for it */
static const char *wrong_walks(struct world w)
{
	int s = KERNEL;

	walks = 0;
	while (s <= SETTLES && !w.wrong)
		s = step(&w, s) ? KERNEL : s + 1;
	return walks > 1 ? "more than one walk over the routes" : NULL;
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

		wrong = wrong_now(&walk.nodes[*at].world) ?: wrong_walks(walk.nodes[*at].world);
		if (wrong)
			break;
		for (int s = 0; s < STEPS; s++) {
			struct world w = walk.nodes[*at].world;

			if (!step(&w, s))
				continue;
			if (s >= EVENTS && s != EXPIRES)
				rests = false;
			if (w.wrong != 2)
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

/* The starts: nothing, both groups with a route, a group of the kernel's beside one */
enum start { EMPTY, LOADED, KERNELS, STARTS };
static const char *const start_names[] = { "empty", "loaded", "one of the kernel's" };

static struct world settled(enum start start, uint8_t left)
{
	struct world w = { .left = 9, .way = 1, .leaves = 3 };

	if (start != EMPTY) {
		step(&w, SAYS_0_AB);
		step(&w, start == LOADED ? SAYS_1_AB : KERNEL_WRITES_1);
		step(&w, ROUTE_0);
		step(&w, ROUTE_1);
	}
	while (step(&w, KERNEL) || step(&w, ANSWERS))
		;
	assert(!wrong_now(&w) && !wrong_at_rest(&w));
	w.left = left;
	return w;
}

static bool walk_is_right(enum start start, uint8_t left)
{
	struct world w = settled(start, left);
	size_t at;
	const char *wrong = walk_all(&w, &at);

	printf("%s, %u events: %zu states, %zu at rest\n", start_names[start], left, walk.count,
	       walk.at_rest);
	if (wrong)
		walk_tell(at, wrong);
	walk_free();
	return !wrong;
}

/* The walk finds something wrong when the rule is gone, with few events */
static bool fault_is_found(enum fault rule)
{
	const char *wrong = NULL;
	size_t at;

	for (uint8_t left = 1; left <= 5 && !wrong; left++)
		for (int i = LOADED; i < STARTS && !wrong; i++) {
			struct world w = settled(i, left);

			fault = rule;
			wrong = walk_all(&w, &at);
			fault = NONE;
			if (wrong) {
				printf("[%s]", fault_names[rule]);
				walk_tell(at, wrong);
			}
			walk_free();
		}
	return wrong;
}

static bool member_refs(void)
{
	return nhg_member_refs(false, 0) == 0 && nhg_member_refs(false, 7) == 0 &&
	       nhg_member_refs(true, 0) == 1 && nhg_member_refs(true, 7) == 8;
}

int main(int argc, char **argv)
{
	int left = argc > 1 ? atoi(argv[1]) : 4;

	check("a member has one reference more than its group", member_refs());
	check("from nothing on", walk_is_right(EMPTY, left));
	check("from two groups with a route each on", walk_is_right(LOADED, left));
	check("from a group of the kernel's beside one of the daemon's on",
	      walk_is_right(KERNELS, left));

	if (argc == 1)
		for (int i = NONE + 1; i < FAULTS; i++)
			check(fault_names[i], fault_is_found(i));
	return failed;
}
