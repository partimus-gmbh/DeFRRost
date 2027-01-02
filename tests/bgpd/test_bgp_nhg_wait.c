// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The queue for numbers of next-hop groups (bgp_nhg_wait.h): every order of
 * EVENTS events with OBJECTS objects that need two numbers each, of NUMBERS
 * numbers. An object begins or ends, somebody else takes a number or gives one
 * back, and the queue is served where numbers have come free since. An object
 * that is served does nothing more, ends another one or itself, or begins one.
 *
 * After each event:
 * - an object has its two numbers, or it has none and waits; one that is not
 *   there does neither;
 * - while no serving is due, nobody waits who could have numbers;
 * - the one that waited longest is served first, and out of the queue by then;
 * - a serving asks once more than it serves, at most.
 *
 * The same with a step left out: then one of these has to fail.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_nhg_wait.h"

#define OBJECTS 3
#define NEEDS	2
#define NUMBERS 4
#define EVENTS	7

enum reaction { DOES_NOTHING, ENDS_NEXT, ENDS_ITSELF, BEGINS_NEXT, REACTIONS };
enum fault { NO_FAULT, END_NOT_SAID, GIVEN_BACK_NOT_SAID, END_STAYS, FAULTS };
/* first a begin or an end of each object */
enum happening { TAKE = OBJECTS, GIVE, SERVE, HAPPENINGS };

static struct object {
	struct bgp_nhg_waiter waiter;
	bool there;
	unsigned int numbers;
	unsigned int asked;
} objects[OBJECTS];

static struct bgp_nhg_waiters_head waiters;
static enum reaction reaction;
static enum fault fault;
/* those free, those somebody else has */
static unsigned int left, elsewhere;
/* numbers came free, and somebody waited */
static bool due;
static unsigned int clock_now, draws, served;
static bool sound;
static int failed;

static struct object *object_of(struct bgp_nhg_waiter *w)
{
	return container_of(w, struct object, waiter);
}

static bool waits(const struct object *o)
{
	return bgp_nhg_waiters_anywhere(&o->waiter);
}

static void freed(unsigned int count)
{
	left += count;
	if (count && bgp_nhg_waiters_count(&waiters))
		due = true;
}

static void end(struct object *o)
{
	unsigned int had = o->numbers;

	if (!o->there)
		return;
	if (fault != END_STAYS)
		bgp_nhg_wait_leave(&waiters, &o->waiter);
	o->there = false;
	o->numbers = 0;
	if (fault == END_NOT_SAID)
		left += had;
	else
		freed(had);
}

static void begin(struct object *o)
{
	if (o->there)
		return;
	o->there = true;
	o->asked = ++clock_now;
	sound &= bgp_nhg_wait_ask(&waiters, &o->waiter) == !!o->numbers;
}

static bool draw(struct bgp_nhg_waiter *w)
{
	draws++;
	if (left < NEEDS)
		return false;
	left -= NEEDS;
	object_of(w)->numbers += NEEDS;
	return true;
}

static void drawn(struct bgp_nhg_waiter *w)
{
	struct object *o = object_of(w), *next = &objects[(o - objects + 1) % OBJECTS];

	served++;
	sound &= !waits(o) && o->numbers == NEEDS;
	for (unsigned int i = 0; i < OBJECTS; i++)
		sound &= !waits(&objects[i]) || objects[i].asked > o->asked;
	if (reaction == ENDS_NEXT)
		end(next);
	else if (reaction == ENDS_ITSELF)
		end(o);
	else if (reaction == BEGINS_NEXT)
		begin(next);
}

static const struct bgp_nhg_waiter_ops ops = { .draw = draw, .drawn = drawn };

static void happens(unsigned int what)
{
	if (what < OBJECTS) {
		if (objects[what].there)
			end(&objects[what]);
		else
			begin(&objects[what]);
	} else if (what == TAKE && left) {
		left--;
		elsewhere++;
	} else if (what == GIVE && elsewhere) {
		elsewhere--;
		if (fault == GIVEN_BACK_NOT_SAID)
			left++;
		else
			freed(1);
	} else if (what == SERVE && due) {
		due = false;
		draws = served = 0;
		bgp_nhg_wait_serve(&waiters);
		/* an object that begins on the way asks for itself */
		sound &= draws <= served + 1 + (reaction == BEGINS_NEXT ? served : 0);
	}
}

static bool as_due(void)
{
	unsigned int held = left + elsewhere;
	bool ok = sound;

	for (unsigned int i = 0; i < OBJECTS; i++) {
		const struct object *o = &objects[i];

		held += o->numbers;
		ok &= o->there ? (o->numbers == NEEDS) != waits(o) : !o->numbers && !waits(o);
		ok &= o->numbers == 0 || o->numbers == NEEDS;
	}
	if (!due && bgp_nhg_waiters_count(&waiters))
		ok &= left < NEEDS;
	return ok && held == NUMBERS;
}

/* Every order from the start, false at the first that is not as due. */
static bool orders(bool say)
{
	unsigned int count = 1;

	for (unsigned int i = 0; i < EVENTS; i++)
		count *= HAPPENINGS;
	for (unsigned int order = 0; order < count; order++) {
		unsigned int rest = order;
		bool ok = true;

		bgp_nhg_waiters_init(&waiters);
		memset(objects, 0, sizeof(objects));
		for (unsigned int i = 0; i < OBJECTS; i++)
			objects[i].waiter.ops = &ops;
		left = NUMBERS;
		elsewhere = clock_now = 0;
		due = false;
		sound = true;
		for (unsigned int i = 0; i < EVENTS && ok; i++, rest /= HAPPENINGS) {
			happens(rest % HAPPENINGS);
			ok = as_due();
			if (!ok && say)
				printf("  order %u is not as due after event %u\n", order, i + 1);
		}
		while (bgp_nhg_waiters_pop(&waiters))
			;
		bgp_nhg_waiters_fini(&waiters);
		if (!ok)
			return false;
	}
	return true;
}

static void check(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

int main(int argc, char **argv)
{
	static const char *const reactions[] = {
		[DOES_NOTHING] = "every order: one that is served does nothing more",
		[ENDS_NEXT] = "every order: one that is served ends another one",
		[ENDS_ITSELF] = "every order: one that is served ends",
		[BEGINS_NEXT] = "every order: one that is served begins another one",
	};
	static const char *const faults[] = {
		[END_NOT_SAID] = "found: the end of an object that says no number is free",
		[GIVEN_BACK_NOT_SAID] = "found: a number given back that nobody says",
		[END_STAYS] = "found: an object that ends and stays in the queue",
	};

	for (reaction = 0; reaction < REACTIONS; reaction++)
		check(reactions[reaction], orders(true));
	reaction = DOES_NOTHING;
	for (fault = NO_FAULT + 1; fault < FAULTS; fault++)
		check(faults[fault], !orders(false));
	return failed;
}
