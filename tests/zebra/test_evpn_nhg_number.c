// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who has which number of the FDB next hops and groups of segments
 * (zebra/zebra_evpn_nhg_number.c):
 * - each event of a number in each state,
 * - zebra, another program and the kernel with its messages, over numbers that
 *   have their low bits in common, in every order that they can come in, also
 *   over restarts of zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "lib/memory.h"

#include "zebra/zebra_router.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg_number.h"

static int failed;

static void result(const char *name, bool ok)
{
	printf("%s: %s\n", name, ok ? "OK" : "failed");
	if (!ok)
		failed = 1;
}

#define HOP(i)	 (EVPN_NH_ID_TYPE_BIT | (i))
#define GROUP(i) (EVPN_NHG_ID_TYPE_BIT | (i))

/* ---- one number ---- */

#define STATES (ZNH_NUMBER_OTHERS + 1)
#define EVENTS (ZNH_NUMBER_EV_ENDED + 1)

static bool steps(void)
{
	/* by the state, then by the event, in the order of the header */
	static const enum znh_number_state want[STATES][EVENTS] = {
		[ZNH_NUMBER_FREE] = { ZNH_NUMBER_OURS, ZNH_NUMBER_OURS, ZNH_NUMBER_OTHERS,
				      ZNH_NUMBER_FREE, ZNH_NUMBER_FREE, ZNH_NUMBER_FREE },
		[ZNH_NUMBER_OURS] = { ZNH_NUMBER_OURS, ZNH_NUMBER_OURS, ZNH_NUMBER_OURS,
				      ZNH_NUMBER_OURS, ZNH_NUMBER_ENDING, ZNH_NUMBER_FREE },
		[ZNH_NUMBER_ENDING] = { ZNH_NUMBER_ENDING, ZNH_NUMBER_OURS,
					ZNH_NUMBER_ENDING_OTHERS, ZNH_NUMBER_ENDING,
					ZNH_NUMBER_ENDING, ZNH_NUMBER_FREE },
		[ZNH_NUMBER_ENDING_OTHERS] = { ZNH_NUMBER_ENDING_OTHERS, ZNH_NUMBER_OURS,
					       ZNH_NUMBER_ENDING_OTHERS, ZNH_NUMBER_ENDING,
					       ZNH_NUMBER_ENDING, ZNH_NUMBER_OTHERS },
		[ZNH_NUMBER_OTHERS] = { ZNH_NUMBER_OTHERS, ZNH_NUMBER_OURS, ZNH_NUMBER_OTHERS,
					ZNH_NUMBER_FREE, ZNH_NUMBER_OTHERS, ZNH_NUMBER_OTHERS },
	};
	bool ok = true;

	for (unsigned int s = 0; s < STATES; s++)
		for (unsigned int e = 0; e < EVENTS; e++) {
			enum znh_number_state now = znh_number_step(s, e);

			if (now == want[s][e])
				continue;
			printf("  state %u, event %u: %u, wanted %u\n", s, e, now, want[s][e]);
			ok = false;
		}
	return ok;
}

/* ---- all of them ---- */

static struct znh_numbers numbers;

static bool ranges(void)
{
	static const uint32_t none[] = {
		0,
		1,
		HOP(0),
		GROUP(0),
		HOP(EVPN_NH_ID_MAX),
		GROUP(EVPN_NH_ID_MAX),
		HOP(1) | 1 << 24,
		GROUP(1) | 1 << 24,
		HOP(1) | GROUP(1),
		HOP(1) | 1U << 31,
	};
	bool ok = true;

	memset(&numbers, 0, sizeof(numbers));
	for (unsigned int i = 0; i < array_size(none); i++) {
		znh_number_event(&numbers, none[i], ZNH_NUMBER_EV_OTHERS);
		ok &= !znh_number_in_range(none[i]) && !znh_number_is_free(&numbers, none[i]);
	}
	ok &= znh_number_is_free(&numbers, HOP(1)) && znh_number_is_free(&numbers, GROUP(1));
	ok &= znh_number_in_range(HOP(EVPN_NH_ID_MAX - 1));
	return ok;
}

static bool lowest_first(void)
{
	bool ok = true;

	memset(&numbers, 0, sizeof(numbers));
	znh_number_event(&numbers, HOP(2), ZNH_NUMBER_EV_OTHERS);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(1);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(3);
	ok &= znh_number_take(&numbers, ZNH_GROUP) == GROUP(1);
	ok &= znh_number_take(&numbers, ZNH_GROUP) == GROUP(2);
	znh_number_event(&numbers, HOP(2), ZNH_NUMBER_EV_GONE);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(2);
	znh_number_event(&numbers, HOP(1), ZNH_NUMBER_EV_END_SENT);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(4);
	znh_number_event(&numbers, HOP(1), ZNH_NUMBER_EV_ENDED);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(1);
	return ok;
}

static bool all_in_use(void)
{
	bool ok = true;

	memset(&numbers, 0, sizeof(numbers));
	for (uint32_t i = 1; i < EVPN_NH_ID_MAX; i++)
		ok &= znh_number_take(&numbers, ZNH_GROUP) == GROUP(i);
	ok &= !znh_number_take(&numbers, ZNH_GROUP) && !znh_number_take(&numbers, ZNH_GROUP);
	ok &= znh_number_take(&numbers, ZNH_HOP) == HOP(1);
	znh_number_event(&numbers, GROUP(77), ZNH_NUMBER_EV_END_SENT);
	ok &= !znh_number_take(&numbers, ZNH_GROUP);
	znh_number_event(&numbers, GROUP(77), ZNH_NUMBER_EV_ENDED);
	ok &= znh_number_take(&numbers, ZNH_GROUP) == GROUP(77);
	ok &= !znh_number_take(&numbers, ZNH_GROUP);
	return ok;
}

/* ---- every order ---- */

/* the first two are zebra's to take, the last one is of no range. All end in the same bits */
static const uint32_t at[] = { HOP(1), GROUP(1), HOP(1) | 1 << 24 };
#define PLACES array_size(at)
/* messages that zebra has not read yet */
#define BELLS 2

enum there {
	NOTHING = 0,
	OF_ZEBRA,
	OF_OTHERS,
	THERES,
};

/* the object of zebra at a number, and its request */
enum object {
	NO_OBJECT = 0,
	/* nothing is out */
	AT_REST,
	WRITE_OUT,
	WRITE_DONE,
	END_OUT,
	END_DONE,
	/* the start has not read the number yet */
	NOT_READ,
	OBJECTS,
};

struct bell {
	uint8_t place;
	bool deleted;
	bool of_zebra;
};

struct world {
	uint8_t there[PLACES];
	uint8_t object[PLACES];
	uint8_t state[PLACES];
	/* zebra's request took another program's thing away: nobody tells, and what was told is late */
	bool taken_along[PLACES];
	uint8_t n_bells;
	struct bell bells[BELLS];
};

/* all of a world in one number, so that none is looked at twice */
static uint64_t world_code(const struct world *w)
{
	uint64_t code = 0;

	for (unsigned int p = 0; p < PLACES; p++) {
		code = code * THERES + w->there[p];
		code = code * OBJECTS + w->object[p];
		code = code * STATES + w->state[p];
		code = code * 2 + w->taken_along[p];
	}
	code = code * (BELLS + 1) + w->n_bells;
	for (unsigned int i = 0; i < BELLS; i++)
		code = code * (PLACES * 4) +
		       (i < w->n_bells ? w->bells[i].place * 4 + w->bells[i].deleted * 2 +
						 w->bells[i].of_zebra
				       : 0);
	return code + 1;
}

#define SEEN (1U << 23)
static uint64_t *seen;
static unsigned int n_seen;

static bool is_new(const struct world *w)
{
	uint64_t code = world_code(w);
	uint32_t i = (code * 0x9e3779b97f4a7c15ULL) >> 41;

	for (; seen[i]; i = (i + 1) % SEEN)
		if (seen[i] == code)
			return false;
	assert(++n_seen < SEEN / 2);
	seen[i] = code;
	return true;
}

/* The part of the table that the world is about */
static void numbers_are(const struct world *w)
{
	numbers.states[0][1] = w->state[0];
	numbers.states[1][1] = w->state[1];
	numbers.lowest[0] = numbers.lowest[1] = 1;
}

static void event_at(struct world *w, unsigned int p, enum znh_number_event event)
{
	numbers_are(w);
	znh_number_event(&numbers, at[p], event);
	w->state[0] = numbers.states[0][1];
	w->state[1] = numbers.states[1][1];
}

static bool ring(struct world *w, unsigned int p, bool deleted, bool of_zebra)
{
	if (w->n_bells == BELLS)
		return false;
	w->bells[w->n_bells++] = (struct bell){ p, deleted, of_zebra };
	return true;
}

/* A message is under way that says something else of the number */
static bool is_told_later(const struct world *w, unsigned int p)
{
	for (unsigned int i = 0; i < w->n_bells; i++)
		if (w->bells[i].place == p)
			return true;
	return false;
}

enum act {
	/* another program writes, or deletes what is there */
	OTHERS_WRITE = 0,
	OTHERS_DELETE,
	/* what the kernel does with a thing of zebra by somebody else's hand: it is told */
	OURS_CHANGES,
	ZEBRA_TAKES,
	ZEBRA_WRITES,
	ZEBRA_ENDS,
	KERNEL_RUNS,
	/* the end was refused, or its answer was lost */
	KERNEL_REFUSES,
	ZEBRA_READS_ANSWER,
	/* zebra starts, and its table is empty */
	ZEBRA_RESTARTS,
	START_READS,
	STEPS,
};

static const char *wrong;

/* False if it cannot happen now */
static bool world_step(struct world *w, enum act step, unsigned int p)
{
	uint8_t *there = &w->there[p], *object = &w->object[p];

	switch (step) {
	case OTHERS_WRITE:
		*there = OF_OTHERS;
		return ring(w, p, false, false);
	case OTHERS_DELETE:
		if (*there == NOTHING)
			return false;
		*there = NOTHING;
		return ring(w, p, true, false);
	case OURS_CHANGES:
		return *there == OF_ZEBRA && ring(w, p, false, true);
	case ZEBRA_TAKES:
		for (unsigned int i = 0; i < PLACES; i++)
			if (w->object[i] == NOT_READ)
				return false;
		numbers_are(w);
		if (!znh_number_is_free(&numbers, at[p]))
			return false;
		if (*object != NO_OBJECT)
			wrong = "a number of an object is taken again";
		if (*there == OF_OTHERS && !is_told_later(w, p))
			wrong = "another program's number is taken";
		event_at(w, p, ZNH_NUMBER_EV_TAKEN);
		*object = AT_REST;
		return true;
	case ZEBRA_WRITES:
		if (*object != AT_REST || w->state[p] != ZNH_NUMBER_OURS)
			return false;
		*object = WRITE_OUT;
		return true;
	case ZEBRA_ENDS:
		if (*object != AT_REST)
			return false;
		event_at(w, p, ZNH_NUMBER_EV_END_SENT);
		*object = END_OUT;
		return true;
	case KERNEL_RUNS:
		if (*object != WRITE_OUT && *object != END_OUT)
			return false;
		w->taken_along[p] |= *there == OF_OTHERS;
		*there = *object == WRITE_OUT ? OF_ZEBRA : NOTHING;
		*object = *object == WRITE_OUT ? WRITE_DONE : END_DONE;
		return true;
	case KERNEL_REFUSES:
		if (*object != WRITE_OUT && *object != END_OUT)
			return false;
		*object = AT_REST;
		return true;
	case ZEBRA_READS_ANSWER:
		if (*object == WRITE_DONE) {
			*object = AT_REST;
			return true;
		}
		if (*object != END_DONE)
			return false;
		event_at(w, p, ZNH_NUMBER_EV_ENDED);
		*object = NO_OBJECT;
		return true;
	case ZEBRA_RESTARTS:
		/* one that is out may run, or go with the zebra that sent it */
		for (unsigned int i = 0; i < PLACES; i++) {
			w->object[i] = NOT_READ;
			w->state[i] = ZNH_NUMBER_FREE;
			w->taken_along[i] = false;
		}
		w->n_bells = 0;
		return !p;
	case START_READS:
		if (*object != NOT_READ)
			return false;
		*object = NO_OBJECT;
		if (*there == NOTHING)
			return true;
		if (*there == OF_ZEBRA && znh_number_in_range(at[p])) {
			event_at(w, p, ZNH_NUMBER_EV_OLD);
			*object = AT_REST;
			return true;
		}
		event_at(w, p, ZNH_NUMBER_EV_OTHERS);
		return true;
	case STEPS:
		break;
	}
	return false;
}

/* zebra reads the oldest message, as zebra_evpn_nh_told() does */
static bool bell_is_read(struct world *w)
{
	struct bell bell = w->bells[0];

	if (!w->n_bells)
		return false;
	memmove(&w->bells[0], &w->bells[1], --w->n_bells * sizeof(bell));
	if (bell.deleted)
		event_at(w, bell.place, ZNH_NUMBER_EV_GONE);
	else if (!bell.of_zebra)
		event_at(w, bell.place, ZNH_NUMBER_EV_OTHERS);
	return true;
}

/* No message is late any more */
static void world_settles(struct world *w)
{
	for (unsigned int p = 0; p < PLACES; p++)
		if (!is_told_later(w, p) && w->state[p] != ZNH_NUMBER_OTHERS &&
		    w->state[p] != ZNH_NUMBER_ENDING_OTHERS)
			w->taken_along[p] = false;
}

/* Once all was read, a number is reserved for what is there, and for nothing else */
static const char *world_wrong(const struct world *w)
{
	for (unsigned int p = 0; p < PLACES; p++) {
		bool free;

		if (!znh_number_in_range(at[p])) {
			if (w->state[p])
				return "a number of no range has a state";
			continue;
		}
		free = w->state[p] == ZNH_NUMBER_FREE;
		if (w->object[p] == NOT_READ)
			continue;
		if (w->object[p] != NO_OBJECT) {
			if (free || w->state[p] == ZNH_NUMBER_OTHERS)
				return "an object without its number";
			continue;
		}
		if (!free && w->state[p] != ZNH_NUMBER_OTHERS)
			return "a number of an object that is no more";
		if (is_told_later(w, p))
			continue;
		if (free && w->there[p] == OF_OTHERS)
			return "another program's number counts as free";
		if (!free && w->there[p] == NOTHING && !w->taken_along[p])
			return "a number of nobody is reserved";
	}
	return NULL;
}

struct walk {
	struct world world;
	unsigned int from;
	uint8_t step;
	uint8_t place;
};

static bool every_order(void)
{
	static const char *const names[] = {
		"others write",		"others delete",  "ours changes",    "zebra takes",
		"zebra writes",		"zebra ends",	  "kernel runs",     "refused",
		"zebra has the answer", "zebra restarts", "the start reads", "a message is read"
	};
	unsigned int taken = 0, along = 0;
	struct walk *walks;
	unsigned int n = 0;

	/* as the program begins: whatever the kernel has, the start reads it */
	seen = XCALLOC(MTYPE_TMP, SEEN * sizeof(*seen));
	walks = XCALLOC(MTYPE_TMP, SEEN / 2 * sizeof(*walks));
	memset(&numbers, 0, sizeof(numbers));
	wrong = NULL;
	for (unsigned int s = 0; s < THERES * THERES * THERES; s++) {
		struct world w = {
			.there = { s % THERES, s / THERES % THERES, s / THERES / THERES },
			.object = { NOT_READ, NOT_READ, NOT_READ },
		};

		if (is_new(&w))
			walks[n++] = (struct walk){ .world = w, .from = UINT32_MAX };
	}
	for (unsigned int i = 0; i < n && !wrong; i++)
		for (unsigned int e = 0; e <= STEPS * PLACES && !wrong; e++) {
			struct walk next = { .world = walks[i].world,
					     .from = i,
					     .step = e / PLACES,
					     .place = e % PLACES };

			if (e == STEPS * PLACES ? !bell_is_read(&next.world)
						: !world_step(&next.world, next.step, next.place))
				continue;
			if (!wrong)
				wrong = world_wrong(&next.world);
			world_settles(&next.world);
			taken += next.step == ZEBRA_TAKES;
			for (unsigned int p = 0; p < PLACES; p++)
				along += next.world.taken_along[p];
			if (!wrong && !is_new(&next.world))
				continue;
			walks[n++] = next;
		}
	if (wrong) {
		printf("  %s, from the last step to the first:\n", wrong);
		for (unsigned int i = n - 1; i != UINT32_MAX; i = walks[i].from)
			if (walks[i].from != UINT32_MAX)
				printf("    %s at 0x%x\n", names[walks[i].step],
				       at[walks[i].place]);
	}
	printf("  %u worlds\n", n);
	XFREE(MTYPE_TMP, walks);
	XFREE(MTYPE_TMP, seen);
	return !wrong && taken && along;
}

int main(int argc, char **argv)
{
	result("a number, each event in each state", steps());
	result("what is of no range", ranges());
	result("the lowest free number of its kind", lowest_first());
	result("all numbers are in use", all_in_use());
	result("zebra, another program and the kernel in every order", every_order());
	return failed;
}
