// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "memory.h"
#include "policy_number_set.h"

#include "bgpd/bgp_aspath.h"
#include "bgpd/bgp_aspath_ask.h"

/* The walk over the runs of a path without the segments of a confederation. */
struct run_walk {
	/* where the next run begins, NULL behind the last one */
	const struct assegment *seg;
	unsigned int at;
	/* the run that it stands on: its ASes, one of a sequence, all of a set */
	const as_t *members;
	unsigned int count;
	/* how often the AS of a sequence is repeated, 1 for a set */
	uint32_t length;
};

/* The segment, or the next one behind it that has an element of the walk. */
static const struct assegment *segment_asked(const struct assegment *seg)
{
	while (seg && (!seg->length || (seg->type != AS_SEQUENCE && seg->type != AS_SET)))
		seg = seg->next;
	return seg;
}

static struct run_walk run_walk_begin(const struct aspath *aspath)
{
	return (struct run_walk){ .seg = segment_asked(aspath ? aspath->segments : NULL) };
}

/* Behind the last AS of a segment the walk goes on in the next one. */
static void run_walk_step(struct run_walk *walk, unsigned int members)
{
	walk->at += members;
	if (walk->at < walk->seg->length)
		return;
	walk->seg = segment_asked(walk->seg->next);
	walk->at = 0;
}

/* Go to the next run. False behind the last one. */
static bool run_walk_next(struct run_walk *walk)
{
	if (!walk->seg)
		return false;
	walk->members = &walk->seg->as[walk->at];
	if (walk->seg->type == AS_SET) {
		walk->count = walk->seg->length;
		walk->length = 1;
		run_walk_step(walk, walk->count);
		return true;
	}
	walk->count = 1;
	walk->length = 0;
	do {
		walk->length++;
		run_walk_step(walk, 1);
	} while (walk->seg && walk->seg->type == AS_SEQUENCE &&
		 walk->seg->as[walk->at] == *walk->members);
	return true;
}

static bool run_has(const struct run_walk *walk, const struct policy_number_set *set)
{
	unsigned int i;

	for (i = 0; i < walk->count; i++)
		if (policy_number_set_has(set, walk->members[i]))
			return true;
	return false;
}

bool aspath_has_at(const struct aspath *aspath, enum aspath_place place,
		   const struct policy_number_set *set)
{
	struct run_walk walk = run_walk_begin(aspath);
	bool last;

	while (run_walk_next(&walk)) {
		last = !walk.seg;
		switch (place) {
		case ASPATH_PLACE_NEIGHBOR:
			return run_has(&walk, set);
		case ASPATH_PLACE_TRANSIT:
			if (!last && run_has(&walk, set))
				return true;
			break;
		case ASPATH_PLACE_ORIGIN:
			if (last)
				return run_has(&walk, set);
			break;
		case ASPATH_PLACE_ANYWHERE:
			if (run_has(&walk, set))
				return true;
			break;
		}
	}
	return false;
}

/* An AS of the set in a run */
struct sight {
	as_t as;
	/* the number of the run, and how often the AS is there */
	uint32_t run;
	uint32_t times;
};

static int sight_cmp(const void *a, const void *b)
{
	const struct sight *one = a, *other = b;

	return numcmp(one->as, other->as) ?: numcmp(one->run, other->run);
}

/* The largest number of one AS, from what was seen in the order of the ASes and the runs. */
static uint32_t sights_count(const struct sight *sights, size_t count,
			     enum aspath_counting counting)
{
	uint32_t total = 0, separate = 0, here = 0, most = 0;
	size_t i;

	for (i = 0; i < count; i++) {
		if (!i || sights[i].as != sights[i - 1].as)
			total = separate = here = 0;
		/* a set that has an AS twice is two sights of one run */
		if (!here || sights[i].run != sights[i - 1].run) {
			separate++;
			here = 0;
		}
		here += sights[i].times;
		total += sights[i].times;
		most = MAX(most, counting == ASPATH_COUNTING_TOTAL	? total
				 : counting == ASPATH_COUNTING_SEPARATE ? separate
									: here);
	}
	return most;
}

/* More than the runs and the members of sets that a usual path has */
#define SIGHTS_FEW 32

uint32_t aspath_occurrences(const struct aspath *aspath, enum aspath_counting counting,
			    const struct policy_number_set *set)
{
	struct sight few[SIGHTS_FEW], *sights = few;
	struct run_walk walk = run_walk_begin(aspath);
	size_t room = 0, count = 0;
	uint32_t run, most;
	unsigned int i;

	while (run_walk_next(&walk))
		room += walk.count;
	if (room > array_size(few))
		sights = XCALLOC(MTYPE_TMP, room * sizeof(*sights));

	walk = run_walk_begin(aspath);
	for (run = 0; run_walk_next(&walk); run++)
		for (i = 0; i < walk.count; i++)
			if (policy_number_set_has(set, walk.members[i]))
				sights[count++] = (struct sight){ walk.members[i], run,
								  walk.length };
	/* a neighbor says how long a path is: no loop in a loop over its ASes */
	qsort(sights, count, sizeof(*sights), sight_cmp);
	most = sights_count(sights, count, counting);
	if (sights != few)
		XFREE(MTYPE_TMP, sights);
	return most;
}

uint32_t aspath_length_without_prepends(const struct aspath *aspath)
{
	struct run_walk walk = run_walk_begin(aspath);
	uint32_t runs = 0;

	while (run_walk_next(&walk))
		runs++;
	return runs;
}
