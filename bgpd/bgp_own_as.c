// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_own_as.h"

static bool segment_in_scope(const struct assegment *seg, enum aspath_scope scope)
{
	return scope == ASPATH_SCOPE_ALL ||
	       (seg->type != AS_CONFED_SEQUENCE && seg->type != AS_CONFED_SET);
}

static bool segment_is_set(const struct assegment *seg)
{
	return seg->type == AS_SET || seg->type == AS_CONFED_SET;
}

static uint32_t segment_count(const struct assegment *seg, as_t as)
{
	uint32_t count = 0;
	unsigned int i;

	for (i = 0; i < seg->length; i++)
		count += seg->as[i] == as;
	return count;
}

/* What the walk over the elements knows besides the facts */
struct facts_walk {
	struct aspath_as_facts facts;
	/* an element was there */
	bool begun;
	/* the run of the AS that the path ends with so far, 0: with something else */
	uint32_t run;
	/* that run is a set */
	bool run_is_set;
};

/* The next element has the AS in so many members: at most one but for a set. */
static void facts_element(struct facts_walk *walk, uint32_t has, bool is_set)
{
	struct aspath_as_facts *facts = &walk->facts;
	bool longer = has && !is_set && walk->run && !walk->run_is_set;

	/* a run ends here, so it is not the last one */
	if (walk->run && !longer)
		facts->transit = true;

	if (!has) {
		walk->run = 0;
	} else if (longer) {
		walk->run++;
	} else {
		walk->run = has;
		walk->run_is_set = is_set;
		facts->separate++;
	}

	if (has) {
		facts->count += has;
		facts->longest = MAX(facts->longest, walk->run);
		if (!walk->begun)
			facts->neighbor = true;
	}
	walk->begun = true;
}

struct aspath_as_facts aspath_as_facts(const struct aspath *aspath, as_t as,
				       enum aspath_scope scope)
{
	const struct assegment *seg;
	struct facts_walk walk = {};
	unsigned int i;

	for (seg = aspath ? aspath->segments : NULL; seg; seg = seg->next) {
		if (!seg->length || !segment_in_scope(seg, scope))
			continue;
		if (segment_is_set(seg)) {
			facts_element(&walk, segment_count(seg, as), true);
			continue;
		}
		for (i = 0; i < seg->length; i++)
			facts_element(&walk, seg->as[i] == as, false);
	}
	walk.facts.origin = walk.run > 0;
	return walk.facts;
}

bool own_as_accepts(const struct aspath_as_facts *facts, const struct own_as_allowance *allowance)
{
	if (!facts->count)
		return true;
	if (allowance->only_consecutive && facts->separate > 1)
		return false;

	switch (allowance->kind) {
	case OWN_AS_NONE:
		return false;
	case OWN_AS_COUNT:
		return facts->count <= allowance->number;
	case OWN_AS_UNLIMITED:
		return true;
	case OWN_AS_ORIGIN:
		return facts->origin;
	}
	return false;
}
