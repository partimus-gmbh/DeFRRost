// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of a daemon's nexthop group, see zebra_nhg_life.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_nhg_life.h"

/* Nobody has it any more */
static enum nhg_life life_without_holder(bool dataplane)
{
	return dataplane ? NHG_LIFE_PARKED : NHG_LIFE_NONE;
}

enum nhg_life nhg_life_step(enum nhg_life life, enum nhg_life_event event, bool routes,
			    bool dataplane)
{
	switch (event) {
	case NHG_LIFE_SAID:
		return NHG_LIFE_HELD;
	case NHG_LIFE_DELETED:
	case NHG_LIFE_SESSION_ENDED:
		return life == NHG_LIFE_HELD ? NHG_LIFE_ENDING : life;
	case NHG_LIFE_SETTLED:
		if (life != NHG_LIFE_ENDING)
			return life;
		return routes ? NHG_LIFE_RELEASED : life_without_holder(dataplane);
	case NHG_LIFE_TAKEN:
		return life == NHG_LIFE_PARKED ? NHG_LIFE_RELEASED : life;
	case NHG_LIFE_LEFT:
		return life == NHG_LIFE_RELEASED ? life_without_holder(dataplane) : life;
	case NHG_LIFE_EXPIRED:
		return life == NHG_LIFE_PARKED ? NHG_LIFE_NONE : life;
	}

	assert(!"Reached end of function we should never hit");
}

bool nhg_life_is_held(enum nhg_life life)
{
	return life == NHG_LIFE_HELD || life == NHG_LIFE_ENDING;
}

bool nhg_member_used(bool way, bool held, bool rmac)
{
	return way && held && rmac;
}

bool nhg_life_tells(bool could, bool can, bool same, bool by_object)
{
	return could != can || (can && !same && !by_object);
}

uint32_t nhg_member_refs(bool member, uint32_t refs)
{
	return member ? refs + 1 : 0;
}
