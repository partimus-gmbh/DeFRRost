// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The kernel's numbers for the FDB next hops and groups of Ethernet segments,
 * without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_router.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_vxlan.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_nhg_number.h"

enum znh_number_state znh_number_step(enum znh_number_state state, enum znh_number_event event)
{
	bool ending = state == ZNH_NUMBER_ENDING || state == ZNH_NUMBER_ENDING_OTHERS;
	bool ours = ending || state == ZNH_NUMBER_OURS;

	switch (event) {
	case ZNH_NUMBER_EV_TAKEN:
		return state == ZNH_NUMBER_FREE ? ZNH_NUMBER_OURS : state;
	case ZNH_NUMBER_EV_OLD:
		return ZNH_NUMBER_OURS;
	case ZNH_NUMBER_EV_OTHERS:
		if (ending)
			return ZNH_NUMBER_ENDING_OTHERS;
		/* the object writes its own thing there again, or ends what it finds */
		return ours ? state : ZNH_NUMBER_OTHERS;
	case ZNH_NUMBER_EV_GONE:
		if (ending)
			return ZNH_NUMBER_ENDING;
		return ours ? state : ZNH_NUMBER_FREE;
	case ZNH_NUMBER_EV_END_SENT:
		return ours ? ZNH_NUMBER_ENDING : state;
	case ZNH_NUMBER_EV_ENDED:
		if (state == ZNH_NUMBER_ENDING_OTHERS)
			return ZNH_NUMBER_OTHERS;
		return ours ? ZNH_NUMBER_FREE : state;
	}
	return state;
}

static uint32_t kind_bit(unsigned int group)
{
	return group ? EVPN_NHG_ID_TYPE_BIT : EVPN_NH_ID_TYPE_BIT;
}

/* False if the number is of no range. index: its place there */
static bool number_place(uint32_t number, unsigned int *group, uint32_t *index)
{
	for (*group = 0; *group < 2; (*group)++) {
		*index = number ^ kind_bit(*group);
		if (*index && *index < EVPN_NH_ID_MAX)
			return true;
	}
	return false;
}

bool znh_number_in_range(uint32_t number)
{
	unsigned int group;
	uint32_t index;

	return number_place(number, &group, &index);
}

bool znh_number_is_free(const struct znh_numbers *numbers, uint32_t number)
{
	unsigned int group;
	uint32_t index;

	return number_place(number, &group, &index) &&
	       numbers->states[group][index] == ZNH_NUMBER_FREE;
}

void znh_number_event(struct znh_numbers *numbers, uint32_t number, enum znh_number_event event)
{
	unsigned int group;
	uint32_t index;
	uint8_t *state;

	if (!number_place(number, &group, &index))
		return;
	state = &numbers->states[group][index];
	*state = znh_number_step(*state, event);
	if (*state == ZNH_NUMBER_FREE)
		numbers->lowest[group] = MIN(numbers->lowest[group], index);
}

uint32_t znh_number_take(struct znh_numbers *numbers, enum znh_what kind)
{
	unsigned int group = kind == ZNH_GROUP;
	uint32_t index = MAX(numbers->lowest[group], 1U);

	while (index < EVPN_NH_ID_MAX && !znh_number_is_free(numbers, kind_bit(group) | index))
		index++;
	numbers->lowest[group] = index;
	if (index == EVPN_NH_ID_MAX)
		return 0;
	znh_number_event(numbers, kind_bit(group) | index, ZNH_NUMBER_EV_TAKEN);
	return kind_bit(group) | index;
}
