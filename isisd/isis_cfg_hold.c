// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When isisd generates its LSPs, see isis_cfg_hold.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "isisd/isis_cfg_hold.h"

/* A reason begins: a hold begins with it unless one runs, with its bound. */
static uint8_t hold_begin(struct isis_cfg_hold *hold, bool held)
{
	if (held)
		return 0;
	hold->expired = false;
	return ISIS_CFG_HOLD_ARM_BOUND;
}

/*
 * A reason ended or the bound ran out: when the hold ends with it, it
 * ends with what it held back.
 */
static uint8_t hold_after(struct isis_cfg_hold *hold, bool held)
{
	uint8_t out = ISIS_CFG_HOLD_CANCEL_BOUND;

	if (!hold->first && !hold->loads)
		hold->expired = false;
	if (!held || isis_cfg_held(hold))
		return 0;
	if (hold->wanted)
		out |= ISIS_CFG_HOLD_GENERATE_ALL;
	hold->wanted = false;
	return out;
}

uint8_t isis_cfg_hold_step(struct isis_cfg_hold *hold, enum isis_cfg_hold_event event)
{
	bool held = isis_cfg_held(hold);

	switch (event) {
	case ISIS_CFG_HOLD_START:
	case ISIS_CFG_HOLD_CONNECTED:
		hold->first = true;
		return hold_begin(hold, held);
	case ISIS_CFG_HOLD_LOST:
		/* the first configuration stays awaited, if it was */
		return 0;
	case ISIS_CFG_HOLD_FIRST_DONE:
		hold->first = false;
		return hold_after(hold, held);
	case ISIS_CFG_HOLD_LOAD_BEGIN:
		if (hold->loads < UINT16_MAX)
			hold->loads++;
		return hold_begin(hold, held);
	case ISIS_CFG_HOLD_LOAD_END:
		if (hold->loads)
			hold->loads--;
		return hold_after(hold, held);
	case ISIS_CFG_HOLD_GENERATE:
		if (!held)
			return ISIS_CFG_HOLD_GO;
		hold->wanted = true;
		return 0;
	case ISIS_CFG_HOLD_BOUND_EXPIRED:
		if (held)
			hold->expired = true;
		return hold_after(hold, held);
	case ISIS_CFG_HOLD_EVENT_COUNT:
		break;
	}
	return 0;
}
