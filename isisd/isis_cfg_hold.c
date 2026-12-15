// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When isisd generates its LSPs, see isis_cfg_hold.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "isisd/isis_cfg_hold.h"

/* A reason begins: the bound starts again. */
static uint8_t hold_begin(struct isis_cfg_hold *hold, uint8_t reason)
{
	hold->reasons |= reason;
	return ISIS_CFG_HOLD_ARM_BOUND;
}

/* Reasons end: when none is left the hold ends, with what it held back. */
static uint8_t hold_end(struct isis_cfg_hold *hold, uint8_t reasons)
{
	uint8_t out = ISIS_CFG_HOLD_CANCEL_BOUND;

	if (!(hold->reasons & reasons))
		return 0;
	hold->reasons &= ~reasons;
	if (hold->reasons)
		return 0;
	if (hold->wanted)
		out |= ISIS_CFG_HOLD_GENERATE_ALL;
	hold->wanted = false;
	return out;
}

uint8_t isis_cfg_hold_step(struct isis_cfg_hold *hold, enum isis_cfg_hold_event event)
{
	switch (event) {
	case ISIS_CFG_HOLD_START:
	case ISIS_CFG_HOLD_CONNECTED:
		return hold_begin(hold, ISIS_CFG_HOLD_FIRST);
	case ISIS_CFG_HOLD_LOST:
		/* the first configuration stays awaited, if it was */
		return 0;
	case ISIS_CFG_HOLD_FIRST_DONE:
		return hold_end(hold, ISIS_CFG_HOLD_FIRST);
	case ISIS_CFG_HOLD_LOAD_BEGIN:
		return hold_begin(hold, ISIS_CFG_HOLD_LOAD);
	case ISIS_CFG_HOLD_LOAD_END:
		return hold_end(hold, ISIS_CFG_HOLD_LOAD);
	case ISIS_CFG_HOLD_GENERATE:
		if (!hold->reasons)
			return ISIS_CFG_HOLD_GO;
		hold->wanted = true;
		return 0;
	case ISIS_CFG_HOLD_BOUND_EXPIRED:
		return hold_end(hold, ISIS_CFG_HOLD_LOAD | ISIS_CFG_HOLD_FIRST);
	case ISIS_CFG_HOLD_EVENT_COUNT:
		break;
	}
	return 0;
}
