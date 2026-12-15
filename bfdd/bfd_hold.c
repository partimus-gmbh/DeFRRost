// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Who holds a BFD session: the decision (bfd_hold.h).
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "bfdd/bfd_hold.h"

static bool held(const struct bfd_hold *hold)
{
	return hold->config || hold->clients > 0;
}

enum bfd_hold_action bfd_hold_step(struct bfd_hold *hold, enum bfd_hold_event event)
{
	switch (event) {
	case BFD_HOLD_CREATE_PREPARE:
	case BFD_HOLD_CREATE_ABORT:
	case BFD_HOLD_DESTROY_PREPARE:
	case BFD_HOLD_DESTROY_ABORT:
		/* a commit acquires nothing before its apply */
		return BFD_HOLD_NOTHING;

	case BFD_HOLD_CREATE_APPLY:
		if (hold->config)
			return BFD_HOLD_CONFLICT;
		hold->config = true;
		return hold->clients ? BFD_HOLD_TAKE : BFD_HOLD_MAKE;

	case BFD_HOLD_DESTROY_APPLY:
		if (!hold->config)
			return BFD_HOLD_UNEXPECTED;
		hold->config = false;
		return hold->clients ? BFD_HOLD_RELEASE : BFD_HOLD_FREE;

	case BFD_HOLD_CLIENT_REGISTER: {
		bool existed = held(hold);

		hold->clients++;
		return existed ? BFD_HOLD_ADD_CLIENT : BFD_HOLD_MAKE;
	}

	case BFD_HOLD_CLIENT_END:
		if (!hold->clients)
			return BFD_HOLD_UNEXPECTED;
		hold->clients--;
		return held(hold) ? BFD_HOLD_DROP_CLIENT : BFD_HOLD_FREE;

	case BFD_HOLD_SHUTDOWN:
		/* the client of mgmtd is gone first: no commit is open */
		if (!held(hold))
			return BFD_HOLD_NOTHING;
		hold->config = false;
		hold->clients = 0;
		return BFD_HOLD_FREE;

	case BFD_HOLD_EVENT_COUNT:
		break;
	}
	return BFD_HOLD_UNEXPECTED;
}
