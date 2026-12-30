// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a client of redistribution is told that it has been given every route of a
 * registration, without I/O
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_redist_ends.h"

static bool holds(const struct zebra_redist_hold *hold)
{
	return !hold->swept || !hold->owners;
}

enum zebra_redist_ends_does zebra_redist_ends_step(struct zebra_redist_hold *hold,
						   enum zebra_redist_ends_event event)
{
	const bool held = holds(hold);

	switch (event) {
	case ZEBRA_REDIST_ENDS_GIVEN:
		return held ? ZEBRA_REDIST_ENDS_KEEP : ZEBRA_REDIST_ENDS_SEND;
	case ZEBRA_REDIST_ENDS_SWEPT:
		hold->swept = true;
		break;
	case ZEBRA_REDIST_ENDS_OWNERS:
		hold->owners = true;
		break;
	}
	return held && !holds(hold) ? ZEBRA_REDIST_ENDS_RELEASE : ZEBRA_REDIST_ENDS_NOTHING;
}
