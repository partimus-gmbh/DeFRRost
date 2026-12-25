// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When a reader of the kernel's tables may ask again, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_pace.h"

int64_t zevpn_pace_next(int64_t began, int64_t ended, int64_t gap)
{
	int64_t pause = ended - began;

	if (pause < 0)
		pause = 0;
	if (pause > ZEVPN_PACE_READ_MAX)
		pause = ZEVPN_PACE_READ_MAX;
	pause *= ZEVPN_PACE_FACTOR;
	return ended + (pause > gap ? pause : gap);
}

int64_t zevpn_pace_hold(int64_t last, int64_t limit)
{
	int64_t hold = last > 0 ? last : ZEVPN_PACE_HOLD_FIRST / 2;

	return hold < limit / 2 ? hold * 2 : limit;
}
