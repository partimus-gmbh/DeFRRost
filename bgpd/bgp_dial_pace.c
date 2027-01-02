// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How often a neighbor without a session is dialled.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_dial_pace.h"

uint32_t bgp_dial_wait(enum bgp_dial_event ev, uint32_t wait, uint32_t first, uint32_t max,
		       bool backoff)
{
	if (ev != BGP_DIAL_OVER || !backoff)
		return first;
	return wait < max ? MIN(max, wait * 2) : wait;
}

int64_t bgp_dial_back_due(const struct bgp_dial_back *back, int64_t now, uint32_t first,
			  uint32_t max)
{
	if (!back->made)
		return now;
	return MAX(now, back->made + MIN(first, max) * INT64_C(1000));
}

void bgp_dial_back_made(struct bgp_dial_back *back, int64_t now)
{
	if (!back->pending)
		return;
	back->pending = false;
	back->made = now;
}
