// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * How long the neighbor of a tunnel endpoint stays on a single VXLAN device,
 * decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_nh_stay.h"

#define SECOND 1000000LL

static enum svd_nh_do ends(struct svd_nh_stay *stay)
{
	stay->until = 0;
	return SVD_NH_DO_END;
}

/* Nobody uses it: its time from then on */
static enum svd_nh_do waits_from(struct svd_nh_stay *stay, const struct svd_nh_event *ev,
				 int64_t then)
{
	stay->until = then + ((int64_t)ev->keep + SVD_NH_STAYS_BEHIND) * SECOND;
	return stay->until > ev->now ? SVD_NH_DO_WAIT : ends(stay);
}

enum svd_nh_do svd_nh_step(struct svd_nh_stay *stay, const struct svd_nh_event *ev)
{
	switch (ev->kind) {
	case SVD_NH_EV_USED:
		stay->users++;
		if (!stay->until)
			return SVD_NH_DO_NOTHING;
		stay->until = 0;
		return SVD_NH_DO_WAIT_NO_MORE;
	case SVD_NH_EV_LEFT:
		assert(stay->users);
		if (--stay->users)
			return SVD_NH_DO_NOTHING;
		return ev->device_up ? waits_from(stay, ev, ev->now) : ends(stay);
	case SVD_NH_EV_FOUND:
		return stay->users ? SVD_NH_DO_NOTHING : waits_from(stay, ev, ev->started);
	case SVD_NH_EV_CLOCK:
		return stay->until && stay->until <= ev->now ? ends(stay) : SVD_NH_DO_NOTHING;
	case SVD_NH_EV_DEVICE_ENDS:
		return stay->until ? ends(stay) : SVD_NH_DO_NOTHING;
	}
	assert(!"Reached end of function we should never hit");
}

uint32_t svd_nh_left(const struct svd_nh_stay *stay, int64_t now)
{
	return stay->until > now ? (stay->until - now + SECOND - 1) / SECOND : 0;
}
