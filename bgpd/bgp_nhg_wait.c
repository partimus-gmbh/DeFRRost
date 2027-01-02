// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The queue for numbers of next-hop groups: see bgp_nhg_wait.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_nhg_wait.h"

bool bgp_nhg_wait_ask(struct bgp_nhg_waiters_head *waiters, struct bgp_nhg_waiter *w)
{
	if (w->ops->draw(w)) {
		bgp_nhg_wait_leave(waiters, w);
		return true;
	}
	if (!bgp_nhg_waiters_anywhere(w))
		bgp_nhg_waiters_add_tail(waiters, w);
	return false;
}

void bgp_nhg_wait_leave(struct bgp_nhg_waiters_head *waiters, struct bgp_nhg_waiter *w)
{
	if (bgp_nhg_waiters_anywhere(w))
		bgp_nhg_waiters_del(waiters, w);
}

void bgp_nhg_wait_serve(struct bgp_nhg_waiters_head *waiters)
{
	struct bgp_nhg_waiter *w;

	/* the first one anew each time: drawn() can have ended any other */
	while ((w = bgp_nhg_waiters_first(waiters)) && w->ops->draw(w)) {
		bgp_nhg_waiters_del(waiters, w);
		w->ops->drawn(w);
	}
}
