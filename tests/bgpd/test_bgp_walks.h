// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_BGP_WALKS_H
#define _TEST_BGP_WALKS_H

#include "frrevent.h"
#include "monotime.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_updgrp.h"

/* The next walk has its turn, as long as it takes, or for one destination. */
static inline void walks_turn(bool one)
{
	struct event event = { .master = bm->master, .yield = one ? 0 : LONG_MAX };

	/* a piece that begins at the start of all time is over with its first destination */
	if (!one)
		monotime(&event.real);
	bgp_walks_turn(&event);
}

/* What is owed to the update groups by now is announced to them. */
static inline void walks_end(void)
{
	while (bgp_walk_turns_count(&bm->walk_turns))
		walks_turn(false);
	event_cancel(&bm->t_walks);
}

#endif /* _TEST_BGP_WALKS_H */
