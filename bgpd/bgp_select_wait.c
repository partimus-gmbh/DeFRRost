// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * When the route selection of an instance begins with what is queued, without I/O
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "bgpd/bgp_select_wait.h"

bool bgp_select_waits(struct bgp_select_wait *wait, const struct bgp_select_facts *facts)
{
	const bool in_time = !wait->refused || facts->now - wait->since < BGP_SELECT_WAIT_ZEBRA_NS;

	if ((facts->peers_unread && wait->refused < BGP_SELECT_WAIT_PEERS) ||
	    (facts->zebra_unread && !wait->runs && in_time)) {
		if (!wait->refused++)
			wait->since = facts->now;
		return true;
	}
	wait->refused = 0;
	wait->runs = true;
	return false;
}
