// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of a restarting table: one family of one instance.
 *
 * Nothing here reads or changes anything but its arguments.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _FRR_BGP_GR_TABLE_H
#define _FRR_BGP_GR_TABLE_H

#include <stdbool.h>

/* What a table of a restarting instance still has open. */
struct bgp_gr_table {
	/* zebra heard that the table is complete */
	bool complete;
	/* the wait for the directly connected neighbors ended, and that for all */
	bool first_tier_over;
	bool tiers_over;
	/* zebra has not answered for every route yet, and is still waited for */
	bool installing;
	/* deferred destinations are left */
	bool deferred;
	/* the EVPN wait is open, and the table is held by it */
	bool evpn_wait;
};

/* What keeps a table open. Each has its own end, in brackets. */
enum bgp_gr_table_hold {
	/* the End-of-RIBs (or the timers of the two tiers) */
	BGP_GR_HOLD_NEIGHBORS,
	/* the answers of zebra (or t_fib_install) */
	BGP_GR_HOLD_INSTALLATION,
	/* the selection (t_route_select, or the end of what defers) */
	BGP_GR_HOLD_SELECTION,
	/* the EVPN wait (its End-of-RIBs or timers) */
	BGP_GR_HOLD_EVPN,
	/* nothing: zebra is told that the table is complete */
	BGP_GR_HOLD_NONE,
	/* nothing, and zebra knows */
	BGP_GR_COMPLETE,
};

extern enum bgp_gr_table_hold bgp_gr_table_hold(const struct bgp_gr_table *table);

#endif /* _FRR_BGP_GR_TABLE_H */
