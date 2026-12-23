// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The rules of a restarting table: see bgp_gr_table.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_gr_table.h"

/*
 * What keeps the wait of a table open, whoever ended its last part: the
 * neighbors, a route left to select or one that zebra has not answered for, or
 * the EVPN wait. zebra sweeps what was not sent again once it hears that the
 * table is complete, so that is said only when nothing does. The answers for
 * the routes of the first tier come before the wait for the second one: those
 * routes go to the neighbors then.
 */
enum bgp_gr_table_hold bgp_gr_table_hold(const struct bgp_gr_table *table)
{
	if (table->complete)
		return BGP_GR_COMPLETE;
	if (!table->first_tier_over)
		return BGP_GR_HOLD_NEIGHBORS;
	if (table->installing)
		return BGP_GR_HOLD_INSTALLATION;
	if (!table->tiers_over)
		return BGP_GR_HOLD_NEIGHBORS;
	if (table->deferred)
		return BGP_GR_HOLD_SELECTION;
	if (table->evpn_wait)
		return BGP_GR_HOLD_EVPN;
	return BGP_GR_HOLD_NONE;
}
