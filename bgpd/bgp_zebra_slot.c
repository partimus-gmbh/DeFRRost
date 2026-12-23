// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a destination in bgpd's queue to zebra.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_zebra_slot.h"

bool bgp_zebra_slot_change(struct bgp_zebra_slot *slot, bool host_route, bool install,
			   bool takes_row)
{
	bool untold = slot->word == BGP_ZEBRA_WORD_INSTALL;
	bool keep = host_route && untold &&
		    (slot->takes_row || (!install && !slot->first_takes_row));

	if (keep) {
		slot->first = true;
		slot->first_takes_row = slot->takes_row;
	} else if (install && !slot->first_takes_row) {
		/* the path to install takes the place of all others */
		slot->first = false;
	}
	slot->word = install ? BGP_ZEBRA_WORD_INSTALL : BGP_ZEBRA_WORD_WITHDRAW;
	slot->takes_row = install && takes_row;
	return keep;
}

bool bgp_zebra_slot_tells_first(const struct bgp_zebra_slot *slot, bool own_now)
{
	return slot->first && !own_now;
}
