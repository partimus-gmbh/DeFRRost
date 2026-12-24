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
	bool keep = host_route && slot->takes_row;

	slot->first |= keep;
	slot->word = install ? BGP_ZEBRA_WORD_INSTALL : BGP_ZEBRA_WORD_WITHDRAW;
	slot->takes_row = install && takes_row;
	return keep;
}

bool bgp_zebra_slot_tells_first(const struct bgp_zebra_slot *slot, bool own_now)
{
	return slot->first && !own_now;
}
