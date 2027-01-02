// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The slot of a destination in bgpd's queue to zebra, and zebra's answers.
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

bool bgp_zebra_same_table(uint32_t one, uint32_t other, uint32_t vrf_table)
{
	if (one == other)
		return true;
	if (one && other)
		return false;
	return !vrf_table || (one ? one : other) == vrf_table;
}

bool bgp_zebra_answer_counts(enum bgp_zebra_word word, uint32_t table, uint32_t vrf_table,
			     uint32_t answer_table, bool installed)
{
	if (installed && word != BGP_ZEBRA_WORD_INSTALL)
		return false;
	return bgp_zebra_same_table(table, answer_table, vrf_table);
}
