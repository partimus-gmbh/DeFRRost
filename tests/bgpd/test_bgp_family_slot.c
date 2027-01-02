// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * bgp_family_slot.h over every family and every kind of slot, for a neighbor
 * with unicast and for one with labeled unicast: from the wire family to the
 * RIB and to the slot, and back with the neighbor.
 */

#include <zebra.h>

#include "prefix.h"

#include "bgpd/bgp_family_slot.h"

static const enum bgp_cfg_slot slots[] = { BGP_CFG_OWN, BGP_CFG_ADDPATH_TX, BGP_CFG_RX_PATH,
					   BGP_CFG_BEST_PATH };
static bool failed;

static void ask(const char *what, bool labeled, enum bgp_cfg_slot slot, safi_t safi, safi_t got,
		safi_t due)
{
	if (got == due)
		return;
	printf("%s, neighbor with %s, slot %d, %s: %s instead of %s\n", what,
	       labeled ? "labeled unicast" : "unicast", slot, safi2str(safi), safi2str(got),
	       safi2str(due));
	failed = true;
}

static void done(const char *what)
{
	printf("%s: %s\n", what, failed ? "failed" : "OK");
	if (failed)
		exit(1);
}

/* The other one of unicast and labeled unicast is not a family of the neighbor. */
static bool has(bool labeled, safi_t safi)
{
	return safi != (labeled ? SAFI_UNICAST : SAFI_LABELED_UNICAST);
}

int main(void)
{
	unsigned int kind;
	bool labeled;
	safi_t safi;

	for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++)
		for (kind = 0; kind < array_size(slots); kind++) {
			const safi_t held = bgp_cfg_safi(slots[kind], safi);
			const bool moved = safi == SAFI_LABELED_UNICAST &&
					   slots[kind] != BGP_CFG_OWN;

			ask("RIB", false, slots[kind], safi, bgp_rib_safi(safi),
			    safi == SAFI_LABELED_UNICAST ? SAFI_UNICAST : safi);
			ask("slot", false, slots[kind], safi, held, moved ? SAFI_UNICAST : safi);
			ask("slot of a slot", false, slots[kind], safi,
			    bgp_cfg_safi(slots[kind], held), held);
		}
	done("a wire family has a RIB and a slot");

	for (labeled = false;; labeled = true) {
		for (safi = SAFI_UNICAST; safi < SAFI_MAX; safi++) {
			if (!has(labeled, safi))
				continue;
			ask("back from the RIB", labeled, BGP_CFG_OWN, safi,
			    bgp_rib_family(bgp_rib_safi(safi), labeled), safi);
			for (kind = 0; kind < array_size(slots); kind++)
				ask("back from the slot", labeled, slots[kind], safi,
				    bgp_slot_family(slots[kind], bgp_cfg_safi(slots[kind], safi),
						    labeled),
				    safi);
		}
		if (labeled)
			break;
	}
	done("the neighbor's family is found from the RIB and from the slot");

	/* what is said for the one that the neighbor has not */
	ask("own slot", true, BGP_CFG_OWN, SAFI_UNICAST,
	    bgp_slot_family(BGP_CFG_OWN, SAFI_UNICAST, true), SAFI_UNICAST);
	ask("own slot", false, BGP_CFG_OWN, SAFI_LABELED_UNICAST,
	    bgp_slot_family(BGP_CFG_OWN, SAFI_LABELED_UNICAST, false), SAFI_LABELED_UNICAST);
	done("the own slot of a disabled family is about that family");

	return 0;
}
