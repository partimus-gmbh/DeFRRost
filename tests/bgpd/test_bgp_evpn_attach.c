// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What happens to the attachment of an EVPN domain (bgp_evpn_attach_decide()),
 * for every set of facts. Each act has the facts it needs, and the acts of an
 * attached domain and of one that is not are all there are.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_attach_decide.h"

#define FACTS 7

static struct bgp_evpn_attach_facts facts_of(unsigned int bits)
{
	return (struct bgp_evpn_attach_facts){
		.attached = bits & 1,
		.holder_ends = bits & 2,
		.domain_stays = bits & 4,
		.underlay_stays = bits & 8,
		.made = bits & 16,
		.wanted_runs = bits & 32,
		.stops = bits & 64,
	};
}

static bool ok = true;

static void check(const char *what, bool holds)
{
	printf("%s: %s\n", what, holds ? "OK" : "failed");
	ok &= holds;
}

int main(int argc, char **argv)
{
	bool attached = true, taken = true, kept = true, ending = true, silent = true;

	for (unsigned int bits = 0; bits < 1u << FACTS; bits++) {
		const struct bgp_evpn_attach_facts f = facts_of(bits);
		const enum bgp_evpn_attach_act act = bgp_evpn_attach_decide(&f);
		const bool take = act == BGP_EVPN_ATTACH_TAKE;

		attached &= f.attached != (take || act == BGP_EVPN_ATTACH_NONE);
		taken &= take == (!f.attached && f.made && f.wanted_runs && !f.stops);
		kept &= (act == BGP_EVPN_ATTACH_KEEP) ==
			(f.attached && f.domain_stays && f.underlay_stays && !f.holder_ends &&
			 !f.stops);
		ending &= (act == BGP_EVPN_ATTACH_LEAVE_ENDING) ==
			  (f.attached && f.holder_ends && !f.stops);
		silent &= (act == BGP_EVPN_ATTACH_LEAVE_SILENT) == (f.attached && f.stops);
	}
	check("an attached domain stays or leaves, another one is taken or not", attached);
	check("an instance is taken once it is made, for a domain that is enabled", taken);
	check("a domain stays that is the same over the same instance", kept);
	check("one leaves with its instance, whatever else changes", ending);
	check("nobody is told when bgpd ends", silent);
	return ok ? 0 : 1;
}
