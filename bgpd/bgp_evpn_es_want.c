// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which routes of its own a node has out for a local Ethernet segment.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_es_want.h"

struct bgp_evpn_es_want bgp_evpn_es_want(const struct bgp_evpn_es_facts *facts)
{
	/* a disabled one has none for its settings alone */
	const bool kept = facts->evi_down_links && !facts->disabled;
	struct bgp_evpn_es_want want = {};

	if (!facts->local || (facts->disabled && !facts->out))
		return want;
	want.es = facts->out;
	want.say_waits = want.es && facts->say_waits;
	want.reach = want.es && !facts->waits;
	want.evis = facts->single_active ? want.reach : facts->evi_tx && (want.reach || kept);
	return want;
}

bool bgp_evpn_es_may_have_es(const struct bgp_evpn_es_want *want, bool rd)
{
	return want->es && rd;
}

bool bgp_evpn_es_want_es(const struct bgp_evpn_es_want *want, bool rd)
{
	return bgp_evpn_es_may_have_es(want, rd) && !want->say_waits;
}

bool bgp_evpn_es_want_ead_es(const struct bgp_evpn_es_want *want, bool rd, unsigned int evis)
{
	return want->reach && rd && evis;
}

bool bgp_evpn_es_want_ead_evi(const struct bgp_evpn_es_want *want, bool stays, bool live)
{
	return want->evis && stays && live;
}

enum bgp_evpn_es_act bgp_evpn_es_act(bool wanted, bool out)
{
	if (wanted)
		return BGP_EVPN_ES_ACT_ORIGINATE;
	return out ? BGP_EVPN_ES_ACT_WITHDRAW : BGP_EVPN_ES_ACT_NOTHING;
}
