// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What the sessions of bgpd said of a remote VTEP of an Ethernet segment,
 * decided without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/rib.h"
#include "zebra/zebra_evpn_es_vtep_said.h"

static void es_route_ends(struct zevpn_es_vtep_facts *facts)
{
	facts->es_route = false;
	facts->es_route_session = 0;
}

static void next_hop_ends(struct zevpn_es_vtep_facts *facts)
{
	facts->next_hop = false;
	facts->next_hop_session = 0;
	facts->single_active = facts->single_active_said;
}

bool zevpn_es_vtep_can_take(const struct zevpn_es_vtep_facts *facts, uint32_t session)
{
	return session && facts->es_route && facts->es_route_session == session &&
	       facts->next_hop && facts->next_hop_session == session;
}

void zevpn_es_vtep_hear(struct zevpn_es_vtep_facts *facts, const struct zevpn_es_vtep_word *word)
{
	const bool gives = word->session >= facts->session;

	if (gives) {
		facts->session = word->session;
		facts->single_active_said = word->single_active;
	}

	if (word->es_route && gives) {
		facts->es_route = true;
		facts->es_route_session = word->session;
	} else if (!word->es_route && facts->es_route_session == word->session) {
		es_route_ends(facts);
	}

	if (word->next_hop && gives) {
		facts->next_hop = true;
		facts->next_hop_session = word->session;
	} else if (!word->next_hop && facts->next_hop_session == word->session) {
		next_hop_ends(facts);
	}
	if (!facts->next_hop || facts->next_hop_session == facts->session)
		facts->single_active = facts->single_active_said;
}

bool zevpn_es_vtep_sweep(struct zevpn_es_vtep_facts *facts, int64_t cut)
{
	bool ends = false;

	if (facts->es_route && rib_session_is_stale(facts->es_route_session, cut)) {
		es_route_ends(facts);
		ends = true;
	}
	if (facts->next_hop && rib_session_is_stale(facts->next_hop_session, cut)) {
		next_hop_ends(facts);
		ends = true;
	}
	return ends;
}
