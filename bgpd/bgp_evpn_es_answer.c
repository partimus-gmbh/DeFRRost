// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What a host route asks the Ethernet segment of its host.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_es_answer.h"

bool bgp_evpn_es_answer_local(bool known, bool local, bool bypass, bool closed)
{
	return known && local && !bypass && !closed;
}

enum bgp_evpn_es_group bgp_evpn_es_answer_group(bool setting, bool macip,
						enum bgp_evpn_es_tenant tenant, bool numbered)
{
	if (!macip)
		return BGP_EVPN_ES_GROUP_NONE;

	switch (tenant) {
	case BGP_EVPN_ES_TENANT_NONE:
		return BGP_EVPN_ES_GROUP_NONE;
	case BGP_EVPN_ES_TENANT_WAITING:
		return BGP_EVPN_ES_GROUP_WAIT;
	case BGP_EVPN_ES_TENANT_ACTIVE:
		return setting && numbered ? BGP_EVPN_ES_GROUP_USED : BGP_EVPN_ES_GROUP_LISTED;
	}
	return BGP_EVPN_ES_GROUP_NONE;
}

enum bgp_evpn_es_host_fate bgp_evpn_es_host_fate_decide(const struct bgp_evpn_es_host_facts *facts)
{
	if (facts->runs && facts->removed)
		return BGP_EVPN_ES_HOST_STAYS;
	if (facts->runs && facts->names)
		return facts->linked && facts->linked_there ? BGP_EVPN_ES_HOST_STAYS
							    : BGP_EVPN_ES_HOST_JOINS;
	return facts->linked ? BGP_EVPN_ES_HOST_LEAVES : BGP_EVPN_ES_HOST_STAYS;
}

bool bgp_evpn_es_ask_local(bool before, bool after)
{
	return before != after;
}

bool bgp_evpn_es_ask_group(enum bgp_evpn_es_group before, enum bgp_evpn_es_group after,
			   bool members)
{
	return before != after || (members && after == BGP_EVPN_ES_GROUP_LISTED);
}
