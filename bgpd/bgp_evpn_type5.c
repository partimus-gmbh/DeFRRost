// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The question and the step of a tenant's IP prefix route: see bgp_evpn_type5.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_type5.h"

bool bgp_evpn_type5_wanted(const struct bgp_evpn_type5_facts *facts, bool (*map_denies)(void *arg),
			   void *arg)
{
	if (facts->ending || facts->mode == BGP_EVPN_TYPE5_OFF)
		return false;
	if (facts->unusable || facts->unreachable || facts->suppressed)
		return false;
	if (facts->mode == BGP_EVPN_TYPE5_BEST_PATH && !facts->selected)
		return false;
	if (facts->evpn_import || facts->dpath_stays || !facts->l3vni)
		return false;
	return !map_denies || !map_denies(arg);
}

bool bgp_evpn_type5_attr_stands(const struct bgp_evpn_type5_changes *changes)
{
	return !changes->setting && !changes->map && !changes->marked && !changes->mark_taken;
}

/* A zero address is none, for a receiver too: a gateway IP of zero is not used (RFC 9136 3.1). */
static bool type5_no_hop(const struct prefix *hop)
{
	switch (hop->family) {
	case AF_INET:
		return hop->u.prefix4.s_addr == INADDR_ANY;
	case AF_INET6:
		return IN6_IS_ADDR_UNSPECIFIED(&hop->u.prefix6);
	}
	return true;
}

enum bgp_evpn_type5_gateway bgp_evpn_type5_gateway_ip(const struct bgp_evpn_type5_hops *hops,
						      struct ipaddr *gateway)
{
	const struct prefix *hop = hops->map.family != AF_UNSPEC ? &hops->map : &hops->way;

	if (hops->has_clause) {
		if (ipaddr_is_zero(&hops->clause))
			return BGP_EVPN_TYPE5_NO_NEXT_HOP;
		if (IS_IPADDR_V6(&hops->clause) && IN6_IS_ADDR_LINKLOCAL(&hops->clause.ipaddr_v6))
			return BGP_EVPN_TYPE5_ON_A_LINK;
		*gateway = hops->clause;
		return BGP_EVPN_TYPE5_HAS_GATEWAY;
	}
	if (!hops->next_hop_wanted)
		return BGP_EVPN_TYPE5_NOT_ASKED_FOR;
	if (hop->family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&hop->u.prefix6) &&
	    hops->global.family == AF_INET6)
		hop = &hops->global;
	if (type5_no_hop(hop))
		return BGP_EVPN_TYPE5_NO_NEXT_HOP;
	if (hop->family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&hop->u.prefix6))
		return BGP_EVPN_TYPE5_ON_A_LINK;
	if (hop->family == AF_INET6 && hops->family == AF_INET)
		return BGP_EVPN_TYPE5_OTHER_FAMILY;
	if (hop->family == AF_INET6) {
		ipaddr_set_v6(gateway, &hop->u.prefix6);
	} else if (hops->family == AF_INET) {
		ipaddr_set_v4(gateway, hop->u.prefix4);
	} else {
		gateway->ipa_type = IPADDR_V6;
		ipv4_to_ipv4_mapped_ipv6(&gateway->ipaddr_v6, hop->u.prefix4);
	}
	return BGP_EVPN_TYPE5_HAS_GATEWAY;
}

enum bgp_evpn_type5_action bgp_evpn_type5_step(bool wanted, enum bgp_evpn_type5_found found)
{
	switch (found) {
	case BGP_EVPN_TYPE5_NONE:
		return wanted ? BGP_EVPN_TYPE5_MAKE : BGP_EVPN_TYPE5_KEEP;
	case BGP_EVPN_TYPE5_SAME:
		return wanted ? BGP_EVPN_TYPE5_KEEP : BGP_EVPN_TYPE5_REMOVE;
	case BGP_EVPN_TYPE5_DIFFERENT:
		return wanted ? BGP_EVPN_TYPE5_WRITE : BGP_EVPN_TYPE5_REMOVE;
	case BGP_EVPN_TYPE5_ELSEWHERE:
		return wanted ? BGP_EVPN_TYPE5_REMOVE_AND_LOOK : BGP_EVPN_TYPE5_REMOVE;
	case BGP_EVPN_TYPE5_REMOVED:
		return wanted ? BGP_EVPN_TYPE5_RESTORE : BGP_EVPN_TYPE5_KEEP;
	case BGP_EVPN_TYPE5_FOUNDS:
		break;
	}
	assert(!"a state of the route that is none");
	return BGP_EVPN_TYPE5_KEEP;
}
