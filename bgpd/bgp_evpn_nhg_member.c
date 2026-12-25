// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * The members of an Ethernet segment's nexthop group, without I/O.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_nhg_member.h"

static bool usable(const struct evpn_vtep_rmac_copies *copies, const void *copy,
		   struct ethaddr *rmac)
{
	return copies->rmac(copy, rmac) && !is_zero_mac(rmac) && !is_mcast_mac(rmac) &&
	       !is_bcast_mac(rmac);
}

const void *evpn_vtep_rmac_choose(const struct evpn_vtep_rmac_copies *copies, const void *current,
				  struct ethaddr *rmac)
{
	const void *copy;

	if (current && usable(copies, current, rmac))
		return current;

	for (copy = copies->next(copies->arg, NULL); copy; copy = copies->next(copies->arg, copy))
		if (usable(copies, copy, rmac))
			return copy;

	memset(rmac, 0, sizeof(*rmac));
	return NULL;
}

enum evpn_vtep_rmac_step evpn_vtep_rmac_step(const struct ethaddr *kept,
					     const struct ethaddr *chosen)
{
	if (!memcmp(kept, chosen, sizeof(*kept)))
		return EVPN_VTEP_RMAC_NOTHING;
	if (is_zero_mac(kept))
		return EVPN_VTEP_RMAC_NEIGHBOR_THEN_GROUPS;
	if (is_zero_mac(chosen))
		return EVPN_VTEP_RMAC_GROUPS_THEN_NO_NEIGHBOR;
	return EVPN_VTEP_RMAC_NEIGHBOR;
}

bool evpn_nhg_gateway(const struct ipaddr *vtep, bool v6, struct ipaddr *gateway)
{
	struct in6_addr mapped;

	memset(gateway, 0, sizeof(*gateway));
	if (IS_IPADDR_V6(vtep)) {
		if (!v6)
			return false;
		ipaddr_set_v6(gateway, &vtep->ipaddr_v6);
		return true;
	}
	if (!IS_IPADDR_V4(vtep))
		return false;
	if (v6) {
		ipv4_to_ipv4_mapped_ipv6(&mapped, vtep->ipaddr_v4);
		ipaddr_set_v6(gateway, &mapped);
	} else {
		ipaddr_set_v4(gateway, vtep->ipaddr_v4);
	}
	return true;
}

bool evpn_nhg_is_member(bool active, bool has_rmac)
{
	return active && has_rmac;
}

enum evpn_nhg_step evpn_nhg_step(bool active, bool any_member, bool changed)
{
	if (!any_member)
		return active ? EVPN_NHG_DELETE_THEN_ROUTES : EVPN_NHG_NOTHING;
	if (!active)
		return EVPN_NHG_SEND_THEN_ROUTES;
	return changed ? EVPN_NHG_SEND : EVPN_NHG_NOTHING;
}
