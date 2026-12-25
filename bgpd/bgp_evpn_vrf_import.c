// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What an EVPN route may be in an IP-VRF, without I/O.
 */

#include <zebra.h>

#include "bgpd/bgp_evpn_vrf_import.h"

enum evpn_vrf_import_answer evpn_vrf_import_judge(const struct evpn_vrf_import_facts *facts,
						  struct ethaddr *rmac)
{
	memset(rmac, 0, sizeof(*rmac));

	if (facts->macip) {
		if (facts->strips)
			return EVPN_VRF_IMPORT_STRIPPED;
		if (facts->own_site)
			return EVPN_VRF_IMPORT_OWN_SITE;
		if (facts->local_segment)
			return EVPN_VRF_IMPORT_LOCAL_SEGMENT;
	} else if (facts->vpn_route) {
		return EVPN_VRF_IMPORT_VPN_ROUTE;
	}

	/* the route and the VTEP's entry in the bridge would point at this node */
	if (facts->own_rmac && !is_zero_mac(&facts->rmac))
		return EVPN_VRF_IMPORT_OWN_MAC;

	/*
	 * RFC 9136 3.2: the gateway IP is the overlay index, and a router MAC
	 * beside it "is ignored if present".
	 */
	if (!facts->macip && facts->overlay == EVPN_VRF_IMPORT_OVERLAY_GATEWAY)
		return EVPN_VRF_IMPORT;
	if (!facts->macip && facts->overlay == EVPN_VRF_IMPORT_OVERLAY_GATEWAY_UNUSABLE)
		return EVPN_VRF_IMPORT_BAD_GATEWAY;

	/*
	 * RFC 8365 6: only if the sets of both ends intersect. A route that
	 * names none is taken for VXLAN, the configured default (5.1.3).
	 */
	if (facts->encap_named && !facts->encap_vxlan)
		return EVPN_VRF_IMPORT_NOT_VXLAN;

	if (facts->macip) {
		/* RFC 9135 5.2: the second label asks for symmetric forwarding */
		if (!facts->vni)
			return EVPN_VRF_IMPORT_NO_LABEL2;
	} else if (facts->overlay != EVPN_VRF_IMPORT_OVERLAY_NONE || !facts->vni) {
		/*
		 * RFC 9136 3.2, Table 1: the overlay index is the ESI, or the
		 * router MAC of a route with label zero, and has to be resolved.
		 * Neither is here.
		 */
		return EVPN_VRF_IMPORT_NOT_DIRECT;
	}

	/* the inner destination MAC (RFC 9135 5.1, RFC 9136 4.4.1) */
	if (is_zero_mac(&facts->rmac))
		return EVPN_VRF_IMPORT_NO_MAC;
	if (is_mcast_mac(&facts->rmac) || is_bcast_mac(&facts->rmac))
		return EVPN_VRF_IMPORT_GROUP_MAC;

	*rmac = facts->rmac;
	return EVPN_VRF_IMPORT;
}

const char *evpn_vrf_import_answer_name(enum evpn_vrf_import_answer answer)
{
	switch (answer) {
	case EVPN_VRF_IMPORT:
		return "import";
	case EVPN_VRF_IMPORT_STRIPPED:
		return "stripped";
	case EVPN_VRF_IMPORT_OWN_SITE:
		return "ownSiteOfOrigin";
	case EVPN_VRF_IMPORT_LOCAL_SEGMENT:
		return "localSegment";
	case EVPN_VRF_IMPORT_VPN_ROUTE:
		return "vpnRoute";
	case EVPN_VRF_IMPORT_OWN_MAC:
		return "ownRouterMac";
	case EVPN_VRF_IMPORT_NOT_VXLAN:
		return "notVxlan";
	case EVPN_VRF_IMPORT_NO_LABEL2:
		return "noSecondLabel";
	case EVPN_VRF_IMPORT_NOT_DIRECT:
		return "notDirect";
	case EVPN_VRF_IMPORT_NO_MAC:
		return "noRouterMac";
	case EVPN_VRF_IMPORT_GROUP_MAC:
		return "groupRouterMac";
	case EVPN_VRF_IMPORT_BAD_GATEWAY:
		return "unusableGateway";
	}
	return "unknown";
}

const char *evpn_vrf_import_answer_text(enum evpn_vrf_import_answer answer)
{
	switch (answer) {
	case EVPN_VRF_IMPORT:
		return "imported";
	case EVPN_VRF_IMPORT_STRIPPED:
		return "the VRF strips the symmetric attributes";
	case EVPN_VRF_IMPORT_OWN_SITE:
		return "site of origin of this node";
	case EVPN_VRF_IMPORT_LOCAL_SEGMENT:
		return "Ethernet segment is local";
	case EVPN_VRF_IMPORT_VPN_ROUTE:
		return "handled as a VPN route";
	case EVPN_VRF_IMPORT_OWN_MAC:
		return "router MAC of this node";
	case EVPN_VRF_IMPORT_NOT_VXLAN:
		return "VXLAN not among its encapsulations";
	case EVPN_VRF_IMPORT_NO_LABEL2:
		return "second label missing or zero";
	case EVPN_VRF_IMPORT_NOT_DIRECT:
		return "ESI, gateway IP zero or label zero";
	case EVPN_VRF_IMPORT_NO_MAC:
		return "router MAC missing or zero";
	case EVPN_VRF_IMPORT_GROUP_MAC:
		return "router MAC is a group address";
	case EVPN_VRF_IMPORT_BAD_GATEWAY:
		return "gateway IP is no address of a remote host";
	}
	return "unknown";
}

enum evpn_vrf_copy_action evpn_vrf_copy_action(enum evpn_vrf_copy_state state, bool wanted,
					       bool same)
{
	switch (state) {
	case EVPN_VRF_COPY_ABSENT:
		return wanted ? EVPN_VRF_COPY_MAKE : EVPN_VRF_COPY_NOTHING;
	case EVPN_VRF_COPY_LIVE:
		if (!wanted)
			return EVPN_VRF_COPY_REMOVE;
		return same ? EVPN_VRF_COPY_NOTHING : EVPN_VRF_COPY_UPDATE;
	case EVPN_VRF_COPY_REMOVED:
		return wanted ? EVPN_VRF_COPY_RESTORE : EVPN_VRF_COPY_NOTHING;
	}
	return EVPN_VRF_COPY_NOTHING;
}
