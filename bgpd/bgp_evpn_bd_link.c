// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* Which IP-VRF a bridge domain is linked to, see bgp_evpn_bd_link.h. */

#include <zebra.h>

#include <string.h>

#include "bgpd/bgp_evpn_bd_link.h"

enum bgp_evpn_bd_link_reason bgp_evpn_bd_link_decide(const struct bgp_evpn_bd_link_in *in)
{
	if (!bgp_evpn_bd_bind_published(in->bind))
		return BGP_EVPN_BD_LINK_NOT_PUBLISHED;
	if (!in->tenant[0])
		return BGP_EVPN_BD_LINK_NO_VRF;
	if (!in->ipvrf_tenant || strcmp(in->ipvrf_tenant, in->tenant) || !in->l3vni)
		return BGP_EVPN_BD_LINK_NO_L3VNI;
	if (!in->instance || in->instance_l3vni != in->l3vni)
		return BGP_EVPN_BD_LINK_L3VNI_DOWN;
	if (in->svi != ZAPI_EVPN_SVI_ROUTED)
		return BGP_EVPN_BD_LINK_NOT_ROUTED;
	if (in->bind == BGP_EVPN_BD_STALE && in->linked != in->instance)
		return BGP_EVPN_BD_LINK_UNCONFIRMED;
	return BGP_EVPN_BD_LINK_OK;
}

const char *bgp_evpn_bd_link_reason_text(enum bgp_evpn_bd_link_reason reason)
{
	switch (reason) {
	case BGP_EVPN_BD_LINK_OK:
		break;
	case BGP_EVPN_BD_LINK_NOT_PUBLISHED:
		return "not published";
	case BGP_EVPN_BD_LINK_NO_VRF:
		return "no vrf";
	case BGP_EVPN_BD_LINK_NO_L3VNI:
		return "the vrf has no L3VNI";
	case BGP_EVPN_BD_LINK_L3VNI_DOWN:
		return "the L3VNI is not up";
	case BGP_EVPN_BD_LINK_NOT_ROUTED:
		return "no routed interface";
	case BGP_EVPN_BD_LINK_UNCONFIRMED:
		return "waits for zebra";
	}
	return "none";
}

struct bgp_evpn_bd_link_out bgp_evpn_bd_link_step(const struct bgp *held, const struct bgp *wanted)
{
	struct bgp_evpn_bd_link_out out = {};

	if (held == wanted)
		return out;
	if (held)
		out.actions[out.n++] = BGP_EVPN_BD_LINK_DO_UNLINK;
	if (wanted)
		out.actions[out.n++] = BGP_EVPN_BD_LINK_DO_LINK;
	return out;
}
