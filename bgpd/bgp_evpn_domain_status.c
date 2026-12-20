// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The state of a declared EVPN domain, see bgp_evpn_domain_status.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include "bgpd/bgp_evpn_domain_status.h"

struct evpn_domain_status evpn_domain_status(const struct evpn_domain_facts *facts)
{
	struct evpn_domain_status status = { .vrf_active = facts->vrf_active };

	if (facts->transport_disabled)
		status.reason = EVPN_DOMAIN_REASON_TRANSPORT_DISABLED;
	else if (!facts->underlay_bgp_runs)
		status.reason = EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP;
	else if (!facts->on_in_bgp)
		status.reason = EVPN_DOMAIN_REASON_NOT_ON_IN_BGP;
	else
		status.on = true;
	return status;
}

const char *evpn_domain_reason_str(enum evpn_domain_reason reason)
{
	switch (reason) {
	case EVPN_DOMAIN_REASON_NONE:
		return "";
	case EVPN_DOMAIN_REASON_TRANSPORT_DISABLED:
		return "transport disabled";
	case EVPN_DOMAIN_REASON_NO_UNDERLAY_BGP:
		return "underlay BGP not running";
	case EVPN_DOMAIN_REASON_NOT_ON_IN_BGP:
		return "not on in its BGP";
	}
	return "unknown";
}
