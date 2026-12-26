// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/* When a tenant without an L3VNI imports, see bgp_evpn_consumer.h. */

#include "bgpd/bgp_evpn_consumer.h"

enum bgp_evpn_consumer_do bgp_evpn_consumer_decide(const struct bgp_evpn_consumer_facts *f,
						   bool runs)
{
	const bool wanted = f->declared && f->evpn && f->instance && f->vrf;

	if (wanted == runs)
		return BGP_EVPN_CONSUMER_NOTHING;
	return wanted ? BGP_EVPN_CONSUMER_START : BGP_EVPN_CONSUMER_END;
}
