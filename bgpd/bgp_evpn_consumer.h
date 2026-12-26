// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A tenant with an entry in a domain and no L3VNI there: a consumer. It takes
 * the EVPN routes of its written import route targets and says nothing, so it
 * waits for no word of zebra. All it has is its import, which runs in the
 * tenant's BGP instance: the instance says whether it does.
 */

#ifndef _FRR_BGP_EVPN_CONSUMER_H
#define _FRR_BGP_EVPN_CONSUMER_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* All of it as it is behind the event */
struct bgp_evpn_consumer_facts {
	/* the configuration has the entry, without an L3VNI */
	bool declared;
	/* the EVPN instance runs */
	bool evpn;
	/* the tenant's BGP instance runs */
	bool instance;
	/* which has the number of its Linux VRF: without it no route comes in */
	bool vrf;
};

enum bgp_evpn_consumer_do {
	BGP_EVPN_CONSUMER_NOTHING = 0,
	BGP_EVPN_CONSUMER_START,
	BGP_EVPN_CONSUMER_END,
};

/*
 * What is to be done with the import, which runs or does not. An event says
 * nothing about itself, so it does not matter which one it was, or how many.
 */
extern enum bgp_evpn_consumer_do
bgp_evpn_consumer_decide(const struct bgp_evpn_consumer_facts *facts, bool runs);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_CONSUMER_H */
