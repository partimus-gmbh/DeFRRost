// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a commit does to the BGP instance of the EVPN underlay, the base,
 * without I/O. It is asked once per commit, before any instance ends, and
 * nothing is remembered: what EVPN publishes was published in that
 * instance, so whatever does not keep it ends all of that first.
 */

#ifndef _FRR_BGP_EVPN_BASE_FATE_H
#define _FRR_BGP_EVPN_BASE_FATE_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct bgp_evpn_base_facts {
	/* an instance runs EVPN now */
	bool runs;
	/* the commit ends that instance (bgp_model_instance_ends()) */
	bool ends;
	/* the final tree's underlay is another Linux VRF */
	bool moves;
	/* EVPN is on in the final tree */
	bool on;
};

enum bgp_evpn_base_fate {
	/* no instance runs EVPN: nothing to end */
	BGP_EVPN_BASE_NONE = 0,
	/* it goes on: only what lost its owner ends */
	BGP_EVPN_BASE_KEEP,
	/* it runs on without EVPN: all ends, its EVPN settings go back to the defaults */
	BGP_EVPN_BASE_LEAVE_STAYING,
	/* it ends, also where the underlay moves: all ends, no setting is written to it */
	BGP_EVPN_BASE_LEAVE_ENDING,
};

extern enum bgp_evpn_base_fate bgp_evpn_base_fate_decide(const struct bgp_evpn_base_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_BGP_EVPN_BASE_FATE_H */
