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
	if (facts->evpn_import || !facts->l3vni)
		return false;
	return !map_denies || !map_denies(arg);
}

bool bgp_evpn_type5_attr_stands(const struct bgp_evpn_type5_changes *changes)
{
	return !changes->setting && !changes->map && !changes->marked && !changes->mark_taken;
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
