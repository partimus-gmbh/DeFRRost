// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which instance of EVPN has a VLAN of a bridge, see zebra_evpn_vlan.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_evpn_vlan.h"

struct zevpn_vlan_hold zevpn_vlan_step(const struct zevpn_vlan_hold *before, const vni_t *claims,
				       unsigned int n_claims, int64_t now)
{
	struct zevpn_vlan_hold state = {};
	bool still = false;

	if (n_claims == 1)
		state.holder = claims[0];
	if (n_claims <= 1)
		return state;

	for (unsigned int i = 0; before->holder && i < n_claims; i++)
		still |= claims[i] == before->holder;
	/* one that is gone leaves it to nobody, as long as there are several */
	if (!still)
		return state;
	if (before->shared && now - before->since >= ZEVPN_VLAN_SHARED_USEC)
		return state;

	state = *before;
	/* others that come and go do not begin the time anew */
	if (!state.shared) {
		state.shared = true;
		state.since = now;
	}
	return state;
}
