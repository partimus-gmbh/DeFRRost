// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device and the tunnel source of a downstream VNI nexthop, see
 * zebra_dvni_src.h.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#include <zebra.h>

#include "zebra/zebra_dvni_src.h"

static struct dvni_src_outcome dvni_src_inactive(enum nexthop_tunnel_src_status status)
{
	struct dvni_src_outcome outcome = {
		.device = DVNI_DEVICE_NONE,
		.active = false,
		.status = status,
	};

	return outcome;
}

struct dvni_src_outcome dvni_src_decide(const struct dvni_src_facts *facts)
{
	struct dvni_src_outcome outcome = {
		.device = DVNI_DEVICE_FOUND,
		.active = true,
	};

	if (!facts->device_found) {
		if (facts->vrf_has_l3vni || facts->svd_devices == 0)
			return dvni_src_inactive(NEXTHOP_TUNNEL_SRC_NO_DEVICE);
		if (facts->svd_devices > 1)
			return dvni_src_inactive(NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE);
		outcome.device = DVNI_DEVICE_SOLE_SVD;
	}

	if (facts->local_family == AF_UNSPEC)
		outcome.status = NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS;
	else if (facts->local_family != facts->remote_family)
		outcome.status = NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH;
	else
		outcome.status = NEXTHOP_TUNNEL_SRC_SET;

	return outcome;
}
