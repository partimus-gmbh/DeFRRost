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

/* The device's local address as the source, or why not */
static enum nexthop_tunnel_src_status dvni_src_status(int local_family, int remote_family)
{
	if (local_family == AF_UNSPEC)
		return NEXTHOP_TUNNEL_SRC_NO_LOCAL_ADDRESS;
	if (local_family != remote_family)
		return NEXTHOP_TUNNEL_SRC_FAMILY_MISMATCH;
	return NEXTHOP_TUNNEL_SRC_SET;
}

static struct dvni_src_outcome dvni_src_active(enum dvni_device device, int local_family,
					       int remote_family)
{
	struct dvni_src_outcome outcome = {
		.device = device,
		.active = true,
		.status = dvni_src_status(local_family, remote_family),
	};

	return outcome;
}

struct dvni_src_outcome dvni_src_decide(const struct dvni_src_facts *facts)
{
	const struct {
		const struct dvni_src_candidate *candidate;
		enum dvni_device device;
	} search[] = {
		{ &facts->vrf_l3vni, DVNI_DEVICE_VRF_L3VNI },
		{ &facts->label_l3vni, DVNI_DEVICE_LABEL_L3VNI },
		{ &facts->named_vrf_l3vni, DVNI_DEVICE_NAMED_VRF_L3VNI },
	};

	for (size_t i = 0; i < array_size(search); i++)
		if (search[i].candidate->offered)
			return dvni_src_active(search[i].device, search[i].candidate->local_family,
					       facts->remote_family);

	if (facts->vrf_has_l3vni || facts->svd_devices == 0)
		return dvni_src_inactive(NEXTHOP_TUNNEL_SRC_NO_DEVICE);
	if (facts->svd_devices > 1)
		return dvni_src_inactive(NEXTHOP_TUNNEL_SRC_AMBIGUOUS_DEVICE);
	return dvni_src_active(DVNI_DEVICE_SOLE_SVD, facts->sole_local_family,
			       facts->remote_family);
}

void dvni_src_apply(struct nexthop *nexthop, const struct dvni_src_outcome *outcome,
		    const struct dvni_src_device *device)
{
	memset(&nexthop->tunnel_src, 0, sizeof(nexthop->tunnel_src));
	nexthop->tunnel_src_status = outcome->status;

	if (!outcome->active || !device) {
		/*
		 * No device: the nexthop goes back to the VRF its owner named and
		 * names no interface, neither one an earlier resolution chose nor
		 * the owner's SVI, which a downstream VNI nexthop never leaves
		 * through. A nexthop tied to an interface is made active again by
		 * that interface's events; this one waits for the decision.
		 */
		nexthop->ifindex = 0;
		nexthop->vrf_id = nexthop->named_vrf_id;
		return;
	}

	nexthop->ifindex = device->ifindex;
	nexthop->vrf_id = device->vrf_id;
	if (outcome->status == NEXTHOP_TUNNEL_SRC_SET)
		nexthop->tunnel_src = device->source;
}
