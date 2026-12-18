// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device and the tunnel source of a downstream VNI nexthop.
 *
 * A downstream VNI nexthop is sent with its route's VNI straight out of a
 * single VXLAN device (SVD). Which device, and with which tunnel source, is
 * decided here without I/O, from what is true when the nexthop is resolved
 * (zebra_nhg.c gathers it; nothing an earlier resolution chose is a fact):
 *
 * - The SVD of the L3VNI of the route's VRF, if that L3VNI works.
 * - Else the SVD of the L3VNI whose VNI is the route's, if this node has it.
 * - Else the SVD of the L3VNI of the VRF the route's owner named for the
 *   nexthop (the instance it was leaked from), if that L3VNI is not the
 *   route's VNI.
 * - Else, in a VRF without an L3VNI, the node's only operative SVD. With
 *   none, or with several, none: the nexthop is inactive rather than sent
 *   through a guessed device. A VRF with an L3VNI has no such fallback.
 * - The device's local address is the tunnel source when it is of the
 *   remote VTEP's family. Without a local address, or with one of the
 *   other family, the nexthop is sent without a tunnel source (the kernel
 *   chooses one) and the status tells why.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_DVNI_SRC_H
#define _ZEBRA_DVNI_SRC_H

#include "lib/nexthop.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The device a downstream VNI nexthop leaves through */
enum dvni_device {
	/* none: the nexthop is inactive */
	DVNI_DEVICE_NONE,
	/* the SVD of the L3VNI of the route's VRF */
	DVNI_DEVICE_VRF_L3VNI,
	/* the SVD of the L3VNI whose VNI is the route's */
	DVNI_DEVICE_LABEL_L3VNI,
	/* the SVD of the L3VNI of the VRF named for the nexthop */
	DVNI_DEVICE_NAMED_VRF_L3VNI,
	/* the node's only operative SVD */
	DVNI_DEVICE_SOLE_SVD,
};

/* A device one rule of the search offers */
struct dvni_src_candidate {
	/* the rule offers a device */
	bool offered;
	/* the family of that device's local address, AF_UNSPEC without one */
	int local_family;
};

/* What the decision depends on, all of it as it is now */
struct dvni_src_facts {
	/* the route's VRF has a working SVD-backed L3VNI */
	struct dvni_src_candidate vrf_l3vni;
	/* the route's VNI is a working SVD-backed L3VNI of this node */
	struct dvni_src_candidate label_l3vni;
	/*
	 * the VRF named for the nexthop is not the route's and has a working
	 * SVD-backed L3VNI that is not the route's VNI
	 */
	struct dvni_src_candidate named_vrf_l3vni;
	/* the route's VRF has an L3VNI (configured, working or not) */
	bool vrf_has_l3vni;
	/*
	 * the operative SVDs of the node whose underlay is the EVPN VRF; may
	 * be left 0 where no rule asks for it (a device offered, or an L3VNI)
	 */
	unsigned int svd_devices;
	/* the family of the local address of the only such SVD, if one */
	int sole_local_family;
	/* the family of the remote VTEP address, AF_UNSPEC if it has none */
	int remote_family;
};

struct dvni_src_outcome {
	enum dvni_device device;
	bool active;
	/* NEXTHOP_TUNNEL_SRC_SET: the device's local address is the source */
	enum nexthop_tunnel_src_status status;
};

extern struct dvni_src_outcome dvni_src_decide(const struct dvni_src_facts *facts);

/* The device of an active outcome, as the caller found it */
struct dvni_src_device {
	ifindex_t ifindex;
	vrf_id_t vrf_id;
	/* the device's local address, IPADDR_NONE without one */
	struct ipaddr source;
};

/*
 * Write an outcome onto its nexthop: the only writer of what the decision
 * decides. Active: the device (its ifindex and VRF) and, with the status
 * NEXTHOP_TUNNEL_SRC_SET, its local address as the tunnel source.
 * Inactive (device NULL): no field names a device, no interface, the VRF
 * the owner named (named_vrf_id), no source. Nothing an earlier resolution
 * wrote survives either way.
 */
extern void dvni_src_apply(struct nexthop *nexthop, const struct dvni_src_outcome *outcome,
			   const struct dvni_src_device *device);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_DVNI_SRC_H */
