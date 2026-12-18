// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The VXLAN device and the tunnel source of a downstream VNI nexthop.
 *
 * A downstream VNI nexthop is sent with its route's VNI straight out of a
 * single VXLAN device (SVD). zebra looks for that device first in the
 * route's own VRF, the route's VNI and the VRF the route was leaked from,
 * and keeps a device the nexthop already has (zebra_nhg.c). What follows
 * from that search is decided here, without I/O:
 *
 * - A device was found: it is used.
 * - None was found and the route's VRF has an L3VNI: none is used. That
 *   VRF's L3VNI decides how it sends, and it has no SVD.
 * - None was found and the route's VRF has no L3VNI: the node's only
 *   operative SVD is used. With none, or with several, none is: the
 *   nexthop is inactive rather than sent through a guessed device.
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
	/* the device the search found */
	DVNI_DEVICE_FOUND,
	/* the node's only operative SVD */
	DVNI_DEVICE_SOLE_SVD,
};

/* What the decision depends on */
struct dvni_src_facts {
	/* the search found a device */
	bool device_found;
	/* the route's VRF has an L3VNI */
	bool vrf_has_l3vni;
	/* the operative SVDs of the node */
	unsigned int svd_devices;
	/*
	 * the family of the local address of the device that would be used
	 * (the one found, else the only SVD): AF_UNSPEC without one
	 */
	int local_family;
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

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_DVNI_SRC_H */
