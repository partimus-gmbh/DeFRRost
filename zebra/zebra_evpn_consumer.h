// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * A tenant with an entry in a domain and no L3VNI there: a consumer. bgpd
 * imports EVPN routes for it, and all of them have a downstream VNI: they leave
 * by a single VXLAN device, which takes any VNI. A consumer has one such device
 * at most, whatever the routes say, and the neighbors that its next hops need
 * are on it.
 *
 * Which device that is and what a change of it asks for is computed here without
 * I/O from what is there now. zebra_evpn_consumer_wire.c gathers that and does it.
 */

#ifndef _ZEBRA_EVPN_CONSUMER_H
#define _ZEBRA_EVPN_CONSUMER_H

#include <zebra.h>

#include "lib/vrf.h"
#include "zebra/zebra_evpn_place.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A single VXLAN device of the node */
struct zevpn_consumer_device {
	struct zevpn_if_id id;
	vrf_id_t vrf_id;
	bool up;
	bool link_other_ns;
	enum zevpn_fact source_fact;
	struct ipaddr source;
	enum zevpn_fact udp_port_fact;
	uint16_t udp_port;
	struct ethaddr mac;
};

struct zevpn_consumer_facts {
	bool evpn;
	bool transport;
	/* the tenant's Linux VRF, VRF_UNKNOWN: it is not there */
	vrf_id_t vrf_id;
	/* source none: it has none, and the only device of the node will do */
	struct zevpn_inst_endpoint endpoint;
	/* all single VXLAN devices, in any order */
	const struct zevpn_consumer_device *devices;
	unsigned int n_devices;
};

/* What a consumer stands on. Without ZEVPN_PLACE_UP it has no device. */
struct zevpn_consumer_stand {
	enum zevpn_word word;
	vrf_id_t vrf_id;
	struct zevpn_if_id device;
	vrf_id_t device_vrf;
	struct ipaddr source;
	struct ethaddr mac;
};

extern struct zevpn_consumer_stand zevpn_consumer_decide(const struct zevpn_consumer_facts *facts);

/*
 * What follows from a change, in this order. A device is another one in another
 * life too: its neighbors went with the one before, and no route tells.
 *
 * Only what is before and what is now are compared. A neighbor that the kernel
 * dropped in between, on a device that is again as it was, is no matter of this:
 * the kernel tells of it, and the row's owner writes it (zneigh_row_heard()).
 */
struct zevpn_consumer_moves {
	/* the next hops give back their neighbors on the device of before */
	bool release;
	/* they end: they were those of the VRF's number of before */
	bool forget;
	/* the next hops have their neighbors on the device of now */
	bool hold;
	/* the neighbors are written, the kernel dropped them with the device's MAC */
	bool write;
	/* the routes of the tenant are looked at, by the number of before and of now */
	bool look;
	/* the next hops of now come from the RIB */
	bool settle;
};

extern struct zevpn_consumer_moves zevpn_consumer_moves(const struct zevpn_consumer_stand *held,
							const struct zevpn_consumer_stand *now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_CONSUMER_H */
