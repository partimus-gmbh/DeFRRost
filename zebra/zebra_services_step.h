// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * What this node is for the MAC of a set with a standby, and whether a backup can route
 * for it, without I/O.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_SERVICES_STEP_H
#define _ZEBRA_SERVICES_STEP_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What the election says of this node, in the order of who wins between two parts with one MAC */
enum zsvc_vrrp_state {
	ZSVC_VRRP_INITIALIZE,
	ZSVC_VRRP_BACKUP,
	ZSVC_VRRP_MASTER,
};

enum zsvc_goal {
	/* no frame to the MAC is routed here: it goes to the node that serves */
	ZSVC_GOAL_CLOSED,
	/* the gateway itself, with its addresses */
	ZSVC_GOAL_SERVING,
};

/* Whether the kernel's reverse path filter lets a packet in on a device without an address */
enum zsvc_rpf {
	ZSVC_RPF_PASSES,
	ZSVC_RPF_DROPS,
	/* nothing is known to drop, and something could not be read */
	ZSVC_RPF_UNKNOWN,
};

/* Why a backup does not route for the MAC, in the order they are looked at */
enum zsvc_why {
	ZSVC_WHY_NOTHING,
	/* the device is down by the operator, or in another VRF than the SVI */
	ZSVC_WHY_DEVICE,
	/* another bridge domain has the MAC on the same SVI, or bridge and VLAN */
	ZSVC_WHY_NOT_ALONE,
	ZSVC_WHY_RPF,
	ZSVC_WHY_RPF_UNKNOWN,
	/* another drop filter may stop the frames, or the filters are not read yet */
	ZSVC_WHY_OTHER_FILTER,
};

struct zsvc_standby_facts {
	/* it is up by the operator and in the SVI's VRF */
	bool device;
	/* no other bridge domain draws the frames of the same place */
	bool alone;
	/* the MAC has IPv4 addresses */
	bool ipv4;
	enum zsvc_rpf rpf;
	bool other_filter;
};

extern enum zsvc_why zsvc_standby_why(const struct zsvc_standby_facts *facts);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SERVICES_STEP_H */
