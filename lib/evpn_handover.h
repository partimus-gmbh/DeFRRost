// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

/*
 * What a node of a single-active Ethernet segment says about itself in one
 * bridge domain, by the extended communities of its Ethernet A-D per EVI route.
 */

#ifndef _FRR_EVPN_HANDOVER_H
#define _FRR_EVPN_HANDOVER_H

#ifdef __cplusplus
extern "C" {
#endif

/* The Control Flags of the EVPN Layer 2 Attributes (RFC 8214 section 3.1). */
#define EVPN_L2_ATTR_FLAG_BACKUP       0x0001
#define EVPN_L2_ATTR_FLAG_PRIMARY      0x0002
#define EVPN_L2_ATTR_FLAG_CONTROL_WORD 0x0004

/* How many of these communities the route has. */
enum evpn_ho_l2 {
	EVPN_HO_L2_NONE,
	/* one, or the same one again */
	EVPN_HO_L2_ONE,
	/* they differ, so none of them counts */
	EVPN_HO_L2_SEVERAL,
};

struct evpn_ho_said {
	enum evpn_ho_l2 l2;
	/* "I forward here" and "I am the backup", both false unless l2 is one */
	bool p;
	bool b;
};

/* values: the extended communities as they came, 8 octets each. A last one that is cut is no one. */
extern struct evpn_ho_said evpn_ho_said_decode(const uint8_t *values, size_t octets);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_EVPN_HANDOVER_H */
