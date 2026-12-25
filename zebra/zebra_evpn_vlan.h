// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Which instance of EVPN has a VLAN of a bridge, without I/O.
 *
 * The kernel mixes the frames of two VNIs whose devices are on one VLAN, so of
 * each kind, L2 and L3, one instance alone has the VLAN. Each instance that the
 * kernel passes frames to there claims it. One that had it alone goes on for a
 * while when others come, as a VLAN often moves in two messages. After that,
 * and of several that come together, none has it.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_VLAN_H
#define _ZEBRA_EVPN_VLAN_H

#include <zebra.h>

#include "lib/vxlan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* How long the holder goes on beside others, in microseconds */
#define ZEVPN_VLAN_SHARED_USEC (10 * INT64_C(1000000))

/* Of one kind on one VLAN */
struct zevpn_vlan_state {
	/* 0: none. A number and no pointer: one that is made again is the same holder */
	vni_t holder;
	/* the holder is not alone, since then (monotime()) */
	bool shared;
	int64_t since;
};

/* What it is with these claims, in any order and each once, at the time now */
extern struct zevpn_vlan_state zevpn_vlan_step(const struct zevpn_vlan_state *before,
					       const vni_t *claims, unsigned int n_claims,
					       int64_t now);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_VLAN_H */
