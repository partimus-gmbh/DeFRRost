// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra's L3 instances, one per L3VNI the applied declaration has: the set
 * that owns them. It alone makes, binds, unbinds and frees an instance.
 *
 * An instance is live while it is bound to its tenant's VRF, else held. A
 * held one is empty and silent: no VRF, no member, no router MAC, no next
 * hop, and no message to bgpd. Which one is what the plan says
 * (zebra_evpn_inst.h), from the applied inventory, the VRFs and the EVPN
 * VRF. A device or an SVI never makes or frees one: it changes what a live
 * instance reaches.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_L3_H
#define _ZEBRA_EVPN_L3_H

#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

struct vrf;
struct zebra_vrf;

/*
 * The VRF of the name, if EVPN may use it: active, known to zebra, and
 * found by its id. Of two VRFs with one id the index gives one, and every
 * reader by id finds that one: the other is of no use. Else NULL.
 */
extern struct vrf *zevpn_vrf_usable(const char *name);

/*
 * One run over the set. The plan is made once, before anything of the
 * change it belongs to is applied; the ends (every loss, then every
 * retire) and the starts (every make, then every gain) are applied apart,
 * so that the L2 instances' ends can stand between them.
 */
struct zevpn_l3_run {
	struct zevpn_l3_plan plan;
};

/* held, asked: the EVPN VRF selected and the one the declaration asks for, NULL for none */
extern void zevpn_l3_run_plan(struct zevpn_l3_run *run, struct zebra_vrf *held,
			      struct zebra_vrf *asked);
extern void zevpn_l3_run_ends(struct zevpn_l3_run *run);
/* the set takes the entries' values too, also where the plan has no action; run ends */
extern void zevpn_l3_run_starts(struct zevpn_l3_run *run);

/*
 * The full read's part: every instance whose VNI has one device zebra may
 * use is mapped to it, and announced if it is up. carriers:
 * zebra_vxlan_carriers_all().
 */
extern void zevpn_l3_replay(const struct zevpn_l2_carrier *carriers);

/* zebra ends: every instance goes, without a message */
extern void zevpn_l3_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_L3_H */
