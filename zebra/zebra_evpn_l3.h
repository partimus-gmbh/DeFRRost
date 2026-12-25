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

struct interface;
struct vrf;
struct zebra_l3vni;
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
	/* the run is about this VRF alone, NULL: about every instance */
	const struct vrf *vrf;
};

/*
 * held, asked: the EVPN VRF selected and the one the declaration asks for, NULL
 * for none. vrf: a VRF that came up or goes down while nothing else changed, the
 * run is over the instance that has it and the one whose entry names it. No other
 * can differ from what the run before left. NULL: over all.
 */
extern void zevpn_l3_run_plan(struct zevpn_l3_run *run, struct zebra_vrf *held,
			      struct zebra_vrf *asked, const struct vrf *vrf);
extern void zevpn_l3_run_ends(struct zevpn_l3_run *run);
/*
 * The set takes the entries' values too, also where the plan has no action; run ends.
 * It marks and does not look: the caller has zevpn_look_due() behind all that the event
 * changes, so an instance does not stand on half of it in between.
 */
extern void zevpn_l3_run_starts(struct zevpn_l3_run *run);

/*
 * The one place that says where an instance stands. zevpn_l3_look() gathers the
 * facts (zebra_evpn_place.h), writes the binding and the reason, has the rows
 * and the references of the instance follow and tells bgpd what differs from
 * what that was told. It asks nobody what has happened and does nothing if
 * nothing differs. asked: bgpd is told in any case. Nobody else calls it than
 * zevpn_look_due(), a tenant's loss and a request for one tenant.
 */
extern void zevpn_l3_look(struct zebra_l3vni *zl3vni, bool asked);
/*
 * The interface ends and the instance stands on it. Its rows are looked at under
 * the interface's index of now, then the binding names it no more. bgpd is told
 * nothing: zevpn_interface_ends() marks the instance.
 */
extern void zevpn_l3_let_go(struct zebra_l3vni *zl3vni, const struct interface *ifp);

/*
 * What next hops take from the instance, beside what it offered them last: the
 * routes that a difference concerns are looked at. tenant is its VRF, or the
 * one it had where that was taken from it.
 */
extern void zevpn_l3_offer(struct zebra_l3vni *zl3vni, vrf_id_t tenant);

/* zebra ends: every instance goes, without a message */
extern void zevpn_l3_terminate(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_L3_H */
