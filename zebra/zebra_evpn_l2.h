// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The owner of zebra's L2 instances (struct zebra_evpn), one per bridge
 * domain's VNI. It alone makes and frees them, at three runs: with the pass
 * after a commit or a change of the EVPN VRF, in front of a full read, and
 * for one VNI where a device takes it or loses it. Which instance ends and
 * which starts is what the plan says (zebra_evpn_inst.h), from the applied
 * inventory, the devices and the EVPN VRF. The end of a device ends the
 * instance bound to it before the device's facts go.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _ZEBRA_EVPN_L2_H
#define _ZEBRA_EVPN_L2_H

#include "zebra/zebra_evpn_inst.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct zebra_evpn;
struct zebra_vrf;

/* Every instance, in the order of the VNIs; func may end the one it is given. */
extern void zevpn_l2_walk(void (*func)(struct zebra_evpn *zevpn, void *arg), void *arg);
/* The first instance in that order that match says yes to, NULL: none. The rest is not visited. */
extern struct zebra_evpn *zevpn_l2_find(bool (*match)(struct zebra_evpn *zevpn, void *arg),
					void *arg);

/*
 * The run of a pass, in two parts around the ends of the L3 instances and
 * the change of the EVPN VRF. The plan is made once, before anything of the
 * change is applied. held, asked: the EVPN VRF selected and the one the
 * declaration asks for, NULL for none.
 */
extern void zevpn_l2_pass_plan(struct zevpn_l2_plan *plan, struct zebra_vrf *held,
			       struct zebra_vrf *asked);
extern void zevpn_l2_pass_ends(const struct zevpn_l2_plan *plan);
/*
 * Each start is on its VXLAN device and marked (zevpn_due()). Without apply none
 * starts: the instances of a new EVPN VRF are made by its full read. The plan
 * ends.
 */
extern void zevpn_l2_pass_starts(struct zevpn_l2_plan *plan, bool apply);

/*
 * The run in front of a full read, with the EVPN VRF that is selected.
 * carriers: zebra_vxlan_carriers_all().
 */
extern void zevpn_l2_run_all(const struct zevpn_l2_carrier *carriers);

/*
 * The run for one VNI that a device took or lost, with the EVPN VRF that is
 * selected. gone: a device that is going and still has the VNI, which does
 * not count. True if an instance ended or started.
 */
extern bool zevpn_l2_run_vni(vni_t vni, const struct interface *gone);

/*
 * The instances on device ifp end, that of vni alone unless it is 0. uninstall:
 * the hosts and the VTEPs go from the kernel too.
 */
extern void zevpn_l2_device_end(const struct interface *ifp, vni_t vni, bool uninstall);

/*
 * The look at an instance: where it stands now, by what zebra has of the
 * interfaces (zevpn_stand_now()), and everything that follows from that being
 * another place: the end at bgpd, the hosts of the place it leaves, the binding,
 * the rows, the pair of its endpoint, its tenant, what bgpd is told and what is
 * read from the kernel. It knows no event, a second one in a row does nothing.
 * asked: bgpd wants to be told again.
 */
extern void zevpn_l2_look(struct zebra_evpn *zevpn, bool asked);

/*
 * The bridge or the SVI ifp of the instance is about to end: its hosts there end
 * and the instance has no such device until the look. Its VXLAN device is another
 * matter, the instance ends with that (zevpn_l2_device_end()).
 */
extern void zevpn_l2_let_go(struct zebra_evpn *zevpn, const struct interface *ifp);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_L2_H */
