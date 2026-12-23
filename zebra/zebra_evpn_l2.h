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
 * Each start is announced and its hosts are read, unless a full read is still
 * to begin that does it (zebra_evpn_full_read_ahead()). Without apply none
 * starts: the instances of a new EVPN VRF are made by its full read. The plan
 * ends.
 */
extern void zevpn_l2_pass_starts(struct zevpn_l2_plan *plan, bool apply);

/*
 * The run in front of a full read, with the EVPN VRF that is selected: its
 * starts are announced by the read. carriers: zebra_vxlan_carriers_all().
 */
extern void zevpn_l2_run_all(const struct zevpn_l2_carrier *carriers);
/* The full read's part: every instance announced, with its hosts and IRB routes. */
extern void zevpn_l2_replay(void);

/*
 * The run for one VNI that a device took or lost, with the EVPN VRF that is
 * selected. gone: a device that is going and still has the VNI, which does
 * not count. True if an instance ended or started, a start is announced and
 * read.
 */
extern bool zevpn_l2_run_vni(vni_t vni, const struct interface *gone);

/*
 * Device ifp no longer carries vni, or it is freed (freed, every VNI): the
 * instances bound to it end. At the free the kernel is asked for nothing.
 */
extern void zevpn_l2_device_end(const struct interface *ifp, vni_t vni, bool freed);

/*
 * bgpd is told that the VNI is gone, the instance is off its SVI (its L3VNI
 * and its subnets), its neighbors, MACs and remote VTEPs are flushed, the
 * hosts and the VTEPs uninstalled from the kernel where the caller says so.
 * It stays, a new bridge or VLAN announces it again.
 */
extern void zevpn_l2_withdraw(struct zebra_evpn *zevpn, bool uninstall_hosts, bool uninstall_vteps);

/* The instance lets go of its SVI, VLAN, device, bridge and group, and is freed. */
extern void zebra_evpn_vxlan_del(struct zebra_evpn *zevpn);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_EVPN_L2_H */
