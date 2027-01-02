// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra VxLAN (EVPN) interface data structures and definitions
 * These are public definitions referenced by other files.
 * Copyright (C) 2021 Cumulus Networks, Inc.
 * Sharath Ramamurthy
 */

#ifndef _ZEBRA_VXLAN_IF_H
#define _ZEBRA_VXLAN_IF_H

#include <zebra.h>
#include <zebra/zebra_router.h>

#include "linklist.h"
#include "if.h"
#include "vlan.h"
#include "vxlan.h"

#include "lib/json.h"
#include "zebra/zebra_vrf.h"
#include "zebra/zserv.h"
#include "zebra/zebra_dplane.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_vxlan_if_update_ctx;
struct zevpn_l2_carrier;

extern void *zebra_vxlan_vni_alloc(void *p);
extern void zebra_vxlan_vni_free(void *arg);
extern struct hash *zebra_vxlan_vni_table_create(void);
extern void zebra_vxlan_vni_table_destroy(struct hash *vni_table);
extern int zebra_vxlan_if_vni_table_create(struct zebra_if *zif);
extern int zebra_vxlan_if_vni_table_destroy(struct zebra_if *zif);
/*
 * vnip, of the device or its table, has just come or got another VLAN. Who writes
 * one of them calls it: who asks for the devices of a VNI or a VLAN finds none else.
 * A map does it by itself (zebra_vxlan_if_vni_table_add_update()).
 */
extern void zebra_vxlan_if_vni_written(const struct zebra_if *zif,
				       const struct zebra_vxlan_vni *vnip);
/* The one VNI of a traditional device ends with it */
extern void zebra_vxlan_if_own_vni_end(const struct zebra_if *zif);
/*
 * The device's entry of the VNI. One that is leaving is found: what hangs on the VNI
 * ends with it. Whether the device carries the VNI is asked with !vnip->leaving, and
 * the walks below pass over a leaving one.
 */
extern struct zebra_vxlan_vni *
zebra_vxlan_if_vni_find(const struct zebra_if *zif, vni_t vni);
/*
 * Whether vni of the VXLAN device zif, a port of a VLAN-aware bridge, has
 * no access VLAN (zebra_evpn_vlan_unmapped() for the device itself). False
 * for a NULL zif, a device on no bridge or on one without VLAN filtering.
 */
extern bool zebra_vxlan_if_vlan_unmapped(const struct zebra_if *zif, vni_t vni);
/* The bridge that the last message of the device named, NULL for none or if zebra does not have it */
extern struct interface *zebra_vxlan_if_bridge(const struct zebra_if *zif);
/* Whether the kernel blocks the access VLAN of vni on zif's port. */
extern bool zebra_vxlan_if_vlan_blocked(const struct zebra_if *zif, vni_t vni);
extern vlanid_t zebra_vxlan_if_fdb_vid(const struct zebra_if *zif,
				       const struct zebra_vxlan_vni *vni);
extern struct zebra_vxlan_vni *
zebra_vxlan_if_vlanid_vni_find(struct zebra_if *zif, vlanid_t vni);
extern void zebra_vxlan_if_vni_iterate(struct zebra_if *zif,
				       int (*func)(struct zebra_if *zif,
						   struct zebra_vxlan_vni *,
						   void *),
				       void *arg);
extern void zebra_vxlan_if_vni_walk(struct zebra_if *zif,
				    int (*func)(struct zebra_if *zif,
						struct zebra_vxlan_vni *,
						void *),
				    void *arg);
extern vni_t zebra_vxlan_if_access_vlan_vni_find(struct zebra_if *zif,
						 struct interface *br_if);
extern int
zebra_vxlan_if_vni_mcast_group_add_update(struct interface *ifp, vni_t vni_id,
					  struct in_addr *mcast_group);
extern int zebra_vxlan_if_vni_mcast_group_del(struct interface *ifp,
					      vni_t vni_id,
					      struct in_addr *mcast_group);
extern int zebra_vxlan_if_vni_down(struct interface *ifp,
				   struct zebra_vxlan_vni *vni);
extern int zebra_vxlan_if_down(struct interface *ifp);
extern int zebra_vxlan_if_vni_up(struct interface *ifp,
				 struct zebra_vxlan_vni *vni);
extern int zebra_vxlan_if_up(struct interface *ifp);
/* The bridge of the VXLAN device ifp was made after it became its port: vni is bound to it. */
extern void zebra_vxlan_if_bridge_seen(struct interface *ifp, vni_t vni);
/*
 * The reference of zif on the access VLAN of its VNI vnip, for the instances
 * of the VNI: one that no longer uses the VLAN gives it back, one that does
 * takes it. Each is told as often as it happens, the VLAN counts the device
 * once. vnip stays in the device's VNIs, which are the kernel's.
 */
extern void zebra_vxlan_if_vlan_give(struct zebra_if *zif, struct zebra_vxlan_vni *vnip);
extern void zebra_vxlan_if_vlan_take(struct zebra_if *zif, struct zebra_vxlan_vni *vnip);
extern int zebra_vxlan_if_del(struct interface *ifp);
extern int zebra_vxlan_if_vni_table_add_update(struct interface *ifp,
					       struct hash *vni_table);
extern int zebra_vxlan_if_vni_update(struct interface *ifp,
				     struct zebra_vxlan_vni *vni,
				     uint16_t chgflags);
extern int zebra_vxlan_if_update(struct interface *ifp,
				 struct zebra_vxlan_if_update_ctx *ctx);
extern int zebra_vxlan_if_add(struct interface *ifp);
/*
 * Device ifp no longer carries vni, or it is freed (freed, every VNI):
 * the L2 instances bound to it end. A device left alone with a VNI then
 * binds it, except where the caller looks for it itself (not freed).
 */
extern void zevpn_device_end(struct interface *ifp, vni_t vni, bool freed);

/*
 * The device of a VNI. An EVPN object of a VNI (an L2VNI's zevpn, an
 * L3VNI) is bound to a VXLAN device only while that device alone carries
 * the VNI, whatever bridge, VLAN or state the devices have. While two or
 * more carry it, the object has no device: it is down as if its device
 * were gone, and shown as ambiguous with the devices' names. When one
 * device is left, it binds the object as a device added then does. No
 * device is preferred over another: every lookup of an object through a
 * device asks for the object's device.
 *
 * zebra_vxlan_vni_carriers(): the VXLAN devices that carry vni, but
 * except (a device that is going, or NULL): how many, and the first two
 * with their VNI entries. No device carries the VNI zero, the kernel's ID
 * of a traditional device made without a VNI. zebra_vxlan_vni_carriers_walk()
 * visits every one of them.
 *
 * zebra_vxlan_vni_device(): the one device that carries vni (but except),
 * NULL if none or several do, or if the one has its link in another
 * namespace than the EVPN instance's: such a device counts as a carrier
 * but binds nothing.
 */
struct zebra_vni_carriers {
	unsigned int count;
	struct interface *ifp[2];
	struct zebra_vxlan_vni *vnip[2];
};

extern void zebra_vxlan_vni_carriers(vni_t vni, const struct interface *except,
				     struct zebra_vni_carriers *c);
/* func for each device that carries vni, but except */
extern void zebra_vxlan_vni_carriers_walk(vni_t vni, const struct interface *except,
					  void (*func)(struct interface *ifp,
						       struct zebra_vxlan_vni *vnip, void *arg),
					  void *arg);
/* The same for the VNIs that have the VLAN, on any bridge, the lowest VNI first */
extern void zebra_vxlan_vlan_carriers_walk(vlanid_t vlan,
					   int (*func)(struct zebra_if *zif,
						       struct zebra_vxlan_vni *vnip, void *arg),
					   void *arg);
extern struct interface *zebra_vxlan_vni_device(vni_t vni, const struct interface *except);
/* The same for all VNIs at once, by one walk over the devices, in the order of the VNIs (darr) */
extern struct zevpn_l2_carrier *zebra_vxlan_carriers_all(void);
/* c, a VNI, is carried by ifp alone */
extern void zebra_vxlan_carrier_set(struct zevpn_l2_carrier *c, const struct interface *ifp);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_VXLAN_IF_H */
