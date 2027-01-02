// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * An instance on devices that a test gives it: without a tenant, or without the
 * messages from which zebra finds them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_EVPN_L3_PLACE_H
#define _TEST_EVPN_L3_PLACE_H

#include <zebra.h>

#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_adapter_dev.h"
#include "zebra/zebra_l2.h"
#include "zebra/zebra_evpn.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_evpn_mh.h"
#include "zebra/zebra_evpn_neigh.h"
#include "zebra/zebra_evpn_neigh_wire.h"
#include "zebra/zebra_vxlan_private.h"

static inline struct zevpn_if_id if_now(const struct interface *ifp)
{
	return (struct zevpn_if_id){
		.ifindex = ifp ? ifp->ifindex : 0,
		.incarnation = ifp ? zevpn_dev_live_incarnation(ifp->ifindex) : 0,
	};
}

/* The place names the same devices as the interfaces */
static inline void place_named(struct zevpn_devices *to)
{
	to->at.place.vxlan = if_now(to->vxlan);
	to->at.place.bridge = if_now(to->bridge);
	to->at.place.svi = if_now(to->svi);
	to->at.place.macvlan = to->macvlan ? to->macvlan->ifindex : 0;
}

/* The VXLAN device with its bridge, and what this has for the VNI */
static inline struct zevpn_devices devices_of(struct interface *vxlan, vni_t vni)
{
	const struct zebra_if *zif = vxlan ? vxlan->info : NULL;
	const struct zebra_vxlan_vni *vnip = zif ? zebra_vxlan_if_vni_find(zif, vni) : NULL;
	struct interface *bridge = zif ? zif->brslave_info.br_if : NULL;
	struct zevpn_devices to = { .vxlan = vxlan };

	if (!bridge || !bridge->info)
		return to;
	to.bridge = bridge;
	to.at.place.filters = IS_ZEBRA_IF_BRIDGE_VLAN_AWARE((const struct zebra_if *)bridge->info);
	to.at.place.vlan = vnip ? vnip->access_vlan : 0;
	to.svi = zvni_map_to_svi(to.at.place.vlan, bridge);
	return to;
}

static inline vni_t binding_vni_of(const struct zevpn_binding *b)
{
	return b->kind == ZEVPN_INST_L2 ? b->inst.l2->vni : b->inst.l3->vni;
}

/*
 * It claims the VLAN of these devices, or the bridge without filtering, and has it if
 * nobody else of its kind does: as a round of zebra would leave it, without the round.
 */
static inline void place_claimed(const struct zevpn_binding *b, struct zevpn_devices *to)
{
	struct zevpn_vlan *was = b->claims, *vlan = NULL;
	const struct zevpn_binding *other = NULL;

	if (to->vxlan && to->bridge && to->bridge->info && zevpn_vlan_at(to->bridge, 0)) {
		if (!to->at.place.filters)
			vlan = zevpn_vlan_at(to->bridge, 0);
		else if (to->at.place.vlan)
			vlan = &zebra_evpn_acc_vl_get(to->at.place.vlan, to->bridge)->place;
	}
	if (was != vlan) {
		zevpn_vlan_claim((struct zevpn_binding *)b, vlan);
		if (was && was->kinds[b->kind].state.holder == binding_vni_of(b)) {
			was->kinds[b->kind].state.holder = 0;
			other = zevpn_vlan_first(was, b->kind);
			if (other && !zevpn_vlan_next(other))
				was->kinds[b->kind].state.holder = binding_vni_of(other);
		}
	}
	if (vlan && !vlan->kinds[b->kind].state.holder)
		vlan->kinds[b->kind].state.holder = binding_vni_of(b);
	to->at.place.has = vlan && !zevpn_vlan_taken(b);
}

static inline struct zevpn_devices l3_devices(const struct zebra_l3vni *zl3vni)
{
	const struct zevpn_binding *b = zl3vni->binding;

	return (struct zevpn_devices){
		.at = b->held,
		.vxlan = b->vxlan_if,
		.bridge = b->bridge_if,
		.svi = b->svi_if,
		.macvlan = b->mac_vlan_if,
	};
}

/* It has this VXLAN device and the bridge of that, and its rows are looked at there and where it was */
static inline void l3_on_vxlan(struct zebra_l3vni *zl3vni, struct interface *vxlan)
{
	const struct zevpn_binding *b = zl3vni->binding;
	struct zevpn_devices to = devices_of(vxlan, zl3vni->vni);
	const struct interface *before = b->vxlan_if;

	to.svi = b->svi_if;
	to.macvlan = b->mac_vlan_if;
	if (before)
		zfdb_dev_kick_instance(b, before);
	place_claimed(b, &to);
	place_named(&to);
	to.at.place.word = b->held.place.word;
	zevpn_bind(b, &to, before != vxlan);
	zevpn_ep_look(b);
	if (vxlan) {
		zfdb_dev_kick_instance(b, vxlan);
		zfdb_look_ask();
	}
}

/* It has this SVI and is up on it, or has none and is down */
static inline void l3_on_svi(struct zebra_l3vni *zl3vni, struct interface *svi)
{
	struct zevpn_devices to = l3_devices(zl3vni);

	to.svi = svi;
	to.at.place.svi = if_now(svi);
	to.at.place.word = svi ? ZEVPN_PLACE_UP : ZEVPN_PLACE_NO_SVI;
	zevpn_bind(zl3vni->binding, &to, false);
}

/* An L2 instance has these devices and serves there, as its look would leave it */
static inline void l2_on(struct zebra_evpn *zevpn, struct zevpn_devices *to)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct interface *before = b->vxlan_if;
	const struct zevpn_place held = *zevpn_place_of(b);
	struct zebra_neigh *n;

	if (before)
		zfdb_dev_kick_instance(b, before);
	zneigh_kick_instance(b);
	place_claimed(b, to);
	place_named(to);
	to->at.place.svi_up = to->svi != NULL;
	to->at.place.word = !to->vxlan	  ? ZEVPN_PLACE_NO_VXLAN_DEVICE
			    : !to->bridge ? ZEVPN_PLACE_NO_BRIDGE
			    : to->at.place.filters && !to->at.place.vlan ? ZEVPN_PLACE_NO_VLAN
									 : ZEVPN_PLACE_UP;
	zevpn_word_set(b, to->at.place.word);
	zevpn_bind(b, to, false);
	if (zevpn_place_of(b)->word == ZEVPN_PLACE_UP)
		zebra_evpn_acc_bd_follow(zevpn, to->bridge, to->at.place.vlan);
	else
		zebra_evpn_acc_bd_follow(zevpn, NULL, 0);
	zevpn_ep_look(b);
	if (to->vxlan)
		zfdb_dev_kick_instance(b, to->vxlan);
	zneigh_kick_instance(b);
	frr_each (zebra_neigh_db, zevpn->neigh_table, n)
		zebra_evpn_neigh_remote_settle(n, to->at.place.svi_up);
	if (zevpn_l2_moves(&held, zevpn_place_of(b)).leftovers)
		zfdb_look_ask();
}

/* It is on this SVI, or on none */
static inline void l2_on_svi(struct zebra_evpn *zevpn, struct interface *svi)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct zevpn_devices to = { .vxlan = b->vxlan_if,
				    .bridge = b->bridge_if,
				    .at.place.filters = b->held.place.filters,
				    .at.place.vlan = b->held.place.vlan,
				    .svi = svi };

	l2_on(zevpn, &to);
	zevpn->vrf_id = zebra_evpn_svi_vrf_id(zevpn);
}

/* It is at another VLAN of its bridge, on the SVI of that */
static inline void l2_on_vlan(struct zebra_evpn *zevpn, vlanid_t vlan)
{
	const struct zevpn_binding *b = zevpn->binding;
	struct zevpn_devices to = { .vxlan = b->vxlan_if,
				    .bridge = b->bridge_if,
				    .at.place.filters = b->held.place.filters,
				    .at.place.vlan = vlan,
				    .svi = zvni_map_to_svi(vlan, b->bridge_if) };

	l2_on(zevpn, &to);
}

/* It is where its VXLAN device is now, NULL: nowhere */
static inline void l2_on_vxlan(struct zebra_evpn *zevpn, struct interface *vxlan)
{
	struct zevpn_devices to = devices_of(vxlan, zevpn->vni);

	l2_on(zevpn, &to);
}

static inline void instance_follows(const struct zevpn_binding *b, const struct interface *vxlan)
{
	if (b->kind == ZEVPN_INST_L2)
		l2_on_vxlan(b->inst.l2, b->vxlan_if);
	else
		l3_on_vxlan(b->inst.l3, b->vxlan_if);
}

/* The VXLAN device has another bridge or another VLAN, or its bridge filters or does not: who is on it follows */
static inline void device_moved(const struct interface *vxlan)
{
	zevpn_bindings_walk(vxlan, instance_follows);
}

/* It goes from its devices and is freed, without a word to bgpd */
static inline void l2_freed(struct zebra_evpn *zevpn)
{
	l2_on_vxlan(zevpn, NULL);
	zebra_evpn_del(zevpn);
}

/* What zebra does behind a message about the device, once its handlers are through */
static inline void device_looked_at(const struct interface *ifp)
{
	zevpn_touched(ifp->ifindex);
	zevpn_look_due();
}

/*
 * zebra's handlers of a device run inside of a message about it, in front of
 * and behind which zebra marks who stands on the device, and then it looks. So
 * do those that a test calls by hand.
 */
#define HANDLED(ifp, handler)                                                                     \
	do {                                                                                      \
		const ifindex_t handled = (ifp)->ifindex;                                         \
                                                                                                  \
		zevpn_touched(handled);                                                           \
		handler;                                                                          \
		zevpn_touched(handled);                                                           \
		zevpn_look_due();                                                                 \
	} while (0)
#define zebra_vxlan_if_add(ifp)	  HANDLED(ifp, (zebra_vxlan_if_add)(ifp))
#define zebra_vxlan_if_del(ifp)	  HANDLED(ifp, (zebra_vxlan_if_del)(ifp))
#define zebra_l2_vxlanif_del(ifp) HANDLED(ifp, (zebra_l2_vxlanif_del)(ifp))
#define zebra_vxlan_if_vni_table_add_update(ifp, vnis)                                            \
	HANDLED(ifp, (zebra_vxlan_if_vni_table_add_update)(ifp, vnis))
#define zebra_l2_vxlanif_update_access_vlan(ifp, vlan)                                            \
	HANDLED(ifp, (zebra_l2_vxlanif_update_access_vlan)(ifp, vlan))
#define zebra_l2if_update_bridge_slave(ifp, bridge)                                               \
	HANDLED(ifp, (zebra_l2if_update_bridge_slave)(ifp, bridge))
#define zebra_l2_bridge_del(ifp)	      HANDLED(ifp, (zebra_l2_bridge_del)(ifp))
#define zebra_l2_bridge_add_update(ifp, info) HANDLED(ifp, (zebra_l2_bridge_add_update)(ifp, info))

#endif /* _TEST_EVPN_L3_PLACE_H */
