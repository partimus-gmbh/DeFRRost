// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * An L3 instance on devices that a test gives it: without a tenant, or without
 * the messages from which zebra finds them.
 *
 * Copyright (c) 2026 Robin Christ for partimus GmbH
 */

#ifndef _TEST_EVPN_L3_PLACE_H
#define _TEST_EVPN_L3_PLACE_H

#include <zebra.h>

#include "zebra/zebra_evpn_adapter.h"
#include "zebra/zebra_evpn_fdb_wire.h"
#include "zebra/zebra_vxlan_private.h"

static inline struct zevpn_l3_devices l3_devices(const struct zebra_l3vni *zl3vni)
{
	const struct zevpn_binding *b = zl3vni->binding;

	return (struct zevpn_l3_devices){
		.vxlan = b->vxlan_if,
		.bridge = b->bridge_if,
		.vlan = b->vid,
		.svi = b->svi_if,
		.macvlan = b->mac_vlan_if,
	};
}

/* It has this VXLAN device, and its rows are looked at there and where it was */
static inline void l3_on_vxlan(struct zebra_l3vni *zl3vni, struct interface *vxlan)
{
	const struct zevpn_binding *b = zl3vni->binding;
	struct zevpn_l3_devices to = l3_devices(zl3vni);
	const struct interface *before = to.vxlan;

	to.vxlan = vxlan;
	zevpn_l3_bind(b, &to, before != vxlan);
	zevpn_ep_look(b, ZEVPN_EP_BY_CALLER);
	if (before)
		zfdb_dev_kick_instance(b, before);
	if (vxlan) {
		zfdb_dev_kick_instance(b, vxlan);
		zfdb_look_ask();
	}
}

/* It has this SVI and is up on it, or has none and is down */
static inline void l3_on_svi(struct zebra_l3vni *zl3vni, struct interface *svi)
{
	struct zevpn_l3_devices to = l3_devices(zl3vni);

	to.svi = svi;
	zevpn_l3_bind(zl3vni->binding, &to, false);
	zl3vni->held.place.svi.ifindex = svi ? svi->ifindex : 0;
	zl3vni->held.place.word = svi ? ZEVPN_L3_UP : ZEVPN_L3_NO_SVI;
}

/* What zebra does behind a message about the device, once its handlers are through */
static inline void device_looked_at(const struct interface *ifp)
{
	zevpn_touched(ifp->ifindex);
	zevpn_look_due();
}

#endif /* _TEST_EVPN_L3_PLACE_H */
